"""Device enrollment and a separate capture session per remote collector."""

from collections import defaultdict
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import secrets
import shutil
from threading import RLock, Thread
from time import monotonic, time

from .peer import Audit, DEFAULT_ACCESS, EvidenceService
from .capture import Dashboard, EventFiles, LOADERS, MAX_RECORD, Session, parse_row, stream_scene


ONLINE_FOR = 30
RECOVER_FOR = 90
MAX_BATCH = 512 * 1024
MIB = 1024 * 1024
LEGACY_CAPTURE = 128 * MIB
MAX_CAPTURE = 512 * MIB
DISK_RESERVE = 512 * MIB
CODE_LIFETIME = 600
ACTIVE = {"running", "stopping", "analyzing"}


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def write_private(path, value):
    temporary = path.with_suffix(".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False)
    temporary.replace(path)


def label(value, limit):
    if not isinstance(value, str) or not 0 < len(value.strip()) <= limit:
        raise ValueError("设备名称或系统信息无效")
    value = value.strip()
    if not value.isprintable():
        raise ValueError("设备信息含有无效字符")
    return value


class RemoteDashboard(Dashboard):
    def __init__(self, output):
        # A local baseline is not representative of a remote kernel or workload.
        super().__init__(None, output)
        self.last_seen = 0
        self.ready = False
        self.problem = ""
        self.job = None
        self.evidence = EvidenceService()
        self.view_index = {}
        self.removed = False
        self.restore()

    def require_idle(self):
        # 请求可能在移除前已取到本设备的引用，不能再开启采集或回放。
        if self.removed:
            raise RuntimeError("设备已移除")
        super().require_idle()

    def restore(self):
        for folder in sorted(self.output.glob("session-*"), key=lambda path: path.stat().st_mtime, reverse=True):
            saved, job = folder / "state.json", folder / "job.json"
            try:
                if not saved.is_file() and job.is_file():
                    self.recover(folder, json.loads(job.read_text(encoding="utf-8")))
                    return
                state = json.loads(saved.read_text(encoding="utf-8"))
                session = Session(saved.parent, state["mode"], state["scene"], None)
                session.saved_scenes = state["scenes"]
                for field in ("started_at", "finished_at", "status", "error", "incidents", "read_errors"):
                    setattr(session, field, state[field])
                for scene, values in session.saved_scenes.items():
                    session.counts[scene] = values["events"]
                    session.alert_counts[scene] = values.get("alerts", 0)
                for name, path in (("diagnosis", session.diagnosis_path), ("independent", session.independent_path)):
                    if path.is_file():
                        setattr(session, name + "_status", "complete")
                self.session = session
                return
            except (OSError, ValueError, KeyError, TypeError):
                continue

    def recover(self, folder, job):
        session = Session(folder, "live", job["scene"], None)
        session.started_at = job["started_at"]
        # The combined stream is the persisted record of accepted batches.
        with session.events_path.open("rb+") as source, ExitStack() as stack:
            targets = {key: stack.enter_context(session.scene_path(key).open("wb")) for key in LOADERS}
            while True:
                offset = source.tell()
                line = source.readline(MAX_RECORD + 1)
                if not line:
                    break
                if not line.endswith(b"\n") or len(line) > MAX_RECORD:
                    source.truncate(offset)
                    break
                row = parse_row(line)
                targets[stream_scene(row)].write(line)
                session.add(row)
        self.session = session
        self.complete("中心服务在采集期间重启，已保留收到的记录")

    def replay_lines(self, lines, reuse=None):
        session = super().replay_lines(lines, reuse)
        write_private(session.folder / "state.json", session.snapshot())

    def history(self):
        items = super().history()
        included = {item["session"] for item in items}
        for saved in self.output.glob("session-*/state.json"):
            if saved.parent.name in included:
                continue
            try:
                state = json.loads(saved.read_text(encoding="utf-8"))
                scenes = {key: {"alerts": 0, "summary": "无告警", "comm": ""}
                          for key, values in state["scenes"].items() if values["events"]}
                if scenes:
                    items.append({"session": saved.parent.name, "mode": state["mode"], "scenes": scenes})
            except (OSError, ValueError, KeyError, TypeError):
                continue
        return sorted(items, key=lambda item: (self.output / item["session"]).stat().st_mtime, reverse=True)

    def online(self, now):
        return now - self.last_seen < ONLINE_FOR

    def read_view(self, requested=None, *, include_analysis=True):
        """只读本设备的实机采集，排除中心导入的回放和其他设备的数据。"""
        if requested is not None and (not isinstance(requested, str)
                                      or not re.fullmatch(r"session-[a-zA-Z0-9_]{1,40}", requested)):
            raise ValueError("无效会话")
        with self.lock:
            current = self.session
            online = self.online(time())
            ready = self.ready
            queued = bool(self.job and not self.job["delivered"])
            index = self.view_index
        if current and (current.mode != "live" or current.folder.is_symlink()):
            current = None
        sessions = []
        selected = None
        archived = {}
        for saved in self.output.glob("session-*/state.json"):
            folder = saved.parent
            if folder.is_symlink() or saved.is_symlink():
                continue
            try:
                stamp = saved.stat().st_mtime_ns
                if folder.name in index and index[folder.name][0] == stamp:
                    archived[folder.name] = index[folder.name]
                    sessions.append(index[folder.name][1])
                    continue
                data = json.loads(saved.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                continue
            if data.get("mode") == "live" and data.get("session") == folder.name:
                item = {"session": folder.name, "started_at": data.get("started_at"),
                        "events": data.get("events", 0)}
                archived[folder.name] = (stamp, item)
                sessions.append(item)
        with self.lock:
            self.view_index = archived
        sessions.sort(key=lambda item: item["started_at"] or "", reverse=True)
        if current and (requested is None or requested == current.folder.name):
            selected = current.folder, current.snapshot()
        elif requested is not None or sessions:
            name = requested or sessions[0]["session"]
            if name not in archived:
                raise ValueError("无效会话")
            folder = self.output / name
            data = json.loads((folder / "state.json").read_text(encoding="utf-8"))
            if data.get("mode") != "live" or data.get("session") != name:
                raise ValueError("无效会话")
            selected = folder, data
        state = {"status": "idle", "events": 0, "scenes": {}, "incidents": []}
        analysis = None
        if selected:
            folder, state = selected
            path = folder / "independent-analysis.json"
            if (include_analysis and path.is_file() and not path.is_symlink()
                    and state.get("independent_status") not in ("running", "failed")):
                report = json.loads(path.read_text(encoding="utf-8"))
                if report.get("session") == state["session"]:
                    analysis = report
                    state["independent_status"] = "complete"
        return {"online": online, "ready": ready, "queued": queued,
                "state": state, "sessions": sessions, "analysis": analysis}

    def summary(self):
        with self.lock:
            self.expire(time())
            session = self.session
            detection = None
            alerts = 0
            if session:
                with session.lock:
                    detection = session.detection()
                    alerts = sum(session.alert_counts.values())
            return {
                "online": self.online(time()), "ready": self.ready, "problem": self.problem,
                "detection": detection, "alerts": alerts,
                "last_seen": datetime.fromtimestamp(self.last_seen, timezone.utc).isoformat() if self.last_seen else None,
                "capture_status": session.status if session else "idle",
                "queued": bool(self.job and not self.job["delivered"]),
            }

    def snapshot(self):
        with self.lock:
            self.expire(time())
        return super().snapshot()

    def start(self, scene, duration):
        with self.lock:
            now = time()
            self.expire(now)
            if not self.online(now):
                raise RuntimeError("设备离线，无法开始采集")
            if not self.ready:
                raise RuntimeError(self.problem or "采集端尚未就绪")
            self.require_idle()
            if shutil.disk_usage(self.output.parent).free < DISK_RESERVE + 2 * MAX_BATCH:
                raise RuntimeError("中心磁盘空间不足，请先释放空间再采集")
            session = Session(self.folder(), "live", scene, None)
            session.events_path.touch()
            write_private(session.folder / "job.json", {"scene": scene, "started_at": session.started_at})
            self.session = session
            self.job = {"id": session.folder.name, "scene": scene, "duration": duration,
                        "expires": now + duration + RECOVER_FOR, "delivered": False}

    def stop(self):
        with self.lock:
            if self.job:
                if not self.job["delivered"]:
                    self.complete("采集开始前已取消")
                else:
                    with self.session.lock:
                        self.session.status = "stopping"

    def expire(self, now):
        if self.job and (now >= self.job["expires"] or now - self.last_seen >= RECOVER_FOR):
            self.complete("采集端失联或任务超时，已保留收到的记录")

    def heartbeat(self, ready, problem):
        with self.lock:
            if self.removed:
                raise PermissionError("设备已移除")
            now = time()
            self.expire(now)
            self.last_seen, self.ready, self.problem = now, ready, problem
            if not self.job:
                return None
            self.job["delivered"] = True
            return {key: self.job[key] for key in ("id", "scene", "duration")} | {
                "max_bytes": MAX_CAPTURE, "stop": self.session.status == "stopping", "offset": self.session.events_path.stat().st_size,
            }

    def ingest(self, identifier, offset, payload):
        if not payload.endswith(b"\n") or len(payload) > MAX_BATCH:
            raise ValueError("批次应由完整 JSONL 行组成")
        records = defaultdict(list)
        for line in payload.split(b"\n")[:-1]:
            if not 0 < len(line) <= MAX_RECORD:
                raise ValueError("采集记录超长或为空")
            row = parse_row(line)
            json.dumps(row, ensure_ascii=False).encode("utf-8")
            scene = stream_scene(row)
            if scene not in LOADERS:
                raise ValueError("未知的采集场景")
            records[scene].append((line + b"\n", row))
        with self.lock:
            self.expire(time())
            session = self.session
            if not self.job or self.job["id"] != identifier or not self.job["delivered"]:
                raise RuntimeError("采集任务已结束或已变更")
            if session.scene != "all" and records.keys() != {session.scene}:
                raise ValueError("采集场景与任务不匹配")
            received = session.events_path.stat().st_size
            if offset < received and offset + len(payload) <= received:
                with session.events_path.open("rb") as stream:
                    stream.seek(offset)
                    if stream.read(len(payload)) == payload:
                        return offset + len(payload)
            if offset != received or received + len(payload) > MAX_CAPTURE:
                raise RuntimeError("批次偏移无效或采集记录达到上限")
            # 事件总表与分场景文件各写一份；多台设备并发时逐批复查。
            if shutil.disk_usage(session.folder).free < DISK_RESERVE + 2 * len(payload):
                self.complete("中心磁盘空间不足，已停止并保留收到的记录")
                raise RuntimeError("中心磁盘空间不足")
            with ExitStack() as stack:
                targets = {key: stack.enter_context(session.scene_path(key).open("ab"))
                           for key in records}
                output = stack.enter_context(session.events_path.open("ab"))
                positions = {stream: stream.tell() for stream in (*targets.values(), output)}
                try:
                    for key, rows in records.items():
                        targets[key].writelines(line for line, _ in rows)
                    output.write(payload)
                    for stream in positions:
                        stream.flush()
                    ends = {key: stream.tell() for key, stream in targets.items()}
                except OSError:
                    for stream, position in positions.items():
                        stream.truncate(position)
                    raise
            tick = int(monotonic())
            with session.lock:
                for key, rows in records.items():
                    for _, row in rows:
                        session.add(row)
                    session.mark_received(key, tick, ends[key])
            if received == 0:
                scenes = list(LOADERS) if session.scene == "all" else [session.scene]
                Thread(target=self.live_reports, args=(session, scenes), daemon=True).start()
            return received + len(payload)

    def finish_job(self, identifier, offset, problems, read_errors):
        with self.lock:
            session = self.session
            if not session or session.folder.name != identifier:
                raise RuntimeError("采集会话已变更")
            if offset != session.events_path.stat().st_size:
                raise RuntimeError("采集记录尚未完整上传")
            if self.job:
                allowed = set(LOADERS) if session.scene == "all" else {session.scene}
                if not problems.keys() <= allowed | {"agent"}:
                    raise ValueError("采集场景与任务不匹配")
                with session.lock:
                    session.read_errors = read_errors
                    session.problems.update(problems)
                    session.incomplete.update(problems.keys() & allowed)
                self.complete()

    def complete(self, reason=None):
        session = self.session
        session.live_done.set()
        scenes = list(LOADERS) if session.scene == "all" else [session.scene]
        with session.lock:
            session.status = "analyzing"
            if reason:
                session.problems["agent"] = reason
            if "agent" in session.problems:
                session.incomplete.update(scenes)
        self.job = None
        Thread(target=self.save_finished, args=(session, scenes), daemon=True).start()

    def save_finished(self, session, scenes):
        self.finish(session, scenes)
        try:
            write_private(session.folder / "state.json", session.snapshot())
        except OSError:
            with session.lock:
                session.status = "failed"
                session.error = "已收到采集记录，但无法保存会话索引"
            return
        if session.status == "complete":
            files = EventFiles(session.folder)
            try:
                files.compact_upload()
            except (OSError, ValueError, KeyError):
                # 保留原始日志供下载和恢复，避免误删唯一完整副本。
                try:
                    files.order.with_suffix(".tmp").unlink(missing_ok=True)
                except OSError:
                    pass


class Devices:
    def __init__(self, folder, local, agent_address=None):
        self.folder = folder
        self.local = local
        self.agent_address = agent_address
        self.lock = RLock()
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.audit = Audit(folder)
        self.registry = folder / "devices.json"
        self.records = json.loads(self.registry.read_text(encoding="utf-8")) if self.registry.is_file() else {}
        self.codes = {}
        self.dashboards = {}

    def dashboard_for(self, identifier="local"):
        if identifier == "local":
            return self.local
        with self.lock:
            if identifier not in self.records:
                raise KeyError(identifier)
            if identifier not in self.dashboards:
                self.dashboards[identifier] = RemoteDashboard(self.folder / identifier)
            return self.dashboards[identifier]

    def create_code(self, name):
        if not self.agent_address:
            raise RuntimeError("中心还没有启用采集端接入")
        name = label(name, 64)
        with self.lock:
            now = time()
            self.codes = {key: item for key, item in self.codes.items() if item[1] > now}
            if len(self.codes) >= 64:
                raise RuntimeError("未使用的接入码过多，请等旧接入码过期")
            code = secrets.token_urlsafe(24)
            self.codes[digest(code)] = (name, now + CODE_LIFETIME)
            return {"code": code, "expires_in": CODE_LIFETIME, "address": self.agent_address}

    def register(self, code, token, hostname, kernel):
        hostname, kernel = label(hostname, 120), label(kernel, 120)
        if not isinstance(token, str) or len(token) != 43 or not token.isascii() or not token.replace("-", "").replace("_", "").isalnum():
            raise ValueError("设备凭据格式错误")
        token_hash = digest(token)
        with self.lock:
            for identifier, record in self.records.items():
                if secrets.compare_digest(record["secret"], token_hash):
                    return identifier
            code_hash = digest(code)
            name, expires = self.codes.get(code_hash, (None, 0))
            if time() >= expires:
                raise PermissionError("接入码无效、已使用或已过期")
            identifier = secrets.token_hex(16)
            record = {"name": name, "hostname": hostname, "kernel": kernel, "secret": token_hash}
            updated = {**self.records, identifier: record}
            write_private(self.registry, updated)
            self.records = updated
            del self.codes[code_hash]
            return identifier

    def authenticate(self, identifier, token):
        with self.lock:
            record = self.records.get(identifier)
            if not record or not token or not secrets.compare_digest(record["secret"], digest(token)):
                raise PermissionError("采集端身份无效")
            return self.dashboard_for(identifier)

    def remove(self, identifier):
        """仅撤销登记。保留原设备目录，不让同名新设备继承权限或采集记录。"""
        if not isinstance(identifier, str) or not re.fullmatch(r"[0-9a-f]{32}", identifier):
            raise ValueError("请指定一个已登记的接入端")
        with self.lock:
            device = self.dashboard_for(identifier)
            with device.lock:
                device.expire(time())
                try:
                    device.require_idle()
                except RuntimeError as error:
                    raise RuntimeError("请等待该设备采集、分析或补采结束后再移除") from error
                updated = self.records.copy()
                del updated[identifier]
                # 原子替换成功后才能让内存中的旧身份失效。
                write_private(self.registry, updated)
                self.records = updated
                del self.dashboards[identifier]
                device.removed = True
                device.session = None

    def view_identity(self, identifier):
        with self.lock:
            record = self.records.get(identifier)
            if record is None:
                raise PermissionError("设备已移除")
            return {"name": record["name"], "agent": dict(record.get("agent", DEFAULT_ACCESS))}

    def access(self, identifier):
        with self.lock:
            if identifier not in self.records:
                raise ValueError("设备不存在")
            return dict(self.records[identifier].get("agent", DEFAULT_ACCESS))

    def set_access(self, identifier, policy):
        if (not isinstance(identifier, str) or not isinstance(policy, dict)
                or policy.keys() != DEFAULT_ACCESS.keys() or any(type(v) is not bool for v in policy.values())):
            raise ValueError("权限设置无效")
        with self.lock:
            if identifier not in self.records:
                raise ValueError("只能为已登记的接入端设置权限")
            updated = {**self.records, identifier: {**self.records[identifier], "agent": policy}}
            write_private(self.registry, updated)
            self.records = updated
        self.audit.add(identifier, "grant" if policy["enabled"] else "revoke", True)

    def evidence_for(self, identifier, device, body):
        name = body.get("session")
        op = "query" if "query" in body else "snapshot"
        try:
            data = device.evidence.read(device, self.access(identifier), body)
            # 扫描大文件期间可能已撤权。返回证据前再检查一次。
            if body:
                latest = device.evidence.read(device, self.access(identifier), {})
                if name not in {s["name"] for s in latest["sessions"]}:
                    raise PermissionError("权限或当前采集已变化")
        except (PermissionError, ValueError):
            self.audit.add(identifier, op if body else "access", False)
            raise
        if body:
            self.audit.add(identifier, op, True, name)
        return data

    def list(self):
        local = self.local.session
        items = [{"id": "local", "name": "中心虚拟机", "hostname": "本地采集", "kernel": "", "online": True,
                  "ready": True, "last_seen": None, "capture_status": local.status if local else "idle"}]
        if local:
            with local.lock:
                items[0]["detection"] = local.detection()
                items[0]["alerts"] = sum(local.alert_counts.values())
        with self.lock:
            records = [(key, record, self.dashboard_for(key)) for key, record in self.records.items()]
        for identifier, record, device in records:
            public = {key: record[key] for key in ("name", "hostname", "kernel")}
            items.append({"id": identifier, "agent": record.get("agent", DEFAULT_ACCESS), **public, **device.summary()})
        return {"devices": items, "agent_address": self.agent_address}
