"""Capture six collector streams and pass each to the upstream report CLI."""
from collections import Counter, deque
from contextlib import ExitStack, closing, nullcontext
from datetime import datetime, timezone
import json
from hashlib import sha256
import math
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
from threading import BoundedSemaphore, Event, Lock, Thread
import time

from report.independent_analysis import build_independent_report
from report.followup import SCENES as FOLLOWUP_SCENES, collect_evidence
from report.session_diagnosis import build_report, with_followups

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "output" / "dashboard"
LOADERS = {
    "syscall": "syscall_hotspot",
    "cpu": "cpu_hog",
    "io": "io_latency",
    "mem": "mem_pressure",
    "lock": "lock_contention",
    "net": "net_latency",
}
LEGACY_METRICS = {"io_metric", "aio_reap_metric", "lock_metric"}
ALERT_FIELDS = ("type", "key_metrics", "related_objects", "suspected_root_cause", "evidence_chain", "recommendation")
GRAPH_FIELDS = {
    "syscall_metric": {"primary": "rate_per_sec"},
    "scheduler_metric": {"primary": "runq_p99_upper_us"},
    "mem_metric": {"primary": "faults_per_sec"},
    "lock_metric": {"primary": "p99_ns"},
    "io_metric": {"service": "p99_ns", "queue": "queue_p99_ns"},
    "aio_reap_metric": {"aio": "p99_ns"},
}
HEALTH_FIELDS = ("tracking_failures", "ringbuf_dropped", "aggregation_dropped",
                 "aio_unmatched", "aio_unreadable", "aio_oversize_batches")
MAX_RECORD = 256 * 1024
SAMPLE_MS = 500
GRAPH_WINDOWS = 40_000 // SAMPLE_MS
VISIBLE_ALERTS = 60
LIVE_INTERVAL = 2
LIVE_SECONDS = 30
LIVE_BYTES = 64 * 1024 * 1024
LIVE_WORKERS = BoundedSemaphore(2)
MAX_FOLLOWUPS = 24


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def finite_float(value):
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("数值须为有限值")
    return result


def parse_row(line):
    row = json.loads(line, parse_float=finite_float, parse_constant=finite_float)
    if not isinstance(row, dict) or not isinstance(row.get("scene"), str):
        raise ValueError("每行须为含 scene 的 JSON 对象")
    if "ts_ns" in row and (type(row["ts_ns"]) is not int or not 0 <= row["ts_ns"] <= 2**63 - 1):
        raise ValueError("事件时间戳无效")
    if "event" in row and not isinstance(row["event"], str):
        raise ValueError("事件类型无效")
    if "window" in row and not isinstance(row["window"], dict):
        raise ValueError("窗口格式无效")
    if row.get("event") == "diagnosis" and (
        not isinstance(row.get("related_objects"), list) or not isinstance(row.get("key_metrics"), dict)
    ):
        raise ValueError("诊断对象或关键指标字段无效")
    return row


def stream_scene(row):
    return "lock" if row["scene"] == "lock_stack" else row["scene"]


def graph_fields(row):
    if row.get("event") in GRAPH_FIELDS:
        return GRAPH_FIELDS[row["event"]]
    if row["scene"] == "io" and "delta_ns" in row:
        return {"aio": "delta_ns"} if row.get("operation") == 2 else {
            "service": "delta_ns", **({"queue": "queue_ns"} if row.get("queue_ns") else {}),
        }
    if row["scene"] == "net" and "duration_ns" in row:
        return {"tcp" if row.get("op") == 0 else "udp": "duration_ns"}
    if row["scene"] == "lock" and "duration_ns" in row:
        return {"primary": "duration_ns"}
    return {}


def incident(scene, anomaly, index, report, mode):
    objects = anomaly.get("related_objects", [])
    process = next((obj for obj in objects if isinstance(obj, dict) and obj.get("kind") == "process"), {})
    row = {**anomaly, "scene": scene, "pid": anomaly.get("pid", process.get("pid")),
           "comm": anomaly.get("comm", process.get("comm", ""))}
    if mode == "live":
        row.setdefault("window", report.get("window", {}))
    if mode == "live" and (scene in FOLLOWUP_SCENES or report["source"] == "live"):
        # A rolling report and the final report must address the same process/device.
        identity = [scene, row.get("type"), objects]
        if scene not in FOLLOWUP_SCENES:
            identity.append(row.get("pid"))
        if row.get("type") == "OOM_KILL":
            identity.append(row.get("key_metrics", {}).get("oom_ts_ns", row.get("evidence_chain")))
        index = sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:20]
    return {"id": f"{scene}-{index}", "row": row, "source": report["source"]}


def engine_report(path, baseline, timeout):
    command = [sys.executable, str(ROOT / "analysis" / "report.py"), "--input", str(path), "--no-llm"]
    if baseline:
        command.extend(("--baseline", str(baseline)))
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=timeout, check=True)
    return {**json.loads(result.stdout), "source": "engine"}


# 固定文件格式，场景顺序与 LOADERS 的迭代顺序无关。
SCENE_TAG = {"syscall": b"s", "cpu": b"c", "io": b"i", "mem": b"m", "lock": b"l", "net": b"n"}


class EventFiles:
    """本机按场景依次读；交错上传/导入按每行一字节的顺序索引还原。"""
    def __init__(self, folder):
        self.combined = folder / "events.jsonl"
        self.order = folder / "events.order"
        self.parts = {SCENE_TAG[k][0]: folder / (k + ".jsonl") for k in LOADERS
                      if (folder / (k + ".jsonl")).is_file()}

    def size(self):
        try:
            return self.combined.stat().st_size
        except FileNotFoundError:
            return sum(path.stat().st_size for path in self.parts.values())

    def lines(self):
        try:
            source = self.combined.open("rb")
        except FileNotFoundError:
            source = None
        if source is not None:
            with source:
                yield from source
        elif self.order.exists():
            with ExitStack() as stack:
                order = stack.enter_context(self.order.open("rb"))
                streams = {tag: stack.enter_context(path.open("rb")) for tag, path in self.parts.items()}
                while tags := order.read(65536):
                    for tag in tags:
                        if tag not in streams or not (line := streams[tag].readline(MAX_RECORD + 1)):
                            raise ValueError("事件索引与分场景记录不一致")
                        yield line
                if any(f.read(1) for f in streams.values()):
                    raise ValueError("事件索引缺少记录")
        else:
            for path in self.parts.values():
                with path.open("rb") as stream:
                    yield from stream

    def compact_upload(self):
        # 仅在远程会话已保存后调用。失败时仍以原始上传日志为准。
        temp = self.order.with_suffix(".tmp")
        with ExitStack() as stack:
            streams = {tag: stack.enter_context(path.open("rb")) for tag, path in self.parts.items()}
            index = stack.enter_context(temp.open("wb"))
            for line in self.lines():
                tag = SCENE_TAG[stream_scene(parse_row(line))]
                if streams[tag[0]].readline(MAX_RECORD + 1) != line:
                    raise ValueError("上传日志与场景记录不一致")
                index.write(tag)
            if any(f.read(1) for f in streams.values()):
                raise ValueError("上传日志缺少记录")
        temp.replace(self.order)
        self.combined.unlink()


def upload_lines(source, length):
    while length:
        line = source.readline(min(length, MAX_RECORD + 1))
        if not line or len(line) > MAX_RECORD:
            raise ValueError("请求内容不完整或单条记录过长")
        length -= len(line)
        yield line


class Session:
    def __init__(self, folder, mode, scene, baseline):
        self.folder = folder
        self.mode = mode
        self.archive = None
        self.scene = scene
        self.baseline = baseline
        self.started_at = timestamp()
        self.finished_at = None
        self.status = "running"
        self.error = None
        self.stop_requested = Event()
        self.lock = Lock()
        self.counts = Counter()
        self.alert_counts = Counter()
        self.incomplete = set()
        self.read_errors = 0
        self.windows = {key: {} for key in LOADERS}
        self.first_tick = {}
        self.legacy = set()
        self.native = set()
        self.embedded = {key: [] for key in LOADERS}
        self.incidents = []
        self.problems = {}
        self.diagnosis_status = "idle"
        self.diagnosis_revision = 0
        self.independent_status = "idle"
        self.independent_revision = 0
        self.saved_scenes = None
        self.positions = {scene: deque([(0, 0)], maxlen=LIVE_SECONDS + 8) for scene in LOADERS}
        self.live_done = Event()
        self.live_checked = {}
        self.live_failed = set()
        self.followups = {}
        self.followup_running = None
        self.followup_revision = 0

    @property
    def events_path(self):
        return self.folder / "events.jsonl"

    @property
    def report_path(self):
        return self.folder / "report.json"

    @property
    def diagnosis_path(self):
        return self.folder / "diagnosis.json"

    @property
    def independent_path(self):
        return self.folder / "independent-analysis.json"

    def diagnose(self, independent=False, config=None):
        output = self.independent_path if independent else self.diagnosis_path
        try:
            if independent:
                paths = {scene: self.scene_path(scene) for scene in LOADERS}
                report = build_independent_report(paths, self.folder.name, self.mode, config=config)
            else:
                source = json.loads(self.report_path.read_text(encoding="utf-8"))
                report = build_report(source, self.folder.name, self.incomplete, config=config)
            temporary = output.with_suffix(".tmp")
            temporary.write_text(json.dumps(report, ensure_ascii=False), encoding="utf-8")
            temporary.replace(output)
        except (ValueError, TypeError, KeyError, OSError, OverflowError, RecursionError):
            status = "failed"
        else:
            status = "complete"
        with self.lock:
            if independent:
                self.independent_status = status
                self.independent_revision += 1
            else:
                self.diagnosis_status = status
                self.diagnosis_revision += 1

    def followup(self, selected):
        identifier, row = selected["id"], selected["row"]
        started = timestamp()
        try:
            result = collect_evidence(row)
        except (ValueError, OSError):
            result = {"status": "unavailable", "evidence": ["补采期间无法读到内核计数。"]}
        result.update({"row": row, "started_at": started})
        with self.lock:
            self.followups[identifier] = result
            if len(self.followups) > MAX_FOLLOWUPS:
                del self.followups[next(iter(self.followups))]
            try:
                pending = self.folder / "followups.tmp"
                pending.write_text(json.dumps(self.followups, ensure_ascii=False), encoding="utf-8")
                pending.replace(self.folder / "followups.json")
            except OSError:
                result["evidence"].append("补采结果暂存于当前会话，磁盘保存失败。")
            self.followup_revision += 1
            self.followup_running = None

    def scene_path(self, scene):
        return self.folder / (scene + ".jsonl")

    def has_events(self):
        return self.events_path.is_file() or any(self.scene_path(k).is_file() for k in LOADERS)

    def add(self, row):
        scene = stream_scene(row)
        if scene not in LOADERS:
            return
        if row["scene"] == "lock_stack":
            return
        if row.get("type") == "health" or row.get("event") == "telemetry":
            if row.get("window_incomplete") or any(row.get(key) for key in HEALTH_FIELDS):
                self.incomplete.add(scene)
            return
        self.counts[scene] += 1
        if row.get("window_incomplete"):
            self.incomplete.add(scene)
        if row.get("event") in LEGACY_METRICS:
            self.legacy.add(scene)
        if (scene == "io" and "delta_ns" in row) or (scene in {"net", "lock"} and "duration_ns" in row):
            self.native.add(scene)
        if (self.mode == "replay" and row.get("event") == "diagnosis"
                and all(field in row for field in ALERT_FIELDS)):
            self.embedded[scene].append(row)
        self.add_metric(scene, row)

    def add_metric(self, scene, row):
        fields = graph_fields(row)
        if not fields or row.get("window_incomplete"):
            return
        end = row.get("window", {}).get("end")
        tick = row.get("ts_ns")
        if isinstance(end, str):
            key = (0, end)
        elif tick is not None:
            bucket = tick // (SAMPLE_MS * 1_000_000)
            self.first_tick[scene] = min(bucket, self.first_tick.get(scene, bucket))
            key = (1, bucket)
        else:
            return
        series = self.windows[scene]
        point = series.setdefault(key, {})
        for name, field in fields.items():
            value = row.get(field)
            if type(value) in (int, float) and 0 <= value <= 1e30:
                point[name] = max(value, point.get(name, 0))
        if len(series) > GRAPH_WINDOWS:
            del series[min(series)]

    def mark_received(self, scene, tick, end):
        # Only committed, complete JSONL records can be passed to the rolling detector.
        positions = self.positions[scene]
        if positions[-1][0] == tick:
            positions[-1] = (tick, end)
        else:
            positions.append((tick, end))

    def detection(self):
        # Called under the session lock. The registry only needs this compact summary.
        if self.mode != "live" or self.status not in {"running", "stopping", "analyzing"}:
            return None
        return {"alerts": sum(self.alert_counts.values()), "seconds": LIVE_SECONDS,
                "checked": dict(self.live_checked), "failed": sorted(self.live_failed),
                "type": self.incidents[0]["row"]["type"] if self.incidents else None}

    def snapshot(self):
        with self.lock:
            scenes = {}
            for scene, windows in self.windows.items():
                timeline = []
                for (kind, value), point in sorted(windows.items()):
                    if kind == 0:
                        timeline.append({"time": value, **point})
                    else:
                        relative = (value - self.first_tick[scene]) * SAMPLE_MS / 1000
                        timeline.append({"label": f"+{relative:g}s", **point})
                scenes[scene] = {"bucket_ms": SAMPLE_MS, "events": self.counts[scene], "alerts": self.alert_counts[scene],
                                 "incomplete": scene in self.incomplete, "timeline": timeline}
            return {
                "status": self.status, "mode": self.mode, "scene": self.scene, "archive": self.archive,
                "started_at": self.started_at, "finished_at": self.finished_at, "error": self.error,
                "events": sum(self.counts.values()), "read_errors": self.read_errors,
                "detection": self.detection(),
                "baseline_active": self.baseline is not None, "session": self.folder.name,
                "download_ready": self.status in {"complete", "failed"} and self.has_events(),
                "report_ready": self.status in {"complete", "failed"} and self.report_path.is_file(),
                "diagnosis_status": self.diagnosis_status,
                "diagnosis_revision": self.diagnosis_revision,
                "independent_status": self.independent_status,
                "independent_revision": self.independent_revision,
                "followups": self.followups.copy(), "followup_running": self.followup_running,
                "followup_revision": self.followup_revision,
                "scenes": self.saved_scenes if self.saved_scenes is not None else scenes,
                "incidents": self.incidents,
            }

    def build_reports(self):
        reports = {}
        errors = {}
        incidents = []
        counts = Counter()
        suspect = set()
        legacy_replay = self.mode == "replay" and bool(self.legacy) and not self.native
        for scene in LOADERS:
            source = self.scene_path(scene)
            if not source.is_file() or not source.stat().st_size:
                continue
            if self.archive:
                from analysis.archived import report as archived_report
                with source.open() as stream:
                    report = archived_report(json.loads(line) for line in stream)
            elif legacy_replay or (self.mode == "replay" and scene in self.legacy - self.native):
                report = {"anomalies": self.embedded[scene], "source": "recorded"}
            else:
                try:
                    report = engine_report(source, self.baseline, 50)
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    errors[scene] = (getattr(error, "stderr", None) or str(error))[-600:]
                    continue
            reports[scene] = report
            counts[scene] = len(report["anomalies"])
            for index, anomaly in enumerate(report["anomalies"][-VISIBLE_ALERTS:]):
                quality = anomaly.get("data_quality") or {}
                if quality.get("complete") is False:
                    suspect.add(scene)
                incidents.append(incident(scene, anomaly, index, report, self.mode))
        self.report_path.write_text(json.dumps({
            "tool": "osmedic", "capture": {"mode": self.mode, "scene": self.scene, "archive": self.archive},
            "reports": reports, "errors": errors,
        }, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        with self.lock:
            self.alert_counts = counts
            self.incomplete.update(suspect)
            self.incidents = incidents
        return errors


class Dashboard:
    def __init__(self, baseline, output=None):
        self.baseline = baseline
        self.output = OUTPUT if output is None else output
        self.lock = Lock()
        self.session = None

    def folder(self):
        self.output.mkdir(parents=True, exist_ok=True)
        return Path(tempfile.mkdtemp(prefix="session-", dir=self.output))

    def require_idle(self):
        if self.session and self.session.status in {"running", "stopping", "analyzing"}:
            raise RuntimeError("请先结束正在进行的采集与分析")
        if self.session and "running" in (self.session.diagnosis_status, self.session.independent_status):
            raise RuntimeError("诊断报告生成后可开始新的采集或回放")
        if self.session and self.session.followup_running:
            raise RuntimeError("补采完成后可开始新的采集或回放")

    def start_followup(self, identifier, alert):
        with self.lock:
            session = self.session
            if session is None or identifier != session.folder.name:
                raise RuntimeError("当前会话已变更。刷新后查看新会话")
            with session.lock:
                if session.mode != "live" or session.status != "running":
                    raise RuntimeError("继续排查仅在实时采集期间可用")
                selected = next((item for item in session.incidents if item["id"] == alert), None)
                if not selected or selected["row"]["scene"] not in FOLLOWUP_SCENES:
                    raise RuntimeError("告警已经滚出窗口，或当前场景不支持补采")
                if session.followup_running:
                    raise RuntimeError("已有补采在进行")
                session.followup_running = alert
            Thread(target=session.followup, args=(selected,), daemon=True).start()

    def start_diagnosis(self, identifier, independent=False, config=None):
        with self.lock:
            session = self.session
            if session is None or identifier != session.folder.name:
                raise RuntimeError("当前会话已变更。刷新后查看新会话")
            with session.lock:
                ready = session.has_events() if independent else session.report_path.is_file()
                if session.status not in {"complete", "failed"} or not ready:
                    raise RuntimeError("请等待会话采集与处理完成")
                status = session.independent_status if independent else session.diagnosis_status
                if status == "running":
                    return
                if "running" in (session.diagnosis_status, session.independent_status):
                    raise RuntimeError("另一项分析正在进行")
                if independent:
                    session.independent_status = "running"
                else:
                    session.diagnosis_status = "running"
            Thread(target=session.diagnose, args=(independent, config), daemon=True).start()

    def diagnosis(self, independent=False):
        with self.lock:
            session = self.session
        if session is None:
            return None
        if independent:
            if session.independent_status != "complete":
                return None
            try:
                return json.loads(session.independent_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None
        with session.lock:
            followups = list(session.followups.values())
            ready, status = session.diagnosis_status == "complete", session.status
        try:
            if ready:
                report = json.loads(session.diagnosis_path.read_text(encoding="utf-8"))
            elif not followups:
                return None
            elif status in {"complete", "failed"} and session.report_path.is_file():
                source = json.loads(session.report_path.read_text(encoding="utf-8"))
                report = build_report(source, session.folder.name, session.incomplete, use_model=False)
            else:
                report = {"session": session.folder.name, "total": len(followups), "reviewed": 0,
                          "conflicts": 0, "text": "实时辅助诊断报告\n规则结果按采集完成后的报告汇总。\n"}
            return with_followups(report, followups)
        except (OSError, ValueError):
            return None

    def start(self, scene, duration):
        selected = list(LOADERS) if scene == "all" else [scene]
        missing = [LOADERS[key] for key in selected if not (ROOT / "build" / LOADERS[key]).is_file()]
        if missing:
            raise ValueError("采集器尚未编译。请在虚拟机仓库执行 make")
        with self.lock:
            self.require_idle()
            session = Session(self.folder(), "live", scene, self.baseline)
            self.session = session
            Thread(target=self.capture, args=(session, selected, duration), daemon=True).start()

    def collect(self, session, scene, duration, sink=None):
        loader = ROOT / "build" / LOADERS[scene]
        command = ["stdbuf", "-oL", str(loader), "--duration", str(duration)]
        if scene in {"syscall", "cpu", "mem"}:
            command.extend(["--interval-ms", str(SAMPLE_MS)])
        log = session.folder / (scene + ".log")
        last_position = 0
        try:
            output = session.scene_path(scene).open("wb") if sink is None else nullcontext()
            with output as stream, log.open("wb") as stderr:
                with subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=stderr) as child:
                    done = Event()
                    monitor = Thread(target=watch_stop, args=(child, session.stop_requested, done), daemon=True)
                    monitor.start()
                    try:
                        for line in child.stdout:
                            try:
                                if len(line) > MAX_RECORD:
                                    raise ValueError("单条记录过长")
                                row = parse_row(line)
                            except (ValueError, RecursionError, OverflowError):
                                with session.lock:
                                    session.read_errors += 1
                                continue
                            record = line.rstrip(b"\r\n") + b"\n"
                            if sink is not None:
                                sink(record, row, scene)
                                continue
                            stream.write(record)
                            point = None
                            now = int(time.monotonic())
                            if now != last_position:
                                stream.flush()
                                last_position = now
                                point = (now, stream.tell())
                            with session.lock:
                                session.add(row)
                                if point:
                                    session.mark_received(scene, *point)
                        code = child.wait()
                    finally:
                        done.set()
                    if code:
                        raise OSError(log.read_text(encoding="utf-8", errors="replace")[-650:] or f"退出码 {code}")
        except (OSError, ValueError) as error:
            with session.lock:
                session.problems[scene] = str(error)
                session.incomplete.add(scene)

    def live_reports(self, session, scenes):
        # Reuse the final rules without running an LLM. Never hold the session lock during I/O.
        reports, processed = {}, {}
        while not session.live_done.wait(LIVE_INTERVAL):
            failed = set()
            now = time.monotonic()
            for scene in scenes:
                if session.live_done.is_set():
                    return
                with session.lock:
                    positions = list(session.positions[scene])
                end = positions[-1][1]
                offset = next((pos for tick, pos in reversed(positions) if tick <= now - LIVE_SECONDS), 0)
                if not end or end == offset:
                    reports.pop(scene, None)
                    processed.pop(scene, None)
                    continue
                start = max(offset, end - LIVE_BYTES)
                if processed.get(scene) == (start, end):
                    continue
                snapshot = session.folder / (scene + ".live.tmp")
                try:
                    with session.scene_path(scene).open("rb") as source, snapshot.open("wb") as target:
                        source.seek(start)
                        if start != offset:
                            source.readline(MAX_RECORD + 1)
                        remaining = end - source.tell()
                        while remaining > 0:
                            block = source.read(min(remaining, 1024 * 1024))
                            if not block:
                                break
                            target.write(block)
                            remaining -= len(block)
                    with LIVE_WORKERS:
                        if session.live_done.is_set():
                            return
                        report = engine_report(snapshot, session.baseline, 10)
                    reports[scene] = ({**report, "source": "live"}, timestamp())
                    processed[scene] = (start, end)
                except (OSError, ValueError, subprocess.SubprocessError):
                    failed.add(scene)
                finally:
                    snapshot.unlink(missing_ok=True)
            with session.lock:
                if session.live_done.is_set() or session.status not in {"running", "stopping"}:
                    return
                previous = {item["id"]: item["detected_at"] for item in session.incidents}
                incidents = []
                for scene, (report, checked) in reports.items():
                    for index, row in enumerate(report["anomalies"][-VISIBLE_ALERTS:]):
                        item = incident(scene, row, index, report, "live")
                        item["detected_at"] = previous.get(item["id"], checked)
                        incidents.append(item)
                session.incidents = sorted(incidents, key=lambda item: item["detected_at"], reverse=True)
                session.alert_counts = Counter({key: len(r["anomalies"]) for key, (r, _) in reports.items()})
                session.live_checked = {key: stamp for key, (_, stamp) in reports.items()}
                session.live_failed = failed

    def capture(self, session, scenes, duration):
        workers = [Thread(target=self.collect, args=(session, scene, duration), daemon=True) for scene in scenes]
        Thread(target=self.live_reports, args=(session, scenes), daemon=True).start()
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()
        self.finish(session, scenes)

    def finish(self, session, scenes):
        session.live_done.set()
        with session.lock:
            session.status = "analyzing"
        try:
            problems = {**session.problems, **session.build_reports()}
            error = "\n".join(f"{scene} · {reason.strip()}" for scene, reason in problems.items())
        except (ValueError, OSError) as failure:
            error = str(failure)
        with session.lock:
            session.status = "failed" if error else "complete"
            session.error = error or None
            session.finished_at = timestamp()

    def stop(self):
        with self.lock:
            if self.session:
                with self.session.lock:
                    if self.session.status == "running":
                        self.session.status = "stopping"
                        self.session.stop_requested.set()

    def replay(self, source, length):
        return self.replay_lines(upload_lines(source, length))

    def replay_lines(self, lines, reuse=None):
        with self.lock:
            self.require_idle()
            session = Session(self.folder(), "replay", "all", self.baseline)
            try:
                with ExitStack() as context:
                    order_path = session.folder / "events.order"
                    if reuse:
                        # 仅复用已完成、只读的分场景文件。分析结果始终写入新目录。
                        for path in reuse.parts.values():
                            (session.folder / path.name).hardlink_to(path)
                        if reuse.order.is_file():
                            order_path.hardlink_to(reuse.order)
                    else:
                        order = context.enter_context(order_path.open("wb"))
                    targets = {}
                    for number, line in enumerate(lines, 1):
                        if len(line) > MAX_RECORD:
                            raise ValueError("单条记录过长")
                        if not line.strip():
                            continue
                        try:
                            row = parse_row(line)
                            json.dumps(row, ensure_ascii=False).encode("utf-8")
                        except (ValueError, RecursionError, OverflowError) as error:
                            raise ValueError(f"第 {number} 行无效。{error}") from error
                        scene = stream_scene(row)
                        if scene not in LOADERS:
                            continue
                        if "origin" in row or row.get("event") in ("io_interval", "mem_snapshot", "oom_total"):
                            from analysis.archived import validate
                            digest, key = validate(row)
                            if (targets and session.archive != digest) or (targets and key not in targets) or number > 4096:
                                raise ValueError("一次仅可回放一份历史实验，不能混合来源或场景")
                            session.archive = digest
                            session.baseline = None
                            session.scene = scene
                        elif session.archive:
                            raise ValueError("不能混入实机记录")
                        if reuse:
                            targets[scene] = None
                        else:
                            if scene not in targets:
                                targets[scene] = context.enter_context(session.scene_path(scene).open("wb"))
                            targets[scene].write(line.rstrip(b"\r\n") + b"\n")
                            order.write(SCENE_TAG[scene])
                        session.add(row)
                if not targets:
                    raise ValueError("记录中没有六个场景的数据")
                if session.build_reports():
                    raise ValueError("规则引擎无法解析该文件。检查 JSONL 契约和事件字段")
                if session.archive:
                    (session.folder / "archive.sha256").write_text(session.archive)
                session.status = "complete"
                session.finished_at = timestamp()
            except (OSError, ValueError):
                shutil.rmtree(session.folder)
                raise
            self.session = session
            return session

    def replay_session(self, name):
        """按会话名回放历史采集（场景页「历史诊断」点击载入）。"""
        if not name.startswith("session-") or not name[8:].replace("_", "").isalnum():
            raise ValueError("无效会话名")
        folder = self.output / name
        files = EventFiles(folder)
        if folder.is_symlink() or any(p.is_symlink() for p in (files.combined, files.order, *files.parts.values())):
            raise ValueError("无效会话路径")
        reuse = None
        if not files.combined.is_file():
            if not files.parts or not (folder / "report.json").is_file():
                raise ValueError("会话记录不存在或尚未完成")
            reuse = files
        with closing(files.lines()) as lines:
            self.replay_lines(lines, reuse)

    def history(self):
        """历史会话清单：每个会话各场景的异常摘要（场景页「历史诊断」数据源）。"""
        items = []
        if not self.output.is_dir():
            return items
        for folder in sorted(self.output.glob("session-*"), key=lambda item: item.stat().st_mtime, reverse=True):
            report_path = folder / "report.json"
            if not report_path.is_file():
                continue
            try:
                report = json.loads(report_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            scenes = {}
            for scene, payload in (report.get("reports") or {}).items():
                anomalies = payload.get("anomalies") or []
                if not anomalies:
                    continue
                types = Counter()
                comm = ""
                for anomaly in anomalies:
                    types[anomaly.get("type", "?")] += 1
                    if not comm:
                        process = next((obj for obj in anomaly.get("related_objects", [])
                                        if isinstance(obj, dict) and obj.get("kind") == "process"), {})
                        comm = process.get("comm") or anomaly.get("comm") or ""
                summary = " · ".join("%s ×%d" % (kind, count) for kind, count in types.items())
                scenes[scene] = {"alerts": len(anomalies), "summary": summary, "comm": comm}
            if scenes:
                items.append({"session": folder.name,
                              "mode": (report.get("capture") or {}).get("mode", ""),
                              "archive": (report.get("capture") or {}).get("archive"),
                              "scenes": scenes})
        return items

    def snapshot(self):
        with self.lock:
            session = self.session
        return session.snapshot() if session else {"status": "idle", "scenes": {}, "incidents": [], "events": 0}

    def download(self, kind):
        with self.lock:
            session = self.session
            if session and session.status in {"complete", "failed"}:
                if kind == "events" and session.has_events():
                    files = EventFiles(session.folder)
                    return files.size(), files.lines()
                if kind == "report" and session.report_path.is_file():
                    return session.report_path.stat().st_size, session.report_path.open("rb")
        return None


def watch_stop(process, stop, done):
    while not done.wait(.15):
        if not stop.is_set() or process.poll() is not None:
            continue
        try:
            process.send_signal(signal.SIGINT)
            process.wait(timeout=4)
        except subprocess.TimeoutExpired:
            process.kill()
        except ProcessLookupError:
            pass
        return
