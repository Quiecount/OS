"""Local-only JSON and server-sent events for the diagnostic assistant."""
from contextlib import closing
import json
import os
import re
import sqlite3
from threading import Lock
import time
from urllib.parse import parse_qs
import uuid

from .peer import Audit, PeerMeasurements
from report.agent_chat import analyze, compare
from report.agent_model import Models, encode
from report.agent_repair import execute, propose
from report.agent_tools import Measurements, check_process, host_status

BLIND = "独立评测本次完整采集的所有场景，给出异常、疑似根因、可复核的原始测量编号。"
DDL = """
CREATE TABLE IF NOT EXISTS chats (
 id TEXT PRIMARY KEY, session TEXT, title TEXT, blind INTEGER, updated INTEGER, summary TEXT);
CREATE TABLE IF NOT EXISTS turns (
 id INTEGER PRIMARY KEY, chat TEXT REFERENCES chats ON DELETE CASCADE,
 question TEXT, report TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS actions (id TEXT PRIMARY KEY, chat TEXT, status TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, text TEXT);
CREATE TABLE IF NOT EXISTS device (id INTEGER PRIMARY KEY, profile TEXT);
"""


def required(value, limit=200):
    if not isinstance(value, str) or not 0 < len(value.strip()) <= limit or "\x00" in value:
        raise ValueError("输入为空或过长")
    return value.strip()


def history(db):
    return [dict(row) for row in db.execute(
        "SELECT id,session,title,blind,updated,summary<>'' AS completed FROM chats "
        "ORDER BY updated DESC,rowid DESC LIMIT 200")]


def recall(db, chat, profile, *, isolated=False):
    turns = list(db.execute("SELECT question,report FROM turns WHERE chat=? ORDER BY id DESC LIMIT 6",
                            (chat["id"],)))
    notes = [r[0] for r in db.execute("SELECT text FROM notes ORDER BY id DESC LIMIT 8")]
    older = [] if isolated else [dict(r) for r in db.execute(
        "SELECT title,summary,updated FROM chats WHERE id<>? AND blind=0 AND summary<>'' "
        "ORDER BY updated DESC LIMIT 3", (chat["id"],))]
    messages = [{"role": "user", "content": "历史背景（仅供参考）" + encode({
        "last_observed_device": profile, "preferences": notes, "prior_sessions": older,
        "this_chat": chat["summary"]})}]
    for turn in reversed(turns):
        messages.extend([{"role": "user", "content": turn[0][:700]},
                         {"role": "assistant", "content": json.loads(turn[1])["text"][:1500]}])
    return messages


def action_results(db, chat):
    repairs = []
    for status, data in db.execute(
            "SELECT status,data FROM actions WHERE chat=? AND status IN ('applied','restored') "
            "ORDER BY rowid DESC LIMIT 3", (chat["id"],)):
        action = json.loads(data)
        record = dict(status=status, pid=action["target"]["pid"], kind=action["kind"],
                      peer_pid=(action.get("peer") or {}).get("pid"))
        for step in ("verification", "rollback"):
            result = action.get(step, {})
            if not result:
                continue
            record[step] = {k: result[k] for k in ("evaluated_metric", "change_pct",
                                                  "outcome", "conclusion") if k in result}
            for phase in ("before", "after"):
                point = result.get(phase) or {}
                if not point:
                    continue
                data_point = {k: v for k, v in point.items() if k != "windows"}
                if point.get("windows"):
                    data_point.update(statistic="median", sample_count=len(point["windows"]),
                                      window_seconds=1, samples=point["windows"])
                record[step][phase] = data_point
        repairs.append({"id": f"T{len(repairs)+1}", "tool": "read_repair_result", "data": record})
    return repairs


def list_sessions(dashboard):
    current = dashboard.session
    sessions = []
    for folder in dashboard.output.glob("session-*"):
        complete = (folder / "report.json").is_file()
        if not complete and (not current or current.folder != folder):
            continue
        sessions.append({"name": folder.name, "time": int(folder.stat().st_mtime),
                         "archived": (folder / "archive.sha256").is_file(),
                         "complete": complete, "current": bool(current and current.folder == folder)})
    return sorted(sessions, key=lambda s: (s["current"], s["time"]), reverse=True)


class Workspace:
    def __init__(self, path, dashboard, local, peer=None):
        self.peer = peer
        self.path = path
        self.dashboard = dashboard
        self.local = local
        self.kernel = ""
        self.lock = Lock()
        self.index = None
        with closing(self.connect()) as db:
            db.executescript(DDL)

    def connect(self):
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def folder(self, name):
        if not isinstance(name, str) or not re.fullmatch(r"session-[a-zA-Z0-9_-]+", name):
            raise ValueError("请先采集数据或选择历史采集")
        folder = self.dashboard.output / name
        if not folder.is_dir() or folder.is_symlink():
            raise ValueError("采集不存在")
        return folder

    def live(self, name):
        session = self.dashboard.session if self.local else None
        return bool(self.local and session and session.folder.name == name
                    and session.mode == "live" and session.status == "running")

    def profile(self, db):
        if self.local and self.dashboard.session and self.live(self.dashboard.session.folder.name):
            profile = {"kernel": os.uname().release, "logical_cpus": os.cpu_count(),
                       "memory_kib": host_status("mem").get("MemTotal"), "observed": int(time.time())}
        elif self.kernel:
            profile = {"kernel": self.kernel, "observed": int(time.time())}
        else:
            item = db.execute("SELECT profile FROM device WHERE id=1").fetchone()
            return json.loads(item[0]) if item else {}
        with db:
            db.execute("INSERT OR REPLACE INTO device VALUES(1,?)", (encode(profile),))
        return profile

    def detail(self, db, chat):
        turns = []
        for item in db.execute("SELECT * FROM turns WHERE chat=? ORDER BY id DESC LIMIT 50", (chat["id"],)):
            report = json.loads(item["report"])
            turns.append(dict(id=item["id"], question=item["question"], time=item["created"],
                              text=report["text"], model=report["model"], seconds=report["seconds"], tokens=report.get("tokens"),
                              steps=report.get("steps", []), mechanisms=report.get("mechanisms", []),
                              refs=[e["id"] for key in ("evidence", "traces") for e in report.get(key, [])]))
        actions = [dict(json.loads(r[1]), status=r[0]) for r in db.execute(
            "SELECT status,data FROM actions WHERE chat=? ORDER BY rowid DESC LIMIT 20", (chat["id"],))]
        return dict(chat=dict(chat), turns=turns[::-1], actions=actions, live=self.live(chat["session"]))

    def ask(self, db, chat, body, config, emit):
        folder = None if self.peer else self.folder(chat["session"])
        blind = bool(chat["blind"])
        question = BLIND if blind else required(body.get("question"), 2400)
        if self.peer and blind:
            raise ValueError("接入端仅支持本机问答")
        if blind and (not (folder / "report.json").is_file() or self.live(folder.name)):
            raise ValueError("独立评测需等待完整采集结束")
        if self.peer:
            self.index = PeerMeasurements(self.peer, chat["session"])
        elif not self.index or self.index.folder != folder or blind:
            self.index = Measurements(folder)
        def live():
            return not self.peer and not blind and self.live(folder.name)
        def plan(target, kind, peer):
            if not re.search("修复|调整|调低|降低|限制|repair", question, re.I):
                raise ValueError("需要用户明确提出修复")
            if not live():
                raise ValueError("采集已结束")
            preview = propose(db, chat["id"], target, kind, peer)
            return {k: preview[k] for k in ("program", "kind", "before", "after", "goal", "impact", "preview")}
        profile = {} if blind else self.profile(db)
        messages = [] if blind else recall(db, chat, profile, isolated=bool(self.peer))
        repairs = [] if blind else action_results(db, chat)
        report = analyze(self.index, config, question, messages, live, plan, emit, blind, repairs)
        if self.peer:
            self.index.check_access()
        report["device_profile"] = profile
        now = int(time.time())
        summary = (chat["summary"] + "\n" + question[:100] + " " + report["text"][:230])[-1000:]
        title = question[:24] if chat["title"] == "新对话" else chat["title"]
        with db:
            turn = db.execute("INSERT INTO turns(chat,question,report,created) VALUES(?,?,?,?)",
                              (chat["id"], question, encode(report), now)).lastrowid
            db.execute("UPDATE chats SET summary=?, title=?, updated=? WHERE id=?",
                       (summary, title, now, chat["id"]))
        return {"turn": turn, "chat": chat["id"], "tokens": report.get("tokens")}

    def handle(self, db, op, data, config, emit, access=None):
        chat_id = data.get("chat")
        chat = db.execute("SELECT * FROM chats WHERE id=?", (chat_id,)).fetchone()
        if self.peer:
            allowed = {s["name"] for s in access["sessions"]}
            if op == "new":
                if data.get("session") not in allowed or data.get("blind"):
                    raise PermissionError("请选择获准的本机实机采集")
            elif op not in {"history", "memory"} and (not chat or chat["session"] not in allowed):
                raise PermissionError("无法访问该会话")
        if op == "history":
            chats = history(db)
            if self.peer:
                chats = [c for c in chats if c["session"] in allowed]
            return {"chats": chats, "sessions": access["sessions"] if self.peer else list_sessions(self.dashboard),
                    "notes": [dict(r) for r in db.execute("SELECT * FROM notes ORDER BY id DESC")]}
        if op == "new":
            name = data["session"] if self.peer else self.folder(data.get("session")).name
            blind = data.get("blind") is True
            new_id = uuid.uuid4().hex
            with db:
                db.execute("INSERT INTO chats VALUES(?,?,?,?,?,?)",
                           (new_id, name, "独立评测" if blind else "新对话", blind, int(time.time()), ""))
            return {"chat": new_id}
        if op == "memory":
            with db:
                if "remove" in data:
                    db.execute("DELETE FROM notes WHERE id=?", (data["remove"],))
                else:
                    db.execute("INSERT INTO notes(text) VALUES(?)", (required(data.get("text"), 400),))
            return {"ok": True}
        if not chat:
            raise ValueError("请先选择对话")
        if op == "detail":
            return self.detail(db, chat)
        if op in ("evidence", "report", "compare"):
            turn = db.execute("SELECT * FROM turns WHERE chat=? AND (? IS NULL OR id=?) ORDER BY id DESC LIMIT 1",
                              (chat_id, data.get("turn"), data.get("turn"))).fetchone()
            if not turn:
                raise ValueError("请先完成一次诊断")
            report = json.loads(turn["report"])
            if op == "evidence":
                return {"evidence": report["evidence"], "traces": report["traces"]}
            result = {**report, "session": chat["session"], "blind": bool(chat["blind"]),
                      "time": turn["created"], "question": turn["question"],
                      "actions": self.detail(db, chat)["actions"]}
            if op == "compare":
                if not chat["blind"]:
                    raise ValueError("请先在隔离会话中完成独立评测")
                result["rows"] = compare(self.folder(chat["session"]), report)
            return result
        if op in ("rename", "delete"):
            with db:
                if op == "delete":
                    for row in db.execute("SELECT data FROM actions WHERE chat=? AND status IN ('applied','applying','restoring')",
                                          (chat_id,)):
                        try:
                            check_process(json.loads(row[0])["target"])
                        except ValueError:
                            continue
                        raise ValueError("请先回滚已执行的操作")
                    db.execute("DELETE FROM chats WHERE id=?", (chat_id,))
                    db.execute("DELETE FROM actions WHERE chat=? AND status='pending'", (chat_id,))
                else:
                    db.execute("UPDATE chats SET title=? WHERE id=?", (required(data.get("title"), 50), chat_id))
            return {"ok": True}
        if op == "chat":
            return self.ask(db, chat, data, config, emit)
        if chat["blind"] or not self.local:
            raise ValueError("评测与远程设备不允许修改系统")
        if op in ("repair", "rollback"):
            return execute(db, chat_id, data, lambda: self.live(chat["session"]), op == "rollback")
        if op == "plan" and self.live(chat["session"]):
            folder = self.folder(chat["session"])
            if not self.index or self.index.folder != folder:
                self.index = Measurements(folder)
            self.index.update()
            peer = self.index.process(data["peer_pid"]) if data.get("peer_pid") is not None else None
            return propose(db, chat_id, self.index.process(data.get("pid")), data.get("kind"), peer)
        raise ValueError("仅在本机实时采集期间可生成修复方案")


class Assistant:
    def __init__(self, root, peer=None):
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.root = root
        self.peer = peer
        self.audit = Audit(root) if peer else None
        self.models = Models(root / "model.json", inherit=not peer)
        self.workspaces = {}
        self.lock = Lock()

    def remove_device(self, devices, identifier):
        with self.lock:
            workspace = self.workspaces.get(identifier)
            if workspace and workspace.lock.locked():
                raise RuntimeError("请等待该设备的 Agent 操作结束")
            devices.remove(identifier)
            self.workspaces.pop(identifier, None)

    def route(self, handler, url, write):
        op = url.path.removeprefix("/api/agent/")
        query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=bool(self.peer)).items()}
        device = "self" if self.peer else query.get("device", "local")
        dashboard = None if self.peer else handler.selected(url.query)
        if not self.peer and dashboard is None:
            return
        access, session, tokens, ok = None, None, None, False
        streaming = False
        def emit(event, payload):
            try:
                handler.wfile.write(f"event: {event}\ndata: {encode(payload)}\n\n".encode())
                handler.wfile.flush()
            except OSError:
                # Persist the completed turn even if the tab closes.
                pass
        try:
            reads = {"history", "detail", "evidence", "report", "compare", "config"}
            writes = {"new", "rename", "delete", "memory", "chat", "plan", "repair", "rollback", "config", "test"}
            if self.peer:
                reads = {"history", "detail", "evidence", "report", "config", "usage"}
                writes = {"new", "rename", "delete", "memory", "chat", "config", "test"}
                if op not in (writes if write else reads):
                    raise PermissionError("接入端仅允许本机诊断问答")
                access = self.peer({})
                if op == "report" and not access["export"]:
                    raise PermissionError("主机未授权导出")
            if op not in (writes if write else reads):
                raise ValueError("未知操作")
            data = handler.read_json(20000) if write else query
            if self.peer:
                fields = {"new": {"session", "blind"}, "chat": {"chat", "question"},
                          "detail": {"chat"}, "evidence": {"chat", "turn"}, "report": {"chat", "turn"},
                          "rename": {"chat", "title"}, "delete": {"chat"}, "memory": {"text", "remove"}}
                model_fields = {"base", "model", "key", "clear", "stream", "tools", "thinking"}
                allowed = model_fields if write and op in ("config", "test") else fields.get(op, set())
                if set(data) - allowed or (write and url.query):
                    raise PermissionError("接入端不能指定其他设备或数据源")
                if op == "usage":
                    handler.json(200, self.audit.summary(device))
                    return
            if op in ("test", "config"):
                result = self.models.configure(data, op == "config") if write else self.models.public()
                ok = True
                handler.json(200, result)
                return
            with self.lock:
                if not self.peer and device != "local" and device not in handler.server.devices.records:
                    raise PermissionError("设备已移除")
                if device not in self.workspaces:
                    self.workspaces[device] = Workspace(self.root / (device + ".db"), dashboard, device == "local", self.peer)
                workspace = self.workspaces[device]
                if not self.peer and device != "local":
                    workspace.kernel = handler.server.devices.records[device].get("kernel", "")
                if write and not workspace.lock.acquire(blocking=False):
                    raise ValueError("该设备仍在处理上一项操作，请稍后重试")
            try:
                if self.peer and op == "chat":
                    with closing(workspace.connect()) as db:
                        found = db.execute("SELECT session FROM chats WHERE id=?", (data.get("chat"),)).fetchone()
                        if not found or found[0] not in {item["name"] for item in access["sessions"]}:
                            raise PermissionError("会话不可用")
                        session = found[0]
                if op == "chat":
                    handler.send_response(200)
                    handler.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    handler.send_header("Cache-Control", "no-store")
                    handler.send_header("Connection", "close")
                    handler.send_header("X-Accel-Buffering", "no")
                    handler.end_headers()
                    handler.close_connection = True
                    streaming = True
                    emit("step", "正在读取原始测量")
                with closing(workspace.connect()) as db:
                    result = workspace.handle(db, op, data, self.models.current, emit, access)
                    if self.peer:
                        if op == "history":
                            result["export"] = access["export"]
                        if op == "chat":
                            tokens = result.get("tokens")
                        if op == "new":
                            session = data["session"]
                        elif data.get("chat"):
                            item = db.execute("SELECT session FROM chats WHERE id=?", (data["chat"],)).fetchone()
                            session = item[0] if item else None
                    ok = True
                if streaming:
                    emit("done", result)
                else:
                    handler.json(200, result)
            finally:
                if write:
                    workspace.lock.release()
        except PermissionError:
            if streaming:
                emit("error", "当前会话未授权或授权已变更")
            else:
                handler.json(403, {"error": "当前设备、会话或操作未获授权"})
        except (ValueError, KeyError, AttributeError, TypeError, RecursionError, sqlite3.Error, OSError, OverflowError) as exc:
            error = str(exc) if type(exc) is ValueError else "操作失败，请检查参数、采集文件和服务配置"
            if streaming:
                emit("error", error)
            else:
                handler.json(400, {"error": error})

        finally:
            if self.peer and (write or op in {"report", "detail", "evidence"}):
                safe_op = op if op in reads | writes else "denied"
                self.audit.add(device, safe_op, ok, session, tokens)
