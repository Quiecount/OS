"""Self-service diagnostics. Only measured fields cross the authenticated device link."""
from contextlib import closing
from datetime import datetime
from copy import deepcopy
import re
import secrets
import sqlite3
from threading import Lock
import time

from report.agent_tools import Measurements, METRICS

DEFAULT_ACCESS = {"enabled": False, "history": False, "export": False}


class Audit:
    """Metadata only. Do not store keys, requests, prompts or model responses here."""
    def __init__(self, folder):
        self.path = folder / "assistant-audit.db"
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS log (
              device TEXT, at INTEGER, op TEXT, ok INTEGER, session TEXT, tokens INTEGER)""")

    def add(self, device, op, ok, session=None, tokens=None):
        if not isinstance(session, str) or not re.fullmatch(r"session-[a-zA-Z0-9_]{1,40}", session):
            session = None
        if type(tokens) is not int or not 0 <= tokens < 2**40:
            tokens = None
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO log VALUES(?,?,?,?,?,?)",
                       (device, int(time.time()), op, int(ok), session, tokens))

    def summary(self, device):
        with closing(sqlite3.connect(self.path)) as db:
            db.row_factory = sqlite3.Row
            totals = dict(db.execute("""SELECT count(*) AS turns, count(tokens) AS metered,
                coalesce(sum(tokens),0) AS tokens FROM log WHERE device=? AND op='chat' AND ok=1""",
                                     (device,)).fetchone())
            totals["recent"] = [dict(r) for r in db.execute(
                "SELECT at,op,ok,session,tokens FROM log WHERE device=? ORDER BY rowid DESC LIMIT 30",
                (device,))]
            return totals


def sessions_for(device, policy):
    """Same live-only allowlist as the viewer, never the administrator's file browser."""
    view = device.read_view(include_analysis=False)
    current = view["state"]
    name = current.get("session")
    items = {v["session"]: v for v in view["sessions"]} if policy["history"] else {}
    if name and current.get("mode") == "live":
        items[name] = current
    return [{"name": key, "time": int(datetime.fromisoformat(item["started_at"]).timestamp()) if item.get("started_at") else 0,
             "current": key == name, "complete": key != name or current["status"] in ("complete", "failed")}
            for key, item in sorted(items.items(), key=lambda x: x[0] != name)]


class EvidenceService:
    """One bounded, read-only measurement index per authenticated device."""
    def __init__(self):
        self.lock = Lock()
        self.index = self.snapshot = None

    def read(self, device, policy, body):
        if not policy["enabled"]:
            raise PermissionError("主机未授权本机问答")
        sessions = sessions_for(device, policy)
        if not body:
            return {"sessions": sessions, "export": policy["export"]}
        name = body.get("session")
        if (not isinstance(name, str) or not re.fullmatch(r"session-[a-zA-Z0-9_]{1,40}", name)
                or name not in {s["name"] for s in sessions}):
            raise PermissionError("仅可查询已授权的本机实机采集")
        folder = device.output / name
        if folder.is_symlink() or any((folder / (k + ".jsonl")).is_symlink() for k in METRICS):
            raise PermissionError("采集目录不可用")
        with self.lock:
            if set(body) == {"session"}:
                if not self.index or self.index.folder != folder:
                    self.index = Measurements(folder)
                idx = self.index
                self.snapshot = secrets.token_hex(16)
                evidence = idx.update()
                # Do not share mutable counters or samples with a subsequent turn.
                return deepcopy(dict(snapshot=self.snapshot, evidence=evidence, counts=idx.counts,
                                     incomplete=idx.incomplete, examples=idx.examples, positions=idx.positions,
                                     objects=idx.support.collect(len(evidence)), truncated=idx.support.truncated))
            if set(body) != {"session", "snapshot", "query"}:
                raise ValueError("取证参数无效")
            if not self.index or self.index.folder != folder or body["snapshot"] != self.snapshot:
                raise PermissionError("本轮测量已更新，请重新提问")
            query = body["query"]
            if (not isinstance(query, dict) or set(query) - {"scene", "pid", "limit", "last_seconds", "metric"}
                    or not isinstance(query.get("scene"), str)
                    or ("metric" in query and not isinstance(query["metric"], str))
                    or ("pid" in query and type(query["pid"]) is not int)):
                raise ValueError("只允许查询本轮的测量字段")
            return {"rows": self.index.query(**query)}


class PeerMeasurements:
    """Client-side adapter for the two measurement tools. No path, shell or process API."""
    def __init__(self, request, session):
        self.request = request
        self.session = session
        self.support = self

    def check_access(self):
        if self.session not in {s["name"] for s in self.request({})["sessions"]}:
            raise PermissionError("当前会话不在授权范围")

    def update(self):
        data = self.request({"session": self.session})
        self.snapshot = data["snapshot"]
        self.counts, self.incomplete = data["counts"], data["incomplete"]
        self.examples, self.positions = data["examples"], data["positions"]
        self.objects, self.truncated = data["objects"], data["truncated"]
        return data["evidence"]

    def collect(self, offset):
        return self.objects

    def query(self, scene, *, pid=None, limit=8, last_seconds=None, metric=None):
        query = dict(scene=scene, pid=pid, limit=limit, last_seconds=last_seconds, metric=metric)
        return self.request({"session": self.session, "snapshot": self.snapshot,
                             "query": {k: v for k, v in query.items() if v is not None}})["rows"]
