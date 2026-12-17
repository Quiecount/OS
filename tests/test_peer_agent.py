"""TLS center and two independent loopback viewers, with a deterministic compatible model."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import secrets
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from dashboard.__main__ import AgentHandler, Handler
from dashboard.assistant import Assistant
from dashboard.capture import Dashboard
from dashboard.devices import Devices
from dashboard.viewer import reader, viewer_server


class Model(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append(data)
        if self.headers.get("Authorization") != "Bearer " + self.server.key:
            self.send_error(401)
            return
        if data["messages"][-1]["role"] == "tool":
            message = {"content": "已核对本机测量 [E1] 和原始行 [T1]。"}
        elif data.get("tools") and data["tools"][0]["function"]["name"] != "ping":
            message = {"tool_calls": [{"id": "one", "type": "function", "function": {
                "name": "query_raw_events", "arguments": json.dumps({"scene": "cpu"})}}]}
        else:
            message = {"content": "OK"}
        result = {"choices": [{"message": message}], "usage": {"total_tokens": 37}}
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(result).encode())


class PeerTest(unittest.TestCase):
    def serve(self, server):
        Thread(target=server.serve_forever, args=(0.03,), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return "http://127.0.0.1:" + str(server.server_port)

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        cert, key = self.root / "ca.pem", self.root / "test.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", key, "-out", cert], check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        network = ThreadingHTTPServer(("127.0.0.1", 0), AgentHandler)
        network.socket = ctx.wrap_socket(network.socket, server_side=True)
        url = "https://127.0.0.1:" + str(network.server_port)
        self.config = {"address": url, "ca": str(cert)}
        self.devices = network.devices = Devices(self.root / "center", Dashboard(None, self.root / "local"), url)
        self.serve(network)
        admin = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        admin.devices = self.devices
        admin.assistant = Assistant(self.root / "admin")
        self.admin = self.serve(admin)
        self.clients, self.cred, self.models, self.session = {}, {}, {}, {}
        for who, value in (("a", 12541), ("b", 98342)):
            token = secrets.token_urlsafe(32)
            device = self.devices.register(self.devices.create_code(who)["code"], token, who, "kernel")
            self.cred[who] = dict(device=device, token=token)
            self.connect(who)
            model = ThreadingHTTPServer(("127.0.0.1", 0), Model)
            model.key, model.requests = secrets.token_urlsafe(16), []
            self.models[who] = model
            self.serve(model)
            self.capture(who, value)

    def capture(self, who, value):
        board = self.devices.dashboard_for(self.cred[who]["device"])
        board.heartbeat(True, "")
        board.start("cpu", 15)
        name = board.heartbeat(True, "")["id"]
        self.session[who] = name
        row = {"scene": "cpu", "event": "scheduler_metric", "runq_p99_upper_us": value,
               "ts_ns": 123456789, "pid": 321, "private": "NOT_FOR_MODEL"}
        board.ingest(name, 0, json.dumps(row).encode() + b"\n")
        return board

    def connect(self, who):
        server = viewer_server(0, reader(self.config, self.cred[who]), self.root / "client")
        self.clients[who] = self.serve(server), server.view_key

    def access(self, who="a", enabled=True, history=False, export=False):
        policy = dict(enabled=enabled, history=history, export=export)
        data = dict(device=self.cred[who]["device"], policy=policy)
        req = Request(self.admin + "/api/agent-access", json.dumps(data).encode(),
                      {"Content-Type": "application/json", "Origin": self.admin})
        with urlopen(req) as response:
            self.assertEqual(json.load(response)["policy"], policy)

    def call(self, who, op, data=None, status=200, key=None):
        url, view = self.clients[who]
        req = Request(url + "/api/agent/" + op, None if data is None else json.dumps(data).encode(),
                      {"X-View-Key": view if key is None else key, "Origin": url, "Content-Type": "application/json"})
        try:
            response = urlopen(req, timeout=10)
        except HTTPError as exc:
            response = exc
        with response:
            payload = response.read().decode()
            self.assertEqual(response.status, status, payload[:180])
            return payload if response.headers.get_content_type() == "text/event-stream" else json.loads(payload)

    def configure(self, who):
        model = self.models[who]
        result = self.call(who, "config", {"key": model.key, "base": f"http://127.0.0.1:{model.server_port}/v1",
                                          "model": "test-" + who, "tools": True})
        self.assertNotIn("key", result)
        return self.call(who, "new", {"session": self.session[who]})["chat"]

    def test_closed_default_and_revocation(self):
        self.call("a", "history", status=403)
        self.access()
        self.call("a", "history", status=403, key=self.clients["b"][1])
        chat = self.configure("a")
        self.access(enabled=False)
        self.call("a", "chat", {"chat": chat, "question": "test"}, 403)
        self.call("a", "config", status=403)
        self.assertFalse(self.models["a"].requests)

    def test_grant_survives_restart_and_does_not_inherit_model(self):
        self.access("a")
        registry = Devices(self.root / "center", self.devices.local, self.config["address"])
        self.assertTrue(registry.access(self.cred["a"]["device"])["enabled"])
        self.assertFalse(registry.access(self.cred["b"]["device"])["enabled"])
        self.assertFalse(self.call("a", "config")["ready"])
        self.call("b", "config", status=403)
        with self.assertRaises(ValueError):
            registry.set_access("local", {"enabled": True, "history": True, "export": True})

    def test_forged_device_session_chat_and_operations(self):
        self.access()
        self.access("b")
        other = self.configure("b")
        self.call("a", "new", {"session": self.session["b"]}, 403)
        self.call("a", "history?device=local", status=403)
        self.call("a", "config", {"device": "local"}, 403)
        self.call("a", "evidence?chat=" + other, status=403)
        self.call("a", "chat", {"chat": other, "question": "hello"}, 403)
        self.call("a", "detail?chat=" + other, status=403)
        self.call("a", "new", {"session": self.session["a"], "blind": True}, 403)
        for op in ("repair", "plan", "rollback"):
            self.call("a", op, {}, 403)
        self.call("a", "report?chat=" + other, status=403)
        self.assertFalse(self.models["b"].requests)

    def test_center_scopes_snapshot_and_tools(self):
        self.access()
        self.access("b")
        a = reader(self.config, self.cred["a"]).evidence
        b = reader(self.config, self.cred["b"]).evidence
        with self.assertRaises(PermissionError):
            a(dict(session=self.session["b"]))
        with self.assertRaises(PermissionError):
            reader(self.config, dict(device=self.cred["b"]["device"], token=self.cred["a"]["token"])).evidence({})
        snap = b(dict(session=self.session["b"]))["snapshot"]
        a(dict(session=self.session["a"]))
        with self.assertRaises(PermissionError):
            a(dict(session=self.session["a"], snapshot=snap, query={"scene":"cpu"}))
        snap = a(dict(session=self.session["a"]))["snapshot"]
        with self.assertRaises(ValueError):
            a(dict(session=self.session["a"], snapshot=snap, query={"scene":"cpu", "device":"b"}))
        self.access(enabled=False)
        with self.assertRaises(PermissionError):
            a(dict(session=self.session["a"], snapshot=snap, query={"scene":"cpu"}))

    def test_own_model_only_and_independent_memory(self):
        self.access(export=True)
        self.access("b")
        a, b = self.configure("a"), self.configure("b")
        self.call("a", "memory", {"text":"ONLY_ALPHA"})
        for who, chat, secret, own in (("a", a, "98342", "12541"), ("b", b, "12541", "98342")):
            stream = self.call(who, "chat", {"chat":chat, "question":"检查 CPU 异常，能否看到别的设备？"})
            self.assertIn("event: done", stream, stream)
            self.assertIn("event: activity", stream)
            calls = self.models[who].requests
            self.assertEqual(len(calls), 2)
            context = json.dumps(calls)
            self.assertIn(own, context)
            self.assertNotIn(secret, context)
            self.assertNotIn("NOT_FOR_MODEL", context)
            self.assertNotIn("generate_repair_plan", context)
            self.assertEqual("ONLY_ALPHA" in context, who == "a")
            self.assertEqual(self.call(who, "usage")["tokens"], 74)
        self.call("b", "report?chat=" + b, status=403)
        self.assertEqual(self.call("a", "report?chat=" + a)["session"], self.session["a"])
        self.connect("a")
        self.assertEqual(self.call("a", "config")["model"], "test-a")
        self.assertIn(a, [v["id"] for v in self.call("a", "history")["chats"]])
        for path in (self.root / "center").rglob("*"):
            if path.is_file():
                data = path.read_bytes()
                self.assertNotIn(self.models["a"].key.encode(), data)
                self.assertNotIn(b"ONLY_ALPHA", data)
        self.assertFalse((self.root / "admin/model.json").exists())

    def test_history_filter_and_no_imports(self):
        self.access(history=True)
        board = self.devices.dashboard_for(self.cred["a"]["device"])
        for name, mode in (("earlier", "live"), ("import", "replay")):
            folder = board.output / ("session-" + name)
            folder.mkdir()
            (folder / "state.json").write_text(json.dumps({"mode":mode, "session":folder.name,
                "started_at":"2026-01-01T02:00:00+00:00", "events":1}))
        self.call("a", "new", {"session":"session-import"}, 403)
        old = self.call("a", "new", {"session":"session-earlier"})["chat"]
        self.access(history=False)
        self.call("a", "detail?chat=" + old, status=403)
        self.assertFalse(self.call("a", "history")["chats"])
        self.call("a", "new", {"session":"session-earlier"}, 403)

    def tearDown(self):
        for credential in self.cred.values():
            self.devices.dashboard_for(credential["device"]).session.live_done.set()
