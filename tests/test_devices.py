"""Two collectors talking to the actual dashboard and agent HTTP handlers."""

from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import sleep
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from dashboard.__main__ import AgentHandler, Handler
from dashboard.agent import Agent, Center, Capture
from dashboard.capture import Dashboard
from dashboard.viewer import viewer_server
from dashboard.devices import CODE_LIFETIME, ONLINE_FOR, Devices, RemoteDashboard


class DevicesTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        agents = ThreadingHTTPServer(("127.0.0.1", 0), AgentHandler)
        self.agent_url = f"http://127.0.0.1:{agents.server_port}"
        self.local = Dashboard(None, self.root / "local")
        self.devices = Devices(self.root / "devices", self.local, self.agent_url)
        self.serve(agents)
        ui = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.ui_url = f"http://127.0.0.1:{ui.server_port}"
        self.serve(ui)

    def serve(self, server):
        server.devices = self.devices
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

    def ui(self, path, body=None):
        request = Request(self.ui_url + path, data=json.dumps(body).encode() if body is not None else None,
                          headers={"Content-Type": "application/json", "Origin": self.ui_url})
        with urlopen(request, timeout=4) as response:
            return response.read()

    def collector(self, name, value, gate, count=1):
        code = json.loads(self.ui("/api/enroll", {"name": name}))["code"]

        def probe(session, scene, duration, sink):
            for index in range(count):
                row = {"scene": scene, "event": "scheduler_metric", "runq_p99_upper_us": value,
                       "ts_ns": 1_000_000_000 + index}
                sink(json.dumps(row).encode() + b"\n", row, scene)
            gate.wait(5)

        agent = Agent({"address": self.agent_url, "code": code}, self.root / name, probe, lambda: (True, ""))
        agent.step()
        return agent

    def state(self, agent):
        return json.loads(self.ui("/api/state?device=" + agent.credentials["device"]))

    def wait_complete(self, agent):
        for _ in range(100):
            state = self.state(agent)
            if state["status"] in {"complete", "failed"}:
                return state
            sleep(0.03)
        self.fail("remote session did not finish")

    def test_capacity_negotiation_and_resume_above_128_mib(self):
        remote = RemoteDashboard(self.root / "remote")
        remote.heartbeat(True, "")
        remote.start("cpu", 60)
        task = remote.heartbeat(True, "")
        self.assertEqual(task["max_bytes"], 512 * 1024**2)
        folder = self.root / "client"
        folder.mkdir()
        capture = Capture(folder, task, lambda *args: None)
        capture.worker.join(2)
        row = {"scene": "cpu", "event": "cpu_metric", "cpu_percent_one_core": 30}
        line = json.dumps(row).encode() + b"\n"
        old = 128 * 1024**2
        for path in (capture.log, remote.session.events_path):
            with path.open("wb") as f:
                f.truncate(old)
        with patch.object(remote, "live_reports"):
            capture.append(line, row, "cpu")
            self.assertFalse(capture.session.stop_requested.is_set())
            end = remote.ingest(task["id"], old, line)
            self.assertEqual(end, old + len(line))
            self.assertEqual(remote.ingest(task["id"], old, line), end)
            self.assertEqual(remote.heartbeat(True, "")["offset"], end)
        with capture.log.open("ab") as f:
            f.truncate(task["max_bytes"])
        capture.append(line, row, "cpu")
        self.assertTrue(capture.session.stop_requested.is_set())
        self.assertIn("512 MiB", capture.session.problems["agent"])
        self.assertEqual(capture.log.stat().st_size, task["max_bytes"])

    def test_legacy_center_and_low_disk(self):
        work = self.root / "old"
        work.mkdir()
        cap = Capture(work, dict(scene="cpu", offset=0, duration=10), lambda *args: None)
        cap.worker.join(2)
        self.assertEqual(cap.limit, 128 * 1024**2)
        with patch("dashboard.devices.shutil.disk_usage") as usage:
            usage.return_value.free = 10
            cap.append(b'{"scene":"cpu"}\n', {"scene":"cpu"}, "cpu")
            self.assertIn("磁盘", cap.session.problems["agent"])
            self.assertEqual(cap.log.stat().st_size, 0)
            remote = RemoteDashboard(self.root / "full")
            remote.heartbeat(True, "")
            with self.assertRaisesRegex(RuntimeError, "磁盘"):
                remote.start("cpu", 60)

    def test_concurrent_capture_is_scoped_and_history_survives_reconnect(self):
        gate = Event()
        self.addCleanup(gate.set)
        one = self.collector("alpha", 123, gate, count=2)
        two = self.collector("beta", 456, gate)
        first, second = (agent.credentials["device"] for agent in (one, two))
        for identifier in (first, second):
            self.ui("/api/start?device=" + identifier, {"scene": "cpu", "duration": 15})
        for _ in range(30):
            one.step()
            two.step()
            if self.state(one)["events"] == 2 and self.state(two)["events"] == 1:
                break
            sleep(0.02)
        self.assertEqual(self.state(one)["events"], 2)
        self.assertEqual(self.state(two)["scenes"]["cpu"]["timeline"][0]["primary"], 456)
        self.assertEqual(json.loads(self.ui("/api/state"))["events"], 0)
        with self.assertRaises(HTTPError) as other:
            two.api.post("poll", two.credentials["token"], {"ready": True}, first)
        self.assertEqual(other.exception.code, 401)

        dashboard = self.devices.dashboard_for(first)
        payload = dashboard.session.events_path.read_bytes()
        self.assertEqual(dashboard.ingest(dashboard.session.folder.name, 0, payload), len(payload))
        self.assertEqual(self.state(one)["events"], 2)
        with self.assertRaises(RuntimeError):
            dashboard.ingest(dashboard.session.folder.name, 0, payload.replace(b"123", b"999"))

        self.ui("/api/stop?device=" + first, {})
        one.step()
        self.assertTrue(one.capture.session.stop_requested.is_set())
        gate.set()
        one.capture.worker.join(2)
        two.capture.worker.join(2)
        one.step()
        two.step()
        result = self.wait_complete(one)
        self.assertEqual(result["status"], "complete")
        self.assertEqual(self.wait_complete(two)["status"], "complete")
        self.assertIn(b"123", self.ui("/api/export?device=" + first))
        self.assertNotIn(b"456", self.ui("/api/export?device=" + first))
        with self.assertRaises(HTTPError) as replay:
            self.ui("/api/replay?device=" + second, {"session": result["session"]})
        self.assertEqual(replay.exception.code, 400)
        with self.assertRaises(HTTPError) as ai:
            self.ui("/api/independent-analysis?device=" + second, {"session": result["session"]})
        self.assertEqual(ai.exception.code, 409)

        dashboard.last_seen -= ONLINE_FOR + 1
        registry = {item["id"]: item for item in json.loads(self.ui("/api/devices"))["devices"]}
        self.assertFalse(registry[first]["online"])
        with self.assertRaises(HTTPError) as offline:
            self.ui("/api/start?device=" + first, {"scene": "cpu", "duration": 15})
        self.assertEqual(offline.exception.code, 409)
        self.assertTrue(self.ui("/api/export?device=" + first))
        self.assertIn(result["session"], self.ui("/api/history?device=" + first).decode())
        restored = RemoteDashboard(dashboard.output)
        self.assertEqual(restored.snapshot()["events"], 2)
        restarted = Agent(one.config, one.folder, health=lambda: (True, ""))
        restarted.step()
        self.assertEqual(restarted.credentials["device"], first)
        self.assertTrue(dashboard.summary()["online"])

    def test_self_view_is_bound_to_authenticated_collector(self):
        one = self.collector("alpha", 123, Event())
        two = self.collector("beta", 456, Event())
        first, second = (agent.credentials["device"] for agent in (one, two))
        token = one.credentials["token"]
        own = self.devices.dashboard_for(first)
        other = self.devices.dashboard_for(second)
        for dashboard, name, mode in [(own, "mine", "live"), (other, "foreign", "live"),
                                      (own, "import", "replay")]:
            folder = dashboard.output / ("session-" + name)
            folder.mkdir(parents=True)
            data = {"session": folder.name, "mode": mode, "status": "complete", "events": 123}
            (folder / "state.json").write_text(json.dumps(data))
            (folder / "independent-analysis.json").write_text(json.dumps({"session": folder.name}))

        def view(body, identifier=first, query=None):
            return one.api.post("view", token, body, identifier, query)

        result = view({})
        self.assertEqual(result["name"], "alpha")
        self.assertEqual(result["analysis"]["session"], "session-mine")
        self.assertEqual([item["session"] for item in result["sessions"]], ["session-mine"])
        own.start("cpu", 15)
        self.assertEqual(view({})["state"]["session"], own.session.folder.name)
        self.assertEqual(view({"session": "session-mine"})["state"]["events"], 123)
        self.assertTrue(view({})["queued"])
        for body, identifier, query, status in [
                ({}, second, None, 401), ({"device": second}, first, None, 400),
                ({}, first, {"device": second}, 400),
                ({"session": "session-foreign"}, first, None, 400),
                ({"session": "session-import"}, first, None, 400),
                ({"session": "../session-foreign"}, first, None, 400)]:
            with self.assertRaises(HTTPError) as exc:
                view(body, identifier, query)
            self.assertEqual(exc.exception.code, status)

    def test_viewer_has_no_admin_routes(self):
        server = viewer_server(0, lambda session: {"session": session})
        self.serve(server)
        base = f"http://127.0.0.1:{server.server_port}"
        headers = {"X-View-Key": server.view_key}
        with urlopen(Request(base + "/api/self?session=session-mine", headers=headers)) as response:
            self.assertEqual(json.load(response)["session"], "session-mine")
        for path, key, data, code in [
                ("/api/self", {}, None, 403), ("/api/self?device=local", headers, None, 400),
                ("/api/devices", headers, None, 404), ("/api/start", headers, b"{}", 405)]:
            with self.assertRaises(HTTPError) as exc:
                urlopen(Request(base + path, headers=key, data=data))
            self.assertEqual(exc.exception.code, code)

    def test_code_is_one_time_and_agent_listener_has_no_browser_api(self):
        code = self.devices.create_code("station")["code"]
        self.assertEqual(self.devices.create_code("another")["expires_in"], CODE_LIFETIME)
        client = Center(self.agent_url)
        proof = {"token": secrets.token_urlsafe(32), "hostname": "guest", "kernel": "6.6"}
        self.assertEqual(client.post("enroll", code, proof), client.post("enroll", code, proof))
        with self.assertRaises(HTTPError) as reused:
            client.post("enroll", code, {**proof, "token": secrets.token_urlsafe(32)})
        self.assertEqual(reused.exception.code, 401)
        with self.assertRaises(HTTPError) as protected:
            urlopen(self.agent_url + "/api/devices", timeout=4)
        self.assertEqual(protected.exception.code, 404)

    def test_center_restart_finalizes_only_the_accepted_records(self):
        remote = RemoteDashboard(self.root / "recover")
        remote.heartbeat(True, "")
        remote.start("cpu", 15)
        task = remote.heartbeat(True, "")
        payload = b'{"scene":"cpu","event":"scheduler_metric","runq_p99_upper_us":42,"ts_ns":9}\n'
        remote.ingest(task["id"], 0, payload)
        with remote.session.events_path.open("ab") as output:
            output.write(b"incomplete tail")
        recovered = RemoteDashboard(remote.output)
        for _ in range(100):
            if recovered.snapshot()["status"] == "failed":
                break
            sleep(0.03)
        self.assertEqual(recovered.snapshot()["status"], "failed")
        self.assertEqual(recovered.snapshot()["events"], 1)
        self.assertEqual(recovered.session.events_path.read_bytes(), payload)


if __name__ == "__main__":
    unittest.main()
