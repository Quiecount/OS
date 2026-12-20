"""Rolling detections must be observable before final reports on both paths."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, sleep
import unittest
from unittest.mock import patch

from dashboard.capture import Dashboard, LOADERS, Session
from dashboard.devices import RemoteDashboard


def cpu_row(second):
    return {"scene": "cpu", "event": "diagnosis", "type": "CPU_HOG", "pid": 314,
            "comm": "busy", "ts_ns": second * 10**9, "related_objects": [{"kind": "process", "pid": 314}],
            "key_metrics": {"cpu_percent": 98, "duration_over_80_percent_s": 12}}


def wait_for(check):
    until = monotonic() + 5
    while monotonic() < until:
        if check():
            return
        sleep(0.02)
    raise AssertionError("Timed out waiting for detection")


class LiveAlerts(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.root = Path(temp.name)
        self.addCleanup(temp.cleanup)
        tick = patch("dashboard.capture.LIVE_INTERVAL", 0.03)
        tick.start()
        self.addCleanup(tick.stop)

    def test_remote_before_finish_retry_and_final_replacement(self):
        remote = RemoteDashboard(self.root)
        remote.heartbeat(True, "")
        remote.start("cpu", 60)
        self.addCleanup(remote.session.live_done.set)
        job = remote.heartbeat(True, "")["id"]
        payload = b"".join(json.dumps(cpu_row(t)).encode() + b"\n" for t in (9, 11))
        size = remote.ingest(job, 0, payload)
        self.assertEqual(remote.ingest(job, 0, payload), size)
        wait_for(lambda: remote.summary()["detection"]["alerts"] == 1)
        snap = remote.snapshot()
        self.assertEqual(snap["status"], "running")
        self.assertFalse(snap["report_ready"])
        self.assertEqual(snap["events"], 2)
        self.assertEqual(snap["incidents"][0]["source"], "live")
        self.assertEqual(snap["incidents"][0]["row"]["pid"], 314)
        self.assertTrue(snap["incidents"][0]["detected_at"])
        remote.finish_job(job, size, {}, 0)
        wait_for(lambda: (remote.session.folder / "state.json").exists())
        snap = remote.snapshot()
        self.assertIsNone(snap["detection"])
        self.assertEqual([i["source"] for i in snap["incidents"]], ["engine"])
        self.assertTrue(snap["report_ready"])

    def test_all_scenes_publish_then_expire(self):
        dashboard = Dashboard(None, self.root)
        session = Session(dashboard.folder(), "live", "all", None)
        for scene in LOADERS:
            path = session.scene_path(scene)
            path.write_text(json.dumps({"scene": scene}) + "\n")
            session.mark_received(scene, int(monotonic()), path.stat().st_size)
        def evaluate(path, baseline, timeout):
            return {"anomalies": [{"type": path.name.split(".")[0]}], "source": "engine"}
        with patch("dashboard.capture.engine_report", evaluate):
            worker = Thread(target=dashboard.live_reports, args=(session, list(LOADERS)), daemon=True)
            worker.start()
            try:
                wait_for(lambda: len(session.snapshot()["incidents"]) == len(LOADERS))
                self.assertEqual(set(session.snapshot()["detection"]["checked"]), set(LOADERS))
                with patch("dashboard.capture.LIVE_SECONDS", 0):
                    wait_for(lambda: not session.snapshot()["incidents"])
            finally:
                session.live_done.set()
                worker.join(2)

    def test_failure_retries_and_late_result_cannot_replace_final(self):
        remote = RemoteDashboard(self.root)
        remote.heartbeat(True, "")
        remote.start("cpu", 60)
        self.addCleanup(remote.session.live_done.set)
        job = remote.heartbeat(True, "")["id"]
        release, started = Event(), Event()
        def evaluate(path, baseline, timeout):
            if path.suffix != ".tmp":
                return {"anomalies": [], "source": "engine"}
            if not started.is_set():
                started.set()
                raise ValueError("temporary failure")
            release.wait(5)
            return {"anomalies": [{"type": "CPU_HOG"}], "source": "engine"}
        with patch("dashboard.capture.engine_report", evaluate):
            size = remote.ingest(job, 0, json.dumps(cpu_row(1)).encode() + b"\n")
            wait_for(lambda: remote.snapshot()["detection"]["failed"] == ["cpu"])
            remote.finish_job(job, size, {}, 0)
            wait_for(lambda: (remote.session.folder / "state.json").exists())
            release.set()
            wait_for(lambda: not list(remote.session.folder.glob("*.live.tmp")))
            self.assertEqual(remote.snapshot()["incidents"], [])
