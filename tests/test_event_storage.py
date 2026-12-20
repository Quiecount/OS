"""Single-copy storage, byte-identical downloads and safe history replay."""
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dashboard.capture import Dashboard, EventFiles, Session
from dashboard.devices import RemoteDashboard


CPU = b'{"scene":"cpu","event":"scheduler_metric","runq_p99_upper_us":42,"ts_ns":9}\n'
IO = b'{"scene":"io","delta_ns":1234,"ts_ns":10}\n'
MIXED = IO + CPU + IO


class EventStorageTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.board = Dashboard(None, Path(tmp.name))
        self.session = Session(self.board.folder(), "live", "all", None)
        self.board.session = self.session
        self.session.status = "complete"
        engine = patch("dashboard.capture.engine_report", return_value={"anomalies": []})
        engine.start()
        self.addCleanup(engine.stop)

    def export(self, board, expected):
        self.assertTrue(board.snapshot()["download_ready"])
        size, lines = board.download("events")
        self.assertEqual(size, len(expected))
        self.assertEqual(b"".join(lines), expected)

    def test_local_and_history_share_data_only(self):
        s = self.session
        s.scene_path("io").write_bytes(IO)
        s.scene_path("cpu").write_bytes(CPU)
        self.board.finish(s, ["cpu", "io"])
        self.assertFalse(s.events_path.exists())
        self.export(self.board, CPU + IO)
        self.board.replay_session(s.folder.name)
        self.export(self.board, CPU + IO)
        self.assertTrue(self.board.session.scene_path("io").samefile(s.scene_path("io")))
        self.assertFalse(self.board.session.report_path.samefile(s.report_path))

    def test_file_import_and_interleaved_history(self):
        s = self.board.replay(BytesIO(MIXED), len(MIXED))
        self.assertFalse(s.events_path.exists())
        self.assertEqual((s.folder / "events.order").stat().st_size, 3)
        self.board.replay_session(s.folder.name)
        self.export(self.board, MIXED)

    def test_legacy_file_only(self):
        self.session.events_path.write_bytes(MIXED)
        self.board.replay_session(self.session.folder.name)
        self.export(self.board, MIXED)
        self.assertEqual(self.session.events_path.read_bytes(), MIXED)

    def test_remote_compact_and_restart(self):
        s = self.session
        board = RemoteDashboard(self.board.output)
        board.session = s
        s.events_path.write_bytes(MIXED)
        s.scene_path("io").write_bytes(IO + IO)
        s.scene_path("cpu").write_bytes(CPU)
        board.save_finished(s, ["cpu", "io"])
        self.assertFalse(s.events_path.exists())
        self.export(RemoteDashboard(board.output), MIXED)

    def test_mismatch_keeps_original(self):
        s = self.session
        s.events_path.write_bytes(MIXED)
        s.scene_path("io").write_bytes(IO)
        with self.assertRaises((ValueError, KeyError)):
            EventFiles(s.folder).compact_upload()
        self.assertEqual(s.events_path.read_bytes(), MIXED)
        self.assertFalse((s.folder / "events.order").exists())
