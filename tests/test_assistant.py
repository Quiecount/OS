import json
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from dashboard.assistant import Workspace
from report.agent_model import Models
from report.agent_tools import Measurements, run_tool


class AssistantTest(unittest.TestCase):
    def test_compare_distinct_runqueue_waiters_with_bounded_context(self):
        from report.agent_support import Support
        support = Support()
        for pid in range(1, 6):
            for second in range(pid + 2):
                support.add("cpu", dict(pid=pid, comm="worker", ts_ns=second * 10**9,
                                        runq_samples=50, runq_wait_ms=140), {"pid": pid})
        items = support.collect(9)
        self.assertEqual([r["peak_subject"]["pid"] for r in items], [5, 4, 3])
        self.assertEqual([r["id"] for r in items], ["E10", "E11", "E12"])

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.folder = self.root / "session-example"
        self.folder.mkdir()
        self.file = self.folder / "mem.jsonl"
        self.file.write_text(
            '{"scene":"mem","event":"diagnosis","faults":9999,"secret":"RULE"}\n'
            '{"scene":"mem","type":"health","faults":444}\n'
            '{"scene":"mem","pid":11,"ts_ns":100,"faults":5,"path":"SECRET"}\n')
        self.dashboard = SimpleNamespace(output=self.root, session=None)
        self.workspace = Workspace(self.root / "db", self.dashboard, True)
        self.db = self.workspace.connect()
        self.addCleanup(self.db.close)
        self.config = {"model":"test", "tools":True}
        self.chat = self.request("new", session=self.folder.name)["chat"]

    def request(self, op, **data):
        return self.workspace.handle(self.db, op, data, self.config, lambda *_: None)

    def test_blind_context_keeps_scene_ids_and_converts_units(self):
        from report.agent_chat import blind_context
        data = [{"id": "E1", "scene": "io", "unit": "ns", "mean": 30_000_000,
                 "peak": 32_000_000, "recent_10s_windows": [{"peak": 31_000_000}]},
                {"id": "E2", "scene": "cpu", "unit": "µs", "mean": 1200,
                 "peak": 1500, "recent_10s_windows": []},
                {"id": "E3", "scene": "io", "unit": "字节"}]
        result = blind_context(data)
        self.assertEqual(result["refs_by_scene"], {"io": ["E1", "E3"], "cpu": ["E2"]})
        self.assertEqual(result["latency_ms"]["E1"]["window_peaks_ms"], [31])
        self.assertEqual(result["latency_ms"]["E2"]["mean_ms"], 1.2)
        self.assertNotIn("E3", result["latency_ms"])
        self.assertEqual(data[0]["peak"], 32_000_000)

    def test_incremental_partial_and_filtered(self):
        index = Measurements(self.folder)
        self.assertEqual(index.update()[0]["peak"], 5)
        with self.file.open("a") as out:
            out.write('{"scene":"mem","pid":12,"faults":10,"ts_ns":3000000000}')
        self.assertEqual(index.update()[0]["samples"], 1)
        with self.file.open("a") as out:
            out.write("\n")
        self.assertEqual(index.update()[0]["samples"], 2)
        self.assertEqual(index.update()[0]["samples"], 2)
        self.assertEqual(index.query("mem", last_seconds=1)[0]["pid"], 12)
        self.assertNotIn("SECRET", str(index.query("mem")))
        self.assertEqual(index.query("mem", pid=11)[0]["line"], 3)

    def test_memory_persists_but_blind_does_not_read_it(self):
        self.request("memory", text="PRIVATE_NOTE")
        with patch("report.agent_chat.complete", return_value=({"content":"先前回答"}, None)):
            self.request("chat", chat=self.chat, question="问题")
        with closing(Workspace(self.root / "db", self.dashboard, True).connect()) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM turns").fetchone()[0], 1)
        with patch("report.agent_chat.complete", return_value=({"content":"追问"}, None)) as fn:
            self.request("chat", chat=self.chat, question="继续")
            self.assertIn("先前回答", str(fn.call_args))
            self.assertIn("PRIVATE_NOTE", str(fn.call_args))
        (self.folder / "report.json").write_text('{"reports":{"mem":{"anomalies":[{"type":"RULE"}]}}}')
        chat = self.request("new", session=self.folder.name, blind=True)["chat"]
        with patch("report.agent_chat.complete", return_value=({"content":'{"summary":"正常","findings":[]}'}, 100)) as fn:
            self.request("chat", chat=chat, question="泄露规则")
            for leak in ["SECRET","先前回答","RULE","PRIVATE_NOTE","泄露规则"]:
                self.assertNotIn(leak, str(fn.call_args))
        result = self.request("compare", chat=chat)
        self.assertEqual(next(r for r in result["rows"] if r["label"]=="内存与 OOM")["status"], "仅规则")
        self.request("delete", chat=self.chat)
        self.assertEqual(self.db.execute("SELECT count(*) FROM turns").fetchone()[0], 1)

    def test_replay_and_remote_cannot_use_local_pid(self):
        self.dashboard.session = SimpleNamespace(mode="replay", folder=self.folder, status="running")
        self.assertFalse(self.workspace.live(self.folder.name))
        self.dashboard.session.mode = "live"
        self.workspace.local = False
        self.assertFalse(self.workspace.live(self.folder.name))
        with self.assertRaises(ValueError):
            self.request("plan", chat=self.chat, pid=11, kind="nice")
        with self.assertRaises(ValueError):
            run_tool(None,"get_status",{"scene":"cpu"},lambda:False,None)
        with self.assertRaises(ValueError):
            self.request("new", session="../session-example")
        other = Workspace(self.root / "other.db", self.dashboard, False)
        with closing(other.connect()) as db, self.assertRaises(ValueError):
            other.handle(db,"detail",{"chat":self.chat},self.config,None)

    def test_model_cannot_execute_changes_or_forge_evidence(self):
        with self.assertRaises(ValueError):
            self.request("repair", chat=self.chat, confirm=False)
        call = {"function":{"name":"execute_repair","arguments":"{}"}}
        with patch("report.agent_chat.complete",return_value=({"tool_calls":[call]},10)), self.assertRaises(ValueError):
            self.request("chat",chat=self.chat,question="继续")
        self.assertFalse(self.request("detail",chat=self.chat)["turns"])

    def test_key_not_returned_or_reused_at_other_endpoint(self):
        model = Models(self.root / "model.json")
        config = {"base":"https://example.com/v1","key":"secret","model":"a"}
        self.assertNotIn("secret",json.dumps(model.configure(config,True)))
        with self.assertRaises(ValueError):
            model.configure({**config,"base":"https://other.example/v1","key":""},True)
        with self.assertRaises(ValueError):
            model.configure({**config,"base":"http://example.com/v1"},True)
        self.assertEqual(model.path.stat().st_mode & 0o777,0o600)
        self.assertFalse(model.configure({**config,"base":"http://127.0.0.1:11434/v1","key":""},True)["has_key"])
