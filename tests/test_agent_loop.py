"""机制提示、测量口径和用户确认边界。测试不修改主机优先级。"""
import json
import sqlite3
import time
import unittest
from unittest.mock import patch

from dashboard.assistant import action_results, DDL
from report.agent_mechanisms import mechanisms
from report.agent_repair import BOOT, execute
from report.agent_tools import run_tool, safe_row
from report.agent_verify import evaluate, check_load, interval


def sample(wait=100, cpu=50, io=10):
    row = dict(cpu_pct=50, runq_ms_s=400, io_mib_s=10,
               peer_runq_ms_s=wait, peer_cpu_pct=cpu, peer_io_mib_s=io)
    return dict(row, windows=[row.copy() for _ in range(3)])


class LoopTest(unittest.TestCase):
    def test_operation_changes_mechanism(self):
        for metric, op, expected in [("delta_ns", 2, "AIO"), ("delta_ns", 1, "下发至完成"),
                                     ("queue_ns", 0, "下发前"), ("duration_ns", 0, "连接"),
                                     ("duration_ns", 1, "往返"), ("faults_per_sec", 0, "缺页"),
                                     ("oom_events", 0, "OOM")]:
            ev = dict(id="E1", metric=metric, scene="example", peak_subject=dict(op=op, operation=op))
            one, = mechanisms([ev])
            self.assertIn(expected, one["name"])
            self.assertTrue(all(one[k] for k in ("check","trial","verify")))
        row = safe_row("io",dict(scene="io",event="aio_reap_metric",delta_ns=1))
        self.assertEqual(row["operation"], 2)

    def test_counters_normalized_and_reset(self):
        self.assertEqual(interval((0,1,0,0),(1.5,2,3000000,3*2**20))["io_mib_s"], 2)
        with self.assertRaises(ValueError):
            interval((0,3,0,0),(1,2,0,0))

    def test_no_evidence_no_claim(self):
        before = sample()
        after = sample(10)
        del before["peer_cpu_pct"]
        self.assertEqual(evaluate("nice",before,after)["outcome"],"unverified")
        for k, row in [("ionice",dict(io_mib_s=0)), ("nice",dict(cpu_pct=1)),
                       ("nice",dict(cpu_pct=80,peer_runq_ms_s=0))]:
            with self.assertRaises(ValueError):
                check_load(k,row)

    def test_comparison_and_noise(self):
        for k,after,outcome in [("nice", sample(80), "improved"),("nice", sample(120), "worse"),
                                ("nice", sample(99), "unchanged"),("nice", sample(60,1), "unverified"),
                                ("ionice", sample(io=13), "improved"), ("ionice",sample(io=8),"worse")]:
            self.assertEqual(evaluate(k,sample(),after)["outcome"],outcome)
        data=sample()
        data["windows"][0]["peer_runq_ms_s"]=0
        data["windows"][2]["peer_runq_ms_s"]=400
        self.assertEqual(evaluate("nice",data,sample(40))["outcome"],"unverified")

    def test_model_plan_forwards_kind_and_peer(self):
        from unittest.mock import Mock
        index=Mock()
        index.process.side_effect=lambda pid:dict(pid=pid)
        result=run_tool(index,"generate_repair_plan",dict(pid=10,kind="ionice",peer_pid=21),
                        lambda: True, lambda t,k,p:(t["pid"],k,p["pid"]))
        self.assertEqual(result,(10,"ionice",21))

    def setUp(self):
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(DDL)
        self.plan=dict(target=dict(pid=42),kind="nice",boot=BOOT,id="a",before=0,after=5,
                       preview={},program="stress-ng",expires=time.time()+120)
        self.db.execute("INSERT INTO actions VALUES ('a','test','pending',?)",(json.dumps(self.plan),))
        self.body=dict(confirm=True,id="a")

    @patch("report.agent_repair.os.setpriority")
    @patch("report.agent_repair.identify",return_value="stress-ng")
    @patch("report.agent_repair.measure",return_value=sample())
    def test_stop_during_baseline(self, measure, identify, change):
        live=iter((True,False))
        with self.assertRaises(ValueError):
            execute(self.db,"test",self.body,lambda:next(live))
        change.assert_not_called()

    @patch("report.agent_repair.os.setpriority")
    @patch("report.agent_repair.check_process")
    @patch("report.agent_repair.current",side_effect=[0,5,5,0,0])
    @patch("report.agent_repair.identify",return_value="stress-ng")
    @patch("report.agent_repair.measure",side_effect=[sample(),ValueError(),sample()])
    def test_missing_after_still_allows_rollback_and_scopes_history(self,*mocks):
        out=execute(self.db,"test",self.body,lambda:True)
        self.assertEqual(out["verification"]["outcome"],"unverified")
        self.assertFalse(action_results(self.db,{"id":"other"}))
        result=execute(self.db,"test",self.body,lambda:False,True)
        self.assertTrue(result["rollback"]["setting_verified"])
        saved,=action_results(self.db,{"id":"test"})
        self.assertEqual((saved["id"],saved["data"]["status"]),("T1","restored"))
        self.assertNotIn(BOOT,str(saved))
        with self.assertRaises(ValueError):
            execute(self.db,"test",self.body,lambda:True)
