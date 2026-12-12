"""归档格式、对象证据和模型降级行为的离线回归。"""
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from analysis.archived import convert
from dashboard.capture import Dashboard
from report.agent_chat import analyze, compare
from report.agent_tools import Measurements
from report.session_diagnosis import build_report


class ArchiveTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.dashboard = Dashboard(None, self.folder)
        self.io = dict(scene="io", event="io_interval", origin="legacy-v1", sample_sha256="a"*64,
                       major=8, minor=1, requests=50000, slow_over_50ms=330)

    def replay(self, *rows):
        raw = b"".join(json.dumps(r).encode()+b"\n" for r in rows)
        return self.dashboard.replay(io.BytesIO(raw), len(raw))

    def test_source_trace_and_no_synthetic_latency(self):
        session = self.replay(self.io)
        self.assertEqual(session.mode, "replay")
        self.assertEqual(session.snapshot()["archive"], "a"*64)
        payload = json.loads(session.report_path.read_text())
        self.assertEqual(payload["reports"]["io"]["source"], "archive")
        self.assertEqual(session.incidents[0]["row"]["type"], "IO_JITTER")
        self.assertIn("旧项目", build_report(payload, "example", use_model=False)["text"])
        idx = Measurements(session.folder)
        self.assertEqual({e["metric"] for e in idx.update()}, {"requests","slow_over_50ms"})
        self.assertNotIn("sample_sha256", str(idx.examples))
        self.assertEqual(idx.support.collect(2)[0]["metric"],"slow_over_50ms")
        with self.assertRaisesRegex(RuntimeError, "实时采集"):
            self.dashboard.start_followup(session.folder.name, 0)

    def test_bad_rows_and_combined_sources_rejected(self):
        old = self.replay(self.io)
        for item in (dict(self.io, requests=False),dict(self.io, slow_over_50ms=90000),
                     dict(self.io, sample_sha256="b"*64),dict(self.io, secret="x"),
                     {"scene":"io","delta_ns":5511},self.io):
            with self.assertRaises(ValueError):
                self.replay(self.io,item)
            self.assertIs(self.dashboard.session,old)

    def test_snapshot_growth_and_fallback(self):
        for sustained in (True,False):
            data = {"io":[], "oom_count":0, "loss_observed":False,
                    "memory":[(t*10**9, *([900*2**20]*2 if t and (sustained or t==10) else [0,0]))
                              for t in range(0,91,10)]}
            session=self.replay(*convert(data,"b"*64))
            idx=Measurements(session.folder)
            idx.update()
            self.assertEqual(bool(session.incidents),sustained)
            self.assertEqual(bool(idx.support.collect(2)),sustained)

    def test_oom_and_data_loss(self):
        data=dict(memory=[], io=[], loss_observed=False, oom_count=2)
        session=self.replay(*convert(data,"c"*64))
        self.assertEqual(session.incidents[0]["row"]["type"],"OOM_KILL")
        idx=Measurements(session.folder)
        self.assertEqual(idx.update()[0]["peak"],2)
        self.assertEqual(idx.support.collect(1)[0]["metric"],"oom_events")
        with self.assertRaises(ValueError):
            list(convert(dict(data,loss_observed=True),"c"*64))

    def test_no_join_across_process_lifetimes(self):
        p=self.folder/"mem.jsonl"
        rows=[dict(scene="mem",pid=3,ts_ns=i*10**9,process_start_ns=1+i//2,
                   faults_per_sec=6000) for i in range(1,9)]
        p.write_text("".join(json.dumps(r)+"\n" for r in rows))
        idx=Measurements(self.folder)
        idx.update()
        self.assertFalse(idx.support.collect(1))
        with p.open("a") as f:
            for i in range(10,15):
                f.write(json.dumps(dict(rows[-1],ts_ns=i*10**9))+"\n")
        idx.update()
        self.assertEqual(idx.support.collect(1)[0]["peak_subject"]["pid"],3)

    def test_weak_findings_are_preserved_but_separate(self):
        session = self.replay(dict(self.io,slow_over_50ms=0))
        finding=dict(scene="io",hypothesis="候选",evidence_ids=["E1"],next_checks=[])
        answer=json.dumps(dict(summary="需要核实",findings=[finding]))
        with patch("report.agent_chat.complete",return_value=({"content":answer},20)):
            result=analyze(Measurements(session.folder),{"model":"test"},"诊断",[],lambda:False,
                           None,lambda *_:None,blind=True)
        self.assertEqual(result["unconfirmed"],[finding])
        self.assertFalse(result["findings"])
        row=next(r for r in compare(session.folder,result) if r["label"]=="I/O 延迟")
        self.assertEqual(row["status"],"均未报告")

    def test_equivalent_refs_require_same_object_metric_and_row(self):
        from report.agent_chat import verify_findings
        record=dict(scene="mem",metric="oom_events",peak=1,peak_subject={"line":2})
        selected=[dict(record,id="E3")]
        evidence=[dict(record,id="E1"),dict(record,id="E2",peak_subject={"line":3})]
        a,b=({"evidence_ids":[ref]} for ref in ("E1","E2"))
        self.assertEqual(verify_findings([a,b],evidence,selected),([a],[b]))

    def test_review_is_bounded_and_failure_does_not_invent_an_alert(self):
        s=self.replay(self.io)
        empty=({"content":'{"summary":"未覆盖","findings":[]}'},10)
        with patch("report.agent_chat.complete",side_effect=[empty,ValueError("不可用")]) as fn:
            result=analyze(Measurements(s.folder),{"model":"test"},"诊断",[],lambda:False,
                           None,lambda *_:None,blind=True)
        self.assertEqual(fn.call_count,2)
        self.assertEqual(result["review"],"unavailable")
        self.assertFalse(result["findings"])
        self.assertNotIn("sample_sha256",str(fn.call_args_list))
        self.assertNotIn("IO_JITTER",str(fn.call_args_list))

    def test_one_off_and_incomplete_windows_do_not_count_as_repetition(self):
        p=self.folder/"cpu.jsonl"
        rows=[dict(scene="cpu",ts_ns=i*10**9,pid=51,cpu_percent_one_core=99,
                   window_incomplete=i>0) for i in range(8)]
        p.write_text("".join(json.dumps(row)+"\n" for row in rows))
        idx=Measurements(self.folder)
        idx.update()
        self.assertFalse(idx.support.collect(1))

    def test_conversation_retains_end_of_pressure_period(self):
        from report.agent_chat import memory_course
        data=dict(io=[],oom_count=0,loss_observed=False,
                  memory=[(t*10**9, value, value) for t,value in
                          [(0,0),(10,2**30),(50,2**30),(90,2**30),(100,0)]])
        session=self.replay(*convert(data, "e"*64))
        idx=Measurements(session.folder)
        idx.update()
        self.assertEqual([p["max_rss_delta_mib"] for p in memory_course(idx)], [0,1024,1024,1024,0])
        self.assertEqual(memory_course(idx)[-1]["seconds"],100)

    def test_no_leak_or_duplicate_counts(self):
        p=self.folder/"lock.jsonl"
        rows=[dict(scene="lock",ts_ns=i*500000000,pid=5,waiter_count=7,duration_ns=10000000,
                   ret=0,uaddr="0xFEED") for i in range(12)]
        p.write_text("".join(json.dumps(r)+"\n" for r in rows))
        idx=Measurements(self.folder)
        self.assertEqual(idx.update(),idx.update())
        self.assertEqual(idx.support.collect(2)[0]["samples"],12)
        for result in (idx.examples,idx.query("lock"),idx.support.collect(2)):
            self.assertNotIn("0xFEED",str(result))
            self.assertNotIn("_lock",str(result))
