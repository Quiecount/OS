import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dashboard.capture import Dashboard, Session
from report.independent_analysis import build_independent_report, measurement_summary, parse_findings


class IndependentAnalysisTest(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.raw = self.folder / "cpu.jsonl"
        rows = [
            {"scene": "cpu", "event": "cpu_metric", "pid": 42,
             "comm": "stress-worker", "ts_ns": 11_000_000_000, "cpu_percent_one_core": 98.0,
             "suspected_root_cause": "RULE_TEXT_MUST_NOT_LEAK", "confidence": 0.98},
            {"scene": "cpu", "event": "cpu_metric", "pid": 42,
             "comm": "stress-worker", "ts_ns": 21_000_000_000, "cpu_percent_one_core": 96.0},
            {"scene": "cpu", "event": "diagnosis", "pid": 99,
             "cpu_percent_one_core": 999.0, "type": "CPU_HOG",
             "key_metrics": {"cpu_percent": 999}, "evidence_chain": ["RULE_DIAGNOSIS_MARKER"]},
        ]
        self.raw.write_text("".join(json.dumps(item) + "\n" for item in rows), encoding="utf-8")

    def test_payload_uses_only_measured_values_and_rejects_invented_references(self):
        def provider(base, key, payload):
            self.assertEqual(payload["model"], "glm-4-flash")
            message = payload["messages"][-1]["content"]
            self.assertNotIn("RULE_TEXT_MUST_NOT_LEAK", message)
            self.assertNotIn("RULE_DIAGNOSIS_MARKER", message)
            self.assertNotIn("CPU_HOG", message)
            self.assertNotIn("stress-worker", message)
            evidence, = json.loads(message)["evidence"]
            self.assertEqual(evidence["samples"], 2)
            self.assertEqual(evidence["peak"], 98)
            self.assertEqual([window["peak"] for window in evidence["recent_10s_windows"]], [98, 96])
            return json.dumps({
                "summary": "两个观测窗口的 CPU 峰值较高。",
                "findings": [{"scene": "cpu", "hypothesis": "可能存在持续计算负载。",
                              "evidence_ids": [evidence["id"]], "next_checks": ["核对 PID 42 的线程 CPU 占用。"]}],
            })

        with patch("report.independent_analysis._config",
                   return_value=("https://open.bigmodel.cn/api/paas/v4", "glm-4-flash", "fake")), \
             patch("report.independent_analysis.chat_content", side_effect=provider):
            result = build_independent_report({"cpu": self.raw}, "capture-test", "live")
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["measurement_rows"], 2)
        self.assertIn("E1", result["text"])
        evidence, _ = measurement_summary({"cpu": self.raw})
        unsupported = dict(result["findings"][0], evidence_ids=["E99"])
        with self.assertRaisesRegex(ValueError, "schema_invalid"):
            parse_findings(json.dumps({"summary": "无证据", "findings": [unsupported]}), evidence)

    def test_bailian_output_and_bounded_retry(self):
        with patch("report.independent_analysis._config",
                   return_value=("https://dashscope.aliyuncs.com/compatible-mode/v1", "deepseek-v4.1-flash", "fake")), \
             patch("report.independent_analysis.chat_content") as provider:
            for response, reason in [("", "empty_response"), ("{", "invalid_json"),
                                     (ValueError("output_truncated"), "output_truncated")]:
                provider.reset_mock()
                provider.side_effect = [response, response]
                report = build_independent_report({"cpu": self.raw}, "test", "live")
                self.assertEqual(report["reason"], reason)
                self.assertEqual(provider.call_count, 2)
                payload = provider.call_args.args[2]
                self.assertFalse(payload["enable_thinking"])
                self.assertEqual(payload["response_format"]["type"], "json_schema")
            provider.side_effect = ["", json.dumps({"summary": "证据不足", "findings": []})]
            report = build_independent_report({"cpu": self.raw}, "test", "live")
            self.assertEqual(report["status"], "complete")

    def test_glm_retry_preserves_thinking_and_is_bounded(self):
        options = dict(base="https://open.bigmodel.cn/api/paas/v4", model="GLM-5.3",
                       key="fake", thinking="on")
        attempts = []
        def provider(base, key, payload):
            attempts.append((payload["max_tokens"], payload["thinking"]["type"]))
            raise ValueError("output_truncated")
        with patch("report.independent_analysis.chat_content", side_effect=provider):
            result = build_independent_report({"cpu": self.raw}, "test", "live", config=options)
        self.assertEqual(attempts, [(8192, "enabled"), (12288, "enabled")])
        self.assertEqual(result["reason"], "output_truncated")

    def test_inline_ids_are_checked_and_linked(self):
        evidence = [{"id": "E1", "scene": "cpu"}, {"id": "E2", "scene": "cpu"},
                    {"id": "E3", "scene": "lock"}]
        def parse(text):
            item = dict(scene="cpu", hypothesis=text, evidence_ids=["E1"], next_checks=[])
            return parse_findings(json.dumps(dict(summary="结果", findings=[item])), evidence)
        result = parse("核对E1/E2和 E2，设备 NVME3")
        self.assertEqual(result["findings"][0]["evidence_ids"], ["E1", "E2"])
        with self.assertRaisesRegex(ValueError, "invalid_reference"):
            parse("错误引用 E3")

    def test_cross_scene_references_never_reach_report(self):
        item = dict(scene="cpu", hypothesis="计算负载", evidence_ids=["E1"], next_checks=[])
        bad = dict(item, scene="mem", hypothesis="错误归因")
        with patch("report.independent_analysis._config", return_value=("https://test.invalid", "test", "fake")), \
             patch("report.independent_analysis.chat_content") as provider:
            provider.return_value = json.dumps({"summary": "错误归因", "findings": [item, bad]})
            report = build_independent_report({"cpu": self.raw}, "test", "live")
            self.assertEqual(provider.call_count, 2)
            self.assertEqual(report["findings"], [item])
            self.assertEqual(report["rejected_count"], 1)
            self.assertNotIn("错误归因", report["text"])
            self.assertIn("cpu.jsonl 第 1 行", report["text"])
            provider.return_value = json.dumps({"summary": "错误归因", "findings": [bad]})
            report = build_independent_report({"cpu": self.raw}, "test", "live")
            self.assertEqual(report["reason"], "invalid_reference")

    def test_missing_model_and_missing_measurements_are_distinct(self):
        with patch("report.independent_analysis._config", return_value=("", "", "")), \
             patch("report.independent_analysis.chat_content") as provider:
            missing = build_independent_report({"cpu": self.raw}, "capture-test", "live")
            blank = self.folder / "net.jsonl"
            blank.touch()
            empty = build_independent_report({"net": blank}, "empty-test", "replay")
        self.assertEqual(missing["reason"], "not_configured")
        self.assertEqual(empty["reason"], "no_measurements")
        provider.assert_not_called()

    def test_dashboard_can_analyze_a_completed_capture_without_a_rule_report(self):
        session = Session(self.folder, "live", "cpu", None)
        session.status = "complete"
        session.events_path.touch()
        dashboard = Dashboard(None)
        dashboard.session = session
        with patch("report.independent_analysis._config", return_value=("", "", "")), \
             patch("dashboard.capture.Thread") as worker:
            dashboard.start_diagnosis(self.folder.name, independent=True)
            args = worker.call_args.kwargs
            args["target"](*args["args"])
        self.assertFalse(session.report_path.exists())
        self.assertEqual(dashboard.diagnosis(independent=True)["reason"], "not_configured")
        self.assertIsNone(dashboard.diagnosis())
