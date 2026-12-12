"""Independent rule boundaries, model citation isolation, and offline fallback."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from analysis.collector import collect
from analysis.root_cause import analyze_rows, compare_model
from report.compare_syscall_cpu import context_for, main


def row(kind="CPU_HOG", pid=123):
    metrics = {
        "CPU_HOG": {"cpu_percent": 90, "duration_over_80_percent_s": 10},
        "SCHED_DELAY": {"samples": 100, "over_threshold_samples": 2,
                        "threshold_ns": 5000000, "baseline_p99_ns": 1000000},
        "SYSCALL_HOTSPOT": {"calls_per_sec": 11000, "baseline_calls_per_sec": 1000},
        "SYSCALL_SLOW": {"mean_us": 11000, "threshold_us": 10000, "samples": 20},
        "SYSCALL_ERROR_STORM": {"calls": 2000, "errors": 2000, "error_ratio": 1},
        "CPU_THREAD_CONTENTION": {"futex_wait_samples": 30, "futex_wait_mean_ns": 100000,
                                  "waiter_tid1": 10, "waiter_tid2": 11,
                                  "voluntary_switches_per_s": 1000, "involuntary_switches_per_s": 100},
    }
    return {"scene": "cpu" if kind in ("CPU_HOG", "SCHED_DELAY", "CPU_THREAD_CONTENTION") else "syscall",
            "pid": pid, "comm": "untrusted input", "event": "diagnosis", "type": kind,
            "window": {"start": "2026-11-25T00:00:00Z", "end": "2026-11-25T00:00:01Z"},
            "related_objects": [{"kind": "process", "pid": pid}],
            "key_metrics": metrics[kind], "suspected_root_cause": "untrusted text",
            "evidence_chain": ["untrusted evidence text"], "recommendation": ["inspect"]}


def analyze(*rows):
    return analyze_rows([json.dumps(r) for r in rows])


def proposal(local, hypothesis="CPU_BUSY", index=0, ref_index=0):
    a = local["analyses"]
    return {"analyses": [{"anomaly_id": a[index]["anomaly_id"],
                          "hypothesis_id": hypothesis, "support_refs": [a[ref_index]["anomaly_id"]],
                          "explanation": "model test fixture, not a live model response",
                          "confidence": 0.999}]}


class RootCauseTest(unittest.TestCase):
    def test_sched_delay_requires_correlated_adjacent_measurements(self):
        from analysis.engine import evaluate_cpu
        from analysis.windowing import aggregate

        def evaluate(*, start=11, incomplete=False, duplicate=False, over=2, gap=0, threshold=5000000):
            rows = []
            for sec in range(6, 14):
                stamp = sec if sec < 10 else (10 if duplicate else sec) + gap
                rows.append(dict(scene="cpu", event="cpu_metric", ts_ns=stamp * 10**9,
                                 window={"start": str(stamp)}, comm="worker", pid=51,
                                 process_start_ticks=11 if sec < 10 else start, cpu_sample_valid=True,
                                 window_incomplete=incomplete and sec == 13, runq_wait_ms=120,
                                 runq_threshold_ns=threshold, runq_samples=100, runq_over_threshold_samples=over))
            rows.append(dict(scene="cpu", event="diagnosis", type="SCHED_DELAY", ts_ns=7 * 10**9,
                             pid=51, comm="worker", window={"start": "7"},
                             key_metrics=dict(baseline_p99_ns=1000000, runqlat_p99_ns=6000000,
                                              samples=100, over_threshold_samples=over)))
            wins, health, *_ = aggregate(map(json.dumps, rows), 10)
            return evaluate_cpu(wins, {"consecutive_windows": 2}, health)

        item, = evaluate()
        self.assertEqual(item["key_metrics"]["wait_seconds_by_window"], [4, 4])
        self.assertEqual(item["key_metrics"]["fired_windows"], 1)
        for case in [dict(start=12), dict(incomplete=True), dict(duplicate=True),
                     dict(over=1), dict(gap=10), dict(threshold=1000)]:
            with self.subTest(**case):
                self.assertEqual(evaluate(**case), [])

    def test_extended_mechanisms_and_invalid_error_ratio(self):
        for kind in ("SYSCALL_ERROR_STORM", "CPU_THREAD_CONTENTION"):
            self.assertEqual(analyze(row(kind))["analyses"][0]["status"], "supported_mechanism")
        r = row("SYSCALL_ERROR_STORM")
        r["key_metrics"]["error_ratio"] = .01
        self.assertEqual(analyze(r)["analyses"][0]["status"], "insufficient_evidence")

    def test_four_supported_mechanisms(self):
        for kind in ("CPU_HOG", "SCHED_DELAY", "SYSCALL_HOTSPOT", "SYSCALL_SLOW"):
            a = analyze(row(kind))["analyses"][0]
            self.assertEqual(a["status"], "supported_mechanism")
            self.assertEqual(a["evidence_score"], 1)

    def test_schedule_exact_tail_not_bucket_upper(self):
        r = row("SCHED_DELAY")
        r["key_metrics"].update(over_threshold_samples=1, runqlat_p99_ns=5243000)
        self.assertEqual(analyze(r)["analyses"][0]["status"], "insufficient_evidence")

    def test_cpu_boundary_and_minimum_duration(self):
        for cpu, duration in [(80, 10), (95, 9.99), (float("nan"), 10)]:
            r = row()
            r["key_metrics"].update(cpu_percent=cpu, duration_over_80_percent_s=duration)
            self.assertNotEqual(analyze(r)["analyses"][0]["status"], "supported_mechanism")

    def test_reference_contains_line_and_content_hash(self):
        local = analyze(row())
        a = local["analyses"][0]
        evidence = local["evidence"][a["support_refs"][0]]
        self.assertEqual(evidence["line"], 1)
        self.assertEqual(len(evidence["sha256"]), 64)

    def test_wrong_process_attribution_is_not_supported(self):
        r = row()
        r["related_objects"][0]["pid"] = 456
        self.assertEqual(analyze(r)["analyses"][0]["status"], "insufficient_evidence")

    def test_no_invented_anomaly_for_normal_metrics(self):
        self.assertEqual(analyze({"event": "cpu_metric", "pid": 1})["analyses"], [])

    def test_agreement_and_self_confidence_not_used(self):
        local = analyze(row())
        p = proposal(local)
        result = compare_model(local, p)["reviews"][0]
        self.assertEqual(result["decision"], "agreement")
        self.assertEqual(result["model_evidence_score"], 1)
        self.assertNotIn("confidence", result)

    def test_supported_same_target_complement(self):
        local = analyze(row(), row("SYSCALL_HOTSPOT"))
        result = compare_model(local, proposal(local, "SYSCALL_PRESSURE", ref_index=1))["reviews"][0]
        self.assertEqual(result["decision"], "complementary_mechanism")
        self.assertEqual(result["selected_hypothesis_id"], "CPU_BUSY")

    def test_other_process_or_window_cannot_support_complement(self):
        for change in ("pid", "window"):
            other = row("SYSCALL_HOTSPOT")
            if change == "pid":
                other["pid"] = 456
            else:
                other["window"]["end"] = "2026-11-25T00:00:02Z"
            local = analyze(row(), other)
            with self.assertRaises(ValueError):
                compare_model(local, proposal(local, "SYSCALL_PRESSURE", ref_index=1))

    def test_forged_reference_rejected(self):
        local = analyze(row())
        p = proposal(local)
        p["analyses"][0]["support_refs"] = ["invented-ref"]
        with self.assertRaises(ValueError):
            compare_model(local, p)

    def test_citation_alone_does_not_validate_wrong_hypothesis(self):
        local = analyze(row())
        result = compare_model(local, proposal(local, "SYSCALL_BLOCKING"))["reviews"][0]
        self.assertEqual(result["decision"], "unsupported_conflict")
        self.assertEqual(result["model_evidence_score"], 0)

    def test_prompt_excludes_untrusted_raw_text(self):
        context = json.dumps(context_for(analyze(row())))
        self.assertNotIn("untrusted", context)

    def test_collector_contract_is_additive(self):
        report = collect([json.dumps(row())])
        self.assertEqual(report["anomalies"][0]["confidence"], 1.0)
        self.assertIn("not_root_cause_probability", report["anomalies"][0]["confidence_scope"])
        self.assertEqual(len(report["root_cause_analysis"]["analyses"]), 1)

    def test_cli_model_failure_keeps_local_and_returns_nonzero(self):
        with tempfile.TemporaryDirectory() as directory:
            source, result = Path(directory)/"events.jsonl", Path(directory)/"report.json"
            source.write_text(json.dumps(row())+"\n", encoding="utf8")
            with patch("report.compare_syscall_cpu.request_model", side_effect=ValueError("secret not logged")):
                code = main(["--input", str(source), "--output", str(result), "--llm"])
            value = json.loads(result.read_text(encoding="utf8"))
            self.assertEqual(code, 2)
            self.assertEqual(value["model_comparison"]["status"], "unavailable_or_rejected")
            self.assertEqual(len(value["root_cause_analysis"]["analyses"]), 1)
            self.assertNotIn("secret not logged", result.read_text(encoding="utf8"))

    def test_no_llm_default_and_imported_reply_are_distinct(self):
        with tempfile.TemporaryDirectory() as directory:
            source, result, reply = [Path(directory)/n for n in ("events.jsonl", "report.json", "reply.json")]
            text = json.dumps(row())+"\n"
            source.write_text(text, encoding="utf8")
            self.assertEqual(main(["--input", str(source), "--output", str(result), "--no-llm"]), 0)
            self.assertEqual(json.loads(result.read_text(encoding="utf8"))["model_comparison"]["status"], "not_requested")
            reply.write_text(json.dumps(proposal(analyze_rows([text]))), encoding="utf8")
            self.assertEqual(main(["--input", str(source), "--output", str(result), "--llm-response", str(reply)]), 0)
            value = json.loads(result.read_text(encoding="utf8"))
            self.assertEqual(value["model_comparison"]["source"], "imported_response_unverified_provenance")


if __name__ == "__main__":
    unittest.main()
