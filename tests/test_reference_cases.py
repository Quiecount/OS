"""Assertions distinguish workload truth, target attribution and coverage gaps."""
import unittest

from reference_case_checks import judge


class ReferenceCaseChecks(unittest.TestCase):
    def test_other_pid_cannot_pass(self):
        r = judge({"expected": "CPU_HOG", "positive": True},
                  [{"event": "diagnosis", "pid": 999, "type": "CPU_HOG", "ts_ns": 1}], [123], True)
        self.assertEqual(r["status"], "FAIL")
        self.assertEqual(r["other_process_diagnoses"], 1)

    def test_wrong_syscall_cannot_pass(self):
        r = judge({"expected": "SYSCALL_SLOW", "syscall_id": 0, "positive": True},
                  [{"event": "diagnosis", "pid": 123, "type": "SYSCALL_SLOW", "id": 39, "ts_ns": 1}], [123], True)
        self.assertEqual(r["status"], "FAIL")

    def test_invalid_truth_is_not_false_negative(self):
        r = judge({"expected": "CPU_HOG", "positive": True}, [], [123], False)
        self.assertEqual(r["status"], "GROUND_TRUTH_FAIL")

    def test_unsupported_is_not_pass(self):
        self.assertEqual(judge({}, [], [123], True, unsupported=True)["status"], "UNSUPPORTED")

    def test_forbidden_wait_alert_fails_mixed_case(self):
        rows = [{"event": "diagnosis", "pid": 123, "type": "SYSCALL_HOTSPOT", "id": 39, "ts_ns": 1},
                {"event": "diagnosis", "pid": 456, "type": "SYSCALL_SLOW", "id": 281, "ts_ns": 2}]
        r = judge({"expected": "SYSCALL_HOTSPOT", "syscall_id": 39, "positive": True,
                   "forbidden": ["SYSCALL_SLOW"]}, rows, [123, 456], True)
        self.assertEqual(r["status"], "FAIL")

    def test_valid_negative_passes_only_with_truth(self):
        self.assertEqual(judge({"forbidden": ["CPU_HOG"], "positive": False}, [], [123], True)["status"], "PASS")

    def test_repeated_alerts_are_not_independent_trials(self):
        rows = [{"event": "diagnosis", "pid": 123, "type": "CPU_HOG", "ts_ns": t} for t in (1, 2, 3)]
        r = judge({"expected": "CPU_HOG", "positive": True}, rows, [123], True)
        self.assertEqual(r["status"], "PASS")
        self.assertEqual(r["matched_diagnoses"], 3)


if __name__ == "__main__":
    unittest.main()
