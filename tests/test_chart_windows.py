"""Half-second event bins and real probe timestamps in dashboard snapshots."""
from pathlib import Path
import unittest

from dashboard.capture import Session


class ChartWindowsTest(unittest.TestCase):
    def setUp(self):
        self.session = Session(Path("."), "live", "all", None)

    def timeline(self, scene):
        return self.session.snapshot()["scenes"][scene]["timeline"]

    def test_boundaries_peaks_and_gaps(self):
        for stamp, value in [(500_000_000, 6), (499_999_999, 9), (1, 2), (1_500_000_000, 4)]:
            self.session.add({"scene": "io", "ts_ns": stamp, "delta_ns": value})
        self.assertEqual(self.timeline("io"), [
            {"label": "+0s", "service": 9},
            {"label": "+0.5s", "service": 6},
            {"label": "+1.5s", "service": 4},
        ])

    def test_keep_latest_80_windows(self):
        for i in range(81):
            self.session.add({"scene": "net", "ts_ns": i * 500_000_000, "duration_ns": i, "op": 0})
        data = self.timeline("net")
        self.assertEqual(len(data), 80)
        self.assertEqual(data[0]["label"], "+0.5s")
        self.assertEqual(data[-1], {"label": "+40s", "tcp": 80})

    def test_real_window_ends_preserved(self):
        ends = ["2026-01-01T01:02:03.014Z", "2026-01-01T01:02:03.515Z"]
        for end in ends:
            self.session.add({"scene": "cpu", "event": "scheduler_metric",
                              "window": {"end": end}, "runq_p99_upper_us": 7})
        self.assertEqual(self.timeline("cpu"), [{"time": end, "primary": 7} for end in ends])
