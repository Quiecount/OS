import unittest

from analysis.diagnostic_engine import loader_command, make_baseline, read_rows
from test_io_memory_rca import rows
from analysis.io_memory_rca import analyze


class DiagnosticEngineTest(unittest.TestCase):
    def test_baseline_uses_clean_distinct_windows_and_round_trips(self):
        def metric(start, value):
            return {'scene': 'mem', 'event': 'mem_metric', 'faults_per_sec': value,
                    'window': {'start': f'2026-12-01T00:00:0{start}Z',
                               'end': f'2026-12-01T00:00:0{int(start) + 1}Z'}}

        samples = [metric('1', 2), metric('1', 3), metric('2', 5), metric('3', 9000),
                   {**metric('3', 0), 'event': 'telemetry', 'window_incomplete': True}]
        baseline = make_baseline(samples, interval=1, min_windows=2)
        self.assertEqual(baseline['signals']['mem_faults']['windows'], 2)
        self.assertEqual(baseline['signals']['mem_faults']['value'], 5)
        self.assertNotIn('cpu_runq', baseline['signals'])
        command = loader_command('mem', 5, 1, baseline)
        self.assertEqual(command[-4:], ['--sustain-windows', '2', '--baseline-faults', '5'])
        with self.assertRaises(ValueError):
            loader_command('mem', 5, 2, baseline)

    def test_bad_inputs_have_line_number(self):
        with self.assertRaisesRegex(ValueError, 'line 2'):
            read_rows(['\n', '[]'])

    def test_io_uses_measured_segment_ahead_of_inflight_heuristic(self):
        data = rows()
        for segment, code in [('queue', 'IO_QUEUE_PRESSURE'), ('service', 'IO_SERVICE_DELAY'),
                              ('both', 'IO_QUEUE_AND_SERVICE_DELAY')]:
            with self.subTest(segment=segment):
                data[0]['key_metrics']['latency_component'] = segment
                self.assertEqual(analyze(data)['findings'][0]['root_cause_code'], code)

    def test_oom_scope_relies_on_recorded_kernel_context(self):
        data = rows()[:1]
        data[0].update(scene='mem', type='OOM_KILL')
        for scope, code in [('cgroup', 'OOM_CGROUP'), ('global', 'OOM_GLOBAL'),
                            ('unknown', 'OOM_CAUSE_UNDETERMINED')]:
            with self.subTest(scope=scope):
                data[0]['key_metrics'] = {'oom_scope': scope}
                self.assertEqual(analyze(data)['findings'][0]['root_cause_code'], code)


if __name__ == '__main__':
    unittest.main()
