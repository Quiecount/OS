import json
import os
import unittest
from unittest.mock import patch, MagicMock
from analysis.io_memory_rca import analyze
from report.compare import diagnose, call_model


def rows():
    common = {'scene': 'io', 'pid': 12, 'uid': 0, 'comm': 'fio', 'process_start_ns': 7,
              'ts_ns': 100, 'window': {'start': '2026-12-01T00:00:00Z', 'end': '2026-12-01T00:00:01Z'}}
    return [{**common, 'event': 'diagnosis', 'type': 'IO_JITTER',
             'key_metrics': {'device': '8:0', 'p99_ns': 6000000}, 'related_objects': [],
             'suspected_root_cause': 'slow writes', 'evidence_chain': [], 'recommendation': []},
            {**common, 'event': 'io_metric', 'device': '8:0', 'operation': 'write',
             'queue_depth_observed_max': 12, 'errors': 0}]


class RcaTest(unittest.TestCase):
    def test_object_and_window_matching(self):
        data = rows()
        data[1]['pid'] = 99
        self.assertEqual(analyze(data)['findings'][0]['root_cause_code'], 'IO_LATENCY_UNEXPLAINED')
        data[1]['pid'] = 12
        self.assertEqual(analyze(data)['findings'][0]['root_cause_code'], 'IO_QUEUE_PRESSURE')
        data[1]['process_start_ns'] = 8
        self.assertEqual(analyze(data)['findings'][0]['root_cause_code'], 'IO_LATENCY_UNEXPLAINED')

    def test_aio_findings_match_process_instance_and_window(self):
        diagnosis, metric = rows()
        diagnosis.update(type='AIO_COMPLETION_WAIT',
                         key_metrics={'samples': 80, 'p99_ns': 5000000,
                                      'over_threshold_samples': 2, 'threshold_ns': 3000000})
        metric.update(event='aio_reap_metric', samples=80, p99_ns=5000000)
        wrong_process = {**metric, 'process_start_ns': 8}
        finding = analyze([diagnosis, wrong_process, metric])['findings'][0]
        self.assertEqual(finding['root_cause_code'], 'IO_AIO_REAP_DELAY')
        self.assertEqual(len(finding['evidence']), 2)
        self.assertEqual(finding['evidence'][1]['data']['event'], 'aio_reap_metric')

    def test_disabled_does_not_call_api(self):
        def forbidden(_):
            self.fail('不能调用API')
        result = diagnose(rows(), True, forbidden)
        self.assertEqual(result['llm_analysis']['status'], 'disabled')
        self.assertEqual(result['final_diagnosis'][0]['comparison'], 'not_compared')

    def test_api_failure_falls_back_without_secret_echo(self):
        def failure(_):
            raise ValueError('secret-token')
        result = diagnose(rows(), model_call=failure)
        self.assertEqual(result['llm_analysis']['status'], 'unavailable_or_invalid')
        self.assertNotIn('secret-token', json.dumps(result))
        self.assertEqual(result['final_diagnosis'][0]['final_root_cause_code'], 'IO_QUEUE_PRESSURE')

    def test_transport_validation_and_disagreement(self):
        system = analyze(rows())
        f = system['findings'][0]
        answer = {'analyses': [{'finding_id': f['id'], 'type': f['type'],
                    'root_cause_code': 'IO_LATENCY_UNEXPLAINED',
                    'evidence_ids': [f['evidence'][0]['id']], 'explanation': '缺少设备利用率'}]}
        transport = MagicMock()
        transport.__enter__.return_value.read.return_value = json.dumps({'choices': [{'message': {'content': json.dumps(answer)}}]}).encode()
        env = {'OSMEDIC_LLM_BASE_URL': 'https://example.invalid/v1', 'OSMEDIC_LLM_MODEL': 'test', 'OSMEDIC_LLM_API_KEY': 'test-key'}
        with patch.dict(os.environ, env), patch('report.compare.urlopen', return_value=transport) as post:
            result = diagnose(rows())
            self.assertEqual(result['final_diagnosis'][0]['final_status'], 'needs_review')
            payload = json.loads(post.call_args.args[0].data)
            observations = json.loads(payload['messages'][1]['content'])
            self.assertNotIn('root_cause_code', observations['findings'][0])
            answer['analyses'][0]['evidence_ids'] = ['invented']
            transport.__enter__.return_value.read.return_value = json.dumps({'choices': [{'message': {'content': json.dumps(answer)}}]}).encode()
            self.assertEqual(diagnose(rows())['llm_analysis']['status'], 'unavailable_or_invalid')

    def test_incomplete_collection_not_upgraded(self):
        data = rows()
        data[1]['window_incomplete'] = True
        self.assertEqual(diagnose(data, True)['final_diagnosis'][0]['final_status'], 'insufficient_data')

    def test_memory_and_oom_do_not_invent_leak(self):
        data = rows()[:1]
        data[0].update(scene='mem', type='OOM_KILL', key_metrics={'victim_pid': 12})
        f = analyze(data)['findings'][0]
        self.assertEqual(f['root_cause_code'], 'OOM_CAUSE_UNDETERMINED')
        self.assertTrue(f['missing_evidence'])
        data[0]['type'] = 'MEM_PRESSURE'
        data.append({**data[0], 'event': 'mem_metric', 'rss_growth_valid': True,
                     'rss_growth_bytes_per_sec': 1000, 'large_mmap_calls': 1})
        self.assertEqual(analyze(data)['findings'][0]['root_cause_code'], 'WORKING_SET_GROWTH')


if __name__ == '__main__':
    unittest.main()
