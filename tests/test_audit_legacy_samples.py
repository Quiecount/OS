"""核验器测试：只校验取数与来源，不把合成单测计入历史实验。"""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from audit_legacy_samples import audit_archive, read_member

PREFIX = 'old/tests/results/evaluation/batch/M-08/run-1/'
RAW = PREFIX + 'cli-query/dataset/memory-raw.jsonl'


class LegacyAuditTest(unittest.TestCase):
    def make_archive(self, raw=None, omit_truth=False, extra=None):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / 'old.zip'
        row = {'module': 'memory', 'event_type': 'snapshot', 'timestamp_ns': 100,
               'id': 'raw-1', 'data': {'mem_total_bytes': 1024,
                                      'processes': [{'pid': 10, 'rss_bytes': 128}]}}
        raw = raw if raw is not None else (json.dumps(row) + '\n').encode()
        with zipfile.ZipFile(path, 'w') as archive:
            archive.writestr(PREFIX + 'case-audit.json', json.dumps({
                'case_id': 'M-08', 'classification': 'negative',
                'status': 'failed', 'errors': ['old false positive']}))
            archive.writestr(RAW, raw)
            if not omit_truth:
                archive.writestr(PREFIX + 'ground-truth.json', '{"pid":10}')
            # 副本不应被重复统计，也不应误读本例与场景不符的文件。
            archive.writestr(PREFIX + 'runtime/live/memory-raw.jsonl', b'not-json')
            archive.writestr('old/tests/results/baseline/baseline-summary.json', '{"old":true}')
            for name, data in (extra or {}).items():
                archive.writestr(name, data)
        return path, raw

    def test_preserves_failed_negative_and_exact_hash(self):
        path, raw = self.make_archive()
        report = audit_archive(path)
        self.assertEqual(report['summary']['runs'], 1)
        self.assertEqual(report['summary']['raw_records'], 1)
        self.assertEqual(report['summary']['historical_status_counts'], {'failed': 1})
        self.assertEqual(report['summary']['validation_errors'], 0)
        run = report['runs'][0]
        self.assertEqual(run['historical_classification'], 'negative')
        self.assertEqual(run['historical_errors'], ['old false positive'])
        self.assertEqual(run['sources']['raw']['sha256'], hashlib.sha256(raw).hexdigest())
        self.assertFalse(report['current_host_baseline_eligible'])
        self.assertFalse(report['current_detector_accuracy_assessed'])
        self.assertEqual(len(report['source_baseline_files']), 1)

    def test_missing_truth_is_not_silent_success(self):
        path, _ = self.make_archive(omit_truth=True)
        report = audit_archive(path)
        self.assertEqual(report['summary']['validation_errors'], 1)
        self.assertIn('ground-truth.json', report['runs'][0]['validation_errors'][0])

    def test_malformed_or_wrong_scene_data_is_rejected(self):
        for raw in [b'not-json', b'{"module":"io"}',
                    b'{"module":"memory","timestamp_ns":NaN}']:
            with self.subTest(raw=raw):
                path, _ = self.make_archive(raw=raw)
                self.assertEqual(audit_archive(path)['summary']['validation_errors'], 1)

    def test_duplicate_raw_id_is_flagged(self):
        row = b'{"module":"memory","event_type":"snapshot","timestamp_ns":1,"id":"same","data":{}}\n'
        path, _ = self.make_archive(raw=row + row)
        report = audit_archive(path)
        self.assertEqual(report['runs'][0]['raw']['duplicate_event_ids'], 1)
        self.assertEqual(report['summary']['validation_errors'], 1)

    def test_unsafe_zip_path_is_rejected_without_extraction(self):
        path, _ = self.make_archive(extra={'../outside': b'x'})
        with self.assertRaisesRegex(ValueError, '不安全成员路径'):
            audit_archive(path)

    def test_selected_member_size_is_bounded(self):
        path, _ = self.make_archive()
        with zipfile.ZipFile(path) as archive, patch('audit_legacy_samples.MAX_MEMBER', 10):
            with self.assertRaisesRegex(ValueError, '超过16MiB限制'):
                read_member(archive, RAW)


if __name__ == '__main__':
    unittest.main()
