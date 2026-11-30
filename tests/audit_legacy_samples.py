#!/usr/bin/env python3
"""只读核验旧项目 IO/内存实验，保留正负例与失败记录，不替当前探针判分。"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys
import zipfile

AUDIT = re.compile(r'^(?P<root>[^/]+)/tests/results/evaluation/(?P<batch>[^/]+)/(?P<case>[IM]-\d+)/(?P<run>run-\d+)/case-audit\.json$')
MAX_MEMBER = 16 * 1024 * 1024
MAX_LINE = 1024 * 1024


def reject_constant(value):
    raise ValueError(f'非有限 JSON 数值：{value}')


def decode(data):
    return json.loads(data, parse_constant=reject_constant)


def read_member(archive, name):
    info = archive.getinfo(name)
    if info.file_size > MAX_MEMBER:
        raise ValueError(f'选中成员超过16MiB限制：{name}')
    with archive.open(info) as stream:
        data = stream.read(MAX_MEMBER + 1)
    if len(data) != info.file_size or len(data) > MAX_MEMBER:
        raise ValueError(f'成员长度不匹配：{name}')
    return data, {'member': name, 'bytes': len(data),
                  'sha256': hashlib.sha256(data).hexdigest()}


def inspect_raw(data, module):
    kinds, fields, process_fields = Counter(), set(), set()
    histograms, queue_sources, losses, victims = set(), Counter(), {}, set()
    seen, duplicate_ids = set(), 0
    for number, line in enumerate(data.splitlines(), 1):
        if not line.strip():
            continue
        if len(line) > MAX_LINE:
            raise ValueError(f'第{number}行超过1MiB限制')
        row = decode(line)
        if not isinstance(row, dict) or row.get('module') != module:
            raise ValueError(f'第{number}行场景不匹配')
        timestamp = row.get('timestamp_ns')
        if type(timestamp) is not int or timestamp <= 0:
            raise ValueError(f'第{number}行缺少有效原始时间戳')
        kind, payload = row.get('event_type'), row.get('data')
        if not isinstance(kind, str) or not isinstance(payload, dict):
            raise ValueError(f'第{number}行缺少事件类型或 data 对象')
        identifier = row.get('id')
        if not isinstance(identifier, str) or not identifier:
            raise ValueError(f'第{number}行缺少原始事件ID')
        duplicate_ids += identifier in seen
        seen.add(identifier)
        kinds[kind] += 1
        fields.update(payload)
        for process in payload.get('processes', []):
            if not isinstance(process, dict):
                raise ValueError(f'第{number}行进程快照格式错误')
            process_fields.update(process)
        if kind == 'io_latency_histogram':
            counts, bounds = payload.get('bucket_counts'), payload.get('upper_bounds_ns')
            if (not isinstance(counts, list) or not counts or not isinstance(bounds, list)
                    or len(counts) != len(bounds)
                    or any(type(v) is not int or v < 0 for v in counts + bounds)):
                raise ValueError(f'第{number}行直方图格式错误')
            histograms.add(tuple(bounds))
        if kind == 'io_queue_depth':
            queue_sources[str(payload.get('source', 'unknown'))] += 1
        if kind == 'data_quality':
            value = payload.get('cumulative')
            if type(value) is not int or value < 0:
                raise ValueError(f'第{number}行丢失计数格式错误')
            reason = f"{payload.get('source')}:{payload.get('reason')}"
            losses[reason] = max(losses.get(reason, 0), value)
        if kind == 'oom':
            pid = payload.get('victim_pid')
            if type(pid) is int and pid > 0:
                victims.add(pid)
    return {'records': sum(kinds.values()), 'event_types': dict(sorted(kinds.items())),
            'payload_fields': sorted(fields), 'process_fields': sorted(process_fields),
            'histogram_upper_bounds_ns': [list(v) for v in sorted(histograms)],
            'queue_depth_sources': dict(sorted(queue_sources.items())),
            'loss_counter_maxima': losses, 'oom_victim_pids': sorted(victims),
            'duplicate_event_ids': duplicate_ids}


def audit_archive(path):
    runs, baselines = [], []
    with zipfile.ZipFile(path) as archive:
        infos = archive.infolist()
        names = [info.filename for info in infos]
        if len(names) != len(set(names)):
            raise ValueError('压缩包包含重复成员名称')
        for name in names:
            parts = PurePosixPath(name)
            if parts.is_absolute() or '..' in parts.parts or '\\' in name:
                raise ValueError('压缩包包含不安全成员路径')
        index = hashlib.sha256()
        for info in sorted(infos, key=lambda item: item.filename):
            index.update(json.dumps([info.filename, info.file_size, info.CRC], ensure_ascii=False).encode())
            index.update(b'\n')
        for name in sorted(names):
            match = AUDIT.fullmatch(name)
            if not match:
                continue
            case = match['case']
            module = 'io' if case.startswith('I-') else 'memory'
            raw_filename = 'io-raw-events.jsonl' if module == 'io' else 'memory-raw.jsonl'
            prefix = name.rsplit('/', 1)[0] + '/'
            run = {'batch': match['batch'], 'case_id': case, 'run': match['run'],
                   'module': module, 'sources': {}, 'validation_errors': []}
            try:
                audit_bytes, run['sources']['audit'] = read_member(archive, name)
                metadata = decode(audit_bytes)
                if metadata.get('case_id') != case:
                    raise ValueError('审核记录 case_id 与目录不一致')
                run['historical_classification'] = metadata.get('classification', 'unknown')
                run['historical_status'] = metadata.get('status', 'unknown')
                run['historical_errors'] = metadata.get('errors', [])
                run['historical_expected_anomalies'] = metadata.get('expected_any', [])
                raw, run['sources']['raw'] = read_member(archive, prefix + 'cli-query/dataset/' + raw_filename)
                run['raw'] = inspect_raw(raw, module)
                if run['raw']['duplicate_event_ids']:
                    run['validation_errors'].append('原始事件ID重复，不能直接建立一对一证据索引')
                truth, run['sources']['truth'] = read_member(archive, prefix + 'ground-truth.json')
                truth = decode(truth)
                if not isinstance(truth, dict):
                    raise ValueError('独立真值必须是对象')
                run['truth_fields'] = sorted(truth)
                run['truth_condition_flags'] = truth.get('ground_truth_conditions', {})
                run['truth_oom_victim_pids'] = truth.get('oom_victim_pids', [])
            except (KeyError, ValueError, UnicodeError) as exc:
                run['validation_errors'].append(str(exc))
            runs.append(run)
        for name in sorted(names):
            if '/tests/results/baseline/' in name and name.endswith('.json'):
                data, reference = read_member(archive, name)
                decode(data)
                baselines.append(reference)
    if not runs:
        raise ValueError('没有找到 evaluation 下的 IO/内存审核记录')
    statuses = Counter(run.get('historical_status', 'unknown') for run in runs)
    cases = {}
    for case in sorted({run['case_id'] for run in runs}):
        selected = [run for run in runs if run['case_id'] == case]
        cases[case] = {'runs': len(selected), 'historical_status_counts': dict(Counter(
            run.get('historical_status', 'unknown') for run in selected))}
    return {
        'schema_version': 1, 'scope': 'external_archive_audit_only',
        'archive_name': Path(path).name, 'archive_bytes': Path(path).stat().st_size,
        'archive_index_sha256': index.hexdigest(),
        'current_detector_accuracy_assessed': False, 'current_host_baseline_eligible': False,
        'summary': {'runs': len(runs), 'historical_status_counts': dict(statuses),
                    'raw_records': sum(run.get('raw', {}).get('records', 0) for run in runs),
                    'validation_errors': sum(len(run['validation_errors']) for run in runs),
                    'cases': cases},
        'source_baseline_files': baselines, 'runs': runs,
        'limitations': [
            '只读取 evaluation 的 cli-query/dataset 一份原始副本，避免与 runtime/live 重复计数；不代表所有归档样本。',
            '审核判定属于旧项目历史记录，不是当前 osmedic 的检测结果或准确率。',
            '保留原始时间域、来源和哈希；未转换为当前主机单调时钟、PID身份或事件契约。',
            '旧项目 IO 6桶慢请求累计直方图不能直接转换成 osmedic 的384桶逐进程/读写直方图。',
            'RSS/可用内存快照不能推导当前规则所需的逐进程用户态缺页率。',
            '源基线属于原机器与版本；当前 openEuler 的阈值仍需本机正常负载校准。',
        ]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--output', type=Path, help='保存核验清单；不解压或运行旧项目')
    args = parser.parse_args()
    try:
        if args.output and args.output.resolve() == args.archive.resolve():
            raise ValueError('输出不能覆盖原压缩包')
        report = audit_archive(args.archive)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
            print(json.dumps(report['summary'], ensure_ascii=False, indent=2))
        else:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        return int(bool(report['summary']['validation_errors']))
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        print(f'legacy audit: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
