"""IO/内存的证据关联与候选根因；不把异常阈值当作已证明的因果关系。"""
import hashlib
import json
from analysis.collector import collect

TYPES = {'IO_JITTER', 'MEM_PRESSURE', 'OOM_KILL'}
CANDIDATES = {'IO_LATENCY_UNEXPLAINED', 'IO_ERROR_OBSERVED', 'IO_QUEUE_PRESSURE',
              'PAGE_FAULT_ACTIVITY', 'WORKING_SET_GROWTH', 'OOM_CAUSE_UNDETERMINED'}
FIELDS = {'scene', 'event', 'pid', 'uid', 'comm', 'process_start_ns', 'window', 'type',
          'key_metrics', 'device', 'operation', 'samples', 'p99_ns', 'mean_ns', 'iops',
          'errors', 'queue_depth_observed_max', 'faults_per_sec', 'large_mmap_calls',
          'large_mmap_failures', 'rss_valid', 'rss_growth_valid', 'rss_bytes',
          'rss_growth_bytes_per_sec', 'window_incomplete', 'identity_known'}


def analyze(rows):
    report = collect(json.dumps(row, ensure_ascii=False) for row in rows)
    tainted = any(r.get('window_incomplete') or
                  (r.get('event') == 'telemetry' and any(r.get(k, 0) for k in
                   ['tracking_failures', 'ringbuf_dropped', 'aggregation_dropped'])) for r in rows)
    findings = []
    for number, row in enumerate(rows):
        kind = row.get('type')
        if row.get('event') != 'diagnosis' or kind not in TYPES:
            continue
        metrics = []
        for item in rows:
            if (item.get('scene') == row.get('scene') and item.get('pid') == row.get('pid')
                and item.get('process_start_ns', 0) == row.get('process_start_ns', 0)
                and item.get('window') == row.get('window')
                and item.get('event') in {'io_metric', 'mem_metric'}):
                if kind == 'IO_JITTER' and (item.get('device') != row.get('key_metrics', {}).get('device') or item.get('operation') != 'write'):
                    continue
                metrics.append(item)
        evidence = []
        for item in [row, *metrics]:
            # 仅发送支持该异常的结构化子集，不发送文件内容、地址或整机进程清单。
            value = {k: v for k, v in item.items() if k in FIELDS}
            encoded = json.dumps(value, sort_keys=True, ensure_ascii=False)
            evidence.append({'id': hashlib.sha256(encoded.encode()).hexdigest()[:20], 'data': value})
        code, explanation = 'OOM_CAUSE_UNDETERMINED', '内核选中了 OOM victim；缺少 cgroup 限额、系统可用内存和分配路径，无法确定耗尽原因。'
        missing = ['cgroup 限额与内存事件', '系统可用内存/交换/回收压力', '业务工作集与分配路径']
        if kind == 'IO_JITTER':
            code, explanation = 'IO_LATENCY_UNEXPLAINED', '已观测写请求尾延迟升高，尚不能确定设备拥塞、限流或存储错误。'
            missing = ['同机正常态基线', '设备利用率与限流配置', '文件/业务写入者关联']
            if any(m.get('errors', 0) > 0 for m in metrics):
                code, explanation = 'IO_ERROR_OBSERVED', '同一对象和窗口存在 IO 完成错误；需要核查错误来源，不能据此认定硬件损坏。'
            elif any(m.get('queue_depth_observed_max', 0) >= 8 for m in metrics):
                code, explanation = 'IO_QUEUE_PRESSURE', '写尾延迟升高同时观察到至少8个在途请求，队列压力是待验证的候选原因。'
        elif kind == 'MEM_PRESSURE':
            code, explanation = 'PAGE_FAULT_ACTIVITY', '缺页率升高；首次触页或映射变化也可能产生该现象，尚不能认定物理内存不足。'
            if any(m.get('rss_growth_valid') and (m.get('rss_growth_bytes_per_sec') or 0) > 0 and m.get('large_mmap_calls', 0) > 0 for m in metrics):
                code, explanation = 'WORKING_SET_GROWTH', '同进程同窗口的大块 mmap、RSS 增长与缺页率升高同时出现，工作集增长是候选原因；不等同内存泄漏。'
        findings.append({'id': f'finding-{number + 1}', 'type': kind, 'pid': row.get('pid'),
                         'process_start_ns': row.get('process_start_ns', 0), 'window': row.get('window'),
                         'root_cause_code': code, 'explanation': explanation,
                         'status': 'insufficient_data' if tainted and kind != 'OOM_KILL' else 'candidate',
                         'evidence': evidence, 'missing_evidence': missing,
                         'limitations': ['同窗关联不证明因果；未自动校准基线', '在途数8是排查启发值，不是正式异常阈值']})
    return {'system_report': report, 'findings': findings, 'collection_tainted': tainted}
