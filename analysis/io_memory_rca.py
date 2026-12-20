"""按场景、进程实例、窗口和相关对象关联诊断证据。"""
from collections import defaultdict
import hashlib
import json
from analysis.collector import collect

CODES_BY_TYPE = {
    'IO_JITTER': {'IO_LATENCY_UNEXPLAINED', 'IO_ERROR_OBSERVED', 'IO_QUEUE_PRESSURE',
                  'IO_SERVICE_DELAY', 'IO_QUEUE_AND_SERVICE_DELAY'},
    'AIO_COMPLETION_WAIT': {'IO_AIO_REAP_DELAY'},
    'MEM_PRESSURE': {'PAGE_FAULT_ACTIVITY', 'WORKING_SET_GROWTH'},
    'OOM_KILL': {'OOM_CAUSE_UNDETERMINED', 'OOM_CGROUP', 'OOM_GLOBAL'},
}
CANDIDATES = set().union(*CODES_BY_TYPE.values())
FIELDS = {'scene', 'event', 'pid', 'uid', 'comm', 'process_start_ns', 'window', 'type',
          'key_metrics', 'device', 'operation', 'samples', 'p99_ns', 'mean_ns', 'iops',
          'over_threshold_samples', 'threshold_ns',
          'errors', 'queue_depth_observed_max', 'queue_samples', 'queue_p99_ns',
          'queue_over_threshold_samples', 'faults_per_sec', 'large_mmap_calls',
          'large_mmap_failures', 'rss_valid', 'rss_growth_valid', 'rss_bytes',
          'rss_growth_bytes_per_sec', 'window_incomplete', 'identity_known',
          'fault_streak_windows', 'fault_sustain_windows'}


def window_key(row):
    window = row.get('window')
    if isinstance(window, dict) and all(isinstance(window.get(k), str) for k in ('start', 'end')):
        return row.get('scene'), window['start'], window['end']
    return None


def collection_health(rows):
    damaged = [r for r in rows if r.get('window_incomplete') or
               (r.get('event') == 'telemetry' and any(r.get(k, 0) for k in
                ('tracking_failures', 'ringbuf_dropped', 'aggregation_dropped')))]
    return bool(damaged), {window_key(r) for r in damaged}


def object_key(row, device=None):
    return (window_key(row), row.get('pid'), row.get('process_start_ns', 0), device)


def io_candidate(row, metrics):
    if any(m.get('errors', 0) > 0 for m in metrics):
        return 'IO_ERROR_OBSERVED', '同一对象和窗口存在 I/O 完成错误，需核查错误来源。'
    component = row.get('key_metrics', {}).get('latency_component')
    if component == 'queue':
        return 'IO_QUEUE_PRESSURE', '写请求从进入块层队列到下发的尾延迟超过阈值。'
    if component == 'service':
        return 'IO_SERVICE_DELAY', '写请求从下发到最终完成的尾延迟超过阈值。'
    if component == 'both':
        return 'IO_QUEUE_AND_SERVICE_DELAY', '入队到下发、下发到最终完成的两个时段均超过阈值。'
    if any(m.get('queue_depth_observed_max', 0) >= 8 for m in metrics):
        return 'IO_QUEUE_PRESSURE', '写尾延迟升高时至少有 8 个在途请求，排队压力是待验证假设。'
    return 'IO_LATENCY_UNEXPLAINED', '观测到写请求尾延迟升高，尚无法判断延迟集中在哪个时段。'


def memory_candidate(metrics):
    if any(m.get('rss_growth_valid') and (m.get('rss_growth_bytes_per_sec') or 0) > 0
           and m.get('large_mmap_calls', 0) > 0 for m in metrics):
        return 'WORKING_SET_GROWTH', '同进程同窗口出现大块 mmap、RSS 增长和缺页，工作集增长是候选原因。'
    return 'PAGE_FAULT_ACTIVITY', '用户态缺页率超过规则阈值。缺页类型与回收证据仍待核实。'


def oom_candidate(row):
    scope = row.get('key_metrics', {}).get('oom_scope')
    if scope == 'cgroup':
        return 'OOM_CGROUP', '内核在内存 cgroup 的 OOM 上下文中选中了受害进程。', ['cgroup 限额与事件计数', '业务分配路径']
    if scope == 'global':
        return 'OOM_GLOBAL', '内核在非 memcg 的 OOM 上下文中选中了受害进程。', ['系统可用内存、回收压力及分配约束', '业务分配路径']
    return 'OOM_CAUSE_UNDETERMINED', '内核选中了 OOM 受害进程，范围未知。', ['cgroup 限额与事件', '系统可用内存及回收压力', '业务分配路径']


def analyze(rows):
    report = collect(json.dumps(row, ensure_ascii=False) for row in rows)
    tainted, damaged_windows = collection_health(rows)
    indexed = defaultdict(list)
    for row in rows:
        kind = row.get('event')
        if kind in {'mem_metric', 'aio_reap_metric'}:
            indexed[object_key(row, kind)].append(row)
        elif kind == 'io_metric' and row.get('operation') == 'write':
            indexed[object_key(row, row.get('device'))].append(row)

    findings = []
    for number, row in enumerate(rows):
        kind = row.get('type')
        if row.get('event') != 'diagnosis' or kind not in CODES_BY_TYPE:
            continue
        metrics = []
        if kind == 'IO_JITTER':
            metrics = indexed[object_key(row, row.get('key_metrics', {}).get('device'))]
            code, explanation = io_candidate(row, metrics)
            missing = ['设备利用率和限流配置', '文件与业务写入者关联']
        elif kind == 'AIO_COMPLETION_WAIT':
            metrics = indexed[object_key(row, 'aio_reap_metric')]
            code = 'IO_AIO_REAP_DELAY'
            explanation = 'Linux AIO 已完成的请求等待进程取回结果，尾延迟超过阈值。'
            missing = ['应用取回结果的频率、批次和线程调度']
        elif kind == 'MEM_PRESSURE':
            metrics = indexed[object_key(row, 'mem_metric')]
            code, explanation = memory_candidate(metrics)
            missing = ['缺页类型和回收压力', '工作集和映射的跨窗变化']
        else:
            code, explanation, missing = oom_candidate(row)

        evidence = []
        for item in [row, *metrics]:
            # 只保留与该条结论相关的字段。
            value = {k: v for k, v in item.items() if k in FIELDS}
            encoded = json.dumps(value, sort_keys=True, ensure_ascii=False)
            evidence.append({'id': hashlib.sha256(encoded.encode()).hexdigest()[:20], 'data': value})
        incomplete = kind != 'OOM_KILL' and (window_key(row) in damaged_windows or None in damaged_windows)
        status = ('insufficient_data' if incomplete else
                  'observed_scope' if code in {'OOM_CGROUP', 'OOM_GLOBAL'} else 'candidate')
        findings.append({'id': f'finding-{number + 1}', 'type': kind, 'pid': row.get('pid'),
                         'process_start_ns': row.get('process_start_ns', 0), 'window': row.get('window'),
                         'root_cause_code': code, 'explanation': explanation, 'status': status,
                         'evidence': evidence, 'missing_evidence': missing,
                         'limitations': ['观测到的异常位置或 OOM 范围只支持进一步排查']})
    return {'system_report': report, 'findings': findings, 'collection_tainted': tainted}
