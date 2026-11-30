"""历史证据诊断候选规则。输入为真实原始记录，不读取审核标签或真值。"""

def features(rows):
    snapshots = [r for r in rows if r.get('event_type') == 'snapshot']
    memory = []
    if snapshots:
        baseline = snapshots[0]['data']
        initial = {p['pid']: p['rss_bytes'] for p in baseline.get('processes', [])}
        for row in snapshots:
            data = row['data']
            growth = max((p['rss_bytes'] - initial.get(p['pid'], 0)
                          for p in data.get('processes', [])), default=0)
            memory.append((row['timestamp_ns'], growth,
                           baseline.get('mem_available_bytes', 0) - data.get('mem_available_bytes', 0)))
    devices = {}
    for row in rows:
        if row.get('event_type') != 'io_latency_histogram':
            continue
        data = row['data']
        if data.get('upper_bounds_ns') != [30000000,50000000,100000000,200000000,400000000,0]:
            continue
        devices.setdefault(data['device'], []).append(data)
    io = []
    for device, values in devices.items():
        if len(values) < 2:
            continue
        first, last = values[0], values[-1]
        total = last['total_completed'] - first['total_completed']
        counts = [b-a for a,b in zip(first['bucket_counts'], last['bucket_counts'])]
        if total < 0 or any(c < 0 for c in counts) or sum(counts) > total:
            continue
        if total:
            io.append({'device': device, 'requests': total,
                       'slow_over_50ms': sum(counts[2:]), 'tail_over_50ms': sum(counts[2:]) / total})
    return {'io': io, 'memory': memory,
            'oom_count': sum(r.get('event_type') == 'oom' and r.get('data', {}).get('victim_pid', 0) > 0 for r in rows),
            'loss_observed': any(r.get('event_type') == 'data_quality' and
                                 r.get('data', {}).get('cumulative', 0) > 0 for r in rows)}


def predict(data, target, parameters):
    if target == 'OOM_KILL':
        return bool(data['oom_count']) if data['memory'] or data['oom_count'] else None
    if data['loss_observed']:
        return None
    if target == 'IO_JITTER':
        if not data['io']:
            return None
        return any(d['requests'] >= 10000 and d['slow_over_50ms'] >= parameters['io_slow_count'] for d in data['io'])
    if not data['memory']:
        return None
    beginning = None
    for timestamp, growth, available_drop in data['memory']:
        if growth >= parameters['rss_mib'] * 2**20 and available_drop >= 128 * 2**20:
            if beginning is None:
                beginning = timestamp
            if timestamp - beginning >= parameters['sustain_s'] * 10**9:
                return True
        else:
            beginning = None
    return False
