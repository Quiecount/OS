"""统一启动采集器、保存正常态基线和生成离线诊断报告。"""
import argparse
from collections import defaultdict
from datetime import datetime
import json
import math
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager

from analysis.io_memory_rca import analyze, collection_health, window_key

BUILD = Path(__file__).resolve().parents[1] / 'build'
LOADERS = {'syscall': 'syscall_hotspot', 'cpu': 'cpu_hog', 'io': 'io_latency',
           'mem': 'mem_pressure', 'lock': 'lock_contention'}
# 每个场景每窗取最繁忙的对象，再对各窗口取 P95。
# (场景, 事件, 指标, CLI参数, JSON→CLI单位换算, CLI允许的上限)
SIGNALS = {
    'syscall_rate': ('syscall', 'syscall_metric', 'rate_per_sec', '--baseline-rate', 1, 1e12),
    'cpu_runq': ('cpu', 'cpu_metric', 'runq_p99_upper_us', '--baseline-p99-us', 1, 86400),
    'io_service': ('io', 'io_metric', 'p99_ns', '--baseline-p99-us', 1e-3, 1e12),
    'io_queue': ('io', 'io_metric', 'queue_p99_ns', '--queue-baseline-p99-us', 1e-3, 1e12),
    'mem_faults': ('mem', 'mem_metric', 'faults_per_sec', '--baseline-faults', 1, 1e12),
    'lock_wait': ('lock', 'lock_metric', 'wait_ns_total', '--wait-ms', 5e-6, 1e12),
}


def read_rows(lines):
    rows = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(f'line {number}: invalid JSON: {error.msg}') from error
        if not isinstance(row, dict):
            raise ValueError(f'line {number}: expected a JSON object')
        rows.append(row)
    return rows


def make_baseline(rows, interval, min_windows):
    windows = defaultdict(dict)
    _, tainted = collection_health(rows)
    if not rows:
        raise ValueError('基线输入为空')
    complete = {}
    for row in rows:
        key = window_key(row)
        if key is None or key in tainted:
            continue
        if key not in complete:
            start, end = (datetime.fromisoformat(t.replace('Z', '+00:00')) for t in key[1:])
            complete[key] = (end - start).total_seconds() >= interval * .9
        if not complete[key]:
            continue
        for signal_name, (scene, event, field, *_) in SIGNALS.items():
            if (scene, event) != (row.get('scene'), row.get('event')):
                continue
            if scene == 'io' and (row.get('operation') != 'write'
                                   or row.get('queue_samples' if signal_name == 'io_queue' else 'samples', 0) < 20):
                continue
            overflows = {'cpu_runq': 'runq_p99_overflow', 'io_service': 'p99_overflow',
                         'io_queue': 'queue_p99_overflow'}
            if row.get(overflows.get(signal_name)) or (scene == 'cpu' and row.get('runq_samples', 0) < 20):
                continue
            value = row.get(field)
            if type(value) in (int, float) and math.isfinite(value) and value >= 0:
                windows[signal_name][key] = max(value, windows[signal_name].get(key, 0))
    signals = {}
    for name, values in windows.items():
        data = sorted(values.values())
        if len(data) >= min_windows:
            p95 = data[math.ceil(len(data) * .95) - 1]
            if p95 > 0:
                signals[name] = {'value': p95, 'windows': len(data)}
    if not signals:
        raise ValueError('正常样本没有足够的有效指标窗口')
    return {'version': 1, 'interval_seconds': interval, 'min_windows': min_windows, 'signals': signals}


def loader_command(scene, duration, interval, baseline):
    command = [str(BUILD / LOADERS[scene]), '--duration', str(duration), '--interval', str(interval)]
    if scene == 'mem':
        command += ['--sustain-windows', '2']
    if baseline is None:
        return command
    if not isinstance(baseline, dict) or baseline.get('version') != 1 or not isinstance(baseline.get('signals'), dict):
        raise ValueError('无法识别基线文件')
    if scene == 'io' and 'io_queue' not in baseline['signals']:
        command += ['--queue-baseline-p99-us', '1000']
    if baseline.get('interval_seconds') != interval:
        raise ValueError('基线与监控的窗口长度必须一致')
    for name, (owner, _event, _field, option, scale, limit) in SIGNALS.items():
        if owner != scene or name not in baseline['signals']:
            continue
        entry = baseline['signals'][name]
        value = entry.get('value') if isinstance(entry, dict) else None
        if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
            raise ValueError(f'无效基线指标 {name}')
        value = min(value * scale, limit)
        command += [option, str(max(1, math.ceil(value)) if scene == 'cpu' else value)]
    return command


def monitor(commands, output, continuous=False):
    """每个采集器用独立管道，按完整 JSONL 行写入同一个输出。"""
    processes = []
    stopping = False

    def stop(_signal, _frame):
        nonlocal stopping
        stopping = True

    old_handlers = {sig: signal.signal(sig, stop) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        with selectors.DefaultSelector() as selector:
            for command in commands:
                if stopping:
                    break
                proc = subprocess.Popen(command, stdout=subprocess.PIPE, start_new_session=True)
                processes.append(proc)
                selector.register(proc.stdout, selectors.EVENT_READ, (proc, bytearray()))
            stop_deadline = None
            while selector.get_map():
                if stopping and stop_deadline is None:
                    for proc in processes:
                        if proc.poll() is None:
                            proc.terminate()
                    stop_deadline = time.monotonic() + 3
                if stop_deadline is not None and time.monotonic() >= stop_deadline:
                    raise RuntimeError('采集器未在停止时限内退出')
                for key, _ in selector.select(timeout=0.25):
                    proc, pending = key.data
                    block = os.read(key.fd, 65536)
                    if not block:
                        selector.unregister(key.fileobj)
                        status = proc.wait(timeout=3)
                        if pending or status or (continuous and not stopping):
                            raise RuntimeError(f'{Path(proc.args[0]).name} 采集中断（退出码 {status}）')
                        continue
                    pending.extend(block)
                    length = pending.rfind(b'\n') + 1
                    if length:
                        output.write(pending[:length])
                        output.flush()
                        del pending[:length]
    finally:
        for proc in processes:
            if proc.poll() is None:
                proc.terminate()
        for proc in processes:
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            proc.stdout.close()
        for sig, handler in old_handlers.items():
            signal.signal(sig, handler)


@contextmanager
def destination(path, binary=False):
    if path == '-':
        yield sys.stdout.buffer if binary else sys.stdout
        return
    target = Path(path)
    try:
        mode = target.lstat().st_mode
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISREG(mode):
            raise ValueError(f'输出路径必须是普通文件：{path}')
    tmp = tempfile.NamedTemporaryFile(mode='wb' if binary else 'w',
                                      encoding=None if binary else 'utf-8',
                                      dir=target.parent, delete=False)
    try:
        with tmp:
            yield tmp
        os.replace(tmp.name, target)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def number(text, low=1):
    value = int(text)
    if not low <= value <= 86400:
        raise argparse.ArgumentTypeError(f'请输入 {low}–86400 内的整数')
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    live = sub.add_parser('monitor', help='实时采集并运行诊断规则')
    live.add_argument('--scene', choices=['all', *LOADERS], default='all')
    live.add_argument('--duration', type=lambda s: number(s, 0), default=0)
    live.add_argument('--interval', type=number, default=1)
    live.add_argument('--baseline', type=Path)
    report = sub.add_parser('report', help='从 JSONL 生成五场景离线报告')
    baseline = sub.add_parser('baseline', help='从已知正常负载的 JSONL 生成可复用基线')
    sub.add_parser('version', help='显示版本')
    baseline.add_argument('--interval', type=number, default=1)
    baseline.add_argument('--min-windows', type=number, default=30)
    for command in (baseline, report):
        command.add_argument('--input', type=Path, required=True)
    for command in (live, baseline, report):
        command.add_argument('--output', default='-')
    args = parser.parse_args(argv)
    if args.action == 'version':
        print('osmedic 0.3.0')
        return 0
    try:
        if args.action == 'monitor':
            data = json.loads(args.baseline.read_text(encoding='utf-8')) if args.baseline else None
            if args.baseline and data is None:
                raise ValueError('无法识别基线文件')
            scenes = LOADERS if args.scene == 'all' else (args.scene,)
            commands = [loader_command(scene, args.duration, args.interval, data) for scene in scenes]
            if data is not None:
                for scene in scenes:
                    applied = [name for name, spec in SIGNALS.items() if spec[0] == scene and name in data['signals']]
                    print(f'{scene} 基线覆盖 {", ".join(applied) or "无，使用默认阈值"}', file=sys.stderr)
            with destination(args.output, binary=True) as output:
                monitor(commands, output, continuous=args.duration == 0)
        else:
            if args.output != '-' and Path(args.output).resolve() == args.input.resolve():
                raise ValueError('输入与输出文件必须不同')
            with args.input.open(encoding='utf-8') as stream:
                rows = read_rows(stream)
            result = make_baseline(rows, args.interval, args.min_windows) if args.action == 'baseline' else analyze(rows)
            with destination(args.output) as output:
                json.dump(result, output, ensure_ascii=False, indent=2)
                output.write('\n')
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        print(f'osmedic: {error}', file=sys.stderr)
        return 1
    return 0
