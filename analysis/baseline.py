#!/usr/bin/env python3
"""osmedic 基线校准（吸收 dev/yu make_baseline 设计，适配我方 windowing 窗口结构）

把"已知正常负载"的 JSONL 转成各场景的窗口指标 P95，输出单一 JSON（重定向存为
baseline.json）。report.py --baseline 消费：P95 × multiplier 覆盖 conf 阈值
（取 max，防基线过低时阈值劣于手工标定）——换机重标定 = 跑一次正常负载，
不改码不改 conf。

方法论（对齐 dev/yu 实测口径）：每窗取该场景"最繁忙对象"的指标值，再对各窗口
取 P95——保守上界，×5 倍判定后正常态不会误报。

用法：
    python3 analysis/baseline.py --input normal.jsonl [--window 10]
                                 [--multiplier 5] [--min-windows 6] > baseline.json
    python3 analysis/report.py --input events.jsonl --baseline baseline.json
"""
import argparse
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from windowing import aggregate  # noqa: E402


def _p95(values):
    """P95：排序后取 ceil(0.95*n)-1 位（与 dev/yu 口径一致，小样本时退化为最大值）。"""
    data = sorted(values)
    if not data:
        return None
    return data[math.ceil(len(data) * 0.95) - 1]


def _window_peaks(windows, scene):
    """每窗取该场景最繁忙对象的指标峰值 → {指标名: [各窗峰值]}。

    io：块层聚合体（op 0/1）的 service 平均延迟、queue 平均延迟、AIO 取回平均
    lock：各锁累计等待
    net：各 (pid,daddr,dport,op) 的平均往返延迟
    """
    peaks = {"service_avg_ms": [], "queue_avg_ms": [], "aio_reap_avg_ms": [],
             "wait_total_ms": [], "latency_avg_ms": []}
    for win in windows:
        svc = queue = aio = 0.0
        for (_pid, _maj, _min, op), agg in win["io"].items():
            avg = agg["latency_ns_total"] / agg["count"] if agg["count"] else 0
            if op == 2:
                aio = max(aio, avg)
            else:
                svc = max(svc, avg)
                if agg["queue_count"]:
                    queue = max(queue, agg["queue_ns_total"] / agg["queue_count"])
        peaks["service_avg_ms"].append(svc / 1e6)
        peaks["queue_avg_ms"].append(queue / 1e6)
        peaks["aio_reap_avg_ms"].append(aio / 1e6)

        wait = 0
        for agg in win["lock"].values():
            wait = max(wait, agg["wait_ns_total"])
        peaks["wait_total_ms"].append(wait / 1e6)

        net = 0.0
        for agg in win["net"].values():
            if agg["count"]:
                net = max(net, agg["latency_ns_total"] / agg["count"])
        peaks["latency_avg_ms"].append(net / 1e6)
    return peaks


def make_baseline(lines, window_seconds, multiplier, min_windows):
    """正常负载 JSONL → 基线 dict（各场景各指标：P95 峰值，单位 ms）。"""
    windows, _health, _ts_min, _ts_max = aggregate(lines, window_seconds)
    if len(windows) < min_windows:
        raise ValueError("有效窗口仅 %d 个（< %d）：延长正常负载采集时长"
                         % (len(windows), min_windows))
    scenes = {"io": {}, "lock": {}, "net": {}}
    for metric, values in _window_peaks(windows, None).items():
        p95 = _p95(values)
        if p95 is None or p95 <= 0:
            continue
        scene = "io" if metric in ("service_avg_ms", "queue_avg_ms",
                                  "aio_reap_avg_ms") else (
                "lock" if metric == "wait_total_ms" else "net")
        scenes[scene][metric] = round(p95, 6)
    return {
        "version": 1,
        "multiplier": multiplier,
        "window_seconds": window_seconds,
        "windows": len(windows),
        "scenes": scenes,
    }


def main():
    ap = argparse.ArgumentParser(description="osmedic 基线校准（正常负载 → P95 阈值）")
    ap.add_argument("--input", default="-", help="正常负载 JSON Lines，默认 stdin")
    ap.add_argument("--window", type=int, default=10, help="窗口秒数（默认 10）")
    ap.add_argument("--multiplier", type=int, default=5,
                    help="判定倍数（P95 × N 为阈值，默认 5，对齐 dev/yu 实测口径）")
    ap.add_argument("--min-windows", type=int, default=6,
                    help="最少有效窗口数（默认 6）")
    args = ap.parse_args()

    stream = sys.stdin if args.input == "-" else open(args.input, encoding="utf-8")
    try:
        baseline = make_baseline(stream, args.window, args.multiplier,
                                 args.min_windows)
    except ValueError as error:
        print("baseline: %s" % error, file=sys.stderr)
        return 1
    finally:
        if stream is not sys.stdin:
            stream.close()
    print(json.dumps(baseline, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
