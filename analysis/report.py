#!/usr/bin/env python3
"""osmedic report —— 接口契约 §四（接口 D 输出/§六 CLI）的报告生成入口

用法：
    python3 analysis/report.py --input events.jsonl [--window N]
    （--input 缺省读 stdin；--window N 覆盖规则包的窗口秒数）

本脚本是契约 §六 `osmedic report` 的实现体；统一 CLI 总命令随场景 1-4
合并接入。数据流：JSONL → windowing（窗口聚合）→ engine（规则判定）
→ 契约 §四 报告（stdout 单一 JSON 对象）。
"""
import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from engine import evaluate, load_rules  # noqa: E402
from windowing import aggregate  # noqa: E402


def mono_to_iso(ts_ns, offset_seconds):
    """内核单调钟 ns → ISO8601（偏移 = 墙钟 − 单调钟，同一次开机内有效）。"""
    moment = ts_ns / 1e9 + offset_seconds
    return datetime.fromtimestamp(moment, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main():
    ap = argparse.ArgumentParser(description="osmedic 诊断报告（接口 D/C，契约 §四）")
    ap.add_argument("--input", default="-", help="JSON Lines 输入文件，默认 stdin")
    ap.add_argument("--window", type=int, default=0,
                    help="覆盖规则包窗口秒数（默认用 rules/*.conf 的 window_seconds）")
    args = ap.parse_args()

    rules = load_rules("lock")
    window_seconds = args.window or (rules["window_seconds"] if rules else 10)

    stream = sys.stdin if args.input == "-" else open(args.input, encoding="utf-8")
    windows, health, ts_min, ts_max = aggregate(stream, window_seconds)
    if stream is not sys.stdin:
        stream.close()

    anomalies = evaluate(windows, health)

    # 时间窗：事件单调钟 + 开机内偏移换算墙钟；无事件时用生成时刻
    offset = time.time() - time.monotonic()
    now_iso = datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    report = {
        "tool": "osmedic",
        "window": {
            "start": mono_to_iso(ts_min, offset) if ts_min is not None else now_iso,
            "end": mono_to_iso(ts_max, offset) if ts_max is not None else now_iso,
        },
        "anomalies": anomalies,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
