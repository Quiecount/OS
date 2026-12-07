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
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "report"))


def mono_to_iso(ts_ns, offset_seconds):
    """内核单调钟 ns → ISO8601（偏移 = 墙钟 − 单调钟，同一次开机内有效）。"""
    moment = ts_ns / 1e9 + offset_seconds
    return datetime.fromtimestamp(moment, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main():
    ap = argparse.ArgumentParser(description="osmedic 诊断报告（接口 D/C，契约 §四）")
    ap.add_argument("--input", default="-", help="JSON Lines 输入文件，默认 stdin")
    ap.add_argument("--window", type=int, default=0,
                    help="覆盖规则包的窗口秒数（默认用 rules/*.conf 的 window_seconds）")
    ap.add_argument("--baseline", default=None,
                    help="baseline.py 产出的校准文件（P95×multiplier 覆盖 conf 阈值）")
    ap.add_argument("--llm", action="store_true",
                    help="启用大模型复核（默认关闭 = 纯规则报告；契约 v1.7 llm_review 字段）")
    ap.add_argument("--no-llm", action="store_true",
                    help="强制关闭大模型复核（降级开关，验收用；与 --llm 同给时以本开关为准）")
    ap.add_argument("--llm-review", default=None,
                    help="LLM 复核结果另存 JSON（前端/答辩留档）")
    args = ap.parse_args()

    baseline = None
    if args.baseline:
        with open(args.baseline, encoding="utf-8") as stream:
            baseline = json.load(stream)

    rules = load_rules("lock")
    window_seconds = args.window or (rules["window_seconds"] if rules else 10)

    # io 场景的超阈计数阈值（重尾分布的第二判定维度，见 windowing.aggregate 文档）
    io_rules = load_rules("io")
    thresholds = None
    if io_rules:
        thresholds = {
            "service_ns": io_rules["service_avg_ms"] * 1e6,
            "queue_ns": io_rules["queue_avg_ms"] * 1e6,
            "aio_ns": io_rules["aio_reap_avg_ms"] * 1e6,
        }

    stream = sys.stdin if args.input == "-" else open(args.input, encoding="utf-8")
    windows, health, ts_min, ts_max = aggregate(stream, window_seconds, thresholds)
    if stream is not sys.stdin:
        stream.close()

    anomalies = evaluate(windows, health, baseline)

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

    # 阶段4：LLM 复核（只解释不裁决；任何失败降级 unavailable，报告其余不变）
    if args.llm and not args.no_llm:
        import llm_review  # noqa: E402 （report/ 目录，见上方 sys.path）
        report = llm_review.annotate(report)
        if args.llm_review:
            with open(args.llm_review, "w", encoding="utf-8") as stream:
                json.dump([a.get("llm_review") for a in report["anomalies"]],
                          stream, ensure_ascii=False, indent=2)

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
