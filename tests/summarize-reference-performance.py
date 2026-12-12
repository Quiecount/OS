#!/usr/bin/env python3
"""Summarize all paired workload runs, including signed P99 variation."""
import argparse
import hashlib
import json
from pathlib import Path
import statistics


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("result", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw = args.result.read_bytes()
    data = json.loads(raw)
    if data.get("execution") != "completed":
        raise SystemExit("performance run has not completed")
    lines = ["# 参考性能负载复测", "", f"开始：{data['started_at']}；完成：{data['finished_at']}。", "",
             f"每场景 {data['pairs']} 对，每段 {data['duration_s']} 秒、预热 {data['warmup_s']} 秒；OFF/ON 顺序轮换。", "",
             "以下每个模式取各轮指标的中位数，再计算百分比；均值列是各轮均值的中位数，P99 列是各轮桶上界 P99 的中位数，不是将全部事件合并后重新计算 P99。", "",
             "| 场景 | OFF 吞吐/s | ON 吞吐/s | 吞吐损失 | 均值时延变化 | P99 变化 | OFF 基线 CV |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    details = []
    for scene in ("syscall", "cpu"):
        runs = [r for r in data["runs"] if r["scene"] == scene]
        off = [r for r in runs if not r["enabled"]]
        on = [r for r in runs if r["enabled"]]
        if len(off) != data["pairs"] or len(on) != data["pairs"]:
            raise SystemExit("missing paired data")
        summary = data["summaries"][scene]
        mean0, mean1 = (statistics.median(r["mean_ns"] for r in group) for group in (off, on))
        p990, p991 = (statistics.median(r["p99_upper_ns"] for r in group) for group in (off, on))
        cv = summary["baseline_cv"]
        cv_text = f"{cv*100:.3f}%" if cv is not None else "无法估计"
        lines.append(f"| {scene} | {summary['off_median']:.2f} | {summary['on_median']:.2f} | "
                     f"{summary['throughput_loss_percent']:.3f}% | {100*(mean1/mean0-1):+.3f}% | "
                     f"{100*(p991/p990-1):+.3f}% | {cv_text} |")
        details += ["", f"## {scene} 原始尾部对照", "",
                    "| 对次 | OFF P99 (ns) | ON P99 (ns) | 本对 P99 变化 |",
                    "|---|---:|---:|---:|"]
        for pair in range(data["pairs"]):
            a = next(r for r in off if r["pair"] == pair)
            b = next(r for r in on if r["pair"] == pair)
            details.append(f"| {pair+1} | {a['p99_upper_ns']} | {b['p99_upper_ns']} | {100*(b['p99_upper_ns']/a['p99_upper_ns']-1):+.3f}% |")
        details += ["", f"P99 中位数 {p990:.0f}→{p991:.0f} ns，绝对变化 {(p991-p990)/1000:+.3f} µs。"]
    lines += details + ["", "## 边界", "",
                        "CPU 为外部固定计算单元耗时，syscall 为强制 getpid 负载；都不是探针内部 runqlat。负值不能证明工具使业务加速。", "",
                        "本批为探索复测，不代替完整验收；不能与不同硬件/历史版本的参考项目 AUTO 结果直接排名，也不能用当前新版本倒推旧版单对 P99 差异的唯一原因。", "",
                        "结果 SHA-256：`"+hashlib.sha256(raw).hexdigest()+"`。"]
    args.output.write_text("\n".join(lines)+"\n", encoding="utf8")


if __name__ == "__main__":
    main()
