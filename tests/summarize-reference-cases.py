#!/usr/bin/env python3
"""Render all reference functional case outcomes without hiding invalid truth."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path


def summarize(report):
    cases = report["cases"]
    counts = Counter(c["status"] for c in cases)
    lines = ["# 参考功能用例实测结果", "",
             f"- 开始：{report['started_at']}",
             f"- 完成：{report.get('finished_at', '尚未结束')}",
             f"- 运行状态：{report.get('execution', 'running')}",
             f"- 环境：{report['kernel']} / {report['machine']}",
             f"- 每例时长：{report['duration_s']} 秒；轮数：{report['rounds']}",
             f"- 缩短版参考协议：{report['shortened_reference_protocol']}",
             "- 自有加载器使用默认阈值和 Top-10；外部仅运行负载及独立真值脚本。", "",
             "| 用例 | 轮次 | 状态 | 真值建立 | 目标命中窗口数 | 指定误报窗口数 | 首次匹配秒数 |",
             "|---|---:|---|---|---:|---:|---:|"]
    for c in cases:
        delay = c.get("time_to_first_match_s")
        delay_text = f"{delay:.3f}" if delay is not None else "—"
        valid = "是" if c.get("truth_valid") is True else "否" if c.get("truth_valid") is False else "未运行"
        lines.append(f"| {c['case_id']} | {c.get('round', '—')} | {c['status']} | {valid} | "
                     f"{c.get('matched_diagnoses', '—')} | {c.get('forbidden_diagnoses', '—')} | {delay_text} |")
    lines += ["", "状态计数："+"，".join(f"{k}={v}" for k,v in sorted(counts.items()))+"。", "",
              "窗口命中条数不是独立试验数；单轮小样本不换算成总体准确率。首次匹配时间从负载启动计算，不代表阈值满足后的纯告警时延。", "",
              "## 未通过和未支持项", ""]
    details = False
    for c in cases:
        if c["status"] == "PASS":
            continue
        details = True
        spec = c.get("spec", {})
        reason = c.get("reason", c.get("error", spec.get("unsupported", "")))
        truth = c.get("truth", {})
        conditions = truth.get("ground_truth_conditions", truth.get("scheduler_conditions", {}))
        failed = [k for k,v in conditions.items() if not v]
        lines.append(f"- {c['case_id']}：{c['status']}。{reason}" + (" 未成立条件："+", ".join(failed) if failed else ""))
    if not details:
        lines.append("本批已执行、可映射项目均通过；不代表其他功能已经实现。")
    restored = [c.get("schedstats_restored") for c in cases if c["case_id"] == "C-03"]
    lines += ["", f"C-03 调度计数设置恢复核对：{restored}。", "",
              "## 适用范围", "",
              "这是参考负载及真值在我方诊断类型上的适配验证。未启动参考 Analyzer、Qt 或 CLI，不能宣称其整套测试闭环通过。CPU 使用率范围、慢调用均值/P99、频率规则不同，类型映射不代表规则等价。", "",
              "UNSUPPORTED 单列功能缺口；GROUND_TRUTH_FAIL 不计为漏检或通过。根因报告只作离线机制解释，未评测独立根因 Top-1 或真实大模型效果。", "",
              "参考包 SHA-256：`"+report["source_archive_sha256"]+"`。"]
    return "\n".join(lines)+"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    raw = args.report.read_bytes()
    text = summarize(json.loads(raw))+"\n原始报告 SHA-256：`"+hashlib.sha256(raw).hexdigest()+"`。\n"
    if args.output:
        args.output.write_text(text, encoding="utf8")
    else:
        print(text)


if __name__ == "__main__":
    main()
