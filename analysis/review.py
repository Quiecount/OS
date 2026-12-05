#!/usr/bin/env python3
"""阶段 3 验收评审（开发指南 §九）：schema 校验 + 症状≠因果判定

用法：
    python3 analysis/review.py --input report.json [--expect TYPE] [--expect-none]

判定内容：
  1. schema：契约 §四 七字段 + v1.3 三扩展（severity/excluded_causes/data_quality）
     齐备；key_metrics 必含键按 type 核对；confidence ∈ [0,1]；
     related_objects 的 kind ∈ 契约枚举；severity ∈ 枚举。
  2. 症状≠因果：suspected_root_cause 必须含机制词（排队/争抢/竞争）——
     只复述症状（"等待长/慢"）判 FAIL（吸收对标 review_root_cause.py 思想）。
  3. 排除法：每个异常的 excluded_causes 非空（鉴别诊断做过才有说服力）。
  4. --expect TYPE：anomalies 中存在该类型；--expect-none：anomalies 为空数组。

退出码：0 = PASS，1 = FAIL（逐项打印检查结果）。
"""
import argparse
import json
import re
import sys

REQUIRED_FIELDS = ("type", "confidence", "related_objects", "key_metrics",
                   "suspected_root_cause", "evidence_chain", "recommendation",
                   "severity", "excluded_causes", "data_quality")
KINDS = ("process", "thread", "syscall", "device", "file", "lock", "service")
SEVERITIES = ("warning", "medium", "high", "critical")
# 契约 §4.2：key_metrics 必含键（按 type）
KEY_METRICS_REQUIRED = {
    "SYSCALL_HOTSPOT": ("calls_per_sec", "baseline_calls_per_sec", "top_syscall_id", "top_pid"),
    "CPU_HOG": ("cpu_percent", "pid"),
    "SCHED_DELAY": ("runqlat_p99_ns", "baseline_p99_ns"),
    "IO_JITTER": ("latency_ns_total", "request_count", "device", "latency_avg_ns"),
    "AIO_COMPLETION_WAIT": ("latency_ns_total", "request_count", "latency_avg_ns"),
    "MEM_PRESSURE": ("faults_per_sec", "baseline_faults_per_sec", "top_pid"),
    "OOM_KILL": ("victim_pid",),
    "LOCK_CONTENTION": ("wait_ns_total", "waiter_count", "uaddr"),
    "NET_LATENCY": ("latency_ns_total", "request_count", "daddr", "dport"),
}
# 机制词：根因语句必须至少命中一个（症状词"等待长/慢"单独出现不算因果解释）
MECHANISM_WORDS = re.compile(r"排队|争抢|竞争|往返|路径|contend|queue")


def check_report(report, expect=None, expect_none=False):
    problems = []

    if not isinstance(report, dict):
        return ["报告不是 JSON 对象"]
    if report.get("tool") != "osmedic":
        problems.append("tool 字段应为 osmedic")
    window = report.get("window")
    if not isinstance(window, dict) or not window.get("start") or not window.get("end"):
        problems.append("window.start/end 缺失（ISO8601 必有字段）")

    anomalies = report.get("anomalies")
    if not isinstance(anomalies, list):
        problems.append("anomalies 必须是数组（无异常时为空数组，不是省略）")
        return problems

    if expect_none and anomalies:
        problems.append("预期无异常，但报告了 %d 个" % len(anomalies))
    if expect and not any(a.get("type") == expect for a in anomalies
                          if isinstance(a, dict)):
        problems.append("预期异常类型 %s 未出现" % expect)

    for number, anomaly in enumerate(anomalies, 1):
        tag = "anomalies[%d]" % (number - 1)
        if not isinstance(anomaly, dict):
            problems.append("%s 不是对象" % tag)
            continue
        for field in REQUIRED_FIELDS:
            if field not in anomaly:
                problems.append("%s 缺字段 %s" % (tag, field))
        if not 0 <= anomaly.get("confidence", -1) <= 1:
            problems.append("%s confidence 越界" % tag)
        if anomaly.get("severity") not in SEVERITIES:
            problems.append("%s severity 非法" % tag)
        if not anomaly.get("excluded_causes"):
            problems.append("%s excluded_causes 为空（排除法未执行）" % tag)
        cause = anomaly.get("suspected_root_cause", "")
        if not MECHANISM_WORDS.search(cause):
            problems.append("%s 根因语句仅复述症状、未含机制词：%s" % (tag, cause))
        for obj in anomaly.get("related_objects") or []:
            if not isinstance(obj, dict) or obj.get("kind") not in KINDS:
                problems.append("%s related_objects 含非法 kind" % tag)
                break
        metrics = anomaly.get("key_metrics")
        required = KEY_METRICS_REQUIRED.get(anomaly.get("type"), ())
        if not isinstance(metrics, dict):
            problems.append("%s key_metrics 缺失" % tag)
        else:
            for key in required:
                if key not in metrics:
                    problems.append("%s key_metrics 缺必含键 %s" % (tag, key))
            uaddr = metrics.get("uaddr")
            if "uaddr" in required and not (isinstance(uaddr, str) and uaddr.startswith("0x")):
                problems.append("%s uaddr 必须是 0x 开头的 hex 字符串" % tag)
    return problems


def main():
    ap = argparse.ArgumentParser(description="阶段 3 验收评审（schema + 症状≠因果）")
    ap.add_argument("--input", required=True, help="report.py 输出的报告 JSON")
    ap.add_argument("--expect", help="预期出现的异常类型（如 LOCK_CONTENTION）")
    ap.add_argument("--expect-none", action="store_true", help="预期无异常")
    args = ap.parse_args()

    with open(args.input, encoding="utf-8") as stream:
        report = json.load(stream)
    problems = check_report(report, expect=args.expect, expect_none=args.expect_none)

    if problems:
        for problem in problems:
            print("[FAIL] %s" % problem)
        print("评审结果：FAIL")
        return 1
    print("评审结果：PASS（schema 完整 / 根因含机制 / 排除法已执行%s）"
          % (" / 含预期类型 " + args.expect if args.expect
             else " / 无异常" if args.expect_none else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
