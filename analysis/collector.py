#!/usr/bin/env python3
"""osmedic 采集聚合层骨架（阶段 3 主体）

数据流：加载器把探针事件打印为 JSON Lines（stdout 或文件）
       → 本脚本读取 → 按场景聚合 → 规则引擎判定 → 输出七字段诊断报告

当前状态：骨架——只完成"读取 + 按场景/进程计数"；
基线对比、规则引擎、报告生成在阶段 3 补齐（见代码内 TODO 与开发计划 §四）。

用法：
    python3 analysis/collector.py --input events.jsonl
    （阶段 2 起各场景加载器提供 JSON Lines 输出模式后，可直接管道接入本脚本）
"""
import argparse
import json
import sys
from collections import defaultdict

# 场景代号与 src/events.h 的事件结构一一对应
# 详见 docs/系统设计_五场景总体框架.md
SCENARIOS = ("exec", "syscall", "cpu", "io", "mem", "lock")


def main():
    ap = argparse.ArgumentParser(description="osmedic 事件聚合（骨架）")
    ap.add_argument("--input", default="-", help="JSON Lines 输入文件，默认 stdin")
    ap.add_argument("--window", type=int, default=60,
                    help="统计窗口秒数（骨架暂未使用，阶段 3 实现滑动窗口）")
    args = ap.parse_args()

    counts = defaultdict(int)      # 场景 → 事件总数
    by_pid = defaultdict(int)      # (场景, pid) → 事件数
    # 场景5 聚合：锁地址 → 等待统计（键名对齐接口契约 §4.2 LOCK_CONTENTION）
    lock_stats = defaultdict(
        lambda: {"count": 0, "wait_ns_total": 0, "wait_ns_max": 0, "waiters": set(),
                 "waiter_count_max": 0, "offcpu_ns_total": 0, "timeout_count": 0})
    lock_health = {}      # type=health 行 → 数据完整性（阶段 3 据此标记窗口不完整）
    lock_stacks = {}      # lock_stack 行 → stack_id → 帧列表（未符号化 hex 地址）

    stream = sys.stdin if args.input == "-" else open(args.input, encoding="utf-8")
    for line in stream:
        line = line.strip()
        if not line:
            continue
        try:
            evt = json.loads(line)
        except json.JSONDecodeError:
            continue  # 跳过非 JSON 行（例如加载器的提示文本）

        scene = evt.get("scene", "unknown")

        # 附属行（契约 v1.2）：health / lock_stack 不计入事件统计
        if scene == "lock" and evt.get("type") == "health":
            lock_health["ringbuf_dropped"] = evt.get("ringbuf_dropped", 0)
            continue
        if scene == "lock_stack":
            lock_stacks[evt.get("stack_id")] = evt.get("frames", [])
            continue

        counts[scene] += 1
        by_pid[(scene, evt.get("pid"))] += 1

        # TODO(阶段3)：按场景聚合核心指标——
        #   syscall → 每 pid×syscall 频次 Top-N 与延迟   → SYSCALL_HOTSPOT
        #   cpu     → runqlat 分位数 / 每进程 CPU%       → CPU_HOG / SCHED_DELAY
        #   io      → 延迟 P50/P99（按进程/设备）        → IO_JITTER
        #   mem     → 缺页速率、大块 mmap、OOM 事件      → MEM_PRESSURE / OOM_KILL
        #   lock    → 同 uaddr 等待线程数与累计时长      → LOCK_CONTENTION（下方已做骨架级聚合）

        if scene == "lock":
            st = lock_stats[evt.get("uaddr", "?")]
            d = evt.get("duration_ns") or 0
            st["count"] += 1
            st["wait_ns_total"] += d
            st["wait_ns_max"] = max(st["wait_ns_max"], d)
            # 排队者是线程：优先用 tid 区分（同进程多线程 pid 相同）
            st["waiters"].add(evt.get("tid", evt.get("pid")))
            # v1.2 增强字段：并发峰值 / off-CPU 累计 / 超时计数
            st["waiter_count_max"] = max(st["waiter_count_max"], evt.get("waiter_count") or 0)
            st["offcpu_ns_total"] += evt.get("offcpu_ns") or 0
            if (evt.get("ret") or 0) < 0:
                st["timeout_count"] += 1

    # TODO(阶段3)：与正常负载基线对比 → 命中规则 → 组装七字段报告
    #   （异常类型/关联对象/关键指标/时间窗口/疑似根因/证据链/建议结论，
    #     schema 见 docs/开发计划 §四，阶段 3 开工前冻结）
    report = {
        "tool": "osmedic",
        "stage": "skeleton",
        "window_sec": args.window,
        "event_counts": dict(counts),
        "top_processes": {
            f"{scene}/pid{pid}": n
            for (scene, pid), n in sorted(by_pid.items(), key=lambda x: -x[1])[:10]
        },
        # 场景5：按累计等待时长取前 5 把最热的锁（无 lock 事件时为空数组）
        "lock_top": [
            {
                "uaddr": uaddr,
                "count": st["count"],
                "wait_ns_total": st["wait_ns_total"],
                "wait_ns_max": st["wait_ns_max"],
                "waiter_count": len(st["waiters"]),
                "waiter_count_max": st["waiter_count_max"],
                "offcpu_ns_total": st["offcpu_ns_total"],
                "timeout_count": st["timeout_count"],
            }
            for uaddr, st in sorted(lock_stats.items(),
                                    key=lambda kv: -kv[1]["wait_ns_total"])[:5]
        ],
        # v1.2 附属数据：等待栈（stack_id → 帧，未符号化）与采集完整性
        "lock_stacks": {sid: frames for sid, frames in
                        list(lock_stacks.items())[:5]},
        "lock_health": lock_health,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
