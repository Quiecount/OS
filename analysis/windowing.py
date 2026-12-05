#!/usr/bin/env python3
"""osmedic 窗口聚合层（阶段 3）

把加载器的逐事件 JSONL 按内核单调时钟（ts_ns）切成定长窗口，聚合出规则引擎
所需的窗口指标。collector.py 的全程汇总视图保持不变（旧断言/脚本零改动），
本模块是规则引擎的专用输入。设计见 docs/开发指南_阶段3_规则诊断引擎.md §三/§四。

用法（一般由 analysis/report.py 调用）：
    windows, health, ts_min, ts_max = aggregate(lines, window_seconds)
"""
from collections import defaultdict


def _new_window(index):
    return {"index": index, "counts": defaultdict(int), "lock": {}, "net": {}, "io": {}}


def _new_io_agg():
    # 键 = (pid, major, minor, operation)：按"进程 × 设备 × 操作"聚合；
    # AIO_REAP 事件（operation=2）无设备维度，major/minor 恒为 0，天然独立聚合
    return {
        "count": 0,
        "latency_ns_total": 0,
        "latency_ns_max": 0,
        "bytes_total": 0,
        "error_count": 0,
        "queue_count": 0,          # queue_ns > 0 的样本数（入队配对成功；合并请求等边界为 0）
        "queue_ns_total": 0,
        "queue_ns_max": 0,
        "queue_depth_max": 0,
        "over_service": 0,         # delta_ns > 服务阈值的样本数（超阈占比 = 尾延迟口径）
        "over_queue": 0,           # queue_ns > 排队阈值的样本数
        "over_aio": 0,             # AIO_REAP 事件 delta_ns > 取回阈值的样本数
        "comm": "",
        "process_start_ns": 0,
    }


def _new_net_agg():
    # 键 = (pid, daddr, dport, op)：网络服务延迟按"进程 × 目的地址 × 端口 × 服务模式"聚合
    return {
        "count": 0,
        "latency_ns_total": 0,
        "latency_ns_max": 0,
        "tids": set(),
        "comm": "",
        "process_start_ns": 0,
    }


def _new_lock_agg():
    # 键 = (pid, uaddr)：不同进程可能持有相同地址值的锁，必须按进程隔离聚合；
    # 因此每个聚合体只属于一个进程，comm/process_start_ns 单值即可
    return {
        "count": 0,
        "wait_ns_total": 0,
        "wait_ns_max": 0,
        "tids": set(),              # 排队者是线程：同进程多线程 pid 相同，按 tid 数并发
        "waiter_count_max": 0,      # 内核态 counts map 的并发峰值（v1.2 字段）
        "offcpu_ns_total": 0,
        "timeout_count": 0,         # ret < 0（-ETIMEDOUT/-EINTR 等错误分类）
        "stack_valid": 0,            # stack_id != -1 的事件数（栈有效率分子）
        "comm": "",
        "process_start_ns": 0,
    }


def aggregate(lines, window_seconds, thresholds=None):
    """单遍读取 JSONL，返回 (windows, health, ts_min, ts_max)。

    windows：按窗口 index 升序的列表，每项含 counts（场景→事件数）与
              lock（(pid, uaddr) → 窗口内聚合指标）。
    health：契约 v1.2 的 health 附属行（ringbuf_dropped），无则 None。
    ts_min / ts_max：全部事件 ts_ns 的最小/最大值（报告时间窗用）。
    thresholds：io 场景的超阈计数阈值 {"service_ns", "queue_ns", "aio_ns"}，
    由 report.py 从 rules/io.conf 读出传入——I/O 延迟是重尾分布，平均值抓不住
    尾延迟异常，超阈样本占比（P99 语义，吸收 dev/yu 实测口径）是第二判定维度。
    """
    width_ns = int(window_seconds) * 1_000_000_000
    svc_ns = (thresholds or {}).get("service_ns", 0)
    queue_th_ns = (thresholds or {}).get("queue_ns", 0)
    aio_th_ns = (thresholds or {}).get("aio_ns", 0)
    width_ns = int(window_seconds) * 1_000_000_000
    wins = {}
    health = None
    ts_min = None
    ts_max = None

    for line in lines:
        line = line.strip()
        if not line:
            continue
        evt = _parse(line)
        if evt is None:
            continue

        scene = evt.get("scene", "unknown")

        # 附属行（契约 v1.2/v1.4）：health 记录、lock_stack 帧内容不进窗口统计
        if evt.get("type") == "health":
            health = evt
            continue
        if scene == "lock_stack":
            continue

        ts = evt.get("ts_ns") or 0
        if ts_min is None or ts < ts_min:
            ts_min = ts
        if ts_max is None or ts > ts_max:
            ts_max = ts

        index = int(ts // width_ns)
        win = wins.get(index)
        if win is None:
            win = wins[index] = _new_window(index)
        win["counts"][scene] += 1

        if scene == "lock":
            pid = evt.get("pid")
            uaddr = evt.get("uaddr", "?")
            agg = win["lock"].get((pid, uaddr))
            if agg is None:
                agg = win["lock"][(pid, uaddr)] = _new_lock_agg()
            duration = evt.get("duration_ns") or 0
            agg["count"] += 1
            agg["wait_ns_total"] += duration
            agg["wait_ns_max"] = max(agg["wait_ns_max"], duration)
            agg["tids"].add(evt.get("tid", pid))
            agg["waiter_count_max"] = max(agg["waiter_count_max"],
                                           evt.get("waiter_count") or 0)
            agg["offcpu_ns_total"] += evt.get("offcpu_ns") or 0
            if (evt.get("ret") or 0) < 0:
                agg["timeout_count"] += 1
            if evt.get("stack_id", -1) != -1:
                agg["stack_valid"] += 1
            if not agg["comm"]:
                agg["comm"] = evt.get("comm", "")
                agg["process_start_ns"] = evt.get("process_start_ns") or 0

        if scene == "net":
            key = (evt.get("pid"), evt.get("daddr"), evt.get("dport"),
                   evt.get("op"))
            agg = win["net"].get(key)
            if agg is None:
                agg = win["net"][key] = _new_net_agg()
            duration = evt.get("duration_ns") or 0
            agg["count"] += 1
            agg["latency_ns_total"] += duration
            agg["latency_ns_max"] = max(agg["latency_ns_max"], duration)
            agg["tids"].add(evt.get("tid", evt.get("pid")))
            if not agg["comm"]:
                agg["comm"] = evt.get("comm", "")
                agg["process_start_ns"] = evt.get("process_start_ns") or 0

        if scene == "io":
            key = (evt.get("pid"), evt.get("major"), evt.get("minor"),
                   evt.get("operation"))
            agg = win["io"].get(key)
            if agg is None:
                agg = win["io"][key] = _new_io_agg()
            delta = evt.get("delta_ns") or 0
            agg["count"] += 1
            agg["latency_ns_total"] += delta
            agg["latency_ns_max"] = max(agg["latency_ns_max"], delta)
            agg["bytes_total"] += evt.get("bytes") or 0
            if evt.get("error"):
                agg["error_count"] += 1
            queue = evt.get("queue_ns") or 0
            if queue:
                agg["queue_count"] += 1
                agg["queue_ns_total"] += queue
                agg["queue_ns_max"] = max(agg["queue_ns_max"], queue)
                if queue_th_ns and queue > queue_th_ns:
                    agg["over_queue"] += 1
            agg["queue_depth_max"] = max(agg["queue_depth_max"],
                                          evt.get("queue_depth") or 0)
            if evt.get("operation") == 2:
                if aio_th_ns and delta > aio_th_ns:
                    agg["over_aio"] += 1
            elif svc_ns and delta > svc_ns:
                agg["over_service"] += 1
            if not agg["comm"]:
                agg["comm"] = evt.get("comm", "")
                agg["process_start_ns"] = evt.get("process_start_ns") or 0

    windows = [wins[i] for i in sorted(wins)]
    return windows, health, ts_min, ts_max


def _parse(line):
    import json
    try:
        evt = json.loads(line)
    except Exception:
        return None  # 跳过非 JSON 行（加载器提示文本走 stderr，此处仅防御）
    return evt if isinstance(evt, dict) else None
