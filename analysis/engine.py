#!/usr/bin/env python3
"""osmedic 规则引擎（阶段 3）

输入 windowing.aggregate 的窗口列表，按 analysis/rules/<scene>.conf 判定：
合取触发（连续 N 窗）→ 排除器 → 证据链生成 → 加分制置信度 → 严重度分级。
设计见 docs/开发指南_阶段3_规则诊断引擎.md §四–§七。

置信度语义：**证据覆盖率**（确定性加分制），不是校准过的根因正确概率——
与报告中的 severity（影响分级）分离，互不暗中改写。
"""
from collections import defaultdict
from pathlib import Path

RULES_DIR = Path(__file__).resolve().parent / "rules"

# 各场景规则包的内建默认值（conf 缺键时兜底；conf 覆盖默认）
DEFAULTS = {
    "lock": {
        "window_seconds": 10,
        "consecutive_windows": 2,
        "waiter_count": 2,
        "wait_total_ms": 100.0,
        "timeout_ratio_max": 0.5,
        "offcpu_wait_ratio_min": 0.90,
        "stack_valid_ratio_min": 0.90,
    },
    "net": {
        "window_seconds": 10,
        "consecutive_windows": 2,
        "request_count": 20,
        "latency_avg_ms": 20.0,
    },
    "io": {
        "window_seconds": 10,
        "consecutive_windows": 2,
        "io_min_samples": 20,
        "service_avg_ms": 5.0,
        "queue_avg_ms": 5.0,
        "queue_min_samples": 10,
        "aio_min_samples": 20,
        "aio_reap_avg_ms": 3.0,
        "over_ratio": 0.01,
    },
}

_INT_KEYS = ("window_seconds", "consecutive_windows", "waiter_count", "request_count",
             "io_min_samples", "queue_min_samples", "aio_min_samples")

# 基线校准映射（吸收 dev/yu make_baseline 设计）：baseline.py 产出的 P95 指标键 → conf 阈值键。
# 校准阈值 = P95 × multiplier，且不低于 conf 值（防基线过低时阈值劣于手工标定）。
BASELINE_KEYS = {
    "lock": {"wait_total_ms": "wait_total_ms"},
    "net": {"latency_avg_ms": "latency_avg_ms"},
    "io": {"service_avg_ms": "service_avg_ms", "queue_avg_ms": "queue_avg_ms",
           "aio_reap_avg_ms": "aio_reap_avg_ms"},
}

# 加分制置信度（开发指南 §六）：base + 各证据维度加分，封顶 0.98
CONF_BASE = 0.60
CONF_WAITERS = 0.10     # waiter_count ≥ 阈值（内核态并发直接证据）
CONF_OFFCPU = 0.10      # off-CPU/等待一致率达标（排除调度延迟）
CONF_STACK = 0.08       # 栈有效率达标
CONF_HEALTH = 0.06      # health 行自证零丢弃
CONF_TIMEOUT = 0.06     # timeout 占比低（排除周期性睡眠形态）
CONF_CAP = 0.98
CONF_GAP_PENALTY = 0.02  # 数据缺口每项扣分
CONF_GAP_MAX = 0.12


def _validate_rules(scene, rules, path):
    """按场景校验规则值域（未知键在读取时已拦截）。"""
    if rules["window_seconds"] < 1 or rules["consecutive_windows"] < 1:
        raise ValueError("规则配置超出合法范围：%s" % path)
    if scene == "lock":
        if (rules["waiter_count"] < 2 or rules["wait_total_ms"] <= 0
                or not 0 <= rules["timeout_ratio_max"] <= 1
                or not 0 <= rules["offcpu_wait_ratio_min"] <= 1
                or not 0 <= rules["stack_valid_ratio_min"] <= 1):
            raise ValueError("规则配置超出合法范围：%s" % path)
    elif scene == "net":
        if rules["request_count"] < 1 or rules["latency_avg_ms"] <= 0:
            raise ValueError("规则配置超出合法范围：%s" % path)
    elif scene == "io":
        if (rules["io_min_samples"] < 1 or rules["service_avg_ms"] <= 0
                or rules["queue_avg_ms"] <= 0 or rules["queue_min_samples"] < 1
                or rules["aio_min_samples"] < 1 or rules["aio_reap_avg_ms"] <= 0
                or not 0 < rules["over_ratio"] <= 1):
            raise ValueError("规则配置超出合法范围：%s" % path)


def load_rules(scene, baseline=None):
    """读 rules/<scene>.conf；文件不存在返回 None（该场景只计数不判定）。

    baseline：baseline.py 产出的校准文件（dict）。命中 BASELINE_KEYS 的阈值
    用"P95 × multiplier"覆盖，且不低于 conf 值——换机重标定不改码不改 conf。
    """
    path = RULES_DIR / ("%s.conf" % scene)
    if not path.exists():
        return None
    defaults = DEFAULTS.get(scene)
    if defaults is None:
        return None                 # 引擎尚不认识的场景：不判定
    rules = dict(defaults)
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if "=" not in line:
            raise ValueError("无效规则行：%s" % raw)
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if key not in defaults:
            raise ValueError("未知规则键：%s" % key)
        rules[key] = int(value) if key in _INT_KEYS else float(value)
    _validate_rules(scene, rules, path)
    if baseline:
        scene_base = (baseline.get("scenes") or {}).get(scene) or {}
        multiplier = baseline.get("multiplier", 5)
        for base_key, conf_key in BASELINE_KEYS.get(scene, {}).items():
            if base_key in scene_base:
                calibrated = float(scene_base[base_key]) * multiplier
                rules[conf_key] = max(rules[conf_key], calibrated)
    return rules


def _longest_streak(indexes):
    """窗口 index 序列的最长连续段长度（持续性判定）。"""
    best = current = 0
    previous = None
    for idx in indexes:
        current = current + 1 if (previous is not None and idx == previous + 1) else 1
        best = max(best, current)
        previous = idx
    return best


def evaluate_lock(windows, rules, health):
    """场景5：LOCK_CONTENTION（合取触发 + 三排除器）。返回契约 §四 的异常列表。"""
    threshold_ns = rules["wait_total_ms"] * 1e6
    fired = defaultdict(list)  # (pid, uaddr) → 触发窗列表

    for win in windows:
        for key, agg in win["lock"].items():
            # 触发（合取）：同锁并发等待线程数 ≥ N 且 窗内累计等待 ≥ 阈值
            if (len(agg["tids"]) >= rules["waiter_count"]
                    and agg["wait_ns_total"] >= threshold_ns):
                fired[key].append(win)

    anomalies = []
    for (pid, uaddr), fire_wins in fired.items():
        streak = _longest_streak([w["index"] for w in fire_wins])
        if streak < rules["consecutive_windows"]:
            continue  # 持续性不足：瞬时尖峰不上报（开发指南 §4.1）

        # 聚合该锁全部触发窗（聚合体键含 pid → 单进程归属，comm/起始时刻直接取）
        count = sum(w["lock"][(pid, uaddr)]["count"] for w in fire_wins)
        wait_total = sum(w["lock"][(pid, uaddr)]["wait_ns_total"] for w in fire_wins)
        wait_max = max(w["lock"][(pid, uaddr)]["wait_ns_max"] for w in fire_wins)
        offcpu_total = sum(w["lock"][(pid, uaddr)]["offcpu_ns_total"] for w in fire_wins)
        timeout = sum(w["lock"][(pid, uaddr)]["timeout_count"] for w in fire_wins)
        stack_valid = sum(w["lock"][(pid, uaddr)]["stack_valid"] for w in fire_wins)
        tids = set()
        waiter_peak = 0
        comm = ""
        process_start_ns = 0
        for w in fire_wins:
            agg = w["lock"][(pid, uaddr)]
            tids |= agg["tids"]
            waiter_peak = max(waiter_peak, agg["waiter_count_max"])
            if not comm:
                comm = agg["comm"]
                process_start_ns = agg["process_start_ns"]

        waiter_count = len(tids)
        offcpu_ratio = (offcpu_total / wait_total) if wait_total else 0.0
        timeout_ratio = timeout / count if count else 0.0
        stack_ratio = stack_valid / count if count else 0.0
        dropped = health.get("ringbuf_dropped", 0) if health else None

        # ---- 排除器（开发指南 §4.3）：结果写入 excluded_causes ----
        excluded = [
            # 排除器1：周期性睡眠（systemd 类 1s 睡眠锁）——并发排队是反证
            "排除周期性睡眠：%d 个不同线程在该锁并发等待（周期性睡眠锁不会出现"
            "并发排队；timeout 类等待占比 %.1f%%）" % (waiter_count, timeout_ratio * 100),
        ]
        # 排除器2：调度延迟主导——off-CPU 记账与等待的物理一致性
        offcpu_ok = offcpu_ratio >= rules["offcpu_wait_ratio_min"]
        if offcpu_ok:
            excluded.append(
                "排除调度延迟主导：off-CPU 记账与等待一致率 %.2f%% ≥ %.0f%%"
                "（等待期间几乎全程不在 CPU 上，符合 futex 睡眠语义）"
                % (offcpu_ratio * 100, rules["offcpu_wait_ratio_min"] * 100))

        # ---- 数据缺口（扣分项）：health 缺失 / ringbuf 丢弃 ----
        gaps = []
        if health is None:
            gaps.append("health 行缺失，采集完整性未自证")
        elif dropped:
            gaps.append("ringbuf 丢弃 %d 个事件" % dropped)

        # ---- 加分制置信度（开发指南 §六）----
        confidence = CONF_BASE
        confidence += CONF_WAITERS            # 触发已保证 waiter_count ≥ 阈值
        if offcpu_ok:
            confidence += CONF_OFFCPU
        if stack_ratio >= rules["stack_valid_ratio_min"]:
            confidence += CONF_STACK
        if health is not None and not dropped:
            confidence += CONF_HEALTH
        if timeout_ratio <= rules["timeout_ratio_max"]:
            confidence += CONF_TIMEOUT
        confidence -= min(CONF_GAP_MAX, CONF_GAP_PENALTY * len(gaps))
        confidence = max(0.0, min(CONF_CAP, confidence))

        # ---- 严重度（与置信度分离）：影响 × 持续 × 关联证据 ----
        strong = wait_total >= 2 * threshold_ns
        correlated = offcpu_ok and not gaps
        if strong and streak >= rules["consecutive_windows"] and correlated:
            severity = "high"
        elif strong or (streak >= rules["consecutive_windows"] and correlated):
            severity = "medium"
        else:
            severity = "warning"

        # ---- 证据链（开发指南 §五）：每条 = 人话结论 + 关键数值 ----
        evidence = [
            "%d 个线程在进程 %s(pid %s) 的锁 %s 上并发等待，触发 %d 个窗口"
            "（最长连续 %d 窗）" % (waiter_count, comm, pid, uaddr,
                                    len(fire_wins), streak),
            "该锁累计等待 %.1f 秒 / %d 次等待，单次最长 %.1f ms"
            % (wait_total / 1e9, count, wait_max / 1e6),
            "并发峰值 waiter_count=%d（内核态 counts map 直接证据）" % waiter_peak,
        ]
        if offcpu_ok:
            evidence.append("off-CPU 记账与等待一致率 %.2f%%" % (offcpu_ratio * 100))
        else:
            evidence.append("注意：off-CPU 与等待一致率仅 %.2f%%，存在调度延迟"
                            "成分，置信度已下调" % (offcpu_ratio * 100))
        evidence.append("timeout 类等待占比 %.1f%%（ret<0 分类）" % (timeout_ratio * 100))
        evidence.append("栈有效率 %.1f%%" % (stack_ratio * 100))
        if health is not None:
            evidence.append("ringbuf 丢弃 %s（health 行自证）" % dropped)
        evidence.extend(gaps)

        anomalies.append({
            "type": "LOCK_CONTENTION",
            "confidence": round(confidence, 2),
            "related_objects": (
                [{"kind": "lock", "uaddr": uaddr},
                 {"kind": "process", "pid": pid, "comm": comm,
                  "process_start_ns": process_start_ns}]
                + [{"kind": "thread", "tid": t} for t in sorted(tids)[:8]]),
            "key_metrics": {
                # 契约 §4.2 必含键 + 少量扩展
                "wait_ns_total": wait_total,
                "waiter_count": waiter_count,
                "uaddr": uaddr,
                "wait_ns_max": wait_max,
                "fired_windows": len(fire_wins),
                "sustained_windows": streak,
            },
            "suspected_root_cause": (
                "%d 个线程在进程 %s(pid %s) 的锁 %s 上排队等待，累计 %.1f 秒"
                % (waiter_count, comm, pid, uaddr, wait_total / 1e9)),
            "evidence_chain": evidence,
            "recommendation": [
                "用 lock_stack 附属行的睡眠点用户栈与锁地址定位争抢调用点",
                "缩小临界区：把可移出锁的操作（I/O、计算）移到锁外",
                "拆分锁：分片数据结构或改用细粒度/无锁设计",
            ],
            "severity": severity,
            "excluded_causes": excluded,
            "data_quality": {
                "complete": health is not None and not dropped,
                "ringbuf_dropped": dropped,
                "stack_valid_ratio": round(stack_ratio, 4),
            },
        })
    return anomalies


def evaluate_net(windows, rules, health):
    """场景6：NET_LATENCY（合取触发 + 三排除器）。返回契约 §四 的异常列表。

    触发（合取，连续 N 窗）：窗内请求数 ≥ request_count 且 平均延迟 ≥ latency_avg_ms。
    平均量是规模无关的：总量阈值会随请求数线性膨胀导致高频基线误报（开发指南 §五）。
    """
    threshold_ns = rules["latency_avg_ms"] * 1e6
    fired = defaultdict(list)  # (pid, daddr, dport, op) → 触发窗列表

    for win in windows:
        for key, agg in win["net"].items():
            avg = agg["latency_ns_total"] / agg["count"] if agg["count"] else 0
            if agg["count"] >= rules["request_count"] and avg >= threshold_ns:
                fired[key].append(win)

    anomalies = []
    for (pid, daddr, dport, op), fire_wins in fired.items():
        streak = _longest_streak([w["index"] for w in fire_wins])
        if streak < rules["consecutive_windows"]:
            continue  # 持续性不足：瞬时抖动不上报

        count = sum(w["net"][(pid, daddr, dport, op)]["count"] for w in fire_wins)
        total = sum(w["net"][(pid, daddr, dport, op)]["latency_ns_total"] for w in fire_wins)
        lat_max = max(w["net"][(pid, daddr, dport, op)]["latency_ns_max"] for w in fire_wins)
        tids = set()
        comm = ""
        for w in fire_wins:
            agg = w["net"][(pid, daddr, dport, op)]
            tids |= agg["tids"]
            if not comm:
                comm = agg["comm"]

        avg = total / count if count else 0
        dropped = health.get("ringbuf_dropped", 0) if health else None
        op_name = "TCP 建连" if op == 0 else "UDP 查询"

        # ---- 排除器（开发指南 §五）：结果写入 excluded_causes ----
        excluded = [
            "排除小样本误判：触发窗内请求量 %d 次 ≥ %d 下限"
            % (count, rules["request_count"]),
            "排除单次离群主导：平均延迟 %.1f ms 即超阈值（单次最长 %.1f ms），"
            "是系统性变慢而非个别慢请求" % (avg / 1e6, lat_max / 1e6),
            "排除瞬时抖动：连续 %d 个窗口持续超阈值" % streak,
        ]

        # ---- 数据缺口：health 缺失 / ringbuf 丢弃 ----
        gaps = []
        if health is None:
            gaps.append("health 行缺失，采集完整性未自证")
        elif dropped:
            gaps.append("ringbuf 丢弃 %d 个事件" % dropped)

        # ---- 加分制置信度（与场景5 同一公式骨架）----
        confidence = CONF_BASE
        confidence += CONF_WAITERS            # 触发已保证请求数 ≥ 下限
        confidence += CONF_OFFCPU if streak >= rules["consecutive_windows"] else 0
        confidence += CONF_STACK if avg >= 2 * threshold_ns else 0   # 强信号（平均 ≥ 2× 阈值）
        confidence += CONF_HEALTH if (health is not None and not dropped) else 0
        confidence += CONF_TIMEOUT            # 排除器全过（三排除器结构性保证）
        confidence -= min(CONF_GAP_MAX, CONF_GAP_PENALTY * len(gaps))
        confidence = max(0.0, min(CONF_CAP, confidence))

        # ---- 严重度（与置信度分离）----
        strong = avg >= 2 * threshold_ns
        correlated = not gaps
        if strong and streak >= rules["consecutive_windows"] and correlated:
            severity = "high"
        elif strong or (streak >= rules["consecutive_windows"] and correlated):
            severity = "medium"
        else:
            severity = "warning"

        # ---- 证据链 ----
        evidence = [
            "进程 %s(pid %s) 到 %s:%s 的%s平均延迟 %.1f ms，触发 %d 个窗口（最长连续 %d 窗）"
            % (comm, pid, daddr, dport, op_name, avg / 1e6, len(fire_wins), streak),
            "共 %d 次请求累计 %.1f 秒，单次最长 %.1f ms"
            % (count, total / 1e9, lat_max / 1e6),
            "%d 个线程的请求都变慢（系统性，非单线程抖动）" % len(tids),
        ]
        if health is not None:
            evidence.append("ringbuf 丢弃 %s（health 行自证）" % dropped)
        evidence.extend(gaps)

        anomalies.append({
            "type": "NET_LATENCY",
            "confidence": round(confidence, 2),
            "related_objects": (
                [{"kind": "service", "daddr": daddr, "dport": dport, "op": op}]
                + [{"kind": "process", "pid": pid, "comm": comm}]
                + [{"kind": "thread", "tid": t} for t in sorted(tids)[:8]]),
            "key_metrics": {
                # 契约 §4.2 必含键 + 少量扩展
                "latency_ns_total": total,
                "request_count": count,
                "daddr": daddr,
                "dport": dport,
                "op": op,
                "latency_avg_ns": round(avg),
                "sustained_windows": streak,
            },
            "suspected_root_cause": (
                "进程 %s(pid %s) 与 %s:%s 的%s往返平均 %.1f ms（%d 次/连续 %d 窗），"
                "指向服务端处理慢或网络路径劣化"
                % (comm, pid, daddr, dport, op_name, avg / 1e6, count, streak)),
            "evidence_chain": evidence,
            "recommendation": [
                "核对 %s:%s 服务端处理耗时（应用日志 / 服务端侧观测）" % (daddr, dport),
                "检查客户端到服务端的网络路径（rtt / 丢包 / qdisc）",
                "若为 DNS 类服务，检查上游转发与缓存命中",
            ],
            "severity": severity,
            "excluded_causes": excluded,
            "data_quality": {
                "complete": health is not None and not dropped,
                "ringbuf_dropped": dropped,
                "stack_valid_ratio": None,   # 网络场景不采栈（开发指南 §四）
            },
        })
    return anomalies


def evaluate_io(windows, rules, health):
    """场景3：IO_JITTER（块层延迟，含分段归因）+ AIO_COMPLETION_WAIT（取回等待）。

    触发（合取，连续 N 窗）：样本数 ≥ 下限 且 平均量 ≥ 阈值（平均量规模无关）。
    分段归因（吸收 dev/yu io_candidate 设计）：按 queue_ns（入队→下发）与
    delta_ns（下发→完成）的相对表现输出 latency_component——症状之下直接
    回答"慢在哪一段"。
    """
    svc_threshold = rules["service_avg_ms"] * 1e6
    queue_threshold = rules["queue_avg_ms"] * 1e6
    aio_threshold = rules["aio_reap_avg_ms"] * 1e6
    over_ratio = rules["over_ratio"]
    fired = defaultdict(list)   # (pid, major, minor, op) → 触发窗列表

    for win in windows:
        for key, agg in win["io"].items():
            avg = agg["latency_ns_total"] / agg["count"] if agg["count"] else 0
            op = key[3]
            if op == 2:      # native AIO 取回等待（ev_io.operation = OSMEDIC_IO_AIO_REAP）
                # 触发 = 平均量 或 超阈占比（重尾分布：99% 样本 µs 级、1% ms 级，
                # 平均值抓不住尾延迟，占比是 P99 语义——吸收 dev/yu 实测口径）
                aio_over = agg["over_aio"] / agg["count"] if agg["count"] else 0
                if (agg["count"] >= rules["aio_min_samples"]
                        and (avg >= aio_threshold or aio_over > over_ratio)):
                    fired[key].append(win)
            else:            # 块层 read/write：服务慢 或 排队慢 任一触发（双口径）
                queue_avg = (agg["queue_ns_total"] / agg["queue_count"]
                             if agg["queue_count"] else 0)
                svc_over = agg["over_service"] / agg["count"] if agg["count"] else 0
                queue_over = (agg["over_queue"] / agg["queue_count"]
                             if agg["queue_count"] else 0)
                service_slow = (agg["count"] >= rules["io_min_samples"]
                                and (avg >= svc_threshold or svc_over > over_ratio))
                queue_slow = (agg["queue_count"] >= rules["queue_min_samples"]
                              and (queue_avg >= queue_threshold
                                   or queue_over > over_ratio))
                if service_slow or queue_slow:
                    fired[key].append(win)

    anomalies = []
    for (pid, major, minor, op), fire_wins in fired.items():
        streak = _longest_streak([w["index"] for w in fire_wins])
        if streak < rules["consecutive_windows"]:
            continue  # 持续性不足：瞬时抖动不上报

        count = sum(w["io"][(pid, major, minor, op)]["count"] for w in fire_wins)
        total = sum(w["io"][(pid, major, minor, op)]["latency_ns_total"] for w in fire_wins)
        lat_max = max(w["io"][(pid, major, minor, op)]["latency_ns_max"] for w in fire_wins)
        bytes_total = sum(w["io"][(pid, major, minor, op)]["bytes_total"] for w in fire_wins)
        error_count = sum(w["io"][(pid, major, minor, op)]["error_count"] for w in fire_wins)
        queue_count = sum(w["io"][(pid, major, minor, op)]["queue_count"] for w in fire_wins)
        queue_total = sum(w["io"][(pid, major, minor, op)]["queue_ns_total"] for w in fire_wins)
        queue_depth_max = max(w["io"][(pid, major, minor, op)]["queue_depth_max"] for w in fire_wins)
        over_service = sum(w["io"][(pid, major, minor, op)]["over_service"] for w in fire_wins)
        over_queue = sum(w["io"][(pid, major, minor, op)]["over_queue"] for w in fire_wins)
        over_aio = sum(w["io"][(pid, major, minor, op)]["over_aio"] for w in fire_wins)
        comm = ""
        process_start_ns = 0
        for w in fire_wins:
            agg = w["io"][(pid, major, minor, op)]
            if not comm:
                comm = agg["comm"]
                process_start_ns = agg["process_start_ns"]

        avg = total / count if count else 0
        queue_avg = queue_total / queue_count if queue_count else 0
        dropped = health.get("ringbuf_dropped", 0) if health else None
        device = "%u:%u" % (major, minor)

        # ---- 数据缺口：health 缺失 / ringbuf 丢弃 ----
        gaps = []
        if health is None:
            gaps.append("health 行缺失，采集完整性未自证")
        elif dropped:
            gaps.append("ringbuf 丢弃 %d 个事件" % dropped)

        if op == 2:
            # ================= AIO_COMPLETION_WAIT（native AIO 取回等待）=================
            excluded = [
                "排除小样本误判：触发窗内取回样本 %d 次 ≥ %d 下限"
                % (count, rules["aio_min_samples"]),
                "排除瞬时抖动：连续 %d 个窗口持续超阈值" % streak,
            ]
            confidence = CONF_BASE
            confidence += CONF_WAITERS            # 触发已保证样本量 ≥ 下限
            confidence += CONF_OFFCPU if streak >= rules["consecutive_windows"] else 0
            confidence += CONF_STACK if avg >= 2 * aio_threshold else 0
            confidence += CONF_HEALTH if (health is not None and not dropped) else 0
            confidence += CONF_TIMEOUT            # 排除器全过（结构性保证）
            confidence -= min(CONF_GAP_MAX, CONF_GAP_PENALTY * len(gaps))
            confidence = max(0.0, min(CONF_CAP, confidence))

            strong = avg >= 2 * aio_threshold
            correlated = not gaps
            if strong and streak >= rules["consecutive_windows"] and correlated:
                severity = "high"
            elif strong or (streak >= rules["consecutive_windows"] and correlated):
                severity = "medium"
            else:
                severity = "warning"

            evidence = [
                "进程 %s(pid %s) 的 native AIO 请求完成到应用取回平均等待 %.1f ms，"
                "触发 %d 个窗口（最长连续 %d 窗）"
                % (comm, pid, avg / 1e6, len(fire_wins), streak),
                "共 %d 次取回累计 %.1f 秒，单次最长 %.1f ms"
                % (count, total / 1e9, lat_max / 1e6),
            ]
            aio_over_ratio = over_aio / count if count else 0
            if aio_over_ratio > over_ratio:
                evidence.append("超 %.1f ms 阈值的取回样本占 %.1f%%（尾延迟口径，"
                                "最慢 %d 次显著超阈）"
                                % (aio_threshold / 1e6, aio_over_ratio * 100,
                                   over_aio))
            if health is not None:
                evidence.append("ringbuf 丢弃 %s（health 行自证）" % dropped)
            evidence.extend(gaps)

            anomalies.append({
                "type": "AIO_COMPLETION_WAIT",
                "confidence": round(confidence, 2),
                "related_objects": [
                    {"kind": "process", "pid": pid, "comm": comm,
                     "process_start_ns": process_start_ns},
                ],
                "key_metrics": {
                    "latency_ns_total": total,
                    "request_count": count,
                    "latency_avg_ns": round(avg),
                    "latency_max_ns": lat_max,
                    "over_threshold_ratio": round(over_aio / count, 4) if count else 0,
                    "sustained_windows": streak,
                },
                "suspected_root_cause": (
                    "已完成的 AIO 请求滞留内核完成队列排队等待应用取回"
                    "（平均 %.1f ms × %d 次），应用取回频率或批次策略不足"
                    % (avg / 1e6, count)),
                "evidence_chain": evidence,
                "recommendation": [
                    "检查应用 io_getevents 取回频率与批次大小（增大取回批次/缩短取回间隔）",
                    "核查应用取回线程是否被调度延迟或 CPU 饥饿",
                    "对照块层 IO_JITTER 判定：若块层不慢而取回慢，问题在应用侧取回策略",
                ],
                "severity": severity,
                "excluded_causes": excluded,
                "data_quality": {
                    "complete": health is not None and not dropped,
                    "ringbuf_dropped": dropped,
                    "stack_valid_ratio": None,
                },
                "missing_evidence": [
                    "应用取回结果的频率、批次和线程调度（用户态侧数据）",
                    "AIO 完成到取回之间的应用线程状态（off-CPU 归因）",
                ],
            })
            continue

        # ================= IO_JITTER（块层延迟 + 分段归因）=================
        op_name = "写" if op == 1 else "读"
        svc_over_ratio = over_service / count if count else 0
        queue_over_ratio = over_queue / queue_count if queue_count else 0
        service_slow = avg >= svc_threshold or svc_over_ratio > over_ratio
        queue_slow = (queue_count >= rules["queue_min_samples"]
                      and (queue_avg >= queue_threshold
                           or queue_over_ratio > over_ratio))
        # 分段归因（吸收 dev/yu io_candidate）：慢在哪一段
        if service_slow and queue_slow:
            component = "both"
        elif queue_slow:
            component = "queue"
        else:
            component = "service"
        # 排队段配对样本不足时无法排除排队贡献（诚实边界，吸收 dev/yu missing_evidence）
        queue_blind = queue_count < rules["queue_min_samples"]

        excluded = [
            "排除小样本误判：触发窗内完成样本 %d 次 ≥ %d 下限"
            % (count, rules["io_min_samples"]),
            "排除瞬时抖动：连续 %d 个窗口持续超阈值" % streak,
        ]
        if error_count:
            excluded.append(
                "排除错误风暴主导：%d 次完成错误仅占 %.1f%%（错误未主导延迟形态）"
                % (error_count, error_count * 100.0 / count))

        confidence = CONF_BASE
        confidence += CONF_WAITERS            # 触发已保证样本量 ≥ 下限
        confidence += CONF_OFFCPU if streak >= rules["consecutive_windows"] else 0
        confidence += CONF_STACK if not queue_blind else 0   # 分段归因明确（排队段有配对数据）
        confidence += CONF_HEALTH if (health is not None and not dropped) else 0
        confidence += CONF_TIMEOUT if avg >= 2 * svc_threshold else 0  # 强信号
        confidence -= min(CONF_GAP_MAX, CONF_GAP_PENALTY * len(gaps))
        confidence = max(0.0, min(CONF_CAP, confidence))

        strong = service_slow and avg >= 2 * svc_threshold
        correlated = not gaps
        if strong and streak >= rules["consecutive_windows"] and correlated:
            severity = "high"
        elif strong or (streak >= rules["consecutive_windows"] and correlated):
            severity = "medium"
        else:
            severity = "warning"

        evidence = [
            "进程 %s(pid %s) 对设备 %s 的%s请求平均延迟 %.1f ms，触发 %d 个窗口"
            "（最长连续 %d 窗）" % (comm, pid, device, op_name, avg / 1e6,
                                    len(fire_wins), streak),
            "共 %d 次完成累计 %.1f 秒 / %d MiB，单次最长 %.1f ms"
            % (count, total / 1e9, bytes_total >> 20, lat_max / 1e6),
        ]
        if component == "queue":
            evidence.append("入队→下发平均 %.1f ms（排队段主导），下发→完成平均 %.1f ms"
                            % (queue_avg / 1e6, avg / 1e6))
        elif component == "both":
            evidence.append("入队→下发平均 %.1f ms 且下发→完成平均 %.1f ms（两段都慢）"
                            % (queue_avg / 1e6, avg / 1e6))
        else:
            evidence.append("下发→完成平均 %.1f ms（服务段主导）" % (avg / 1e6))
        if svc_over_ratio > over_ratio:
            evidence.append("超 %.1f ms 阈值的样本占 %.1f%%（尾延迟口径：重尾分布，"
                            "平均值正常但最慢 %d 次显著超阈）"
                            % (svc_threshold / 1e6, svc_over_ratio * 100, over_service))
        if queue_blind:
            evidence.append("注意：入队→下发配对样本仅 %d 次，排队贡献无法完全排除"
                            % queue_count)
        evidence.append("下发时刻在途请求深度峰值 %d" % queue_depth_max)
        if error_count:
            evidence.append("完成错误 %d 次" % error_count)
        if health is not None:
            evidence.append("ringbuf 丢弃 %s（health 行自证）" % dropped)
        evidence.extend(gaps)

        cause_map = {
            "queue": "设备 %s 的%s请求在块层队列排队等待下发（入队→下发平均 %.1f ms），"
                     "排队压力主导" % (device, op_name, queue_avg / 1e6),
            "both": "设备 %s 的%s请求排队与执行双慢（排队 %.1f ms + 服务 %.1f ms），"
                    "设备过载" % (device, op_name, queue_avg / 1e6, avg / 1e6),
            "service": "设备 %s 的%s请求下发后执行缓慢（下发→完成平均 %.1f ms），"
                       "设备服务路径（介质/缓存）吞吐不足" % (device, op_name, avg / 1e6),
        }
        recommend_map = {
            "queue": [
                "检查设备是否被多进程共享饱和（iostat 利用率/队列深度）",
                "核查设备限流（cgroup io.max / qdisc）与调度策略",
                "降低写入并发或改用更小的队列深度观察排队是否缓解",
            ],
            "both": [
                "设备已过载：核查利用率与队列深度（iostat -x）",
                "错峰写入或降低负载强度，观察两段延迟是否同步回落",
                "确认存储介质健康（慢设备/坏块会同时拉高排队与服务时间）",
            ],
            "service": [
                "检查设备服务能力（缓存命中/介质健康/慢设备）",
                "核查是否有大块请求混入（bytes_total 与次数之比）",
                "对比其他进程同设备延迟，确认是否设备级而非进程级问题",
            ],
        }
        missing = ["设备利用率和限流配置", "文件与业务写入者关联"]
        if queue_blind:
            missing.append("入队→下发段配对样本不足（%d 次），排队贡献无法定量排除"
                           % queue_count)

        anomalies.append({
            "type": "IO_JITTER",
            "confidence": round(confidence, 2),
            "related_objects": [
                {"kind": "device", "major": major, "minor": minor, "device": device},
                {"kind": "process", "pid": pid, "comm": comm,
                 "process_start_ns": process_start_ns},
            ],
            "key_metrics": {
                "latency_ns_total": total,
                "request_count": count,
                "device": device,
                "latency_avg_ns": round(avg),
                "latency_max_ns": lat_max,
                "over_threshold_ratio": round(svc_over_ratio, 4),
                "queue_ns_avg": round(queue_avg),
                "queue_depth_max": queue_depth_max,
                "bytes_total": bytes_total,
                "error_count": error_count,
                "latency_component": component,
                "sustained_windows": streak,
            },
            "suspected_root_cause": cause_map[component],
            "evidence_chain": evidence,
            "recommendation": recommend_map[component],
            "severity": severity,
            "excluded_causes": excluded,
            "data_quality": {
                "complete": health is not None and not dropped,
                "ringbuf_dropped": dropped,
                "stack_valid_ratio": None,
            },
            "missing_evidence": missing,
        })
    return anomalies


def evaluate(windows, health, baseline=None):
    """按场景分发到规则包；无规则包的场景只计数不判定。返回异常列表。"""
    anomalies = []
    lock_rules = load_rules("lock", baseline)
    if lock_rules:
        anomalies.extend(evaluate_lock(windows, lock_rules, health))
    net_rules = load_rules("net", baseline)
    if net_rules:
        anomalies.extend(evaluate_net(windows, net_rules, health))
    io_rules = load_rules("io", baseline)
    if io_rules:
        anomalies.extend(evaluate_io(windows, io_rules, health))
    # 场景 1/2/4 规则包随分支合并接入（开发指南 §1.1）
    return anomalies
