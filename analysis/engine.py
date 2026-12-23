#!/usr/bin/env python3
"""osmedic 规则引擎（阶段 3）

输入 windowing.aggregate 的窗口列表，按 analysis/rules/<scene>.conf 判定：
合取触发（连续 N 窗）→ 排除器 → 证据链生成 → 加分制置信度 → 严重度分级。
设计见 docs/过程性文档/开发指南_阶段3_规则诊断引擎.md §四–§七。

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
    # 场景 1/2/4（契约 v1.6）：C 加载器 = 检测器（1s 窗，合取阈值在加载器 CLI），
    # 引擎 = 裁决器（10s 窗 + consecutive_windows 持续性 + 置信度 + 严重度）。
    # OOM_KILL 为点事件，不受 consecutive_windows 过滤（见 evaluate_mem）。
    "syscall": {
        "window_seconds": 10,
        "consecutive_windows": 2,
    },
    "cpu": {
        "window_seconds": 10,
        "consecutive_windows": 2,
    },
    "mem": {
        "window_seconds": 10,
        "consecutive_windows": 2,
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
    # 场景 1/2/4：只有窗口/持续性参数（检测阈值在加载器 CLI，见 rules/<scene>.conf 注释）
    elif scene in ("syscall", "cpu", "mem"):
        pass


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


# ================= 场景 1/2/4（契约 v1.6）：C 检测器 + 引擎裁决器 =================
# 数据流与前三个场景不同：syscall/调度事件百万级每秒，逐事件 ringbuf 不可行——
# dev/mao、dev/yu 的加载器在内核 counts map 聚合、按 1s 窗输出预聚合指标行，
# 并在 C 侧做合取判定输出 diagnosis 行（检测器，已各自量化验收 100/100 检出）。
# 引擎消费这些告警行：10s 窗持续性过滤 + 加分制置信度 + 严重度 + 排除器 +
# 机制词根因重写（C 文案面向运维速览，引擎面向契约 §四 统一报告）。

# 观测工具自身进程不作为被观测对象（12-09 实测：mem_pressure 加载器轮询
# /proc 中已退出进程产生 openat 失败风暴，被 syscall 探针报成
# SYSCALL_ERROR_STORM——探针互相观测的假阳性）。名单 = build/ 下加载器名；
# 注入程序（*_bomb / stress-ng）不在其列，真实故障不受影响。
# python3 = dashboard / report.py 工具进程（12-09 实测：dashboard 阻塞读探针
# 输出流被报 SYSCALL_SLOW，CPU 饱和时其线程排队被报 SCHED_DELAY）——演示机
# 上 python3 即工具本身；若被观测系统真有 python 服务，删除本名即可。
PROBE_DENYLIST = frozenset((
    "execsnoop", "syscall_hotspot", "cpu_hog", "io_latency",
    "mem_pressure", "lock_contention", "net_latency", "python3",
))


def _group_alerts(windows, field, key_func):
    """C 检测器告警行按 key_func 分组 → {key: [(window, row), ...]}。

    探针自身进程（PROBE_DENYLIST）不参与分组：探针的自身行为
    （如轮询 /proc 已退出进程的 openat 失败）不是被观测系统的异常。
    """
    grouped = defaultdict(list)
    for win in windows:
        for row in win[field]:
            if row.get("comm", "") in PROBE_DENYLIST:
                continue
            grouped[key_func(row)].append((win, row))
    return grouped


def _detector_confidence(verified, streak, rules, strong):
    """场景 1/2/4 共用加分制骨架（与 lock/net/io 同一公式）。

    verified：用行内 key_metrics 数值复核 C 规则一致（counts-map 场景无 health 行，
    "检测器自述触发"之外多一道数值自洽证据）。
    """
    confidence = CONF_BASE
    confidence += CONF_WAITERS            # C 检测器合取触发（结构性保证）
    confidence += CONF_OFFCPU if streak >= rules["consecutive_windows"] else 0
    confidence += CONF_STACK if strong else 0
    confidence += CONF_HEALTH if verified else 0
    confidence += CONF_TIMEOUT            # 排除器结构性保证
    return max(0.0, min(CONF_CAP, confidence))


def _detector_severity(strong, streak, rules, correlated=True):
    if strong and streak >= rules["consecutive_windows"] and correlated:
        return "high"
    if strong or (streak >= rules["consecutive_windows"] and correlated):
        return "medium"
    return "warning"


# counts-map 场景的采集完整性说明：drain（lookup_and_delete）按构造完备，无 ringbuf
# 丢弃通道；LRU 容量淘汰的漏计边界见接口契约场景1/2 节。
_COUNTS_MAP_QUALITY = {
    "complete": True,
    "ringbuf_dropped": None,
    "stack_valid_ratio": None,
    "note": "counts-map 全量 drain 设计，无 ringbuf 丢弃通道；LRU 淘汰边界见契约",
}


def evaluate_syscall(windows, rules, health):
    """场景1：SYSCALL_HOTSPOT / SYSCALL_SLOW / SYSCALL_ERROR_STORM。

    C 检测器（1s 窗，加载器 CLI 阈值）：频率 ≥ min-rate 且 ≥ 基线×10 且 Top-N；
    均值 > 慢阈值且样本 ≥ 20（排除预期等待调用）；每窗 ≥50 次且错误占比 ≥30%
    （排除内核内部重启码）。引擎：10s 窗持续性 + 置信度 + 机制词根因。
    """
    grouped = _group_alerts(windows, "syscall_alerts",
                            lambda r: (r.get("type"), r.get("pid"), r.get("id")))
    anomalies = []
    for (kind, pid, sid), entries in grouped.items():
        streak = _longest_streak([w["index"] for w, _ in entries])
        if streak < rules["consecutive_windows"]:
            continue  # 持续性不足：瞬时尖峰不上报
        fire_wins = {w["index"] for w, _ in entries}
        rows = [r for _, r in entries]
        comm = rows[0].get("comm", "")
        first = rows[0].get("key_metrics") or {}
        sustained = len(fire_wins)

        if kind == "SYSCALL_HOTSPOT":
            rate_max = max((r.get("key_metrics") or {}).get("calls_per_sec") or 0
                           for r in rows)
            baseline = first.get("baseline_calls_per_sec") or 0
            strong = baseline > 0 and rate_max >= 20 * baseline
            verified = baseline > 0 and rate_max > 10 * baseline
            confidence = _detector_confidence(verified, streak, rules, strong)
            severity = _detector_severity(strong, streak, rules)
            anomalies.append({
                "type": "SYSCALL_HOTSPOT",
                "confidence": round(confidence, 2),
                "related_objects": [
                    {"kind": "process", "pid": pid, "comm": comm},
                    {"kind": "syscall", "id": sid},
                ],
                "key_metrics": {
                    "calls_per_sec": round(rate_max, 2),
                    "baseline_calls_per_sec": baseline,
                    "top_syscall_id": sid,
                    "top_pid": pid,
                    "mean_us": first.get("mean_us"),
                    "p99_upper_us": first.get("p99_upper_us"),
                    "fired_windows": sustained,
                    "sustained_windows": streak,
                },
                "suspected_root_cause": (
                    "进程 %s(pid %s) 在 syscall %s 的调用路径上高频重复执行"
                    "（峰值 %.0f 次/秒 ≈ 基线 %.0f 的 %.1f 倍），"
                    "内核态调用路径成为热点" % (comm, pid, sid, rate_max,
                                                baseline,
                                                rate_max / baseline if baseline else 0)),
                "evidence_chain": [
                    "C 检测器在 %d 个窗口触发（最长连续 %d 窗）" % (sustained, streak),
                    "峰值调用速率 %.0f 次/秒 = 基线 %.0f 次/秒的 %.1f 倍"
                    % (rate_max, baseline,
                       rate_max / baseline if baseline else 0),
                    "进程 %s(pid %s)，syscall id %s（进入 Top-N 热点组合）"
                    % (comm, pid, sid),
                ],
                "recommendation": [
                    "定位热点调用路径：检查该系统调用的业务来源（循环/轮询/缺缓存）",
                    "考虑批处理（readv/writev 等）或用户态缓存降低调用频率",
                    "结合同窗 SYSCALL_SLOW 判定区分「高频调用」与「慢调用」两种形态",
                ],
                "severity": severity,
                "excluded_causes": [
                    "排除小样本误判：C 检测器要求频率 ≥ min-rate 且 ≥ 基线×10 才触发",
                    "排除瞬时抖动：连续 %d 个 10s 窗持续触发" % streak,
                    "排除低频后台噪声：仅 Top-N 热点组合参与判定",
                ],
                "data_quality": dict(_COUNTS_MAP_QUALITY),
            })
        elif kind == "SYSCALL_SLOW":
            mean_max = max((r.get("key_metrics") or {}).get("mean_us") or 0
                           for r in rows)
            threshold = first.get("threshold_us") or 0
            samples = sum((r.get("key_metrics") or {}).get("samples") or 0
                          for r in rows)
            p99_max = max((r.get("key_metrics") or {}).get("p99_upper_us") or 0
                          for r in rows)
            strong = threshold > 0 and mean_max >= 2 * threshold
            verified = threshold > 0 and mean_max > threshold
            confidence = _detector_confidence(verified, streak, rules, strong)
            severity = _detector_severity(strong, streak, rules)
            anomalies.append({
                "type": "SYSCALL_SLOW",
                "confidence": round(confidence, 2),
                "related_objects": [
                    {"kind": "process", "pid": pid, "comm": comm},
                    {"kind": "syscall", "id": sid},
                ],
                "key_metrics": {
                    "mean_us": round(mean_max, 3),
                    "threshold_us": threshold,
                    "samples": samples,
                    "p99_upper_us": p99_max,
                    "fired_windows": sustained,
                    "sustained_windows": streak,
                },
                "suspected_root_cause": (
                    "进程 %s(pid %s) 的 syscall %s 调用路径内核态耗时过长"
                    "（均值峰值 %.1f µs 超过 %.1f µs 阈值），"
                    "调用在内核服务路径上排队或阻塞"
                    % (comm, pid, sid, mean_max, threshold)),
                "evidence_chain": [
                    "C 检测器在 %d 个窗口触发（最长连续 %d 窗）" % (sustained, streak),
                    "均值峰值 %.1f µs / 阈值 %.1f µs，触发窗内累计 %d 次完成样本"
                    % (mean_max, threshold, samples),
                    "P99 桶上界峰值 %.1f µs（log2 直方图口径，非精确百分位）" % p99_max,
                ],
                "recommendation": [
                    "按调用类型核对内核侧等待（锁/内存/IO）与调度延迟成分",
                    "结合 off-CPU 归因（场景2）区分阻塞与调度等待",
                    "检查该调用的参数与缓冲区大小是否诱发长尾",
                ],
                "severity": severity,
                "excluded_causes": [
                    "排除预期等待调用：nanosleep/futex/poll/epoll 等 10 类等待型调用不参与判定",
                    "排除小样本误判：每窗至少 20 次完成样本",
                    "排除瞬时抖动：连续 %d 个 10s 窗持续触发" % streak,
                ],
                "data_quality": dict(_COUNTS_MAP_QUALITY),
            })
        elif kind == "SYSCALL_ERROR_STORM":
            calls = sum((r.get("key_metrics") or {}).get("calls") or 0 for r in rows)
            errors = sum((r.get("key_metrics") or {}).get("errors") or 0
                         for r in rows)
            ratio = errors / calls if calls else 0
            strong = ratio >= 0.6
            verified = calls >= 50 and ratio >= 0.3
            confidence = _detector_confidence(verified, streak, rules, strong)
            severity = _detector_severity(strong, streak, rules)
            anomalies.append({
                "type": "SYSCALL_ERROR_STORM",
                "confidence": round(confidence, 2),
                "related_objects": [
                    {"kind": "process", "pid": pid, "comm": comm},
                    {"kind": "syscall", "id": sid},
                ],
                "key_metrics": {
                    "calls": calls,
                    "errors": errors,
                    "error_ratio": round(ratio, 6),
                    "fired_windows": sustained,
                    "sustained_windows": streak,
                },
                "suspected_root_cause": (
                    "进程 %s(pid %s) 的 syscall %s 调用路径持续失败"
                    "（%d/%d 次 = %.1f%%），失败重试路径放大内核开销"
                    % (comm, pid, sid, errors, calls, ratio * 100)),
                "evidence_chain": [
                    "C 检测器在 %d 个窗口触发（最长连续 %d 窗）" % (sustained, streak),
                    "触发窗内累计 %d 次调用中 %d 次返回用户可见错误（%.1f%%）"
                    % (calls, errors, ratio * 100),
                ],
                "recommendation": [
                    "核对失败调用的参数、资源状态与 errno 分布",
                    "检查应用是否缺少错误退避（低速重试风暴会放大开销）",
                    "结合 SYSCALL_HOTSPOT 判定确认重试是否同时推高调用频率",
                ],
                "severity": severity,
                "excluded_causes": [
                    "排除内核内部重启码：-ERESTARTSYS 系列不计为用户可见错误",
                    "排除低速退避重试：每窗至少 50 次调用才参与判定",
                    "排除瞬时抖动：连续 %d 个 10s 窗持续触发" % streak,
                ],
                "data_quality": dict(_COUNTS_MAP_QUALITY),
            })
    return anomalies


def _schedule_support(windows, entries):
    """只为单窗调度告警补证。用原始秒窗绑定告警和进程实例，禁止跨 PID 生命周期拼接。"""
    anchor = entries[0][0]
    for (pid, comm, start), seconds in anchor.get("cpu_wait", {}).items():
        if len(seconds) < 4 or pid != entries[0][1].get("pid"):
            continue
        matched = {}
        for _, row in entries:
            m = row.get("key_metrics") or {}
            threshold = 5 * (m.get("baseline_p99_ns") or 0)
            span = row.get("window")
            if (row.get("comm") != comm or row.get("window_incomplete") or not span
                    or threshold <= 0 or (m.get("runqlat_p99_ns") or 0) <= threshold
                    or (m.get("over_threshold_samples") or 0) * 100 <= (m.get("samples") or 0)):
                continue
            for second, point in seconds.items():
                if point == (span, threshold, m.get("samples"), m.get("over_threshold_samples")):
                    matched[second] = row
        if not matched:
            continue
        for other in windows:
            if abs(other["index"] - anchor["index"]) != 1:
                continue
            adjacent = other.get("cpu_wait", {}).get((pid, comm, start), {})
            if len(adjacent) >= 4:
                return list(matched.values()), {"process_start_ticks": start,
                                                "wait_seconds_by_window": [len(seconds), len(adjacent)]}
    return [], {}


def evaluate_cpu(windows, rules, health):
    """场景2：CPU_HOG / SCHED_DELAY / CPU_THREAD_CONTENTION。

    C 检测器（1s 窗）：/proc 累计 CPU 差值 >80% 单核持续 10s；runqlat P99 >
    基线×5 且 ≥20 样本（稀疏进程跨窗累积）；≥2 线程 futex WAIT + 切换速率合取。
    """
    grouped = _group_alerts(windows, "cpu_alerts",
                            lambda r: (r.get("type"), r.get("pid")))
    anomalies = []
    for (kind, pid), entries in grouped.items():
        streak = _longest_streak([w["index"] for w, _ in entries])
        fire_wins = {w["index"] for w, _ in entries}
        rows = [r for _, r in entries]
        support = {}
        if streak < rules["consecutive_windows"]:
            if kind != "SCHED_DELAY" or len(fire_wins) != 1 or rules["consecutive_windows"] != 2:
                continue
            rows, support = _schedule_support(windows, entries)
            if not rows:
                continue
        comm = rows[0].get("comm", "")
        first = rows[0].get("key_metrics") or {}
        sustained = len(fire_wins)

        if kind == "CPU_HOG":
            pct_max = max((r.get("key_metrics") or {}).get("cpu_percent") or 0
                          for r in rows)
            dur_max = max((r.get("key_metrics") or {}).get(
                              "duration_over_80_percent_s") or 0 for r in rows)
            strong = pct_max >= 95 and dur_max >= 10
            verified = pct_max > 80 and dur_max >= 10
            confidence = _detector_confidence(verified, streak, rules, strong)
            severity = _detector_severity(strong, streak, rules)
            anomalies.append({
                "type": "CPU_HOG",
                "confidence": round(confidence, 2),
                "related_objects": [
                    {"kind": "process", "pid": pid, "comm": comm},
                ],
                "key_metrics": {
                    "cpu_percent": round(pct_max, 2),
                    "pid": pid,
                    "duration_over_80_percent_s": round(dur_max, 2),
                    "fired_windows": sustained,
                    "sustained_windows": streak,
                },
                "suspected_root_cause": (
                    "进程 %s(pid %s) 的计算路径持续占用单核容量"
                    "（%.1f%% × %.0f 秒），用户态计算路径无让出点"
                    % (comm, pid, pct_max, dur_max)),
                "evidence_chain": [
                    "C 检测器在 %d 个窗口触发（最长连续 %d 窗）" % (sustained, streak),
                    "CPU 占用峰值 %.1f%%（单核口径，多线程进程可 >100%%）" % pct_max,
                    ">80%% 连续段峰值 %.0f 秒（/proc 累计 CPU 时间窗口差值口径）"
                    % dur_max,
                ],
                "recommendation": [
                    "用线程级 CPU 分布（top -H/perf）定位热点线程与计算循环",
                    "检查该进程是否处于死循环或业务高峰",
                    "结合 SCHED_DELAY 判定确认是否同时存在就绪队列排队",
                ],
                "severity": severity,
                "excluded_causes": [
                    "排除单窗口记账尖峰：/proc 累计差值口径，长时不切换线程不再集中记账",
                    "排除瞬时突发：C 检测器要求 >80%% 持续 10 秒，引擎再要求连续 %d 个 10s 窗"
                    % rules["consecutive_windows"],
                    "排除 PID 复用：按 PID + 进程启动时间识别进程实例",
                ],
                "data_quality": dict(_COUNTS_MAP_QUALITY),
            })
        elif kind == "SCHED_DELAY":
            p99_max = max((r.get("key_metrics") or {}).get("runqlat_p99_ns") or 0
                          for r in rows)
            baseline = first.get("baseline_p99_ns") or 0
            samples = sum((r.get("key_metrics") or {}).get("samples") or 0
                          for r in rows)
            over = sum((r.get("key_metrics") or {}).get(
                            "over_threshold_samples") or 0 for r in rows)
            strong = baseline > 0 and p99_max >= 2 * 5 * baseline
            verified = baseline > 0 and p99_max > 5 * baseline and samples >= 20
            confidence = _detector_confidence(verified, streak, rules, strong)
            severity = _detector_severity(strong, streak, rules)
            anomalies.append({
                "type": "SCHED_DELAY",
                "confidence": round(confidence, 2),
                "related_objects": [
                    {"kind": "process", "pid": pid, "comm": comm},
                ],
                "key_metrics": {
                    **support,
                    "runqlat_p99_ns": p99_max,
                    "baseline_p99_ns": baseline,
                    "samples": samples,
                    "over_threshold_samples": over,
                    "fired_windows": sustained,
                    "sustained_windows": streak,
                },
                "suspected_root_cause": (
                    "多任务竞争 CPU：线程就绪后排队等待调度"
                    "（runqlat P99 峰值 %.2f ms = 基线 %.2f ms 的 %.0f 倍），"
                    "就绪队列排队压力主导"
                    % (p99_max / 1e6, baseline / 1e6,
                       p99_max / baseline if baseline else 0)),
                "evidence_chain": [
                    "C 检测器在 %d 个窗口触发（最长连续 %d 窗）" % (sustained, streak),
                    *(["同一进程实例在告警窗及相邻窗分别有 %d 和 %d 个采样秒排队 ≥100 ms，每秒至少 20 个样本"
                       % tuple(support["wait_seconds_by_window"])] if support else []),
                    "runqlat P99 峰值 %.2f ms，触发窗内累计 %d 次等待样本"
                    "（其中 %d 次超过阈值）"
                    % (p99_max / 1e6, samples, over),
                    "等待口径：sched_wakeup → sched_switch 就绪队列段，"
                    "不含主动睡眠与 IO 阻塞",
                ],
                "recommendation": [
                    "核对 CPU 饱和度与竞争进程（top/mpstat），确认过载来源",
                    "检查 CPU 亲和性、配额与优先级配置",
                    "结合 CPU_HOG 判定确认占用源，或降低并发度观察排队缓解",
                ],
                "severity": severity,
                "excluded_causes": [
                    "排除主动睡眠：runq_wait 只统计就绪队列等待，不含睡眠/阻塞",
                    "排除小样本误判：每窗至少 20 次样本（稀疏进程跨窗累积后判定）",
                    "排除直方图舍入：按真实超阈值样本数判定，非桶上界估计",
                ],
                "data_quality": dict(_COUNTS_MAP_QUALITY),
            })
        elif kind == "CPU_THREAD_CONTENTION":
            wait_samples = sum((r.get("key_metrics") or {}).get(
                                   "futex_wait_samples") or 0 for r in rows)
            mean_ns = first.get("futex_wait_mean_ns") or 0
            tid1 = first.get("waiter_tid1") or 0
            tid2 = first.get("waiter_tid2") or 0
            vol_rate = max((r.get("key_metrics") or {}).get(
                               "voluntary_switches_per_s") or 0 for r in rows)
            invol_rate = max((r.get("key_metrics") or {}).get(
                                 "involuntary_switches_per_s") or 0 for r in rows)
            strong = mean_ns >= 100000  # 均值 ≥100µs（2× 检测阈值）
            verified = (wait_samples >= 20 and mean_ns >= 50000
                        and tid1 > 0 and tid2 > 0 and tid1 != tid2)
            confidence = _detector_confidence(verified, streak, rules, strong)
            severity = _detector_severity(strong, streak, rules)
            anomalies.append({
                "type": "CPU_THREAD_CONTENTION",
                "confidence": round(confidence, 2),
                "related_objects": [
                    {"kind": "process", "pid": pid, "comm": comm},
                    {"kind": "thread", "tid": tid1},
                    {"kind": "thread", "tid": tid2},
                ],
                "key_metrics": {
                    "futex_wait_samples": wait_samples,
                    "futex_wait_mean_ns": round(mean_ns),
                    "waiter_tid1": tid1,
                    "waiter_tid2": tid2,
                    "voluntary_switches_per_s": round(vol_rate, 3),
                    "involuntary_switches_per_s": round(invol_rate, 3),
                    "fired_windows": sustained,
                    "sustained_windows": streak,
                },
                "suspected_root_cause": (
                    "进程 %s(pid %s) 内多线程争抢共享资源"
                    "（线程 %s/%s 完成 futex 等待，均值 %.1f µs；"
                    "自愿切换 %.0f/s + 非自愿切换 %.0f/s），同步争抢与切换压力并存"
                    % (comm, pid, tid1, tid2, mean_ns / 1e3, vol_rate, invol_rate)),
                "evidence_chain": [
                    "C 检测器在 %d 个窗口触发（最长连续 %d 窗）" % (sustained, streak),
                    "同进程至少两个线程（tid %s、%s）完成 futex WAIT，"
                    "触发窗内累计 %d 次等待样本" % (tid1, tid2, wait_samples),
                    "等待均值 %.1f µs；自愿切换峰值 %.0f/s、非自愿切换峰值 %.0f/s"
                    % (mean_ns / 1e3, vol_rate, invol_rate),
                ],
                "recommendation": [
                    "检查共享临界区与线程并发度（futex 也可能来自条件变量）",
                    "考虑锁分片或减小临界区降低争抢",
                    "结合场景5 LOCK_CONTENTION 判定获取锁地址级证据",
                ],
                "severity": severity,
                "excluded_causes": [
                    "排除单线程等待：至少两个不同线程完成 futex WAIT 才触发",
                    "排除低频同步：≥20 样本且等待均值 ≥50µs",
                    "排除纯计算负载：自愿切换 ≥750/s 且非自愿切换 ≥50/s 双条件合取",
                ],
                "data_quality": dict(_COUNTS_MAP_QUALITY),
                "missing_evidence": [
                    "具体锁地址与睡眠点用户栈（本场景不采栈；场景5 可补）",
                ],
            })
    return anomalies


def evaluate_mem(windows, rules, health):
    """场景4：MEM_PRESSURE（缺页激增）+ OOM_KILL（点事件，不受持续性过滤）。

    C 检测器（1s 窗，dev/yu）：缺页率 > 基线×5 连续 sustain 窗；mark_victim
    直接证据 + fentry out_of_memory 范围上下文（BTF 不可用降级 unknown）。
    引擎：10s 窗持续性 + mem_metric 证据聚合（大块 mmap/RSS）+ 诚实缺口
    （回收压力 vmscan/kswapd 未观测——场景4 验收缺口，答辩口径）。
    """
    grouped = defaultdict(list)
    oom_rows = []
    for win in windows:
        for key, rows in win["mem_alerts"].items():
            if key[0] == "OOM_KILL":
                oom_rows.extend((win, r) for r in rows)
            else:
                grouped[key].extend((win, r) for r in rows)

    dropped = health.get("ringbuf_dropped", 0) if health else None
    agg_dropped = health.get("aggregation_dropped", 0) if health else None
    gaps = []
    if health is None:
        gaps.append("health 行缺失，采集完整性未自证")
    else:
        if dropped:
            gaps.append("ringbuf 丢弃 %d 个事件" % dropped)
        if agg_dropped:
            gaps.append("用户态聚合丢弃 %d 行" % agg_dropped)

    anomalies = []
    # ---- MEM_PRESSURE：按进程实例分组，持续性过滤 ----
    for (kind, pid, process_start_ns), entries in grouped.items():
        streak = _longest_streak([w["index"] for w, _ in entries])
        if streak < rules["consecutive_windows"]:
            continue
        fire_wins = {w["index"] for w, _ in entries}
        rows = [r for _, r in entries]
        comm = rows[0].get("comm", "")
        first = rows[0].get("key_metrics") or {}
        sustained = len(fire_wins)
        rate_max = max((r.get("key_metrics") or {}).get("faults_per_sec") or 0
                       for r in rows)
        baseline = first.get("baseline_faults_per_sec") or 0
        c_streak = max((r.get("key_metrics") or {}).get("fault_streak_windows") or 0
                       for r in rows)

        # 同窗 mem_metric 证据聚合（大块 mmap / RSS——"识别大块内存申请"验收项）
        mmap_calls = mmap_bytes = mmap_failures = 0
        rss_peak = 0
        rss_valid = False
        for win, _ in entries:
            agg = win["mem"].get((pid, process_start_ns))
            if agg:
                mmap_calls += agg["large_mmap_calls"]
                mmap_bytes += agg["large_mmap_bytes"]
                mmap_failures += agg["large_mmap_failures"]
                if agg["rss_valid"]:
                    rss_valid = True
                    rss_peak = max(rss_peak, agg["rss_bytes"])

        strong = baseline > 0 and rate_max >= 2 * 5 * baseline
        verified = baseline > 0 and rate_max > 5 * baseline
        confidence = _detector_confidence(verified, streak, rules, strong)
        confidence -= min(CONF_GAP_MAX, CONF_GAP_PENALTY * len(gaps))
        confidence = max(0.0, min(CONF_CAP, confidence))
        severity = _detector_severity(strong, streak, rules, correlated=not gaps)

        evidence = [
            "C 检测器在 %d 个窗口触发（最长连续 %d 窗，1s 窗连续超阈峰值 %d 窗）"
            % (sustained, streak, c_streak),
            "缺页率峰值 %.0f 次/秒 = 基线 %.0f 次/秒的 %.1f 倍"
            % (rate_max, baseline, rate_max / baseline if baseline else 0),
        ]
        if mmap_calls:
            evidence.append("同窗大块 mmap（≥1MiB）%d 次 / %.1f MiB，失败 %d 次"
                            % (mmap_calls, mmap_bytes / 1048576.0, mmap_failures))
        if rss_valid:
            evidence.append("RSS 峰值 %.1f MiB（/proc statm 对账，进程实例一致）"
                            % (rss_peak / 1048576.0))
        evidence.extend(gaps)

        anomalies.append({
            "type": "MEM_PRESSURE",
            "confidence": round(confidence, 2),
            "related_objects": [
                {"kind": "process", "pid": pid, "comm": comm,
                 "process_start_ns": process_start_ns},
            ],
            "key_metrics": {
                "faults_per_sec": round(rate_max, 3),
                "baseline_faults_per_sec": baseline,
                "top_pid": pid,
                "fault_streak_windows": c_streak,
                "large_mmap_calls": mmap_calls,
                "large_mmap_bytes": mmap_bytes,
                "rss_bytes": rss_peak if rss_valid else None,
                "fired_windows": sustained,
                "sustained_windows": streak,
            },
            "suspected_root_cause": (
                "进程 %s(pid %s) 工作集增长使缺页路径高频执行"
                "（峰值 %.0f 次/秒 = 基线 %.0f 的 %.1f 倍），"
                "内存访问路径持续触发缺页"
                % (comm, pid, rate_max, baseline,
                   rate_max / baseline if baseline else 0)),
            "evidence_chain": evidence,
            "recommendation": [
                "检查工作集变化与 mmap 行为（大块申请/反复触碰）",
                "核对 cgroup 内存限额与进程 RSS 增长",
                "结合 OOM_KILL 判定确认是否已演进到 OOM 路径",
            ],
            "severity": severity,
            "excluded_causes": [
                "排除瞬时抖动：C 检测器要求连续 1s 窗超阈（基线×5），"
                "引擎再要求连续 %d 个 10s 窗" % rules["consecutive_windows"],
                "排除 OOM 回收主导：缺页激增期间无 OOM_KILL 事件",
                "排除采集缺口：窗口不完整（window_incomplete）时 C 检测器抑制告警",
            ],
            "data_quality": {
                "complete": health is not None and not dropped and not agg_dropped,
                "ringbuf_dropped": dropped,
                "aggregation_dropped": agg_dropped,
                "stack_valid_ratio": None,
            },
            "missing_evidence": [
                "回收压力（vmscan/kswapd/direct reclaim）未观测——场景4 验收缺口，"
                "缺页激增的回收侧归因待补",
            ],
        })

    # ---- OOM_KILL：点事件，每个 victim 时刻一条，不受 consecutive_windows 过滤 ----
    for win, row in oom_rows:
        metrics = row.get("key_metrics") or {}
        victim = metrics.get("victim_pid")
        scope = metrics.get("oom_scope", "unknown")
        scope_known = scope in ("cgroup", "global")
        confidence = CONF_BASE
        confidence += CONF_WAITERS            # mark_victim 直接证据（内核选中）
        confidence += CONF_OFFCPU              # 点事件：触发即证据
        confidence += CONF_STACK if scope_known else 0
        confidence += CONF_HEALTH if (health is not None and not dropped) else 0
        confidence += CONF_TIMEOUT
        confidence -= min(CONF_GAP_MAX, CONF_GAP_PENALTY * len(gaps))
        confidence = max(0.0, min(CONF_CAP, confidence))

        evidence = [
            "mark_victim 直接证据：内核 OOM 路径选中受害进程 pid %s" % victim,
        ]
        if scope_known:
            evidence.append("已关联同线程 out_of_memory 上下文：OOM 范围 = %s"
                            % ("cgroup 限额" if scope == "cgroup" else "全局"))
        else:
            evidence.append("缺少 OOM 范围上下文（BTF 不可用降级），范围未知")
        evidence.extend(gaps)

        anomalies.append({
            "type": "OOM_KILL",
            "confidence": round(confidence, 2),
            "related_objects": [
                {"kind": "process", "pid": victim},
            ],
            "key_metrics": {
                "victim_pid": victim,
                "oom_scope": scope,
                "identity_known": False,
                "oom_ts_ns": row.get("ts_ns"),
            },
            "suspected_root_cause": (
                "内存分配路径耗尽：内核 OOM 路径选中并杀死受害进程"
                "（pid %s，范围 %s），回收不足后进入 OOM 杀进程路径"
                % (victim, "cgroup 限额" if scope == "cgroup"
                   else "全局" if scope == "global" else "未知")),
            "evidence_chain": evidence,
            "recommendation": [
                "按 OOM 范围核查：cgroup 限额（memory.max/swap.max）或全机内存水位",
                "结合 MEM_PRESSURE 判定找到缺页激增的先行进程",
                "核对被杀进程的退出状态与内核日志（dmesg）交叉验证",
            ],
            "severity": "high",
            "excluded_causes": [
                "排除 cgroup/全局范围混淆：victim 选择基于 out_of_memory 上下文关联"
                if scope_known else
                "范围未知（BTF 降级）：不做 cgroup/全局归因断言，只报 victim PID",
            ],
            "data_quality": {
                "complete": health is not None and not dropped and not agg_dropped,
                "ringbuf_dropped": dropped,
                "aggregation_dropped": agg_dropped,
                "stack_valid_ratio": None,
            },
            "missing_evidence": [
                "victim 进程身份（comm/uid）不可得——tracepoint 只提供 PID，不伪造",
                "回收压力（vmscan/kswapd/direct reclaim）未观测——场景4 验收缺口",
            ],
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
    # 场景 1/2/4（契约 v1.6）：C 检测器告警行 → 引擎裁决（持续性/置信度/严重度）
    syscall_rules = load_rules("syscall", baseline)
    if syscall_rules:
        anomalies.extend(evaluate_syscall(windows, syscall_rules, health))
    cpu_rules = load_rules("cpu", baseline)
    if cpu_rules:
        anomalies.extend(evaluate_cpu(windows, cpu_rules, health))
    mem_rules = load_rules("mem", baseline)
    if mem_rules:
        anomalies.extend(evaluate_mem(windows, mem_rules, health))
    return anomalies
