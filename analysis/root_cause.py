"""Evidence-backed mechanism hypotheses for our syscall/CPU JSONL contract.

Scores measure deterministic evidence coverage, never probability of correctness.
No peer project's analyzer or probe implementation is used here.
"""
import hashlib
import math

CATALOG = {
    "SYSCALL_PRESSURE": "同一进程重复执行系统调用，形成调用压力",
    "SYSCALL_BLOCKING": "系统调用完成耗时升高，需区分阻塞、服务时间与调度等待",
    "CPU_BUSY": "进程持续消耗 CPU，需进一步定位热点线程及调用栈",
    "RUNQUEUE_CONTENTION": "线程就绪后等待 CPU，需核对可用 CPU、亲和性及竞争任务",
    "SYSCALL_FAILURE_LOOP": "同一系统调用重复失败，需核对参数、资源和重试策略",
    "THREAD_SYNC_CONTENTION": "多线程同步等待与高频切换并存，需核对共享临界区和同步设计",
}
PRIMARY = {"SYSCALL_HOTSPOT": "SYSCALL_PRESSURE", "SYSCALL_SLOW": "SYSCALL_BLOCKING",
           "CPU_HOG": "CPU_BUSY", "SCHED_DELAY": "RUNQUEUE_CONTENTION",
           "SYSCALL_ERROR_STORM": "SYSCALL_FAILURE_LOOP", "CPU_THREAD_CONTENTION": "THREAD_SYNC_CONTENTION"}
LIMITATIONS = [
    "证据支持观测机制，不能证明具体函数、磁盘、网络或锁是最终根因。",
    "同进程同窗口的并发信号是关联证据，不证明因果方向。",
    "evidence_score 是规则证据覆盖率，不是校准的根因置信概率。",
    "P99 是直方图桶上界；调度阈值判断使用真实超阈值样本数。",
]


def number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def checks_for(row):
    m = row.get("key_metrics", {})
    def valid(*keys):
        return all(number(m.get(k)) and m[k] >= 0 for k in keys)
    kind = row.get("type")
    if kind == "SYSCALL_ERROR_STORM":
        keys = ("calls", "errors", "error_ratio")
        ok = valid(*keys)
        return keys, [ok and m["calls"] >= 50, ok and 0 <= m["errors"] <= m["calls"],
                      ok and m["calls"] > 0 and m["errors"]/m["calls"] >= .30 and
                      abs(m["error_ratio"]-m["errors"]/m["calls"]) < .00001]
    if kind == "CPU_THREAD_CONTENTION":
        keys = ("futex_wait_samples", "futex_wait_mean_ns", "waiter_tid1", "waiter_tid2",
                "voluntary_switches_per_s", "involuntary_switches_per_s")
        ok = valid(*keys)
        return keys, [ok and m["futex_wait_samples"] >= 20 and m["futex_wait_mean_ns"] >= 50000,
                      ok and m["waiter_tid1"] > 0 and m["waiter_tid2"] > 0 and m["waiter_tid1"] != m["waiter_tid2"],
                      ok and m["voluntary_switches_per_s"] >= 750 and m["involuntary_switches_per_s"] >= 50]
    if kind == "SYSCALL_HOTSPOT":
        keys = ("calls_per_sec", "baseline_calls_per_sec")
        return keys, [valid(*keys), valid(*keys) and m[keys[1]] > 0,
                      valid(*keys) and m[keys[0]] > 10 * m[keys[1]]]
    if kind == "SYSCALL_SLOW":
        keys = ("mean_us", "threshold_us", "samples")
        # New producers expose the configured minimum; older rows use documented 20.
        minimum = m.get("min_samples", 20)
        return keys, [valid(*keys) and number(minimum) and minimum > 0,
                      valid(*keys) and number(minimum) and m["samples"] >= minimum,
                      valid(*keys) and m["mean_us"] > m["threshold_us"]]
    if kind == "CPU_HOG":
        keys = ("cpu_percent", "duration_over_80_percent_s")
        return keys, [valid(*keys), valid(*keys) and m["cpu_percent"] > 80,
                      valid(*keys) and m["duration_over_80_percent_s"] >= 10]
    if kind == "SCHED_DELAY":
        keys = ("samples", "over_threshold_samples", "threshold_ns", "baseline_p99_ns")
        ok = valid(*keys)
        integral = ok and all(float(m[k]).is_integer() for k in keys)
        return keys, [integral and m["samples"] >= 20,
                      ok and m["baseline_p99_ns"] > 0 and m["threshold_ns"] == 5*m["baseline_p99_ns"],
                      integral and m["samples"] >= m["over_threshold_samples"] > int(m["samples"])//100]
    return (), []


def analyze_rows(lines):
    """Attach bounded references and deterministic candidates to supported diagnoses."""
    import json
    rows = []
    for line_no, line in enumerate(lines, 1):
        if not line.strip():
            continue
        row = json.loads(line)
        if not isinstance(row, dict):
            raise ValueError(f"line {line_no}: expected JSON object")
        digest = hashlib.sha256(line.rstrip("\r\n").encode("utf8")).hexdigest()
        rows.append((row, f"sha256:{digest}:line:{line_no}", line_no, digest))
    bank, analyses = {}, []
    for row, ref, line_no, digest in rows:
        if row.get("event") != "diagnosis" or row.get("type") not in PRIMARY:
            continue
        keys, checks = checks_for(row)
        pid = row.get("pid")
        objects = row.get("related_objects", [])
        processes = [obj.get("pid") for obj in objects
                     if isinstance(obj, dict) and obj.get("kind") == "process"] if isinstance(objects, list) else []
        metrics_for_target = row.get("key_metrics", {})
        target = (isinstance(pid, int) and not isinstance(pid, bool) and pid > 0
                  and bool(processes) and all(p == pid for p in processes)
                  and row.get("scene") == ("cpu" if row["type"] in ("CPU_HOG", "SCHED_DELAY", "CPU_THREAD_CONTENTION") else "syscall")
                  and all(metrics_for_target.get(k, pid) == pid for k in ("pid", "top_pid")))
        window = row.get("window")
        try:
            from datetime import datetime
            start, end = (datetime.fromisoformat(window[k].replace("Z", "+00:00")) for k in ("start", "end"))
            timed = start.tzinfo is not None and end.tzinfo is not None and start < end
        except (TypeError, KeyError, ValueError, AttributeError):
            timed = False
        checks += [target, timed]
        context_keys = (*keys, "observation_windows", "observation_start_ns", "observation_end_ns")
        metrics = {k: row["key_metrics"][k] for k in context_keys if number(row.get("key_metrics", {}).get(k))}
        bank[ref] = {"line": line_no, "sha256": digest, "type": row["type"],
                     "pid": pid, "window": window, "key_metrics": metrics}
        code = PRIMARY[row["type"]]
        score = sum(checks)/len(checks)
        analyses.append({"anomaly_id": ref, "type": row["type"], "pid": pid,
                         "window": window, "hypothesis_id": code,
                         "mechanism": CATALOG[code], "evidence_score": score,
                         "status": "supported_mechanism" if all(checks) else "insufficient_evidence",
                         "checks": checks, "support_refs": [ref],
                         "next_steps": {
                             "SYSCALL_PRESSURE": ["采集目标进程热点调用栈，检查重复调用路径及批处理机会"],
                             "SYSCALL_BLOCKING": ["关联调用类型与 I/O、调度证据，区分业务预期等待"],
                             "CPU_BUSY": ["采集线程 CPU 分布和调用栈，检查计算循环或系统调用压力"],
                             "RUNQUEUE_CONTENTION": ["核对 CPU 亲和性、配额、优先级及竞争进程"],
                             "SYSCALL_FAILURE_LOOP": ["核对失败参数和资源状态，检查是否缺少错误退避"],
                             "THREAD_SYNC_CONTENTION": ["检查共享临界区及线程并发度；futex 等待不一定是互斥锁"],
                         }[code]})
    # Correlate only the same target and exact window; never mix arbitrary processes.
    for item in analyses:
        item["related_anomaly_ids"] = [other["anomaly_id"] for other in analyses
            if other is not item and other["pid"] == item["pid"] and other["window"] == item["window"]
            and other["status"] == "supported_mechanism"][:16]
    return {"schema_version": 1, "method": "local_evidence_rules_v1",
            "score_semantics": "deterministic_evidence_coverage_not_probability",
            "analyses": analyses, "evidence": bank, "limitations": list(LIMITATIONS)}


def compare_model(local, response):
    """Compare cited model hypotheses; model self-confidence never changes scores.

    Valid citations are necessary, not proof that free text is entailed. Free text
    stays in model_review and cannot overwrite the deterministic diagnosis.
    """
    if not isinstance(response, dict) or not isinstance(response.get("analyses"), list):
        raise ValueError("model response requires analyses array")
    by_id = {a["anomaly_id"]: a for a in local["analyses"]}
    reviews, seen = [], set()
    for proposal in response["analyses"]:
        if not isinstance(proposal, dict):
            raise ValueError("model analysis must be an object")
        ident = proposal.get("anomaly_id")
        if not isinstance(ident, str) or ident not in by_id or ident in seen:
            raise ValueError("unknown or duplicate anomaly_id")
        seen.add(ident)
        base = by_id[ident]
        refs = proposal.get("support_refs")
        allowed = {ident, *base["related_anomaly_ids"]}
        if not isinstance(refs, list) or not refs or any(not isinstance(r, str) or r not in allowed for r in refs):
            raise ValueError("model cites unknown or unrelated evidence")
        hypothesis = proposal.get("hypothesis_id")
        if hypothesis not in CATALOG:
            raise ValueError("unknown model hypothesis_id")
        supported = [by_id[r] for r in refs if by_id[r]["hypothesis_id"] == hypothesis
                     and by_id[r]["status"] == "supported_mechanism"]
        agrees = hypothesis == base["hypothesis_id"]
        decision = ("agreement" if agrees else "complementary_mechanism") if supported else "unsupported_conflict"
        text = proposal.get("explanation", "")
        if not isinstance(text, str) or len(text) > 4000:
            raise ValueError("model explanation must be bounded text")
        reviews.append({"anomaly_id": ident, "local_hypothesis_id": base["hypothesis_id"],
                        "model_hypothesis_id": hypothesis, "decision": decision,
                        "model_evidence_score": max((a["evidence_score"] for a in supported), default=0),
                        "selected_hypothesis_id": base["hypothesis_id"] if base["status"] == "supported_mechanism" else None,
                        "complementary_hypothesis_id": hypothesis if decision == "complementary_mechanism" else None,
                        "model_explanation_unverified": text, "support_refs": refs,
                        "requires_review": decision != "agreement",
                        "note": "模型文本仍需人工语义核对；证据覆盖分不代表正确率"})
    return {"status": "compared", "reviews": reviews,
            "unreviewed_anomaly_ids": sorted(set(by_id)-seen)}
