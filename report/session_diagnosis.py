"""Produce a readable report from a dashboard session and optional model reviews."""
from itertools import islice, zip_longest

from .llm_review import VERDICTS, annotate

SCENES = {
    "syscall": "系统调用",
    "cpu": "CPU 与调度",
    "io": "I/O 延迟",
    "mem": "内存与 OOM",
    "lock": "锁竞争",
    "net": "网络服务延迟",
}
VERDICT_LABELS = dict(zip(VERDICTS, ("认同", "补充", "有分歧，需人工复核")))
UNAVAILABLE = {
    "not_configured": "未配置模型",
    "context_budget_exceeded": "证据超过模型输入预算",
    "llm_url_invalid": "服务地址无效",
    "timeout": "模型服务请求超时",
    "schema_invalid": "模型响应格式无效",
    "output_truncated": "模型输出达到长度上限",
}
MAX_DETAILS = 60
MAX_REVIEWS = 24
# 12-09 实测 glm-4-flash 免费档 ≈10.5s/条：8 条/批 ≈84s 逼近超时线，
# 改 4 条/批 ≈42s（配合 llm_review TIMEOUT_SECONDS=90 留 2 倍余量）
REVIEWS_PER_REQUEST = 4


def select_across_scenes(groups, budget):
    rows = (row for column in zip_longest(*(group[:budget] for group in groups))
            for row in column if row is not None)
    return list(islice(rows, budget))


def evidence_lines(title, values):
    if isinstance(values, str):
        values = [values]
    return [f"{title} · {value}" for value in values] if isinstance(values, list) else []


def build_report(source, session, incomplete=(), use_model=True, *, config=None):
    reports = source["reports"]
    scenes = {
        key: [dict(anomaly, llm_review=None) for anomaly in report["anomalies"]]
        for key, report in reports.items()
    }
    selected = select_across_scenes(
        [scenes[key] for key, report in reports.items() if use_model and report.get("source") == "engine"],
        MAX_REVIEWS,
    )
    for start in range(0, len(selected), REVIEWS_PER_REQUEST):
        batch = selected[start:start + REVIEWS_PER_REQUEST]
        annotate({"anomalies": batch}, config=config)
        if not any(row["llm_review"]["status"] in VERDICTS for row in batch):
            reason = batch[0]["llm_review"]["reason"]
            if reason not in ("schema_invalid", "context_budget_exceeded"):
                break

    reviews = [row["llm_review"] for row in selected if row["llm_review"]]
    reviewed = sum(review["status"] in VERDICTS for review in reviews)
    conflicts = sum(review["status"] == "conflict" for review in reviews)
    total = sum(len(rows) for rows in scenes.values())
    details = select_across_scenes(scenes.values(), MAX_DETAILS)
    visible = {id(row) for row in details}
    lines = ["系统诊断报告", f"会话  {session}",
             f"规则告警 {total} 条 · 模型已复核 {reviewed} 条 · 有分歧 {conflicts} 条", ""]
    replay = source.get("capture", {}).get("mode") == "replay"
    if source.get("capture", {}).get("archive"):
        lines.append("来源为旧项目归档，由历史计数与快照规则重新评估。禁止将历史 PID 用于本机操作。")
    if replay:
        lines.append("数据来源 · 历史回放。原始事件使用内核单调时钟，不显示推算的采集日期。")
    if not total:
        lines.append("本次记录没有生成规则告警。")
    if conflicts:
        lines.append("有分歧的告警保留原诊断，需人工核对。")
    if len(details) < total:
        lines.append(f"下方列出 {len(details)} 条告警，完整记录见规则报告 JSON。")
    engine_total = sum(len(scenes[key]) for key, report in reports.items() if report.get("source") == "engine")
    if use_model and engine_total > MAX_REVIEWS:
        lines.append(f"本次按场景选取 {MAX_REVIEWS} 条规则告警供模型复核。")
    reasons = {review["reason"] for review in reviews if review["status"] == "unavailable"}
    for reason in sorted(reasons):
        lines.append("模型复核受限 · " + UNAVAILABLE.get(reason, "模型服务调用失败"))

    for key, label in SCENES.items():
        if key in source["errors"]:
            lines.extend(("", f"{label} · 规则报告生成失败"))
        if key not in scenes:
            continue
        rows = scenes[key]
        lines.extend(("", f"{label} · {len(rows)} 条规则告警"))
        if key in incomplete:
            lines.append("采集完整性 · 此场景数据不完整。")
        if reports[key].get("source") == "recorded":
            lines.append("证据来源 · 历史记录中的诊断。")
        window = reports[key].get("window", {})
        if not replay and window.get("start") and window.get("end"):
            lines.append(f"观测窗口 · {window['start']} 至 {window['end']}")
        for index, row in enumerate(rows, 1):
            if id(row) not in visible:
                continue
            lines.extend(("", f"{index}. {row.get('type', '未知类型')}"))
            lines.append(f"规则根因 · {row.get('suspected_root_cause') or '证据不足'}")
            lines.extend(evidence_lines("证据", row.get("evidence_chain")))
            lines.extend(evidence_lines("缺失证据", row.get("missing_evidence")))
            lines.extend(evidence_lines("建议", row.get("recommendation")))
            review = row["llm_review"]
            if review and review["status"] in VERDICTS:
                label = VERDICT_LABELS[review["status"]]
                lines.append(f"模型复核（{label} · {review['model']}） · {review['explanation']}")
    return {
        "session": session, "total": total, "reviewed": reviewed,
        "conflicts": conflicts, "text": "\n".join(lines) + "\n",
    }


def with_followups(report, results):
    if not results:
        return report
    report = {**report, "followup_count": len(results)}
    lines = ["", "继续排查 · 告警发生后补采的观测", ""]
    for item in results:
        row = item["row"]
        lines.append(f"{SCENES[row['scene']]} · {row['type']} · PID {row.get('pid') or '未知'}")
        lines.append("规则根因 · " + (row.get("suspected_root_cause") or "证据不足"))
        lines.append(f"补采时间 · {item['started_at']}，持续 {item.get('seconds', 0):g} 秒")
        lines.extend(evidence_lines("补采证据", item["evidence"]))
        if item.get("next_step"):
            lines.append("下一步 · " + item["next_step"])
        lines.append("")
    report["text"] += "\n".join(lines)
    return report
