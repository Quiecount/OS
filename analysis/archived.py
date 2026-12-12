"""兼容历史项目的区间计数与快照，不伪造原生 eBPF 单次请求。"""
import re

from .sample_diagnostics import predict

ORIGIN = "legacy-v1"
PARAMS = {"io_slow_count": 200, "rss_mib": 512, "sustain_s": 60}


def convert(features, digest):
    origin = {"origin": ORIGIN, "sample_sha256": digest}
    if features["loss_observed"]:
        raise ValueError("历史记录存在丢失，不能作完整回放")
    for item in features["io"]:
        major, minor = map(int, item["device"].split(":"))
        yield dict(origin, scene="io", event="io_interval", major=major, minor=minor,
                   requests=item["requests"], slow_over_50ms=item["slow_over_50ms"])
    for timestamp, growth, drop in features["memory"]:
        yield dict(origin, scene="mem", event="mem_snapshot", ts_ns=timestamp,
                   rss_delta_bytes=growth, available_drop_bytes=drop)
    if features["oom_count"]:
        yield dict(origin, scene="mem", event="oom_total", oom_events=features["oom_count"])


def validate(row):
    fields = {"io_interval": ("io", "major", "minor", "requests", "slow_over_50ms"),
              "mem_snapshot": ("mem", "ts_ns", "rss_delta_bytes", "available_drop_bytes"),
              "oom_total": ("mem", "oom_events")}.get(row.get("event"))
    digest = row.get("sample_sha256")
    if (not fields or row.get("scene") != fields[0] or row.get("origin") != ORIGIN
            or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest)
            or set(row) != {"scene", "origin", "event", "sample_sha256", *fields[1:]}):
        raise ValueError("历史测量来源或字段无效")
    for key in fields[1:]:
        low = -(2**63) if key in ("rss_delta_bytes", "available_drop_bytes") else 0
        if type(row[key]) is not int or not low <= row[key] < 2**63:
            raise ValueError("历史测量数值无效")
    if row.get("slow_over_50ms", 0) > row.get("requests", 0) or not row.get("requests", 1) or not row.get("oom_events", 1):
        raise ValueError("历史请求数或 OOM 数量无效")
    return digest, fields[0]


def report(rows):
    data = {"io": [], "memory": [], "oom_count": 0, "loss_observed": False}
    devices = set()
    for row in rows:
        if row["event"] == "io_interval":
            dev = (row["major"], row["minor"])
            if dev in devices:
                raise ValueError("重复的历史设备统计")
            devices.add(dev)
            data["io"].append(row)
        elif row["event"] == "mem_snapshot":
            if data["memory"] and row["ts_ns"] <= data["memory"][-1][0]:
                raise ValueError("快照时间必须递增")
            data["memory"].append((row["ts_ns"], row["rss_delta_bytes"], row["available_drop_bytes"]))
        elif data["oom_count"]:
            raise ValueError("重复的历史 OOM 汇总")
        else:
            data["oom_count"] = row["oom_events"]

    findings = []
    def add(kind, cause, metrics, evidence, missing):
        findings.append(dict(type=kind, suspected_root_cause=cause, severity="warning", related_objects=[],
                             key_metrics=metrics, evidence_chain=[evidence], missing_evidence=[missing],
                             recommendation=["在目标机器用实时探针复核，历史样本禁止本机修复。"],
                             data_quality={"complete": True}))

    if predict(data, "IO_JITTER", PARAMS):
        dev = max((d for d in data["io"] if d["requests"] >= 10000), key=lambda d: d["slow_over_50ms"])
        add("IO_JITTER", "设备 %d:%d 多次出现慢请求，现有分桶不能区分排队与服务延迟。" % (dev["major"], dev["minor"]),
            {k:dev[k] for k in ("requests", "slow_over_50ms")},
            f'累计直方图差分得到 {dev["requests"]} 次完成，其中 {dev["slow_over_50ms"]} 次超过 50 ms。', "缺少逐请求配对。")
    if predict(data, "OOM_KILL", PARAMS):
        add("OOM_KILL", "归档包含 OOM 受害进程记录，触发进程尚待确认。", {"oom_events":data["oom_count"]},
            f'原始 OOM 记录 {data["oom_count"]} 条。', "缺少完整触发链，不能推断内存泄漏。")
    if predict(data, "MEM_PRESSURE", PARAMS):
        peak = max(g for _,g,_ in data["memory"])
        add("MEM_PRESSURE", "内存占用增长与可用内存下降持续重叠。", {"peak_rss_growth_bytes":peak},
            f"最大 RSS 增量峰值 {peak / 2**20:.1f} MiB，联合变化持续至少 60 秒。", "快照最大值可能来自不同进程。")
    return {"source":"archive", "anomalies":findings}
