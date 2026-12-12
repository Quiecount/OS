"""Read-only follow-up observations for active I/O and memory alerts."""
from pathlib import Path
import os
import time

SCENES = {"io", "mem"}
PROC = Path("/proc")
RECLAIM = ("pgscan_direct", "pgscan_kswapd", "pgsteal_direct", "pgsteal_kswapd", "pswpin", "pswpout")
LABELS = {
    "io_psi_some_us": "全机 I/O PSI 部分停顿增量（µs）",
    "io_psi_full_us": "全机 I/O PSI 完全停顿增量（µs）",
    "cpu_iowait_ticks": "全机 CPU iowait 计数增量（ticks）",
    "mem_psi_some_us": "全机内存 PSI 部分停顿增量（µs）",
    "mem_psi_full_us": "全机内存 PSI 完全停顿增量（µs）",
    "pgscan_direct": "全机直接回收扫描（页）", "pgscan_kswapd": "全机 kswapd 扫描（页）",
    "pgsteal_direct": "全机直接回收成功（页）", "pgsteal_kswapd": "全机 kswapd 回收成功（页）",
    "pswpin": "全机换入（页）", "pswpout": "全机换出（页）",
    "minor_faults": "进程轻微缺页", "major_faults": "进程主要缺页",
    "rss_kib": "采样末进程 RSS（KiB）", "rss_delta_kib": "进程 RSS 变化（KiB）",
    "read_bytes": "进程实际读取字节", "write_bytes": "进程实际写入字节",
    "leader_runq_ns": "进程主线程就绪队列等待增量（ns）",
    "device_busy_ms": "关联块设备忙碌时间增量（ms）",
}


def read(path):
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def fields(path, names):
    counters = {}
    for line in read(path).splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].rstrip(":") in names:
            try:
                counters[parts[0].rstrip(":")] = int(parts[1])
            except ValueError:
                continue
    return counters


def process_fields(scene, process):
    pid, start = process.get("pid"), process.get("process_start_ns")
    if type(pid) is not int or pid <= 0 or type(start) is not int or start <= 0:
        return None
    folder = PROC / str(pid)
    ticks = start * os.sysconf("SC_CLK_TCK") // 1_000_000_000

    def stat():
        return read(folder / "stat").rsplit(")", 1)[-1].split()

    try:
        values = stat()
        if int(values[19]) != ticks:
            return None
        if scene == "io":
            metrics = fields(folder / "io", {"read_bytes", "write_bytes"})
            schedstat = read(folder / "schedstat").split()
            if len(schedstat) >= 2:
                metrics["leader_runq_ns"] = int(schedstat[1])
        else:
            metrics = {"minor_faults": int(values[7]), "major_faults": int(values[9])}
            metrics.update({"rss_kib": int(values[21]) * os.sysconf("SC_PAGE_SIZE") // 1024})
        return metrics if int(stat()[19]) == ticks else None
    except (IndexError, ValueError):
        return None


def host_fields(scene, device):
    pressure = "io" if scene == "io" else "memory"
    metrics = {}
    for line in read(PROC / "pressure" / pressure).splitlines():
        level, _, tail = line.partition(" ")
        total = tail.rpartition("total=")[2]
        if total.isdecimal():
            metrics[f"{scene}_psi_{level}_us"] = int(total)
    if scene == "mem":
        metrics.update(fields(PROC / "vmstat", RECLAIM))
    else:
        cpu = read(PROC / "stat").split("\n", 1)[0].split()
        if len(cpu) >= 6 and cpu[0] == "cpu" and cpu[5].isdecimal():
            metrics["cpu_iowait_ticks"] = int(cpu[5])
    if scene == "io" and type(device.get("major")) is int and type(device.get("minor")) is int:
        identifier = [str(device["major"]), str(device["minor"])]
        for line in read(PROC / "diskstats").splitlines():
            parts = line.split()
            if len(parts) >= 14 and parts[:2] == identifier and parts[12].isdecimal():
                metrics["device_busy_ms"] = int(parts[12])
                break
    return metrics


def change(before, after):
    return {key: after[key] - before[key] for key in after.keys() & before.keys()
            if key != "rss_kib" and after[key] >= before[key]}


def collect_evidence(row, seconds=2):
    scene = row["scene"]
    related = {obj["kind"]: obj for obj in row.get("related_objects", []) if obj.get("kind")}
    process, device = related.get("process", {}), related.get("device", {})
    begin = time.monotonic()
    host_before = host_fields(scene, device)
    process_before = process_fields(scene, process)
    time.sleep(seconds)
    host_after = host_fields(scene, device)
    process_after = process_fields(scene, process)
    elapsed = round(time.monotonic() - begin, 3)
    metrics = change(host_before, host_after)
    limits = []
    if process_before is None or process_after is None:
        limits.append("process")
    else:
        metrics.update(change(process_before, process_after))
        if "rss_kib" in process_after:
            metrics["rss_kib"] = process_after["rss_kib"]
            metrics["rss_delta_kib"] = process_after["rss_kib"] - process_before["rss_kib"]
    if f"{scene}_psi_some_us" not in metrics:
        limits.append("psi")
    evidence = [f"{label} {metrics[key]}" for key, label in LABELS.items() if key in metrics]
    if "process" in limits:
        evidence.append("目标进程已退出或无法确认进程实例，本次仅展示可确认的系统级观测。")
    if "psi" in limits:
        evidence.append("当前内核未提供可用的 PSI 计数。")
    if scene == "io":
        next_step = ("对照目标的 I/O 活动和主线程调度等待。AIO 取回线程的具体行为仍需线程级证据。"
                     if row["type"] == "AIO_COMPLETION_WAIT" else
                     "对照同一设备的忙碌时间、块层排队与服务延迟，再检查设备限速。")
    elif any(metrics.get(counter, 0) > 0 for counter in ("pgscan_direct", "pgscan_kswapd")):
        next_step = "补采期间全机出现回收扫描。下一步核对目标 cgroup 的内存限额和回收计数，确认与该进程的关联。"
    else:
        next_step = "补采期间未观察到可确认的回收扫描增量。继续核对目标工作集和 cgroup 限额。"
    return {"status": "complete" if metrics else "unavailable", "seconds": elapsed,
            "metrics": metrics, "limits": limits, "evidence": evidence, "next_step": next_step}
