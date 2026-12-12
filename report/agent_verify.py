"""同一进程实例的短窗对照。比较标准化速率，把设置写入和性能收益分开。"""
import os
import time
from pathlib import Path
from statistics import median

from .agent_tools import check_process
from .followup import fields


def snapshot(target):
    stat = check_process(target)
    folder = Path("/proc") / str(target["pid"])
    io = fields(folder / "io", {"read_bytes", "write_bytes"})
    if len(io) != 2:
        raise ValueError("缺少进程 I/O 计数器")
    wait = int((folder / "schedstat").read_text().split()[1])
    check_process(target)
    return (time.monotonic(), int(stat[11]) + int(stat[12]), wait, sum(io.values()))


def interval(a, b):
    dt = b[0] - a[0]
    if not .7 <= dt <= 2 or any(y < x for x, y in zip(a, b)):
        raise ValueError("采样间隔异常或计数器重置")
    return {"cpu_pct": round(100 * (b[1] - a[1]) / os.sysconf("SC_CLK_TCK") / dt, 2),
            "runq_ms_s": round((b[2] - a[2]) / 1e6 / dt, 2),
            "io_mib_s": round((b[3] - a[3]) / 2**20 / dt, 3)}


def measure(plan, count=3):
    targets = [plan["target"]]
    if plan.get("peer"):
        targets.append(plan["peer"])
    prev = list(map(snapshot, targets))
    windows = []
    for _ in range(count):
        time.sleep(1)
        now = list(map(snapshot, targets))
        row = interval(prev[0], now[0])
        if len(targets) == 2:
            row.update({"peer_" + k: v for k, v in interval(prev[1], now[1]).items()})
        windows.append(row)
        prev = now
    return {**{k: median(row[k] for row in windows) for k in windows[0]}, "windows": windows}


def check_load(kind, data):
    if kind == "nice":
        if data["cpu_pct"] < 10:
            raise ValueError("目标单核占用不足 10%，没有足够依据调低 CPU 优先级")
        if "peer_runq_ms_s" in data and data["peer_runq_ms_s"] < 10:
            raise ValueError("对照任务当前排队不足 10 ms/s，先核对竞争关系")
    elif data["io_mib_s"] <= 0:
        raise ValueError("当前没有测到目标的实际读写，不能用 I/O 优先级处理")


def evaluate(kind, before, after, undo=False):
    cpu = kind == "nice"
    peer = "peer_cpu_pct" in before
    metric = ("peer_runq_ms_s" if cpu else "peer_io_mib_s") if peer else ("cpu_pct" if cpu else "io_mib_s")
    base, observed = before[metric], after[metric]
    delta = round((observed / base - 1) * 100, 1) if base > 0 else None
    def verdict(code, text):
        return dict(evaluated_metric=metric, change_pct=delta, outcome=code, conclusion=text)
    if undo:
        return verdict("restored", "已核对原配置，回滚后测量供对照，不等于业务恢复。")
    if not peer:
        return verdict("unverified", "仅测到目标自身变化。缺少受影响任务，无法判断收益，建议回滚后补充对照。")
    if delta is None or (not cpu and base < 0.1):
        return verdict("unverified", "对照任务基线不足，建议回滚并在持续负载下重测。")
    # CPU 负载消失也会使排队下降，不能据此认定调整有效。
    if cpu and (after["peer_cpu_pct"] < before["peer_cpu_pct"] - 3 or
                after["cpu_pct"] < 1 or after["cpu_pct"] + after["runq_ms_s"] / 10 < 0.8 * (
                    before["cpu_pct"] + before["runq_ms_s"] / 10)):
        return verdict("unverified", "任务活动量下降，无法排除负载自行消退。建议回滚并保持负载稳定。")
    if not cpu and after["io_mib_s"] == 0:
        return verdict("unverified", "后台读写停止，不能区分调整效果与负载结束，建议回滚。")
    # 前后各三窗。前窗中位数附近至少两次稳定，后窗至少两次同向越过阈值。
    if sum(abs(w[metric] - base) <= .25 * base for w in before["windows"]) < 2:
        return verdict("unverified", "基线波动较大，建议回滚，延长采样后复测。")
    gain = (observed - base) / base * (-1 if cpu else 1)
    if gain <= -.2 + 1e-9:
        return verdict("worse", "对照指标恶化至少 20%，建议立即回滚并检查负载变化。")
    if gain >= .2 - 1e-9:
        return verdict("improved", ("对照任务调度等待下降至少 20%，仍需复核业务延迟。"
                                    if cpu else "对照任务读写速率上升至少 20%，仍需核对同设备延迟和请求量。"))
    return verdict("unchanged", "对照指标变化不足 20%，未观察到明确收益，建议回滚。")
