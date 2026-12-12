"""Allowlisted Linux scheduling changes. No model-generated command is executed."""
import json
import os
from pathlib import Path
import subprocess
import time
import uuid

from .agent_model import encode
from .agent_tools import check_process
from .followup import fields

ROOT = Path(__file__).resolve().parents[1]
ALLOWED = {Path("/usr/bin/stress-ng"), Path("/usr/bin/fio"),
           *(ROOT / "build" / name for name in ("syscall_bomb", "lock_bomb", "futex_bomb"))}
BOOT = Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def identify(target):
    check_process(target)
    executable = Path(f'/proc/{target["pid"]}/exe').resolve(strict=True)
    if executable not in ALLOWED or target["pid"] <= 1:
        raise ValueError("仅可调整已采集的 stress-ng、fio 或项目测试负载")
    return executable.name


def ionice(pid, *args):
    result = subprocess.run(["/usr/bin/ionice", *args, "-p", str(pid)], timeout=2,
                            env={"LC_ALL": "C"}, capture_output=True, text=True, check=True)
    return result.stdout.strip()


def current(plan):
    pid = plan["target"]["pid"]
    if plan["kind"] == "nice":
        return os.getpriority(os.PRIO_PROCESS, pid)
    value = ionice(pid)
    if value.startswith("none"):
        return "0"
    if value == "idle":
        return "3"
    if value.startswith("best-effort: prio ") and value[-1] in "01234567":
        return "2-" + value[-1]
    raise ValueError("当前 I/O 优先级不支持恢复")


def propose(db, chat, target, kind):
    if kind not in ("nice", "ionice"):
        raise ValueError("操作不支持")
    plan = {"id": uuid.uuid4().hex, "target": target, "boot": BOOT, "program": identify(target),
            "kind": kind, "expires": int(time.time()) + 180}
    plan["before"] = current(plan)
    plan["after"] = min(19, plan["before"] + 5) if kind == "nice" else "3"
    if plan["before"] == plan["after"]:
        raise ValueError("目标已处于最低优先级")
    plan["impact"] = ("降低目标线程 CPU 调度优先级" if kind == "nice" else "将目标线程 I/O 调为 idle")
    plan["impact"] += "，可能增加测试耗时。可恢复至原配置。"
    with db:
        db.execute("INSERT INTO actions VALUES(?,?,?,?)", (plan["id"], chat, "pending", encode(plan)))
    return plan


def sample(target):
    start = time.monotonic()
    a = check_process(target)
    path = Path(f'/proc/{target["pid"]}/schedstat')
    io = path.with_name("io")
    transfers = fields(io, {"read_bytes", "write_bytes"})
    wait = int(path.read_text().split()[1])
    time.sleep(1)
    elapsed = time.monotonic() - start
    wait = int(path.read_text().split()[1]) - wait
    b = check_process(target)
    ticks = int(b[11]) + int(b[12]) - int(a[11]) - int(a[12])
    changes = {key: value - transfers[key] for key, value in fields(io, transfers).items()}
    return {**changes, "seconds": round(elapsed, 3), "cpu_pct": round(100 * ticks / os.sysconf("SC_CLK_TCK") / elapsed, 2),
            "runq_ms": round(wait / 1e6, 3), "minor_faults": int(b[7]) - int(a[7])}


def execute(db, chat, body, live, undo=False):
    item = db.execute("SELECT status,data FROM actions WHERE id=? AND chat=?",
                      (body.get("id"), chat)).fetchone()
    if not item or body.get("confirm") is not True:
        raise ValueError("请核对并明确确认这项操作")
    status, data = item
    plan = json.loads(data)
    target = plan["target"]
    if plan["boot"] != BOOT or identify(target) != plan["program"]:
        raise ValueError("目标设备或程序已变化")
    before, after = plan["before"], plan["after"]
    if undo:
        if status not in ("applied", "applying", "restoring"):
            raise ValueError("该操作无法再次回滚")
        before, after = after, before
    elif status != "pending" or time.time() >= plan["expires"] or not live():
        raise ValueError("方案已失效，请在实机采集期间重新生成")
    result = {"before": sample(target)}
    if (not undo and not live()) or identify(target) != plan["program"] or current(plan) != before:
        raise ValueError("采集结束或优先级发生变化，操作已取消")
    def save(state):
        with db:
            db.execute("UPDATE actions SET status=?,data=? WHERE id=?", (state, encode(plan), plan["id"]))
    save("restoring" if undo else "applying")
    pid = target["pid"]
    try:
        identify(target)
        if plan["kind"] == "nice":
            os.setpriority(os.PRIO_PROCESS, pid, after)
        else:
            cls, _, level = after.partition("-")
            ionice(pid, "-c", cls, *(["-n", level] if level else []))
        check_process(target)
        if current(plan) != after:
            raise ValueError("优先级复核失败")
    except (OSError, subprocess.SubprocessError, ValueError):
        save("applied" if undo else "failed")
        raise ValueError("调整失败，请检查目标是否还在运行及系统权限") from None
    plan["rollback" if undo else "verification"] = result
    try:
        result["after"] = sample(target)
        metric = "runq_ms" if plan["kind"] == "nice" else "read_bytes"
        if metric in result["before"] and metric in result["after"] and result["before"][metric] > 0:
            result["change_pct"] = round(100 * (result["after"][metric] / result["before"][metric] - 1), 2)
        result["evaluated_metric"] = metric
    except (ValueError, OSError):
        result["error"] = "目标已退出，无法比较负载"
    save("restored" if undo else "applied")
    return plan
