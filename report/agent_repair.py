"""Allowlisted Linux scheduling changes. No model-generated command is executed."""
import json
import os
from pathlib import Path
import subprocess
import time
import uuid

from .agent_model import encode
from .agent_tools import check_process
from .agent_verify import measure, check_load, evaluate

ROOT = Path(__file__).resolve().parents[1]
ALLOWED = {Path("/usr/bin/stress-ng"), Path("/usr/bin/fio"),
           *(ROOT / "build" / name for name in ("syscall_bomb", "lock_bomb", "futex_bomb"))}
try:
    BOOT = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
except OSError:
    # 中心可运行在非 Linux 主机上；该主机上不存在可调整的目标，留空即可。
    BOOT = ""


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


def propose(db, chat, target, kind, peer=None):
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
    plan["peer"] = peer
    if peer:
        if peer["pid"] == target["pid"]:
            raise ValueError("对照任务与调整目标必须是两个不同的进程")
        if kind == "nice" and not os.sched_getaffinity(peer["pid"]) & os.sched_getaffinity(target["pid"]):
            raise ValueError("两个进程没有共同可运行的 CPU")
    plan["preview"] = measure(plan, count=1)
    check_load(kind, plan["preview"])
    plan["goal"] = ("降低对照进程的就绪等待，核对其 CPU 份额" if kind == "nice"
                    else "提高对照进程的读写速率，另需确认同设备、同请求量和延迟")
    if not peer:
        plan["goal"] = "未指定对照进程，仅验证目标资源变化，不能判定故障改善。"
    plan["impact"] += "执行前后各测 3 个一秒窗，比较中位数。"
    with db:
        db.execute("INSERT INTO actions VALUES(?,?,?,?)", (plan["id"], chat, "pending", encode(plan)))
    return plan


def execute(db, chat, body, live, undo=False):
    item = db.execute("SELECT status,data FROM actions WHERE id=? AND chat=?",
                      (body.get("id"), chat)).fetchone()
    if not item or body.get("confirm") is not True:
        raise ValueError("请核对并明确确认这项操作")
    status, data = item
    plan = json.loads(data)
    target = plan["target"]
    if not undo and "preview" not in plan:
        raise ValueError("旧方案缺少基线，请重新生成")
    if plan["boot"] != BOOT or identify(target) != plan["program"]:
        raise ValueError("目标设备或程序已变化")
    before, after = plan["before"], plan["after"]
    if undo:
        if status not in ("applied", "applying", "restoring"):
            raise ValueError("该操作无法再次回滚")
        before, after = after, before
    elif status != "pending" or time.time() >= plan["expires"] or not live():
        raise ValueError("方案已失效，请在实机采集期间重新生成")
    result = {"recorded_at": int(time.time())}
    if undo:
        # 回滚优先，不依赖对照进程存活或再次采集成功。
        result["before"] = plan.get("verification", {}).get("after")
    else:
        result["before"] = measure(plan)
        check_load(plan["kind"], result["before"])
        if not live() or time.time() >= plan["expires"]:
            raise ValueError("基线采集后方案已过期或采集已结束，请重新生成")
    if identify(target) != plan["program"] or current(plan) != before:
        raise ValueError("进程或优先级发生变化，操作已取消")

    def save(state):
        with db:
            db.execute("UPDATE actions SET status=?,data=? WHERE id=?", (state, encode(plan), plan["id"]))
    save("restoring" if undo else "applying")
    pid = target["pid"]
    changed = False
    try:
        identify(target)
        if plan["kind"] == "nice":
            os.setpriority(os.PRIO_PROCESS, pid, after)
        else:
            cls, _, level = after.partition("-")
            ionice(pid, "-c", cls, *(["-n", level] if level else []))
        changed = True
        check_process(target)
        if current(plan) != after:
            raise ValueError("优先级复核失败")
    except (OSError, subprocess.SubprocessError, ValueError):
        save(("restoring" if undo else "applying") if changed else ("applied" if undo else "failed"))
        raise ValueError("调整或配置复核失败，请检查目标进程及当前设置") from None
    plan["rollback" if undo else "verification"] = result
    result.update(setting_verified=True, outcome="measuring", conclusion="配置已核对，正在自动复测。")
    state = "restored" if undo else "applied"
    save(state)
    try:
        result["after"] = measure(plan)
        if current(plan) != after or identify(target) != plan["program"]:
            raise ValueError("复测期间配置或程序发生变化")
        if not undo and not live():
            raise ValueError("复测期间采集已停止")
        if result["before"] and "windows" in result["before"]:
            result.update(evaluate(plan["kind"], result["before"], result["after"], undo))
        else:
            result.update(outcome="restored", conclusion="已恢复原配置，缺少可比的调整后数据。")
    except (ValueError, OSError, subprocess.SubprocessError, IndexError):
        result.update(outcome="unverified", conclusion="配置写入后已核对，但采集、进程或配置发生变化，无法确认收益。")
    save(state)
    return plan
