"""Only allow measured, numeric probe fields across the model boundary."""
from collections import Counter, deque
import json
import math
import os
from pathlib import Path
import re

from .agent_model import tool
from .agent_support import Support
from .followup import collect_evidence, fields, read
from .independent_analysis import METRICS, Metric

EVENTS = {"syscall_metric", "cpu_metric", "scheduler_metric", "mem_metric", "oom",
          "io_metric", "aio_reap_metric", "lock_metric", "net_metric", "io_interval", "mem_snapshot", "oom_total", None}
IDENTITY = {"pid", "tid", "process_start_ns", "process_start_ticks", "ts_ns", "major", "minor", "op", "operation",
            "dport", "id", "ret", "queue_depth", "error"}
SCENE = {"type": "string", "enum": list(METRICS)}
PID = {"type": "integer", "minimum": 2, "maximum": 4194304}
TOOLS = [
    tool("query_raw_events", "查询脱敏原始测量，按场景、PID、末尾秒数过滤。返回原始行号。",
         {"scene": SCENE, "pid": PID, "last_seconds": {"type": "integer", "minimum": 1},
          "limit": {"type": "integer", "minimum": 1, "maximum": 20}}, ["scene"]),
    tool("get_top_processes", "按指定场景的测量峰值查询活跃进程。",
         {"scene": SCENE, "metric": {"type": "string"}}, ["scene", "metric"]),
]
LIVE_TOOLS = [
    tool("get_status", "本机实时 CPU、内存、磁盘、网络等状态。锁与系统调用请查询探针。",
         {"scene": SCENE}, ["scene"]),
    tool("get_process_info", "获取已观测进程当前状态和可用的受控操作。", {"pid": PID}, ["pid"]),
    tool("collect_evidence", "补采本机进程 I/O 或内存指标约两秒。",
         {"pid": PID, "scene": {"type": "string", "enum": ["mem", "io"]}}, ["pid", "scene"]),
    tool("generate_repair_plan", "仅为明确指定的后台测试进程生成预案。CPU 用 nice，I/O 用 ionice。peer_pid 是受影响的另一个任务。须在页面确认。",
         {"pid": PID, "kind": {"type": "string", "enum": ["nice", "ionice"]},
          "peer_pid": PID}, ["pid", "kind"]),
]


def safe_row(scene, data):
    if (not isinstance(data, dict) or data.get("scene") != scene or data.get("type")
            or data.get("event") not in EVENTS):
        return None
    row = {k: v for k, v in data.items() if (k in METRICS[scene] or k in IDENTITY)
           and type(v) in (int, float) and -1e30 <= v <= 1e30 and math.isfinite(v)}
    # 保留锁的分组能力，地址本身不进入模型或导出报告。
    if scene == "lock" and isinstance(data.get("uaddr"), str):
        row["_lock"] = hash(data["uaddr"])
    if data.get("event") == "oom":
        row["oom_events"] = 1
    if data.get("event") == "aio_reap_metric":
        row["operation"] = 2
    if not row.keys() & METRICS[scene].keys():
        return None
    if data.get("event"):
        row["event"] = data["event"]
    if isinstance(data.get("comm"), str) and re.fullmatch(r"[\w.@+:/-]{1,32}", data["comm"], re.ASCII):
        row["comm"] = data["comm"]
    if data.get("window_incomplete"):
        row["window_incomplete"] = True
    return row


def records(path, scene, start, end, line):
    with path.open("rb") as file:
        file.seek(start)
        while file.tell() < end:
            raw = file.readline(min(262145, end - file.tell()))
            if not raw.endswith(b"\n"):
                break
            line += 1
            try:
                row = safe_row(scene, json.loads(raw))
            except (TypeError, ValueError, RecursionError):
                row = None
            yield file.tell(), line, row


class Measurements:
    """Single writer per device. Freeze a byte boundary for each turn."""
    def __init__(self, folder):
        self.folder = folder
        self.positions = {}
        self.metrics = {}
        self.counts = Counter()
        self.incomplete = Counter()
        self.latest = Counter()
        self.processes = {}
        self.examples = {}
        self.support = Support()

    def update(self):
        for scene in METRICS:
            path = self.folder / (scene + ".jsonl")
            if not path.is_file():
                continue
            start, line = self.positions.get(scene, (0, 0))
            for end, number, row in records(path, scene, start, path.stat().st_size, line):
                self.positions[scene] = end, number
                if not row:
                    continue
                self.counts[scene] += 1
                self.incomplete[scene] += int(row.get("window_incomplete", False))
                ts = row.get("ts_ns")
                if type(ts) is not int or ts < 0:
                    ts = None
                if ts:
                    self.latest[scene] = max(self.latest[scene], ts)
                subject = {k: row[k] for k in ("pid", "tid", "comm", "major", "minor",
                                               "ts_ns", "id", "dport", "op", "operation", "process_start_ns") if k in row}
                subject["line"] = number
                if scene == "cpu" and type(row.get("process_start_ticks")) is int:
                    hz = os.sysconf("SC_CLK_TCK")
                    subject["process_start_ns"] = (row["process_start_ticks"] * 10**9 + hz - 1) // hz
                self.support.add(scene, row, subject)
                row.pop("_lock", None)
                self.examples[scene] = dict(row, line=number)
                if type(row.get("pid")) is int and type(subject.get("process_start_ns")) is int:
                    self.processes[row["pid"]] = subject
                for metric in METRICS[scene]:
                    if metric not in row or (row[metric] < 0 and metric not in ("rss_delta_bytes", "available_drop_bytes")):
                        continue
                    key = scene, metric
                    if key not in self.metrics:
                        self.metrics[key] = Metric(row[metric], subject)
                    self.metrics[key].add(row[metric], subject, ts)
        return [{"id": f"E{i}", "scene": scene, "metric": name, "unit": METRICS[scene][name],
                 **value.describe()} for i, ((scene, name), value) in enumerate(self.metrics.items(), 1)]

    def query(self, scene, pid=None, limit=8, last_seconds=None, metric=None):
        if scene not in METRICS or type(limit) is not int or not 1 <= limit <= 20:
            raise ValueError("场景或返回条数无效")
        cutoff = None
        if last_seconds is not None:
            if type(last_seconds) is not int or not 1 <= last_seconds <= 86400:
                raise ValueError("时间范围无效")
            cutoff = self.latest[scene] - last_seconds * 10**9
        if metric is not None and metric not in METRICS[scene]:
            raise ValueError("该场景无此指标")
        result = deque(maxlen=limit)
        top = {}
        if scene not in self.positions:
            return []
        end = self.positions[scene][0]
        for _, number, row in records(self.folder / (scene + ".jsonl"), scene, 0, end, 0):
            if not row or (pid is not None and row.get("pid") != pid):
                continue
            if cutoff is not None and ("ts_ns" not in row or row["ts_ns"] < cutoff):
                continue
            row.pop("_lock", None)
            if metric is None:
                result.append(dict(row, line=number))
            elif metric in row and "pid" in row:
                key = row["pid"], row.get("process_start_ns")
                if key not in top or top[key][metric] < row[metric]:
                    top[key] = dict(row, line=number)
        return sorted(top.values(), key=lambda v: v[metric], reverse=True)[:limit] if metric else list(result)

    def process(self, pid):
        if type(pid) is not int or pid <= 1 or pid not in self.processes:
            raise ValueError("未观测到可核实的进程")
        target = self.processes[pid]
        check_process(target)
        return target


def check_process(target):
    pid = target["pid"]
    stat = read(Path(f"/proc/{pid}/stat")).rsplit(")", 1)[-1].split()
    ticks = target["process_start_ns"] * os.sysconf("SC_CLK_TCK") // 10**9
    if ticks <= 0 or len(stat) < 22 or int(stat[19]) != ticks or stat[0] == "Z":
        raise ValueError("进程已退出或实例变化，请重新采集")
    return stat


def host_status(scene):
    if scene == "cpu":
        return {"load_1_5_15": os.getloadavg(), "logical_cpus": os.cpu_count(),
                "runnable": fields(Path("/proc/stat"), {"procs_running", "procs_blocked"})}
    if scene == "mem":
        return fields(Path("/proc/meminfo"), {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree"})
    if scene == "io":
        return {"diskstats": [line.split()[:14] for line in read(Path("/proc/diskstats")).splitlines()
                              if len(line.split()) >= 14 and not line.split()[2].startswith("loop")][:12]}
    if scene == "net":
        return {"net_dev_counters": [line.split(":")[-1].split()[:16]
                                     for line in read(Path("/proc/net/dev")).splitlines()[2:14]]}
    raise ValueError("请通过 query_raw_events 查询此场景")


def run_tool(index, name, args, live, propose):
    if not isinstance(args, dict):
        raise ValueError("工具参数无效")
    if name == "query_raw_events":
        return index.query(**args)
    if name == "get_top_processes":
        return index.query(args["scene"], metric=args["metric"])
    if not live():
        raise ValueError("只有中心虚拟机正在实机采集时可以补采或生成操作")
    if name == "get_status":
        return host_status(args["scene"])
    target = index.process(args["pid"])
    if name == "get_process_info":
        return {**target, "nice": os.getpriority(os.PRIO_PROCESS, target["pid"]),
                "status": fields(Path(f'/proc/{target["pid"]}/status'), {"VmRSS", "VmSize", "Threads"})}
    if name == "collect_evidence" and args["scene"] in ("io", "mem"):
        return collect_evidence({"scene": args["scene"], "type": "measurement",
                                 "related_objects": [dict(target, kind="process")]})
    if name == "generate_repair_plan":
        peer = index.process(args["peer_pid"]) if "peer_pid" in args else None
        return propose(target, args["kind"], peer)
    raise ValueError("工具不可用")
