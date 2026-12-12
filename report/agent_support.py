"""从测量累计同一对象的重复信号。只供 Agent 解释，不读取引擎、标签或历史结论。"""
from dataclasses import dataclass
from .independent_analysis import METRICS


@dataclass
class Series:
    samples: int = 0
    total: float = 0
    peak: float = 0
    first: int = 0
    last: int = 0
    seconds: int = 0
    subject: dict = None

    def add(self, stamp, value, subject):
        if not self.samples:
            self.first = stamp
        if not self.samples or stamp > self.last:
            self.seconds += 1
        self.last = max(self.last, stamp)
        self.samples += 1
        self.total += value
        if value >= self.peak:
            self.peak, self.subject = value, subject


def signals(scene, row):
    """保守的取证门槛。只选择值得比较的观测，不能凭此断言根因。"""
    if scene == "syscall":
        if row.get("rate_per_sec", 0) >= 10000:
            yield "rate_per_sec"
        if row.get("errors", 0) >= 100 and row.get("error_ratio", 0) >= .25:
            yield "errors"
        # x86_64 文件元数据、定位读写和同步操作。普通 read / futex /
        # 定时休眠耗时无法单独区分空闲等待和服务变慢，仍保留其原测量。
        if (row.get("id") in (2, 4, 5, 6, 17, 18, 74, 75, 257, 262, 332)
                and row.get("calls", 0) >= 20 and row.get("mean_us", 0) >= 10000):
            yield "mean_us"
    elif scene == "cpu":
        if row.get("cpu_percent_one_core", 0) >= 85:
            yield "cpu_percent_one_core"
        if row.get("runq_wait_ms", 0) >= 100 and row.get("runq_samples", 0) >= 2:
            yield "runq_wait_ms"
    elif scene == "mem":
        if row.get("oom_events", 0) > 0:
            yield "oom_events"
        if row.get("faults_per_sec", 0) >= 2000:
            yield "faults_per_sec"
        if row.get("rss_delta_bytes", 0) >= 256 * 2**20 and row.get("available_drop_bytes", 0) >= 128 * 2**20:
            yield "rss_delta_bytes"
    elif scene == "io":
        if row.get("requests", 0) >= 1000 and row.get("slow_over_50ms", 0) >= 100:
            yield "slow_over_50ms"
        for name in ("delta_ns", "queue_ns", "p99_ns", "queue_p99_ns"):
            if row.get(name, 0) >= 10_000_000:
                yield name
    elif scene == "net":
        if row.get("duration_ns", 0) >= 10_000_000:
            yield "duration_ns"
    elif scene == "lock":
        if row.get("ret", 0) == 0 and row.get("waiter_count", 0) >= 3 and row.get("duration_ns", 0) >= 1_000_000:
            yield "waiter_count"


class Support:
    def __init__(self):
        self.groups = {}
        self.truncated = False

    def add(self, scene, row, subject):
        if row.get("window_incomplete"):
            return
        obj = (row.get("pid"), subject.get("process_start_ns"), row.get("comm"))
        if scene == "io":
            if row.get("operation") == 2:
                obj += ("aio",)
            else:
                obj = (row.get("major"), row.get("minor"), row.get("operation"))
        elif scene == "net":
            obj += (row.get("op"), row.get("dport"))
        elif scene == "syscall":
            obj += (row.get("id"),)
        elif scene == "lock":
            obj += (row.get("_lock"),)
        for name in signals(scene, row):
            key = (scene, name, obj)
            if key not in self.groups:
                if len(self.groups) >= 2048:
                    self.truncated = True
                    continue
                self.groups[key] = Series()
            self.groups[key].add(row.get("ts_ns", 0) // 10**9, row[name], subject)

    def collect(self, offset):
        # 调度排队需要比较多个竞争者。只展示排序靠前的实例，控制上下文大小。
        best = {}
        for (scene, metric, _), group in self.groups.items():
            single = metric in ("oom_events", "slow_over_50ms")
            if not single and (group.seconds < 3 or group.last - group.first < 3):
                continue
            if metric == "rss_delta_bytes" and group.last - group.first < 30:
                continue
            if metric in ("delta_ns", "queue_ns", "duration_ns", "waiter_count") and group.samples < 10:
                continue
            groups = best.setdefault((scene, metric), [])
            groups.append(group)
            groups.sort(key=lambda g: (g.seconds, g.samples, g.peak), reverse=True)
            del groups[3 if metric == "runq_wait_ms" else 1:]
        chosen = [(key, groups[0]) for key, groups in sorted(best.items())]
        key = ("cpu", "runq_wait_ms")
        chosen.extend((key, g) for g in best.get(key, [])[1:])
        return [dict(id=f"E{offset+i}", scene=scene, metric=metric, unit=METRICS[scene][metric],
                     peak=g.peak, peak_subject=g.subject, samples=g.samples,
                     mean=round(g.total/g.samples, 5), recent_10s_windows=[],
                     sample_seconds=g.seconds, span_s=g.last-g.first, scope="selected_measurements")
                for i, ((scene, metric), g) in enumerate(chosen, 1)]
