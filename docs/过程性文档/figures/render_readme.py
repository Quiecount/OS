"""用 Python 和 Matplotlib 从仓库内的测试记录重绘 README 图表。"""
import csv
import json
from collections import Counter, defaultdict
from io import StringIO
from pathlib import Path
from statistics import mean

import matplotlib
matplotlib.use("Agg")
from matplotlib import font_manager, pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
from matplotlib.ticker import FuncFormatter

OUT = Path(__file__).resolve().parent
DATA = OUT.parent / "evidence"
MIX = DATA / "local-20261222"
FIX = DATA / "probe-retest-20261223"
HOST = DATA / "readme"
NAMES = dict(syscall="系统调用", cpu="CPU 调度", io="I/O 延迟", mem="内存缺页",
             lock="锁竞争", net="网络服务")
INK, MUTED, GRID = "#163c34", "#455f59", "#dae7e2"
GREEN, ORANGE, BLUE = "#13775f", "#bd5525", "#446594"


def read(file):
    return json.loads(file.read_text(encoding="utf-8"))


def rows(file):
    with file.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def save(fig, filename):
    fig.savefig(OUT / (filename + ".png"), dpi=160, facecolor="white")
    plt.close(fig)


def workflow():
    """展示用户操作。只有采集中且确认授权的本机任务才能进入调整分支。"""
    fig, ax = plt.subplots(figsize=(12, 4.95))
    fig.subplots_adjust(0, 0, 1, 1)
    ax.set(xlim=(0, 12), ylim=(0, 4.95))
    ax.axis("off")

    def box(x, y, title, detail, fill="#f3f8f6", edge=GREEN):
        ax.add_patch(FancyBboxPatch((x-1.29, y-.55), 2.58, 1.10,
                     boxstyle="round,pad=0.005,rounding_size=.09",
                     facecolor=fill, edgecolor=edge, lw=1.25))
        ax.text(x, y+.18, title, ha="center", va="center", color=edge, weight="bold", fontsize=16)
        ax.text(x, y-.23, detail, ha="center", va="center", color=INK, fontsize=13)

    def arrow(x1, y1, x2, y2):
        ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>",
                     mutation_scale=15, shrinkA=0, shrinkB=1.5, lw=1.55, color=MUTED))

    xs = [1.48, 4.49, 7.5, 10.51]
    for i, labels in enumerate([("选择设备", "设置场景与时长"), ("开始采集", "实时查看曲线和告警"),
                                ("核对证据", "查进程、时间与原始行"), ("结束采集", "回放、对比与导出")]):
        box(xs[i], 4.17, *labels)
        if i:
            arrow(xs[i-1]+1.30, 4.17, xs[i]-1.30, 4.17)
    arrow(7.5, 3.61, 7.5, 3.04)
    box(7.5, 2.48, "继续排查", "补采指标或追问 Agent", "#eff5fb", BLUE)
    arrow(8.80, 2.48, 9.21, 2.48)
    box(10.51, 2.48, "复核判断", "保留证据与建议", "#eff5fb", BLUE)
    arrow(10.51, 3.04, 10.51, 3.61)
    arrow(6.2, 2.48, 5.79, 2.48)
    box(4.49, 2.48, "确认调整方案", "核验进程与基线", "#fff6e9", ORANGE)
    arrow(4.49, 1.92, 4.49, 1.34)
    ax.text(1.48, 2.66, "仅限本机实测", ha="center", va="center", fontsize=14, color=ORANGE, weight="bold")
    ax.text(1.48, 2.27, "用户确认后执行", ha="center", va="center", fontsize=13, color=MUTED)
    for i, labels in enumerate([("调整优先级", "只允许指定测试负载"),
                                ("自动复测", "比较目标和对照任务"),
                                ("按需回滚", "确认后恢复原设置")], 1):
        box(xs[i], .78, *labels, "#fff6e9", ORANGE)
        if i > 1:
            arrow(xs[i-1]+1.30, .78, xs[i]-1.30, .78)
    arrow(10.51, 1.34, 10.51, 1.92)
    save(fig, "workflow")


def bars(names, titles, values, filename, limits, colors, fmt, samples=None, *, show_mean=False):
    if show_mean:
        names = [*names, "场景平均"]
        values = [[*group, mean(group)] for group in values]
    n = len(names)
    fig, axes = plt.subplots(1, 2, figsize=(12, 1.08+.56*n))
    fig.subplots_adjust(left=.14, right=.90, top=1-.57/fig.get_figheight(),
                        bottom=.42/fig.get_figheight(), wspace=.47)
    for j, ax in enumerate(axes):
        ax.set_title(titles[j], loc="left", pad=10, fontsize=15, fontweight="bold")
        ax.set(xlim=(0, limits[j]), ylim=(n-.5, -.5))
        ax.set_yticks(range(n), names if j == 0 else [""] * n)
        ax.set_xticks([limits[j]*i/4 for i in range(5)])
        ax.xaxis.set_major_formatter(FuncFormatter(lambda v, pos: f"{v:g}"))
        ax.tick_params(axis="x", colors=MUTED, labelsize=11)
        ax.tick_params(axis="y", pad=12)
        ax.grid(axis="x", color=GRID, linewidth=.8)
        for i, v in enumerate(values[j]):
            ax.barh(i, limits[j], color="#edf3f1", height=.48)
            ax.barh(i, v, color=colors[j], height=.48)
            if samples:
                ax.scatter(samples[j][i], [i]*len(samples[j][i]), s=44, facecolors="white",
                           edgecolors=INK, linewidths=1.1, zorder=4, clip_on=False)
            ax.text(1.045, i, fmt(v, j, i), transform=ax.get_yaxis_transform(),
                    ha="left", va="center", weight="bold", fontsize=13, color=INK)
    if show_mean:
        axes[0].get_yticklabels()[-1].set_weight("bold")
        # 根据行数和绘图区定位平均行，保证 README 矢量图与点击放大的 PNG 标注一致。
        area = axes[0].get_position()
        row = area.height / n
        fig.add_artist(FancyBboxPatch((.040, area.y0 + .10*row), .935, .80*row,
                       transform=fig.transFigure, boxstyle="round,pad=0,rounding_size=.003",
                       fill=False, edgecolor="#ff4d4f", lw=2.7, zorder=10))
        focus = OUT / "focus"
        focus.mkdir(exist_ok=True)
        with matplotlib.rc_context({"svg.hashsalt": filename, "svg.fonttype": "path"}):
            svg = StringIO()
            fig.savefig(svg, format="svg", facecolor="white", metadata={"Date": None})
            clean = "\n".join(line.rstrip() for line in svg.getvalue().splitlines())
            (focus / (filename + ".svg")).write_text(clean + "\n", encoding="utf-8")
    save(fig, filename)


def detection():
    counts = defaultdict(Counter)
    seen = set()
    for line in (MIX / "trials.ndjson").read_text(encoding="utf-8").splitlines():
        r = json.loads(line)
        trial = r["k"], r["i"]
        assert trial not in seen
        seen.add(trial)
        counts[r["k"]][r["code"]] += 1
    assert counts == read(MIX / "six-scenes.json")["counts"]
    assert len(seen) == 1800 and sum(c["invalid"] for c in counts.values()) == 157
    rates = [[100*counts[k][a]/(counts[k][a]+counts[k][b]) for k in NAMES]
             for a, b in [("TP", "FN"), ("FP", "TN")]]
    bars(list(NAMES.values()), ["异常组检出率（%）", "正常组误报率（%）"], rates,
         "mixed-trials", [100, 100], [GREEN, ORANGE],
         lambda v, j, i: f"{v:.2f}%" if i == len(NAMES) else f"{v:g}%", show_mean=True)


def overhead():
    modes = ["off", "idle", "cpu", "all"]
    trial = rows(HOST / "vm-20261220.csv")
    points = [[[float(r[field]) for r in trial if r["mode"] == mode] for mode in modes]
              for field in ["vm_busy_pct", "p95_ms"]]
    assert len(trial) == 16 and all(len(group) == 4 for group in points[0])
    means = [[mean(group) for group in metric] for metric in points]
    bars(["关闭服务", "面板待机", "仅采集 CPU", "六场景并行"],
         ["整机 CPU 忙碌率（%）", "每轮操作耗时 P95（ms）"], means,
         "vm-cost", [8, 8], [GREEN, BLUE], lambda v, *_: f"{v:.2f}", points)


def optimization():
    calls = read(FIX / "syscall-results.json")
    mem = read(FIX / "memory-turnover.json")
    loss = [-calls[k]["relative_to_off_pct"]["rate"] for k in ("old", "new")]
    covered = [mem[k]["observed"] for k in ("control", "fixed")]
    bars(["优化前", "优化后"], ["getpid 吞吐损失（%）", "采到记录的短进程（个）"],
         [loss, covered], "probe-changes", [60, 4608], [ORANGE, GREEN],
         lambda v, j, i: f"{v:,}" if j else f"{v:.2f}%")

def stability():
    data = rows(HOST / "loaders-20261224.csv")
    audit = read(HOST / "audit-20261224.json")
    assert len(data) == audit["all_running"] == 962
    assert all(int(r["running"]) == 6 for r in data)
    assert int(data[-1]["log_bytes"]) == audit["log_growth_bytes"]
    t = [float(r["elapsed_s"])/3600 for r in data]
    rss = [int(r["rss_kib"])/1024 for r in data]
    logs = [int(r["log_bytes"])/2**20 for r in data]
    fig, axes = plt.subplots(1, 2, figsize=(12, 3.85))
    fig.subplots_adjust(left=.067, right=.969, top=.84, bottom=.20, wspace=.22)
    for ax, v, color, title, limit in [
            (axes[0], rss, GREEN, "六个加载器 RSS 合计（MiB）", 52),
            (axes[1], logs, BLUE, "累计日志增量（MiB）", 2050)]:
        ax.set_title(title, loc="left", pad=11, fontsize=15, fontweight="bold")
        ax.grid(axis="y", color=GRID, lw=.8)
        ax.set(xlim=(0, 8.04), ylim=(0, limit), xticks=range(9), xlabel="采集时长（小时）")
        ax.tick_params(labelsize=11, colors=MUTED)
        ax.plot(t, v, color=color, lw=2.2)
        ax.fill_between(t, 0, v, color=color, alpha=.07)
        ax.scatter(t[-1], v[-1], color=color, s=35, clip_on=False)
        ax.annotate(f"{v[-1]:,.2f}", (t[-1], v[-1]), xytext=(-4, 5),
                    textcoords="offset points", va="bottom", ha="right", weight="bold", color=color)
    save(fig, "loaders-8h")


def comparison():
    # 对照项目数据取自设计文档表 4-20，各自相对关闭观测时的基准。
    ref = dict(cpu=-.69, syscall=-56.31, io=18.56, mem=-3.40, lock=7.62)
    result = read(MIX / "performance-6.json")["scene_results"]
    ours = [mean(p["throughput_pct"] for p in result[k]["pairs"]) for k in ref]
    fig, ax = plt.subplots(figsize=(12, 4.95))
    fig.subplots_adjust(left=.155, right=.975, bottom=.105, top=.825)
    names = ["CPU 计算", "高频系统调用", "直接读取", "内存触页", "锁竞争"]
    ax.set(xlim=(-70, 32), ylim=(4.55, -.55), xticks=range(-60, 31, 20))
    ax.set_yticks(range(5), names)
    ax.tick_params(axis="x", labelsize=11, colors=MUTED)
    ax.grid(axis="x", lw=.8, color=GRID)
    ax.axvline(0, color=MUTED, lw=1.1)
    for offset, values, label, color in [(-.18, ours, "OSMedic", GREEN),
                                          (.18, list(ref.values()), "eBPF Diagnose", BLUE)]:
        for i, v in enumerate(values):
            ax.barh(i+offset, v, height=.27, color=color, label=label if i == 0 else None)
            ax.text(v+(1 if v >= 0 else -1), i+offset, f"{v:+.2f}%",
                    va="center", ha="left" if v >= 0 else "right", color=color, fontsize=12.5)
    ax.legend(loc="lower right", bbox_to_anchor=(1.02, 1.025), frameon=False, ncol=2, fontsize=13)
    ax.text(-.15, 1.11, "开启观测后的吞吐量变化（%）", transform=ax.transAxes,
            ha="left", weight="bold", fontsize=15)
    save(fig, "compare-throughput")


if __name__ == "__main__":
    fonts = {f.name for f in font_manager.fontManager.ttflist}
    chosen = next((name for name in ["Microsoft YaHei", "Noto Sans CJK SC", "Source Han Sans SC",
                                    "PingFang SC", "WenQuanYi Micro Hei"] if name in fonts), None)
    if not chosen:
        raise SystemExit("请安装中文字体，例如 Noto Sans CJK SC。")
    plt.rcParams.update({"font.family": chosen, "font.size": 13, "text.color": INK,
                         "axes.labelcolor": MUTED, "axes.titlecolor": INK,
                         "axes.axisbelow": True, "axes.spines.top": False,
                         "axes.spines.right": False, "axes.spines.left": False,
                         "axes.spines.bottom": False, "axes.unicode_minus": False,
                         "xtick.major.size": 0, "ytick.major.size": 0, "ytick.color": INK})
    workflow()
    detection()
    overhead()
    optimization()
    stability()
    comparison()
