#!/bin/bash
# osmedic 实时监测驱动（在 openEuler VM 上运行；Windows 无 eBPF，无法本机采集）
#
# 用法：
#   sudo ./web/monitor.sh                                        # 默认跑场景5 锁竞争探针
#   sudo ./web/monitor.sh build/lock_contention build/cpu_hog     # 指定一个或多个加载器
#
# 数据流：加载器持续采集 → /tmp/osmedic-live.jsonl
#         每 INTERVAL 秒取最近 SLICE 秒事件 → analysis/report.py（纯规则，不走 LLM）
#         → web/reports/live.report.json —— 浏览器端轮询自动跟进（左侧「实时监测」开）。
#
# 设计说明：
#   - SLICE=30s ≥ 3 个引擎窗口，保证 consecutive_windows 持续性判定可触发；
#   - 实时模式不启用 LLM 复核（每窗口调用既慢又费配额；快照报告可单独 --llm）；
#   - 演示用途：事件文件不做轮转，数小时级长跑请 Ctrl+C 后重启。
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "$#" -gt 0 ]; then LOADERS=("$@"); else LOADERS=(build/lock_contention); fi
WINDOW=10      # 引擎判定窗口（秒），与 rules/*.conf 一致
SLICE=30       # 每轮回看的事件跨度（秒）
INTERVAL=5     # 出报告节奏（秒）
OUT=web/reports/live.report.json
EVENTS=/tmp/osmedic-live.jsonl

: > "$EVENTS"
pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; }
trap cleanup EXIT

for l in "${LOADERS[@]}"; do
  # stdbuf -oL 行缓冲：多加载器并发追加同一文件时保证行原子性
  # （12-09 实测：默认 4KB 块缓冲导致行交错截断，产生可解析的无 ts 碎片毒化时间窗）
  stdbuf -oL "$l" >> "$EVENTS" 2>/dev/null &
  pids+=($!)
done

echo "实时监测中：${LOADERS[*]}"
echo "事件流：$EVENTS ｜ 报告：$OUT（每 ${INTERVAL}s 刷新，回看 ${SLICE}s）"
echo "浏览器打开 http://localhost:8080（远程加 ssh -L 8080:localhost:8080 openeuler）"
echo "Ctrl+C 停止"

while true; do
  sleep "$INTERVAL"
  python3 - "$EVENTS" "$SLICE" <<'PY' | python3 analysis/report.py --input - --window "$WINDOW" > "$OUT"
import json, sys

path, slice_s = sys.argv[1], float(sys.argv[2])
with open(path, encoding="utf-8") as f:
    lines = f.read().splitlines()


def valid_ts(evt):
    ts = evt.get("ts_ns")
    return ts if isinstance(ts, (int, float)) and ts > 0 else None


# 最新时间戳只认有效 ts_ns：health 附属行无 ts（12-09 实测：末行恰为 health 行
# 时 latest=0 → cutoff 为负 → 整个文件被放行，报告窗口跨到开机时刻）
latest = 0
for ln in reversed(lines):
    try:
        evt = json.loads(ln)
    except Exception:
        continue
    ts = valid_ts(evt)
    if ts:
        latest = ts
        break

cutoff = latest - slice_s * 1e9
for ln in lines:
    try:
        evt = json.loads(ln)
    except Exception:
        continue
    if evt.get("type") == "health":
        print(ln)  # 附属行无 ts：透传，windowing 只取其 data_quality
        continue
    ts = valid_ts(evt)
    if ts and ts >= cutoff:
        print(ln)
PY
done
