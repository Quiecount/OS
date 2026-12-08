#!/usr/bin/env bash
# osmedic 一键测试（接口 E，契约 §五）：五场景 注入 → 观测 → 判定（PASS/FAIL）
# 01-04 场景加载器在个人分支未合并 → SKIP；05_lock 全链路判定。
# 用法：./test.sh [注入秒数]（默认 25：10s 窗 × 连续 2 窗 + 余量）
set -uo pipefail
cd "$(dirname "$0")/.."

DURATION="${1:-25}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

declare -A EXPECT=([01_syscall]=SYSCALL_HOTSPOT [02_cpu]=CPU_HOG [03_io]=IO_JITTER [04_mem]=MEM_PRESSURE [05_lock]=LOCK_CONTENTION [06_net]=NET_LATENCY)
declare -A LOADER=([01_syscall]=syscall_hotspot [02_cpu]=cpu_hog [03_io]=io_latency [04_mem]=mem_pressure [05_lock]=lock_contention [06_net]=net_latency)

rc=0
for scene in 01_syscall 02_cpu 03_io 04_mem 05_lock 06_net; do
    loader="build/${LOADER[$scene]}"
    if [ ! -x "$loader" ]; then
        echo "[$scene] SKIP（加载器未合并）"
        continue
    fi
    echo "[$scene] 采集 $((DURATION + 3))s，注入 ${DURATION}s ..."
    "$loader" --duration $((DURATION + 3)) > "$WORK/$scene.jsonl" 2>/dev/null &
    loader_pid=$!
    sleep 2
    "./faults/$scene.sh" "$DURATION" > /dev/null 2>&1 || true
    wait "$loader_pid" || true
    python3 analysis/report.py --input "$WORK/$scene.jsonl" > "$WORK/$scene.report.json"
    if python3 analysis/review.py --input "$WORK/$scene.report.json" --expect "${EXPECT[$scene]}" > "$WORK/$scene.review.log" 2>&1; then
        echo "[$scene] PASS"
    else
        echo "[$scene] FAIL"
        cat "$WORK/$scene.review.log"
        rc=1
    fi
done

echo
if [ "$rc" -eq 0 ]; then
    echo "总结：全部通过（SKIP 不计失败）"
else
    echo "总结：存在 FAIL"
fi
exit "$rc"
