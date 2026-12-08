#!/usr/bin/env bash
# 场景3 注入：I/O 延迟抖动（scsi_debug 慢设备：每请求延迟 100ms）
# 用法：./faults/03_io.sh [持续秒数，默认 60]
# 方案演进（2026-12-04 实测三轮）：
#   ① fio 深队列直写本盘——Hyper-V 虚拟盘太快（avg 0.8ms < 5ms），压不出异常
#   ② dm-delay on loop——dm 是 bio-based，100ms 延迟在 bio 层，探针（request 层）
#      只能看到间接的 kworker flush 效应：样本少且波动（时过时不过）
#   ③ scsi_debug（当前方案）——request-based SCSI 设备，delay=100ms 直接体现在
#      block_rq_issue→complete（实测 avg 100.2ms、超阈占比 100%、462 样本稳定触发）
set -uo pipefail
DUR="${1:-60}"
DEV=/dev/sdb

command -v fio >/dev/null || { echo "缺少 fio：sudo dnf install -y fio"; exit 1; }
modprobe scsi_debug dev_size_mb=256 delay=100 || { echo "[错误] scsi_debug 模块不可用"; exit 1; }
sleep 1
if [ ! -b "$DEV" ]; then
    echo "[错误] $DEV 未出现（scsi_debug 设备名可能不同，检查 ls /dev/sd*）"
    rmmod scsi_debug 2>/dev/null
    exit 1
fi

echo "[注入] scsi_debug 慢设备（$DEV，每请求延迟 100ms）+ fio 深队列直写 ${DUR}s"
fio --name=osmedic-jam --filename="$DEV" --rw=write --bs=1m \
    --iodepth=32 --direct=1 --runtime="${DUR}" --time_based

sleep 1
rmmod scsi_debug 2>/dev/null || { sleep 3; rmmod scsi_debug 2>/dev/null || true; }
echo "[结束] 场景3 注入完成"
