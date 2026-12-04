#!/usr/bin/env bash
# 场景6 注入：网络服务延迟 —— 环回 UDP DNS 风格服务注入处理延迟，8 线程客户端持续查询
# 用法：./faults/06_net.sh [持续秒数，默认 60] [服务端延迟毫秒数，默认 50]
set -euo pipefail
DUR="${1:-60}"
DELAY_MS="${2:-50}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

command -v python3 >/dev/null || { echo "找不到 python3"; exit 1; }
echo "[注入] UDP DNS 风格服务（127.0.0.1:5353）注入 ${DELAY_MS}ms 处理延迟，客户端 8 线程查询 ${DUR}s"
python3 "$ROOT/tests/net_server.py" --port 5353 --delay-ms "$DELAY_MS" --duration "$DUR" &
SERVER_PID=$!
sleep 0.5
python3 "$ROOT/tests/net_client.py" --threads 8 --port 5353 --duration "$DUR"
wait "$SERVER_PID"
echo "[结束] 场景6 注入完成"
