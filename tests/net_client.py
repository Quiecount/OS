#!/usr/bin/env python3
"""场景6 模拟负载：UDP 查询客户端（N 线程，应用层自测延迟 = 量化真值）

用法：python3 tests/net_client.py [--threads N] [--port P] [--duration S] [--tcp]
行为：UDP——每线程一个 socket，循环 sendto(查询) → recvfrom(应答)（2s 超时）；
     TCP——每线程循环 connect → close（建连延迟；配合 tc netem 注入，见开发指南 §六.3）。
退出：--duration 秒到时各线程收尾；打印自测摘要 JSON：
      {queries, avg_ms, p99_ms} —— 与探针测得的 duration_ns 对照算准确度（开发指南 §六.4）。
"""
import argparse
import json
import socket
import threading
import time


def worker_udp(port, deadline, stats, lock):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    local = []
    while time.monotonic() < deadline:
        start = time.monotonic()
        try:
            sock.sendto(b"q", ("127.0.0.1", port))
            sock.recvfrom(4096)
        except socket.timeout:
            continue
        local.append((time.monotonic() - start) * 1000.0)
    sock.close()
    with lock:
        stats.extend(local)


def worker_tcp(port, deadline, stats, lock):
    local = []
    while time.monotonic() < deadline:
        start = time.monotonic()
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            sock.close()
        except OSError:
            continue
        local.append((time.monotonic() - start) * 1000.0)
    with lock:
        stats.extend(local)


def main():
    ap = argparse.ArgumentParser(description="UDP 查询 / TCP 建连客户端（应用层自测真值）")
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--port", type=int, default=5353)
    ap.add_argument("--duration", type=float, default=20.0)
    ap.add_argument("--tcp", action="store_true", help="TCP 建连模式（配合 tc netem）")
    args = ap.parse_args()

    stats = []
    lock = threading.Lock()
    deadline = time.monotonic() + args.duration
    worker = worker_tcp if args.tcp else worker_udp
    threads = [threading.Thread(target=worker,
                                 args=(args.port, deadline, stats, lock))
               for _ in range(args.threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    stats.sort()
    summary = {
        "queries": len(stats),
        "avg_ms": sum(stats) / len(stats) if stats else 0.0,
        "p99_ms": stats[int(len(stats) * 0.99)] if stats else 0.0,
    }
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
