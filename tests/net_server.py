#!/usr/bin/env python3
"""场景6 模拟负载：UDP DNS 风格服务端（环回 127.0.0.1）

用法：python3 tests/net_server.py [--port P] [--delay-ms D] [--duration S] [--tcp]
行为：UDP——recvfrom(查询) → sleep(D) → sendto(应答)，--delay-ms 即"服务端处理延迟"注入；
     TCP——listen+accept 循环（建连在 SYN-ACK 即完成，延迟注入用 tc netem，见开发指南 §六.3）。
退出：--duration 秒到时自然退出；打印自测摘要 JSON（真值：处理了多少查询/连接）。
"""
import argparse
import json
import socket
import time


def serve_udp(port, delay_ms, deadline):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", port))
    sock.settimeout(0.5)
    served = 0
    while deadline is None or time.monotonic() < deadline:
        try:
            data, addr = sock.recvfrom(4096)
        except socket.timeout:
            continue
        if delay_ms:
            time.sleep(delay_ms / 1000.0)
        sock.sendto(b"resp:" + data, addr)
        served += 1
    sock.close()
    return served


def serve_tcp(port, deadline):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    sock.listen(64)
    sock.settimeout(0.5)
    served = 0
    while deadline is None or time.monotonic() < deadline:
        try:
            conn, _ = sock.accept()
        except socket.timeout:
            continue
        conn.close()
        served += 1
    sock.close()
    return served


def main():
    ap = argparse.ArgumentParser(description="UDP DNS 风格 / TCP 模拟服务端")
    ap.add_argument("--port", type=int, default=5353)
    ap.add_argument("--delay-ms", type=float, default=0.0)
    ap.add_argument("--duration", type=float, default=0, help="0 = 一直运行")
    ap.add_argument("--tcp", action="store_true", help="TCP 建连模式（配合 tc netem）")
    args = ap.parse_args()

    deadline = time.monotonic() + args.duration if args.duration else None
    if args.tcp:
        served = serve_tcp(args.port, deadline)
    else:
        served = serve_udp(args.port, args.delay_ms, deadline)
    print(json.dumps({"served": served, "delay_ms": args.delay_ms,
                      "tcp": args.tcp}))


if __name__ == "__main__":
    main()
