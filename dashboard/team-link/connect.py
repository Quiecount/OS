#!/usr/bin/python3 -I
"""OSMedic 团队采集端，复用已安装 RPM 的 HTTPS 和采集协议。"""
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import ssl
import sys
from getpass import getpass
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, HTTPSHandler, ProxyHandler


def address(value):
    host = value.strip().removeprefix("https://").rstrip("/")
    ip, sep, port = host.partition(":")
    ip = ipaddress.IPv4Address(ip)
    if ip.is_multicast or ip.is_unspecified or ip == ipaddress.IPv4Address("255.255.255.255"):
        raise ValueError("请填写有效的中心 IPv4 地址")
    if not sep:
        port = "18766"
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("端口应为 1 到 65535 之间的数字")
    return f"https://{ip}:{int(port)}"


def connect(lib, state, cert):
    sys.path.insert(0, str(lib))
    from dashboard.agent import Agent, NoRedirect, readiness
    from dashboard.devices import write_private
    os.umask(0o077)
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = (state / "connect.lock").open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit("已有采集端在运行，请先在原窗口按 Ctrl+C。")
    ready, problem = readiness()
    if not ready:
        sys.exit(problem)
    config_path = state / "config.json"
    last = json.loads(config_path.read_text()).get("address") if config_path.exists() else None
    print("OSMedic · 设备连接    默认端口 18766")
    if last:
        print(f"上次连接 {last}，直接回车可沿用。")
    context = ssl.create_default_context(cafile=str(cert))
    opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=context))
    while True:
        value = input("主服务器 IPv4 或 IPv4:端口 > ").strip()
        try:
            url = address(value or last or "")
            try:
                with opener.open(url + "/", timeout=6):
                    raise ValueError("该端口不是采集端口，请核对端口号")
            except HTTPError as exc:
                if exc.code != 404:
                    raise
            break
        except (OSError, ValueError, URLError) as exc:
            print(f"连接未通过，请检查地址、防火墙和证书，再重试。{exc}")
    print("已验证中心证书。")
    identity = state / "identity.json"
    known = identity.exists() and bool(json.loads(identity.read_text()).get("device"))
    config = {"address": url, "ca": str(cert), "code": ""}
    if not known:
        config["code"] = getpass("首次接入，请输入面板生成的 10 分钟一次性接入码（不回显）> ").strip()
        if not config["code"]:
            sys.exit("首次连接需要接入码。")
    agent = Agent(config, state)
    try:
        agent.step()
    except HTTPError as exc:
        if exc.code in (401, 403):
            sys.exit("身份未获中心认可，请核实中心设备记录。" if known else "接入码无效或已过期，请重新生成。")
        raise
    config["code"] = ""
    write_private(config_path, config)
    print(f"已连接 {url}，中心现在可发起采集。保持终端打开，按 Ctrl+C 断开。", flush=True)
    agent.run()


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("请运行 sudo /usr/local/bin/osmedic-connect")
    for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "all_proxy"):
        os.environ.pop(key, None)
    try:
        connect(Path("/usr/libexec/osmedic-agent"), Path("/var/lib/osmedic-team-test"),
                Path("/etc/osmedic-team/ca.crt"))
    except (KeyboardInterrupt, EOFError):
        print("\n已退出连接。")
    except (OSError, ValueError, URLError) as error:
        sys.exit(f"未完成连接，请核对中心状态或重新输入地址。{error}")
