"""统一启动器。设备凭据只留在虚拟机。"""
import argparse
import base64
import fcntl
from getpass import getpass
from hashlib import sha256
import ipaddress
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
from threading import Thread
from urllib.error import HTTPError

from report.agent_model import Models
from report.llm_review import DEFAULT_BASE as GLM_BASE

from . import __main__ as center
from .agent import Agent, CONFIG, STATE, readiness
from .devices import write_private
from .viewer import reader, viewer_server

HOME = Path("/var/lib/osmedic-unified")
TEAM = Path("/var/lib/osmedic-team-test")
CERT = Path("/etc/osmedic-team/ca.crt")


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def lock(folder, name):
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle = (folder / name).open("a")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        return None
    return handle


def configure_model(state, update):
    """沿用网页配置。旧启动器密钥仅作为未保存网页设置时的兼容来源。"""
    path = state / "devices" / "assistant" / "model.json"
    legacy = HOME / "glm.key"
    if path.is_file() and not update:
        return
    if update:
        if path.is_file() and Models(path).current["base"].rstrip("/") != GLM_BASE:
            print("当前模型使用其他服务。请在网页中切换服务并保存密钥。")
            return
        value = getpass("输入 GLM API Key 后回车，直接回车保留当前设置\n").strip()
        if value:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            models = Models(path)
            settings = models.current.copy() if path.is_file() else dict(
                base=GLM_BASE, model="glm-4-flash", stream=True, tools=True)
            models.configure(dict(settings, key=value), save=True)
            return
    if not path.is_file() and legacy.is_file():
        os.environ.update(OSMEDIC_LLM_API_KEY=legacy.read_text().strip(),
                          OSMEDIC_LLM_BASE_URL=GLM_BASE, OSMEDIC_LLM_MODEL="glm-4-flash")


def host(args):
    ip = str(ipaddress.IPv4Address(args.ip))
    state = HOME / "team-link" if args.state == "new" else Path(args.state)
    if not state.is_absolute() or ".." in state.parts:
        sys.exit("中心数据目录必须为绝对路径")
    ca = state / "authority/ca.crt"
    if (args.state != "new" or (state / "devices").exists()) and not ca.is_file():
        sys.exit("未找到原中心证书，请核对原 stateDir。已取消启动。")
    pin = sha256(ca.read_bytes()).hexdigest() if ca.exists() else "new"
    subprocess.run(["bash", "dashboard/team-link/prepare.sh", ip, str(state), pin, "cert-only"], check=True)
    print("OSMEDIC_CA " + base64.b64encode(ca.read_bytes()).decode(), flush=True)
    configure_model(state, args.configure_ai)
    issued = state / "issued" / ip
    sys.argv = ["dashboard", "--port", "18765", "--state-dir", str(state / "devices"),
                "--agent-host", "127.0.0.1", "--agent-port", "18766",
                "--agent-address", f"https://{ip}:18766", "--agent-cert", str(issued / "center.crt"),
                "--agent-key", str(issued / "center.key")]
    center.main()


def display(config, identity, agent=None):
    with viewer_server(18767, reader(config, identity), HOME / "self-agent") as server:
        print(f"OSMEDIC_VIEW http://127.0.0.1:18767/#view={server.view_key}", flush=True)
        if agent is None:
            server.serve_forever()
        else:
            Thread(target=server.serve_forever, daemon=True).start()
            agent.run()


def connect_agent(agent):
    if agent.credentials["device"]:
        try:
            return agent.step()
        except HTTPError as error:
            if error.code != 401:
                raise
            print("中心未认可原登记。请核对主机地址，确认重新接入后输入新码。")
    code = getpass("请输入主机生成的一次性接入码，直接回车取消\n").strip()
    if not code:
        sys.exit("已取消接入，原身份未更改。")
    agent.enroll(code)
    return agent.step()


def client(args, service):
    if service:
        print("系统采集服务已运行，仅启动查看面板。")
        return display(read(CONFIG), read(STATE / "identity.json"))
    guard = lock(TEAM, "connect.lock")
    config_path = TEAM / "config.json"
    identity_path = TEAM / "identity.json"
    if not guard:
        print("原连接仍在运行，仅启动查看面板。请保留原连接窗口。")
        return display(read(config_path), read(identity_path))
    with guard:
        saved = read(config_path) if config_path.exists() else {}
        url = saved.get("address")
        if args.ip != "auto":
            url = f"https://{ipaddress.IPv4Address(args.ip)}:18766"
        if not url:
            sys.exit("首次接入请在启动器填写主机 Windows IPv4。")
        if args.ca:
            pem = base64.b64decode(args.ca, validate=True)
            if pem.count(b"BEGIN CERTIFICATE") != 1:
                sys.exit("请选择主机导出的单个 CA 证书。")
            ssl.create_default_context(cadata=pem.decode("ascii"))
            if CERT.exists() and CERT.read_bytes().strip() != pem.strip():
                sys.exit("中心证书已改变，未覆盖旧证书。请核对主机和数据目录。")
            if not CERT.exists():
                CERT.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                CERT.write_bytes(pem)
        if not CERT.is_file():
            sys.exit("请先从主机获取 team-ca.crt，放到启动器旁。")
        config = {"address": url, "ca": str(CERT), "code": ""}
        agent = Agent(config, TEAM)
        connect_agent(agent)
        write_private(config_path, config)
        print("已连接到 " + url + "，请保留此窗口。")
        display(config, agent.credentials, agent)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=["host", "client"])
    parser.add_argument("ip")
    parser.add_argument("--state", default="new")
    parser.add_argument("--ca")
    parser.add_argument("--configure-ai", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    for key in list(os.environ):
        if key.lower().endswith("_proxy"):
            del os.environ[key]
    ready, problem = readiness()
    if not ready:
        sys.exit(problem)
    guard = lock(HOME, "role.lock")
    if not guard:
        sys.exit("统一启动器已运行，切换身份前请在原窗口按 Ctrl+C。")
    with guard:
        (HOME / "output").mkdir(exist_ok=True)
        service = subprocess.run(["systemctl", "is-active", "--quiet", "osmedic-agent"]).returncode == 0
        if args.role == "client":
            return client(args, service)
        connection = None if service else lock(TEAM, "connect.lock")
        if not connection:
            sys.exit("原接入端仍在运行，请先结束原连接再切换主机。")
        with connection:
            host(args)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except HTTPError as error:
        sys.exit(f"主机返回 HTTP {error.code}，请核对接入码、主机版本和设备登记。")
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"启动失败，请检查连接、权限和证书。{error}")
