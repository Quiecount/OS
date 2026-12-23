"""OpenEuler collector service. The center can request only the installed probes."""

import argparse
from getpass import getpass
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import socket
import ssl
from threading import Lock, Thread
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPSHandler, HTTPRedirectHandler, Request, build_opener

from .__main__ import address_parts
from .capture import Dashboard, LOADERS, ROOT, Session, stream_scene
from .devices import DISK_RESERVE, LEGACY_CAPTURE, MAX_BATCH, MAX_CAPTURE, MIB, write_private


CONFIG = Path("/etc/osmedic-agent/config.json")
STATE = Path("/var/lib/osmedic-agent")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Center:
    def __init__(self, address, ca_file=None):
        self.address = address_parts(address).geturl().rstrip("/")
        self.opener = build_opener(NoRedirect(), HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)))

    def post(self, path, token, value, device="", query=None):
        binary = isinstance(value, bytes)
        url = self.address + "/agent/" + path + ("?" + urlencode(query) if query else "")
        body = value if binary else json.dumps(value, ensure_ascii=False).encode("utf-8")
        request = Request(url, data=body, headers={"Authorization": "Bearer " + token,
                          "X-Device": device, "Content-Type": "application/x-ndjson" if binary else "application/json"})
        with self.opener.open(request, timeout=8) as response:
            return json.loads(response.read(128 * 1024))


def readiness():
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return False, "采集服务需要加载 eBPF 的权限"
    if not Path("/sys/kernel/btf/vmlinux").is_file():
        return False, "当前内核缺少 BTF 文件"
    missing = [item for item in LOADERS.values() if not os.access(ROOT / "build" / item, os.X_OK)]
    if missing or not shutil.which("stdbuf"):
        return False, "采集器或运行依赖缺失：" + "、".join(missing or ["stdbuf"])
    return True, ""


class Capture:
    def __init__(self, folder, job, collect):
        self.log = folder / "pending.jsonl"
        self.lock = Lock()
        self.session = Session(folder, "live", job["scene"], None)
        self.offset = job["offset"]
        # 旧中心未下发容量，超过 128 MiB 后会拒收，不能盲目扩容。
        self.limit = min(job.get("max_bytes", LEGACY_CAPTURE), MAX_CAPTURE)
        self.check_space_at = 0
        self.full = False
        self.collect = collect
        self.job = job
        interrupted = self.log.exists() or self.offset > 0
        self.log.touch()
        if interrupted:
            self.session.problems["agent"] = "采集端重启，已保留可恢复的记录"
        self.worker = None if interrupted else Thread(target=self.run, daemon=True)
        if self.worker:
            self.worker.start()

    def run(self):
        scenes = list(LOADERS) if self.session.scene == "all" else [self.session.scene]
        workers = [Thread(target=self.collect, args=(self.session, scene, self.job["duration"], self.append),
                          daemon=True) for scene in scenes]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()

    def append(self, record, row, scene):
        if stream_scene(row) != scene:
            with self.session.lock:
                self.session.read_errors += 1
            return
        with self.lock, self.log.open("ab", buffering=0) as stream:
            if self.full:
                return
            position = stream.tell()
            problem = None
            if position + len(record) > self.limit:
                hint = "请升级主机端" if self.limit == LEGACY_CAPTURE else "请缩短时长或分场景采集"
                problem = f"单次采集达到 {self.limit // MIB} MiB，已保留完整记录行。{hint}"
            elif position >= self.check_space_at:
                if shutil.disk_usage(self.log).free < DISK_RESERVE + 2 * MAX_BATCH:
                    problem = "接入端磁盘空间不足，已停止并保留已有记录"
                self.check_space_at = position + MAX_BATCH
            if problem:
                self.full = True
                with self.session.lock:
                    self.session.problems["agent"] = problem
                self.session.stop_requested.set()
                return
            stream.write(record)

    def upload(self, api, token, device):
        with self.lock, self.log.open("rb") as stream:
            stream.seek(self.offset)
            payload = stream.read(MAX_BATCH)
        if payload:
            payload = payload[:payload.rfind(b"\n") + 1]
            if not payload:
                raise OSError("待上传文件中没有完整记录")
            reply = api.post("batch", token, payload, device,
                             {"session": self.job["id"], "offset": self.offset})
            if reply.get("offset") != self.offset + len(payload):
                raise OSError("中心确认的上传偏移不匹配")
            self.offset = reply["offset"]
            return True
        if self.worker and self.worker.is_alive():
            return False
        # The writer can finish between reading and checking its thread state.
        if self.log.stat().st_size > self.offset:
            return True
        with self.session.lock:
            result = {"session": self.job["id"], "offset": self.offset, "read_errors": self.session.read_errors,
                      "problems": {key: str(value)[-700:] for key, value in self.session.problems.items()}}
        api.post("finish", token, result, device)
        return False


class Agent:
    def __init__(self, config, folder, collect=None, health=readiness):
        self.config = config
        self.folder = folder
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.api = Center(config["address"], config.get("ca"))
        self.identity = folder / "identity.json"
        self.credentials = json.loads(self.identity.read_text(encoding="utf-8")) if self.identity.exists() else {
            "token": secrets.token_urlsafe(32), "device": "",
        }
        if not self.identity.exists():
            write_private(self.identity, self.credentials)
        self.collect = Dashboard(None).collect if collect is None else collect
        self.health = health
        self.capture = None

    def enroll(self, code):
        # 重新登记须换用新凭据。接入码错误或中心不可达时不改动旧身份。
        token = secrets.token_urlsafe(32) if self.credentials["device"] else self.credentials["token"]
        reply = self.api.post("enroll", code, {"token": token, "hostname": socket.gethostname(),
                                               "kernel": platform.release()})
        credentials = {"device": reply["device"], "token": token}
        write_private(self.identity, credentials)
        self.credentials = credentials

    def step(self):
        if not self.credentials["device"]:
            self.enroll(self.config["code"])
        token, device = self.credentials["token"], self.credentials["device"]
        ready, problem = self.health()
        job = self.api.post("poll", token, {"ready": ready, "problem": problem}, device)["job"]
        if job is None or (self.capture and self.capture.job["id"] != job["id"]):
            self.clear()
        if job is None:
            return 8
        if self.capture is None:
            self.start(job, ready, problem)
        if job["stop"]:
            self.capture.session.stop_requested.set()
        self.capture.offset = job["offset"]
        # Give heartbeats and stop signals a turn even for a large backlog.
        until = monotonic() + 2
        while monotonic() < until and self.capture.upload(self.api, token, device):
            pass
        return 1

    def start(self, job, ready, problem):
        identifier = job.get("id")
        limit = job.get("max_bytes", LEGACY_CAPTURE)
        scene, duration, offset = job.get("scene"), job.get("duration"), job.get("offset")
        if (not isinstance(identifier, str) or not re.fullmatch(r"session-[a-zA-Z0-9_]{1,40}", identifier)
                or scene not in ("all", *LOADERS) or type(duration) is not int or not 5 <= duration <= 300
                or type(limit) is not int or limit < MAX_BATCH
                or type(offset) is not int or not 0 <= offset <= min(limit, MAX_CAPTURE)
                or type(job.get("stop")) is not bool):
            raise ValueError("中心发来的采集任务无效")
        work = self.folder / identifier
        work.mkdir(mode=0o700, exist_ok=True)
        # Finished jobs or captures abandoned by the center can be removed after reconnect.
        for old in self.folder.glob("session-*"):
            if old != work and old.is_dir() and not old.is_symlink():
                shutil.rmtree(old)
        def run_probe(session, scene, duration, sink):
            if not ready:
                with session.lock:
                    session.problems[scene] = problem
            elif not job["stop"]:
                self.collect(session, scene, duration, sink)
        self.capture = Capture(work, job, run_probe)

    def clear(self):
        if self.capture:
            self.capture.session.stop_requested.set()
            if self.capture.worker:
                self.capture.worker.join(timeout=6)
                if self.capture.worker.is_alive():
                    raise OSError("正在停止上一项采集")
            shutil.rmtree(self.capture.session.folder, ignore_errors=True)
            self.capture = None

    def run(self):
        reported = None
        while True:
            try:
                delay = self.step()
            except (URLError, OSError, ValueError, KeyError) as error:
                fault = f"中心返回 HTTP {error.code}" if isinstance(error, HTTPError) else str(error)
                if isinstance(error, HTTPError) and error.code == 401:
                    fault = "原登记已失效。请核对中心地址，退出接入端后重新启动并输入新接入码。"
                if fault != reported:
                    print(f"采集端连接异常：{fault}", flush=True)
                reported, delay = fault, 5
            else:
                if reported:
                    print("采集端已恢复连接", flush=True)
                reported = None
            sleep(delay)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=CONFIG)
    parser.add_argument("--state", type=Path, default=STATE)
    commands = parser.add_subparsers(dest="command", required=True)
    configure = commands.add_parser("configure", help="填写中心地址和一次性接入码")
    configure.add_argument("--server", required=True)
    configure.add_argument("--ca", help="可选的团队 CA 证书 PEM 路径")
    commands.add_parser("run", help="运行采集端")
    args = parser.parse_args()
    try:
        if args.command == "configure":
            Center(args.server, args.ca)
            code = getpass("一次性接入码（已注册设备可留空）: ").strip()
            if not code and not (args.state / "identity.json").is_file():
                raise ValueError("首次接入必须填写接入码")
            args.config.parent.mkdir(parents=True, exist_ok=True)
            write_private(args.config, {"address": args.server, "code": code, "ca": args.ca})
        else:
            config = json.loads(args.config.read_text(encoding="utf-8"))
            Agent(config, args.state).run()
    except (OSError, ValueError) as error:
        parser.exit(1, str(error) + "\n")


if __name__ == "__main__":
    main()
