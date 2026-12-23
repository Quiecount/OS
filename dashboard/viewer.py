"""用已登记的身份读取本机诊断，并在获授权时提供接入端本地问答。"""
import argparse
import hashlib
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import secrets
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request

from .__main__ import Handler, STATIC
from .agent import Center
from .assistant import Assistant


class ViewerHandler(Handler):
    def allow_view(self):
        key = self.headers.get("X-View-Key", "")
        if key.isascii() and secrets.compare_digest(key, self.server.view_key):
            return True
        self.json(403, {"error": "请重新打开接入终端显示的本机链接"})
        return False

    def do_POST(self):
        if not self.authorized(write=True):
            return
        url = urlsplit(self.path)
        if not url.path.startswith("/api/agent/") or not self.server.assistant:
            self.json(405, {"error": "接入端不能执行此操作"})
        elif self.allow_view():
            self.server.assistant.route(self, url, True)

    def do_GET(self):
        if not self.authorized():
            return
        url = urlsplit(self.path)
        if url.path == "/":
            html = (STATIC / "index.html").read_bytes().replace(b"<body>", b'<body data-viewer="true">')
            self.reply(200, html, "text/html; charset=utf-8")
            return
        if url.path in self.web_files or url.path == "/favicon.ico":
            super().do_GET()
            return
        if url.path.startswith("/api/agent/") and self.server.assistant:
            if self.allow_view():
                self.server.assistant.route(self, url, False)
            return
        if url.path != "/api/self":
            self.json(404, {"error": "接口不存在"})
            return
        if not self.allow_view():
            return
        query = parse_qs(url.query, keep_blank_values=True)
        if set(query) - {"session"} or len(query.get("session", [])) > 1:
            self.json(400, {"error": "无效的会话选择"})
            return
        try:
            result = self.server.read_view(query.get("session", [None])[0])
        except HTTPError as error:
            message = {404: "中心尚未启用接入端查看，请联系主机更新版本",
                       401: "中心未认可原登记。请核对主机地址，退出并重启接入端，按提示输入新接入码",
                       400: "会话不可用，请切回最新采集"}.get(error.code, "中心读取失败")
            self.json(502, {"error": message})
        except (OSError, ValueError):
            self.json(502, {"error": "暂时无法同步，请检查中心地址、证书和网络"})
        else:
            self.json(200, result)

    def log_message(self, *args):
        pass


def reader(config, credentials):
    center = Center(config["address"], config.get("ca"))
    if not center.address.startswith("https://"):
        raise ValueError("只读同步需要经过证书校验的 HTTPS 中心")

    def request(path, payload):
        body = json.dumps(payload).encode()
        headers = {"Authorization": "Bearer " + credentials["token"], "X-Device": credentials["device"],
                   "Content-Type": "application/json"}
        req = Request(center.address + "/agent/" + path, data=body, headers=headers)
        with center.opener.open(req, timeout=8 if path == "view" else 60) as response:
            return json.loads(response.read(16 * 1024 * 1024))

    def read_view(session):
        return request("view", {"session": session})

    def evidence(payload):
        try:
            return request("evidence", payload)
        except HTTPError as error:
            if error.code in (401, 403):
                raise PermissionError("设备或会话未授权") from None
            raise ValueError("中心未提供此项测量，请检查版本与采集状态") from None
        except (OSError, ValueError):
            raise ValueError("取证失败，请检查中心连接") from None

    read_view.evidence = evidence
    read_view.scope = hashlib.sha256((credentials["device"] + ":" + credentials["token"]).encode()).hexdigest()
    return read_view


def viewer_server(port, read_view, agent_root=None):
    server = ThreadingHTTPServer(("127.0.0.1", port), ViewerHandler)
    server.view_key = secrets.token_urlsafe(32)
    server.read_view = read_view
    server.assistant = Assistant(agent_root / read_view.scope, read_view.evidence) if agent_root else None
    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=18767)
    parser.add_argument("--service", action="store_true", help="读取 systemd 采集服务的身份")
    args = parser.parse_args()
    state = Path("/var/lib/osmedic-agent" if args.service else "/var/lib/osmedic-team-test")
    config = Path("/etc/osmedic-agent/config.json") if args.service else state / "config.json"
    try:
        identity = json.loads((state / "identity.json").read_text(encoding="utf-8"))
        if not identity.get("device") or not identity.get("token"):
            raise ValueError("请先完成设备登记")
        read_view = reader(json.loads(config.read_text(encoding="utf-8")), identity)
        with viewer_server(args.port, read_view, state / "self-agent") as server:
            print(f"本机诊断面板 http://127.0.0.1:{server.server_port}/#view={server.view_key}", flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    except (KeyError, OSError, ValueError) as error:
        parser.exit(1, f"请确认采集端已连接且有权读取本机配置。{error}\n")


if __name__ == "__main__":
    main()
