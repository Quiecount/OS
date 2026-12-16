"""通过已登记的设备身份，向本机提供中心的只读诊断视图。"""
import argparse
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import secrets
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request

from .__main__ import Handler, STATIC
from .agent import Center


class ViewerHandler(Handler):
    def do_POST(self):
        self.json(405, {"error": "此面板只允许查看"})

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
        if url.path != "/api/self":
            self.json(404, {"error": "接口不存在"})
            return
        key = self.headers.get("X-View-Key", "")
        if not key.isascii() or not secrets.compare_digest(key, self.server.view_key):
            self.json(403, {"error": "请重新打开接入终端显示的只读链接"})
            return
        query = parse_qs(url.query, keep_blank_values=True)
        if set(query) - {"session"} or len(query.get("session", [])) > 1:
            self.json(400, {"error": "无效的会话选择"})
            return
        try:
            result = self.server.read_view(query.get("session", [None])[0])
        except HTTPError as error:
            message = {404: "中心尚未启用接入端查看，请联系主机更新版本",
                       401: "中心未认可设备身份，请重新连接采集端",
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

    def read_view(session):
        body = json.dumps({"session": session}).encode()
        headers = {"Authorization": "Bearer " + credentials["token"], "X-Device": credentials["device"],
                   "Content-Type": "application/json"}
        request = Request(center.address + "/agent/view", data=body, headers=headers)
        with center.opener.open(request, timeout=8) as response:
            return json.loads(response.read(16 * 1024 * 1024))

    return read_view


def viewer_server(port, read_view):
    server = ThreadingHTTPServer(("127.0.0.1", port), ViewerHandler)
    server.view_key = secrets.token_urlsafe(32)
    server.read_view = read_view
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
        with viewer_server(args.port, read_view) as server:
            print(f"本机只读面板 http://127.0.0.1:{server.server_port}/#view={server.view_key}", flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    except (KeyError, OSError, ValueError) as error:
        parser.exit(1, f"请确认采集端已连接且有权读取本机配置。{error}\n")


if __name__ == "__main__":
    main()
