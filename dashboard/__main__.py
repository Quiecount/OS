"""Loopback HTTP server for the osmedic dashboard."""
import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
from urllib.parse import urlsplit

from .capture import Dashboard, LOADERS, ROOT

STATIC = Path(__file__).with_name("static")
RULES_DIR = ROOT / "analysis" / "rules"
MAX_UPLOAD = 256 * 1024 * 1024


def load_rules_conf():
    """解析 analysis/rules/*.conf（key=value，# 注释）→ {场景: {参数: 值}}。

    场景页「判定规则」面板数据源；数值尽量转 int/float，目录缺失返回空 dict。
    """
    rules = {}
    if not RULES_DIR.is_dir():
        return rules
    for path in sorted(RULES_DIR.glob("*.conf")):
        scene = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip()
            if not line or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key, value = key.strip(), value.strip()
            try:
                scene[key] = int(value)
            except ValueError:
                try:
                    scene[key] = float(value)
                except ValueError:
                    scene[key] = value
        rules[path.stem] = scene
    return rules

def trusted_host(host):
    try:
        parsed = urlsplit("//" + host)
        return parsed.hostname in {"localhost", "127.0.0.1"} and parsed.netloc == host and "@" not in host
    except ValueError:
        return False


class Handler(BaseHTTPRequestHandler):
    timeout = 10
    web_files = {
        "/": ("index.html", "text/html; charset=utf-8"),
        "/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
        "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
    }

    def reply(self, status, body, content_type, extra=()):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in extra:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def json(self, status, value):
        body = json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
        self.reply(status, body, "application/json; charset=utf-8")

    def authorized(self, write=False):
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin")
        if not trusted_host(host) or (write and origin and origin != f"http://{host}"):
            self.close_connection = True
            self.json(HTTPStatus.FORBIDDEN, {"error": "请从本机的端口转发地址访问"})
            return False
        return True

    def do_GET(self):
        if not self.authorized():
            return
        url = urlsplit(self.path)
        path = url.path
        if path in self.web_files:
            name, content_type = self.web_files[path]
            self.reply(HTTPStatus.OK, (STATIC / name).read_bytes(), content_type)
        elif path == "/favicon.ico":
            self.reply(HTTPStatus.NO_CONTENT, b"", "image/x-icon")
        elif path == "/api/state":
            self.json(HTTPStatus.OK, self.server.dashboard.snapshot())
        elif path == "/api/rules":
            self.json(HTTPStatus.OK, {"rules": load_rules_conf()})
        elif path == "/api/history":
            self.json(HTTPStatus.OK, {"sessions": self.server.dashboard.history()})
        elif path == "/api/diagnosis":
            report = self.server.dashboard.diagnosis()
            if report is None:
                self.json(HTTPStatus.NOT_FOUND, {"error": "诊断报告尚未生成"})
            elif url.query == "download=1":
                filename = "osmedic-diagnosis.txt"
                self.reply(HTTPStatus.OK, report["text"].encode("utf-8"),
                           "text/plain; charset=utf-8",
                           (("Content-Disposition", f'attachment; filename="{filename}"'),))
            else:
                self.json(HTTPStatus.OK, report)
        elif path in {"/api/export", "/api/report"}:
            is_report = path == "/api/report"
            capture = self.server.dashboard.download("report" if is_report else "events")
            if capture:
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json" if is_report else "application/x-ndjson")
                self.send_header("Content-Length", str(capture.stat().st_size))
                filename = "osmedic-report.json" if is_report else "osmedic-events.jsonl"
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                with capture.open("rb") as stream:
                    shutil.copyfileobj(stream, self.wfile)
            else:
                self.json(HTTPStatus.NOT_FOUND, {"error": "当前没有可导出的记录"})
        else:
            self.json(HTTPStatus.NOT_FOUND, {"error": "页面不存在"})

    def do_POST(self):
        if not self.authorized(write=True):
            return
        path = urlsplit(self.path).path
        dashboard = self.server.dashboard
        if path not in {"/api/start", "/api/stop", "/api/replay", "/api/diagnosis"}:
            self.json(HTTPStatus.NOT_FOUND, {"error": "接口不存在"})
            return
        try:
            limit = MAX_UPLOAD if path == "/api/replay" else 1024
            length = int(self.headers.get("Content-Length", "0"))
            content_type = self.headers.get_content_type()
            if path == "/api/replay" and content_type == "application/json":
                # 会话回放：场景页「历史诊断」点击载入历史采集
                if not 0 < length <= 1024:
                    raise ValueError("请求格式或文件大小无效")
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict) or not isinstance(body.get("session"), str):
                    raise ValueError("无效请求")
                dashboard.replay_session(body["session"])
            elif path == "/api/replay":
                if content_type != "application/octet-stream" or not 0 < length <= limit:
                    raise ValueError("请求格式或文件大小无效")
                dashboard.replay(self.rfile, length)
            else:
                if content_type != "application/json" or not 0 < length <= limit:
                    raise ValueError("请求格式或文件大小无效")
                payload = self.rfile.read(length)
                if len(payload) != length:
                    raise ValueError("请求内容不完整")
                body = json.loads(payload)
                if not isinstance(body, dict):
                    raise ValueError("无效请求")
                if path == "/api/start":
                    scene, duration = body.get("scene"), body.get("duration")
                    if scene not in ("all", *LOADERS) or type(duration) is not int or not 5 <= duration <= 300:
                        raise ValueError("请选择场景和 5–300 秒内的采集时长")
                    dashboard.start(scene, duration)
                elif path == "/api/stop":
                    dashboard.stop()
                else:
                    dashboard.start_diagnosis(body.get("session"))
                    self.json(HTTPStatus.ACCEPTED, {"ok": True})
                    return
            self.json(HTTPStatus.OK, {"ok": True})
        except RuntimeError as error:
            self.json(HTTPStatus.CONFLICT, {"error": str(error)})
        except (OSError, ValueError, RecursionError) as error:
            self.json(HTTPStatus.BAD_REQUEST, {"error": str(error)})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--baseline", type=Path, help="新版 analysis/baseline.py 生成的基线 JSON")
    args = parser.parse_args()
    baseline = args.baseline.resolve() if args.baseline else None
    if baseline and not baseline.is_file():
        parser.error("指定的基线文件不存在")
    dashboard = Dashboard(baseline)
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as httpd:
        httpd.dashboard = dashboard
        print(f"osmedic dashboard http://127.0.0.1:{httpd.server_port}", flush=True)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            dashboard.stop()


if __name__ == "__main__":
    main()
