"""Loopback HTTP server for the osmedic dashboard."""
import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from contextlib import closing
import ssl
from threading import Thread
from urllib.parse import parse_qs, urlsplit

from .capture import Dashboard, LOADERS, OUTPUT, ROOT
from .devices import Devices, MAX_BATCH, MAX_CAPTURE
from .assistant import Assistant

STATIC = Path(__file__).with_name("static")
RULES_DIR = ROOT / "analysis" / "rules"
MAX_UPLOAD = MAX_CAPTURE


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
        "/osmedic.svg": ("osmedic.svg", "image/svg+xml"),
        "/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
        "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
        "/assistant.js": ("assistant.js", "text/javascript; charset=utf-8"),
        "/assistant.css": ("assistant.css", "text/css; charset=utf-8"),
    }

    def reply(self, status, body, content_type, extra=()):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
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

    def selected(self, query):
        identifier = parse_qs(query).get("device", ["local"])[0]
        try:
            return self.server.devices.dashboard_for(identifier)
        except KeyError:
            self.json(HTTPStatus.NOT_FOUND, {"error": "设备不存在"})
            return None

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
        elif path == "/api/devices":
            self.json(HTTPStatus.OK, self.server.devices.list())
        elif path == "/api/rules":
            self.json(HTTPStatus.OK, {"rules": load_rules_conf()})
        elif path.startswith("/api/agent/"):
            self.server.assistant.route(self, url, False)
        elif path.startswith("/api/"):
            dashboard = self.selected(url.query)
            if dashboard is not None:
                self.get_capture(path, url.query, dashboard)
        else:
            self.json(HTTPStatus.NOT_FOUND, {"error": "页面不存在"})

    def get_capture(self, path, query, dashboard):
        if path == "/api/state":
            self.json(HTTPStatus.OK, dashboard.snapshot())
        elif path == "/api/history":
            self.json(HTTPStatus.OK, {"sessions": dashboard.history()})
        elif path in {"/api/diagnosis", "/api/independent-analysis"}:
            independent = path == "/api/independent-analysis"
            report = dashboard.diagnosis(independent=independent)
            if report is None:
                self.json(HTTPStatus.NOT_FOUND, {"error": "诊断报告尚未生成"})
            elif parse_qs(query).get("download") == ["1"]:
                filename = "osmedic-independent-analysis.txt" if independent else "osmedic-diagnosis.txt"
                self.reply(HTTPStatus.OK, report["text"].encode("utf-8"),
                           "text/plain; charset=utf-8",
                           (("Content-Disposition", f'attachment; filename="{filename}"'),))
            else:
                self.json(HTTPStatus.OK, report)
        elif path in {"/api/export", "/api/report"}:
            is_report = path == "/api/report"
            capture = dashboard.download("report" if is_report else "events")
            if capture:
                size, records = capture
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json" if is_report else "application/x-ndjson")
                self.send_header("Content-Length", str(size))
                filename = "osmedic-report.json" if is_report else "osmedic-events.jsonl"
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                with closing(records):
                    chunk = bytearray()
                    for line in records:
                        chunk.extend(line)
                        if len(chunk) >= 65536:
                            self.wfile.write(chunk)
                            chunk.clear()
                    if chunk:
                        self.wfile.write(chunk)
            else:
                self.json(HTTPStatus.NOT_FOUND, {"error": "当前没有可导出的记录"})
        else:
            self.json(HTTPStatus.NOT_FOUND, {"error": "页面不存在"})

    def do_POST(self):
        if not self.authorized(write=True):
            return
        url = urlsplit(self.path)
        path = url.path
        if path.startswith("/api/agent/"):
            self.server.assistant.route(self, url, True)
            return
        if path == "/api/devices/remove":
            try:
                body = self.read_json(1024)
                if set(body) != {"device"} or not isinstance(body["device"], str):
                    raise ValueError("请指定一个接入端")
                assistant = getattr(self.server, "assistant", None)
                if assistant:
                    assistant.remove_device(self.server.devices, body["device"])
                else:
                    self.server.devices.remove(body["device"])
            except (ValueError, RecursionError):
                self.json(400, {"error": "只能移除指定的接入设备"})
            except KeyError:
                self.json(404, {"error": "设备不存在或已移除"})
            except RuntimeError as error:
                self.json(409, {"error": str(error)})
            except OSError:
                self.json(500, {"error": "无法保存登记变更，设备未移除。请检查存储空间和写入权限。"})
            else:
                self.json(200, {"ok": True})
            return
        if path == "/api/agent-access":
            try:
                body = self.read_json(1024)
                identifier = body.get("device")
                if not isinstance(identifier, str):
                    raise ValueError("请选择接入端")
                registry = self.server.devices
                if "policy" in body:
                    registry.set_access(identifier, body["policy"])
                self.json(200, {"policy": registry.access(identifier), "audit": registry.audit.summary(identifier)})
            except (ValueError, OSError, RecursionError):
                self.json(400, {"error": "接入端权限读取或保存失败"})
            return
        if path == "/api/enroll":
            try:
                body = self.read_json(1024)
                self.json(HTTPStatus.CREATED, self.server.devices.create_code(body.get("name")))
            except RuntimeError as error:
                self.json(HTTPStatus.CONFLICT, {"error": str(error)})
            except (ValueError, OSError, RecursionError) as error:
                self.json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
            return
        if path not in {"/api/start", "/api/stop", "/api/replay", "/api/diagnosis",
                        "/api/independent-analysis", "/api/followup"}:
            self.json(HTTPStatus.NOT_FOUND, {"error": "接口不存在"})
            return
        dashboard = self.selected(url.query)
        if dashboard is None:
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
                elif path in {"/api/diagnosis", "/api/independent-analysis"}:
                    # 每个任务固定一份主机配置，避免并发保存后跨服务混用地址与密钥。
                    assistant = getattr(self.server, "assistant", None)
                    config = assistant.models.current.copy() if assistant else None
                    dashboard.start_diagnosis(body.get("session"), independent=path == "/api/independent-analysis",
                                              config=config)
                    self.json(HTTPStatus.ACCEPTED, {"ok": True})
                    return
                else:
                    if not isinstance(body.get("incident"), str):
                        raise ValueError("请选择要排查的告警")
                    if parse_qs(url.query).get("device", ["local"])[0] != "local":
                        raise RuntimeError("继续排查仅支持本机设备")
                    dashboard.start_followup(body.get("session"), body["incident"])
                    self.json(HTTPStatus.ACCEPTED, {"ok": True})
                    return
            self.json(HTTPStatus.OK, {"ok": True})
        except RuntimeError as error:
            self.json(HTTPStatus.CONFLICT, {"error": str(error)})
        except (OSError, ValueError, RecursionError) as error:
            self.json(HTTPStatus.BAD_REQUEST, {"error": str(error)})

    def read_body(self, content_type, limit):
        length = int(self.headers.get("Content-Length", "0"))
        if self.headers.get_content_type() != content_type or not 0 < length <= limit:
            raise ValueError("请求格式或文件大小无效")
        payload = self.rfile.read(length)
        if len(payload) != length:
            raise ValueError("请求内容不完整")
        return payload

    def read_json(self, limit):
        body = json.loads(self.read_body("application/json", limit))
        if not isinstance(body, dict):
            raise ValueError("无效请求")
        return body


class AgentHandler(Handler):
    """The network-facing listener has no access to dashboard APIs."""

    def do_GET(self):
        self.json(HTTPStatus.NOT_FOUND, {"error": "接口不存在"})

    def do_POST(self):
        url = urlsplit(self.path)
        path = url.path
        if self.headers.get("Origin") or path not in {"/agent/enroll", "/agent/poll", "/agent/batch", "/agent/finish", "/agent/view", "/agent/evidence"}:
            self.json(HTTPStatus.NOT_FOUND, {"error": "接口不存在"})
            return
        scheme, _, token = self.headers.get("Authorization", "").partition(" ")
        try:
            if scheme != "Bearer" or not 1 <= len(token) <= 128:
                raise PermissionError("采集端身份无效")
            if path == "/agent/enroll":
                body = self.read_json(2048)
                identifier = self.server.devices.register(token, body.get("token"), body.get("hostname"), body.get("kernel"))
                self.json(HTTPStatus.OK, {"device": identifier})
                return
            query = parse_qs(url.query)
            identifier = self.headers.get("X-Device", "")
            device = self.server.devices.authenticate(identifier, token)
            if path == "/agent/evidence":
                if url.query:
                    raise ValueError("只能查询本设备")
                data = self.server.devices.evidence_for(identifier, device, self.read_json(2048))
                self.json(200, data)
                return
            if path == "/agent/view":
                body = self.read_json(512)
                if url.query or set(body) - {"session"}:
                    raise ValueError("只允许选择本机采集记录")
                view = device.read_view(body.get("session"))
                view.update(self.server.devices.view_identity(identifier))
                self.json(HTTPStatus.OK, view)
                return
            if path == "/agent/batch":
                identifier = query.get("session", [""])[0]
                offset = int(query.get("offset", ["-1"])[0])
                if not 0 <= offset <= MAX_CAPTURE:
                    raise ValueError("采集偏移无效")
                payload = self.read_body("application/x-ndjson", MAX_BATCH)
                self.json(HTTPStatus.OK, {"offset": device.ingest(identifier, offset, payload)})
                return
            body = self.read_json(12288)
            if path == "/agent/poll":
                ready, problem = body.get("ready"), body.get("problem", "")
                if type(ready) is not bool or not isinstance(problem, str) or len(problem) > 500:
                    raise ValueError("无效的心跳")
                self.json(HTTPStatus.OK, {"job": device.heartbeat(ready, problem)})
            else:
                offset, errors, problems = body.get("offset"), body.get("read_errors"), body.get("problems")
                if (type(offset) is not int or not 0 <= offset <= MAX_CAPTURE or type(errors) is not int
                        or not 0 <= errors <= 2**31 - 1 or not isinstance(problems, dict)
                        or not all(isinstance(value, str) and len(value) <= 700 for value in problems.values())):
                    raise ValueError("采集结果无效")
                device.finish_job(body.get("session"), offset, problems, errors)
                self.json(HTTPStatus.OK, {"ok": True})
        except PermissionError as error:
            self.json(HTTPStatus.UNAUTHORIZED, {"error": str(error)})
        except RuntimeError as error:
            self.json(HTTPStatus.CONFLICT, {"error": str(error)})
        except (OSError, ValueError, RecursionError) as error:
            self.json(HTTPStatus.BAD_REQUEST, {"error": str(error)})


def address_parts(address):
    url = urlsplit(address)
    if (url.scheme not in {"http", "https"} or not url.hostname or url.username or url.password
            or url.path not in {"", "/"} or url.query or url.fragment or url.port == 0
            or (url.scheme == "http" and url.hostname not in {"127.0.0.1", "localhost"})):
        raise ValueError("接入地址须为 HTTPS 根地址，HTTP 仅支持本机测试")
    return url


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--baseline", type=Path, help="新版 analysis/baseline.py 生成的基线 JSON")
    parser.add_argument("--state-dir", type=Path, default=OUTPUT / "devices")
    parser.add_argument("--agent-address", help="显示给队友的采集端访问地址。省略时关闭接入")
    parser.add_argument("--agent-host", default="127.0.0.1", help="采集端监听 IPv4 地址")
    parser.add_argument("--agent-port", type=int, default=8766)
    parser.add_argument("--agent-cert", type=Path)
    parser.add_argument("--agent-key", type=Path)
    args = parser.parse_args()
    baseline = args.baseline.resolve() if args.baseline else None
    if baseline and not baseline.is_file():
        parser.error("指定的基线文件不存在")
    dashboard = Dashboard(baseline)
    tls = None
    if args.agent_address:
        try:
            address = address_parts(args.agent_address)
            if args.agent_cert and args.agent_key and address.scheme == "https":
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.minimum_version = ssl.TLSVersion.TLSv1_2
                tls.load_cert_chain(args.agent_cert, args.agent_key)
            elif not (args.agent_host == "127.0.0.1" and address.scheme == "http"
                      and not args.agent_cert and not args.agent_key):
                raise ValueError("跨机接入需要 HTTPS 证书和私钥")
        except (ValueError, OSError) as error:
            parser.error(str(error))
    devices = Devices(args.state_dir.resolve(), dashboard, args.agent_address)
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as httpd:
        httpd.devices = devices
        httpd.assistant = Assistant(args.state_dir.resolve() / "assistant")
        agent_server = None
        if args.agent_address:
            agent_server = ThreadingHTTPServer((args.agent_host, args.agent_port), AgentHandler)
            agent_server.devices = devices
            if tls:
                agent_server.socket = tls.wrap_socket(agent_server.socket, server_side=True, do_handshake_on_connect=False)
            Thread(target=agent_server.serve_forever, daemon=True).start()
        print(f"osmedic dashboard http://127.0.0.1:{httpd.server_port}", flush=True)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            dashboard.stop()
        finally:
            if agent_server:
                agent_server.shutdown()
                agent_server.server_close()


if __name__ == "__main__":
    main()
