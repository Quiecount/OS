#!/usr/bin/env python3
"""osmedic 报告可视化服务（展示层 v0.1：快照模式）

零依赖（Python 标准库）：静态页 + 两个只读 API。
  GET /                      → index.html
  GET /api/reports           → 数据目录内 *.report.json 清单（名称 + 修改时间）
  GET /api/report?name=NAME  → 单份报告 JSON（仅限数据目录内，防路径穿越）
  GET /api/rules             → analysis/rules/*.conf 规则包（场景页「判定规则」展示用）

用法：
  python3 web/server.py [--port 8080] [--data-dir DIR]
  数据目录默认 web/reports/ —— 把 report.py 的输出（*.report.json）放进去即可。
  VM demo：ssh -L 8080:localhost:8080 openeuler 后浏览器访问 localhost:8080。

设计原则（开发指南_阶段4 §3.1）：前端 = 接口契约的纯消费者（契约 B/D），
核心管线（eBPF/Python）不为前端改一行。
"""
import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

WEB_DIR = Path(__file__).resolve().parent
RULES_DIR = WEB_DIR.parent / "analysis" / "rules"


def load_rules_conf():
    """解析 analysis/rules/*.conf（key=value，# 注释）→ {场景名: {参数: 值}}。

    数值尽量转 int/float，其余保持字符串；目录不存在时返回空 dict。
    """
    rules = {}
    if not RULES_DIR.is_dir():
        return rules
    for path in sorted(RULES_DIR.glob("*.conf")):
        scene = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip()  # 去掉行首/行内注释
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


class Handler(BaseHTTPRequestHandler):
    data_dir = Path(".")
    server_version = "osmedic-web/0.1"

    def log_message(self, fmt, *args):
        pass  # 静默访问日志（demo 干净输出）

    def _send(self, code, body, content_type):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path in ("/", "/index.html"):
            page = WEB_DIR / "index.html"
            if page.exists():
                self._send(200, page.read_bytes(), "text/html; charset=utf-8")
            else:
                self._send(404, "index.html missing".encode(), "text/plain")
            return
        if parts.path == "/api/reports":
            items = []
            for path in sorted(self.data_dir.glob("*.report.json"),
                               key=lambda p: p.stat().st_mtime, reverse=True):
                mtime = path.stat().st_mtime
                items.append({"name": path.name,
                              "mtime": time.strftime("%m-%d %H:%M",
                                                     time.localtime(mtime)),
                              # 秒级时间戳：实时模式下报告每几秒重写一次，
                              # 前端靠它识别“新窗口”（分钟级会漏掉同分钟内的更新）
                              "mtime_epoch": mtime})
            self._send_json(200, {"reports": items})
            return
        if parts.path == "/api/rules":
            self._send_json(200, {"rules": load_rules_conf()})
            return
        if parts.path == "/api/report":
            query = parse_qs(parts.query)
            name = (query.get("name") or [""])[0]
            # 防路径穿越：只允许数据目录内的纯文件名
            if not name or "/" in name or "\\" in name or ".." in name:
                self._send_json(400, {"error": "invalid name"})
                return
            path = self.data_dir / name
            if not path.exists():
                self._send_json(404, {"error": "report not found"})
                return
            try:
                report = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                self._send_json(500, {"error": "bad report file: %s" % exc})
                return
            self._send_json(200, report)
            return
        self._send_json(404, {"error": "not found"})


def main():
    parser = argparse.ArgumentParser(description="osmedic 报告可视化（快照模式）")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--data-dir", default=str(WEB_DIR / "reports"),
                        help="报告 JSON 目录（默认 web/reports/）")
    args = parser.parse_args()

    Handler.data_dir = Path(args.data_dir)
    Handler.data_dir.mkdir(parents=True, exist_ok=True)
    address = ("0.0.0.0", args.port)
    server = ThreadingHTTPServer(address, Handler)
    print("osmedic 观测台: http://localhost:%d  （数据目录 %s，Ctrl+C 退出）"
          % (args.port, Handler.data_dir), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
