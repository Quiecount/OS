"""Loopback dashboard for the five osmedic collectors."""
import argparse
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
from pathlib import Path
import shutil
import subprocess
import tempfile
from threading import Lock, Thread
from urllib.parse import urlsplit

from analysis.collector import REQUIRED
from analysis.diagnostic_engine import BUILD, LOADERS
from analysis.io_memory_rca import analyze

ROOT = Path(__file__).resolve().parents[1]
STATIC = Path(__file__).with_name("static")
OUTPUT = ROOT / "output" / "dashboard"
MAX_UPLOAD = 8 * 1024 * 1024
RECENT_ROWS = 2400
VISIBLE_ALERTS = 60
METRICS = {
    "syscall": ("syscall_metric", "rate_per_sec"),
    "cpu": ("scheduler_metric", "runq_p99_upper_us"),
    "io": ("io_metric", "p99_ns"),
    "mem": ("mem_metric", "faults_per_sec"),
    "lock": ("lock_metric", "p99_ns"),
}
IO_METRICS = {
    "io_metric": {"service": "p99_ns", "queue": "queue_p99_ns"},
    "aio_reap_metric": {"aio": "p99_ns"},
}


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def valid_number(value):
    return type(value) in (int, float) and 0 <= value <= 1e30


def finite_float(value):
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("数值须为有限值")
    return result


def check_row(row):
    if not isinstance(row, dict):
        raise ValueError("每一行须为 JSON 对象")
    if not isinstance(row.get("scene"), str) or not isinstance(row.get("event"), str):
        raise ValueError("每一行须含场景和事件类型")
    if "pid" in row and type(row["pid"]) is not int:
        raise ValueError("进程 ID 须为整数")
    window = row.get("window", {})
    if not isinstance(window, dict) or any(not isinstance(window[k], str) for k in ("start", "end") if k in window):
        raise ValueError("采集窗口格式无效")
    if not isinstance(row.get("process_start_ns", 0), (int, str)):
        raise ValueError("进程起始时间格式无效")
    if row.get("event") == "diagnosis":
        if any(k not in row for k in REQUIRED):
            raise ValueError("诊断行缺少必要字段")
        if not isinstance(row["type"], str) or not isinstance(row["key_metrics"], dict):
            raise ValueError("诊断类型或指标格式无效")
    if row.get("scene") == "io" and row.get("event") == "io_metric":
        if not isinstance(row.get("device"), str):
            raise ValueError("I/O 指标行缺少设备标识")
        if any(not valid_number(row.get(key, 0)) for key in ("errors", "queue_depth_observed_max")):
            raise ValueError("I/O 计数格式无效")
    if row.get("event") == "mem_metric":
        if not valid_number(row.get("large_mmap_calls", 0)):
            raise ValueError("大块 mmap 计数格式无效")
        for key in ("rss_growth_bytes_per_sec",):
            value = row.get(key)
            if value is not None and (type(value) not in (int, float) or not math.isfinite(value)):
                raise ValueError("内存指标格式无效")
    if row.get("event") == "diagnosis" and row["type"] == "IO_JITTER":
        if not isinstance(row["key_metrics"].get("device"), str):
            raise ValueError("I/O 告警缺少设备标识")
    return row


def parse_row(line):
    try:
        return check_row(json.loads(line, parse_float=finite_float, parse_constant=finite_float))
    except (ValueError, TypeError, RecursionError, OverflowError) as error:
        raise ValueError(str(error)) from error


class Session:
    def __init__(self, folder, mode, scene):
        self.folder = folder
        self.mode = mode
        self.scene = scene
        self.started_at = timestamp()
        self.finished_at = None
        self.status = "running" if mode == "live" else "complete"
        self.error = None
        self.process = None
        self.sequence = 0
        self.rows = {key: deque(maxlen=RECENT_ROWS) for key in LOADERS}
        self.alerts = deque(maxlen=VISIBLE_ALERTS)
        self.counts = Counter()
        self.alert_counts = Counter()
        self.incomplete = set()
        self.read_errors = 0

    @property
    def events_path(self):
        return self.folder / "events.jsonl"

    def add(self, line):
        try:
            row = parse_row(line)
        except ValueError:
            self.read_errors += 1
            return
        scene = row["scene"]
        if scene not in self.rows:
            return
        self.sequence += 1
        self.counts[scene] += 1
        if row.get("window_incomplete") or (
            row["event"] == "telemetry" and any(row.get(k) for k in
                ("tracking_failures", "ringbuf_dropped", "aggregation_dropped"))
        ):
            self.incomplete.add(scene)
        if row["event"] == "diagnosis":
            self.alert_counts[scene] += 1
            self.alerts.append((self.sequence, row))
        else:
            self.rows[scene].append((self.sequence, row))


def metric_series(records):
    windows = defaultdict(dict)
    for _, row in records:
        scene, event = row["scene"], row["event"]
        fields = IO_METRICS.get(event, {}) if scene == "io" else (
            {"primary": METRICS[scene][1]} if METRICS[scene][0] == event else {}
        )
        end = row.get("window", {}).get("end")
        if not end or row.get("window_incomplete"):
            continue
        for name, field in fields.items():
            value = row.get(field)
            if valid_number(value):
                values = windows[end]
                values[name] = max(value, values.get(name, 0))
    return [{"time": end, **windows[end]} for end in sorted(windows)[-40:]]


def incident_list(records, alerts):
    by_window = {
        (row["scene"], row.get("window", {}).get("start"), row.get("window", {}).get("end"))
        for _, row in alerts
    }
    evidence = [
        (idx, row) for idx, row in records
        if (row["scene"], row.get("window", {}).get("start"), row.get("window", {}).get("end")) in by_window
    ]
    combined = sorted(evidence + alerts, key=lambda item: item[0])
    findings = {
        combined[int(finding["id"].rsplit("-", 1)[-1]) - 1][0]: finding
        for finding in analyze([row for _, row in combined])["findings"]
    }
    return [{"id": idx, "row": row, "finding": findings.get(idx)}
            for idx, row in reversed(alerts)]


class Dashboard:
    def __init__(self, baseline):
        self.baseline = baseline
        self.lock = Lock()
        self.session = None

    def new_folder(self):
        OUTPUT.mkdir(parents=True, exist_ok=True)
        return Path(tempfile.mkdtemp(prefix="session-", dir=OUTPUT))

    def require_idle(self):
        if self.session and self.session.status in {"running", "stopping"}:
            raise RuntimeError("请先结束正在进行的采集")

    def start(self, scene, duration):
        with self.lock:
            self.require_idle()
            selected = LOADERS if scene == "all" else [scene]
            missing = [LOADERS[s] for s in selected if not (BUILD / LOADERS[s]).is_file()]
            if missing:
                raise ValueError("采集器尚未编译。请在虚拟机仓库执行 make")
            session = Session(self.new_folder(), "live", scene)
            command = [str(ROOT / "osmedic"), "monitor", "--scene", scene, "--duration", str(duration)]
            if self.baseline:
                command.extend(("--baseline", str(self.baseline)))
            with (session.folder / "monitor.log").open("wb") as stderr:
                session.process = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=stderr)
            self.session = session
            Thread(target=self.read_live, args=(session,), daemon=True).start()

    def read_live(self, session):
        try:
            with session.process.stdout as stdout, session.events_path.open("wb") as capture:
                for line in stdout:
                    capture.write(line)
                    with self.lock:
                        session.add(line)
            code = session.process.wait()
            tail = (session.folder / "monitor.log").read_text(encoding="utf-8", errors="replace")[-1500:]
            with self.lock:
                session.status = "complete" if code == 0 else "failed"
                session.error = tail.strip() if code else None
                session.finished_at = timestamp()
        except (OSError, ValueError) as error:
            if session.process.poll() is None:
                session.process.terminate()
                session.process.wait()
            with self.lock:
                session.status = "failed"
                session.error = str(error)
                session.finished_at = timestamp()

    def stop(self):
        with self.lock:
            session = self.session
            if session and session.status == "running":
                session.status = "stopping"
                if session.process.poll() is None:
                    session.process.terminate()

    def replay(self, payload):
        lines = payload.splitlines()
        if not lines:
            raise ValueError("记录为空")
        for number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            try:
                json.dumps(parse_row(line), ensure_ascii=False).encode("utf-8")
            except ValueError as error:
                raise ValueError(f"第 {number} 行无效。{error}") from error
        with self.lock:
            self.require_idle()
            session = Session(self.new_folder(), "replay", "all")
            for line in lines:
                if line.strip():
                    session.add(line)
            if not session.sequence:
                session.folder.rmdir()
                raise ValueError("记录中没有五个核心场景的数据")
            session.events_path.write_bytes(payload)
            session.finished_at = timestamp()
            self.session = session

    def snapshot(self):
        with self.lock:
            session = self.session
            if not session:
                return {"status": "idle", "scenes": {}, "incidents": [], "events": 0}
            records = {key: list(queue) for key, queue in session.rows.items()}
            alerts = list(session.alerts)
            response = {
                "status": session.status, "mode": session.mode, "scene": session.scene,
                "started_at": session.started_at, "finished_at": session.finished_at,
                "error": session.error, "events": session.sequence,
                "read_errors": session.read_errors, "baseline_active": self.baseline is not None,
                "session": session.folder.name,
                "download_ready": session.status in {"complete", "failed"} and session.events_path.is_file(),
                "scenes": {key: {"events": session.counts[key], "alerts": session.alert_counts[key],
                                 "incomplete": key in session.incomplete} for key in LOADERS},
            }
        for key, scene in response["scenes"].items():
            scene["timeline"] = metric_series(records[key])
        response["incidents"] = incident_list([row for rows in records.values() for row in rows], alerts) if alerts else []
        return response

    def download(self):
        with self.lock:
            session = self.session
            if (session and session.status in {"complete", "failed"} and session.events_path.is_file()):
                return session.events_path
        return None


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
        path = urlsplit(self.path).path
        if path in self.web_files:
            name, content_type = self.web_files[path]
            self.reply(HTTPStatus.OK, (STATIC / name).read_bytes(), content_type)
        elif path == "/favicon.ico":
            self.reply(HTTPStatus.NO_CONTENT, b"", "image/x-icon")
        elif path == "/api/state":
            self.json(HTTPStatus.OK, self.server.dashboard.snapshot())
        elif path == "/api/export":
            capture = self.server.dashboard.download()
            if capture:
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/x-ndjson")
                self.send_header("Content-Length", str(capture.stat().st_size))
                self.send_header("Content-Disposition", 'attachment; filename="osmedic-events.jsonl"')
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
        if path not in {"/api/start", "/api/stop", "/api/replay"}:
            self.json(HTTPStatus.NOT_FOUND, {"error": "接口不存在"})
            return
        try:
            limit = MAX_UPLOAD if path == "/api/replay" else 1024
            expected = "application/octet-stream" if path == "/api/replay" else "application/json"
            length = int(self.headers.get("Content-Length", "0"))
            if self.headers.get_content_type() != expected or not 0 < length <= limit:
                raise ValueError("请求格式或文件大小无效")
            payload = self.rfile.read(length)
            if len(payload) != length:
                raise ValueError("请求内容不完整")
            if path == "/api/replay":
                dashboard.replay(payload)
            else:
                body = json.loads(payload)
                if not isinstance(body, dict):
                    raise ValueError("无效请求")
                if path == "/api/start":
                    scene, duration = body.get("scene"), body.get("duration")
                    if scene not in ("all", *LOADERS) or type(duration) is not int or not 5 <= duration <= 300:
                        raise ValueError("请选择场景和 5–300 秒内的采集时长")
                    dashboard.start(scene, duration)
                else:
                    dashboard.stop()
            self.json(HTTPStatus.OK, {"ok": True})
        except RuntimeError as error:
            self.json(HTTPStatus.CONFLICT, {"error": str(error)})
        except (OSError, ValueError, RecursionError) as error:
            self.json(HTTPStatus.BAD_REQUEST, {"error": str(error)})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--baseline", type=Path, help="osmedic baseline 生成的基线 JSON")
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
