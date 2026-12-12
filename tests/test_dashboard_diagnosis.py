import json
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from dashboard.__main__ import Handler
from dashboard.capture import Dashboard, Session
from dashboard.devices import Devices
from report import llm_review


def run_server(case, handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    case.addCleanup(thread.join, 2)
    case.addCleanup(server.server_close)
    case.addCleanup(server.shutdown)
    return server, f"http://127.0.0.1:{server.server_port}"


class ModelStub(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append((self.path, body))
        items = json.loads(body["messages"][1]["content"])["anomalies"]
        reviews = [{"id": item["id"], "verdict": "agreement",
                    "explanation": "复核 " + item["type"]} for item in reversed(items)]
        content = json.dumps({"reviews": reviews}, ensure_ascii=False)
        if self.server.invalid:
            content = "{}"
        response = json.dumps({"choices": [{"message": {"content": content}}]}).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(response)


def anomaly(code, cause):
    return {"type": code, "severity": "high", "confidence": 0.92,
            "suspected_root_cause": cause, "key_metrics": {"request_count": 99},
            "evidence_chain": ["用了真实规则字段"], "recommendation": ["核对关联进程"]}


class DashboardDiagnosisTest(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, {
            "OSMEDIC_LLM_API_KEY": "", "OSMEDIC_LLM_MODEL": "", "GLM_API_KEY": "", "GLM_MODEL": "",
        }))
        self.source = {
            "reports": {
                "io": {"source": "engine", "anomalies": [anomaly("AIO_COMPLETION_WAIT", "等待应用取回")]},
                "net": {"source": "engine", "anomalies": [anomaly("NET_LATENCY", "UDP 响应变慢")]},
            },
            "errors": {},
        }
        self.dashboard = Dashboard(None)
        self.session = Session(self.folder, "replay", "all", None)
        self.session.status = "complete"
        self.session.report_path.write_text(json.dumps(self.source, ensure_ascii=False), encoding="utf-8")
        self.dashboard.session = self.session
        server, self.base = run_server(self, Handler)
        server.devices = Devices(self.folder / "devices", self.dashboard)

    def get(self, path):
        with urlopen(self.base + path, timeout=3) as response:
            return response.read()

    def start_report(self, session=None):
        request = Request(self.base + "/api/diagnosis",
                          data=json.dumps({"session": session or self.folder.name}).encode(),
                          headers={"Content-Type": "application/json"})
        with urlopen(request, timeout=3) as response:
            self.assertEqual(response.status, 202)

    def report(self):
        self.start_report()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            state = json.loads(self.get("/api/state"))
            if state.get("diagnosis_status") == "complete":
                return json.loads(self.get("/api/diagnosis"))
            time.sleep(0.025)
        self.fail(state)

    def model(self):
        stub, base = run_server(self, ModelStub)
        stub.requests = []
        stub.invalid = False
        os.environ.update(OSMEDIC_LLM_API_KEY="test-only", OSMEDIC_LLM_MODEL="model-stub",
                          OSMEDIC_LLM_BASE_URL=base)
        return stub

    def test_rule_only_report_preserves_original_and_can_be_downloaded(self):
        report = self.report()
        self.assertEqual(report["reviewed"], 0)
        self.assertEqual(report["total"], 2)
        self.assertIn("等待应用取回", report["text"])
        self.assertIn("UDP 响应变慢", report["text"])
        self.assertIn("未配置模型", report["text"])
        self.assertEqual(self.get("/api/diagnosis?download=1").decode(), report["text"])
        self.assertEqual(json.loads(self.get("/api/report")), self.source)

    def test_model_review_attaches_by_id_even_if_model_returns_reverse_order(self):
        model = self.model()
        self.assertEqual(model.requests, [])
        report = self.report()
        self.assertEqual(report["reviewed"], 2)
        self.assertEqual(len(model.requests), 1)
        self.assertEqual(model.requests[0][0], "/chat/completions")
        io_section, net_section = report["text"].split("网络服务延迟", 1)
        self.assertIn("复核 AIO_COMPLETION_WAIT", io_section)
        self.assertIn("复核 NET_LATENCY", net_section)
        self.assertNotIn("复核 NET_LATENCY", io_section)
        self.assertEqual(json.loads(self.get("/api/report")), self.source)

    def test_bad_model_response_keeps_rule_evidence(self):
        self.model().invalid = True
        report = self.report()
        self.assertEqual(report["reviewed"], 0)
        self.assertIn("用了真实规则字段", report["text"])
        self.assertIn("模型响应格式无效", report["text"])

    def test_all_six_live_scenes_are_reviewed_in_bounded_batches(self):
        model = self.model()
        fixture = Path(__file__).resolve().parents[1] / "docs/evidence/six-scene-dashboard-2026-12-08.json"
        original = fixture.read_text(encoding="utf-8")
        self.session.report_path.write_text(original, encoding="utf-8")
        report = self.report()
        self.assertEqual(report["total"], 19)
        self.assertEqual(report["reviewed"], 19)
        self.assertIn("历史回放", report["text"])
        self.assertNotIn("观测窗口", report["text"])
        self.assertEqual([len(json.loads(body["messages"][1]["content"])["anomalies"])
                          for _, body in model.requests], [4, 4, 4, 4, 3])
        self.assertEqual(self.get("/api/report").decode(), original)

    def test_legacy_alert_text_is_not_sent_to_the_model(self):
        model = self.model()
        self.source["reports"]["io"]["source"] = "recorded"
        self.session.report_path.write_text(json.dumps(self.source), encoding="utf-8")
        report = self.report()
        self.assertIn("等待应用取回", report["text"])
        self.assertEqual(report["reviewed"], 1)
        items = json.loads(model.requests[0][1]["messages"][1]["content"])["anomalies"]
        self.assertEqual([item["type"] for item in items], ["NET_LATENCY"])

    def test_rejects_request_from_previous_session(self):
        with self.assertRaises(HTTPError) as ctx:
            self.start_report("session-previous")
        self.assertEqual(ctx.exception.code, 409)

    def start_followup(self):
        request = Request(self.base + "/api/followup", data=json.dumps({
            "session": self.folder.name, "incident": "alert-io",
        }).encode(), headers={"Content-Type": "application/json"})
        with urlopen(request, timeout=3) as response:
            self.assertEqual(response.status, 202)

    def test_replay_cannot_sample_current_pid(self):
        with self.assertRaises(HTTPError) as ctx:
            self.start_followup()
        self.assertEqual(ctx.exception.code, 409)

    def test_live_alert_collects_evidence_for_report(self):
        self.session.mode = "live"
        self.session.status = "running"
        row = anomaly("AIO_COMPLETION_WAIT", "等待应用取回")
        row.update(scene="io", related_objects=[])
        self.session.incidents = [{"id": "alert-io", "row": row, "source": "live"}]
        self.start_followup()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            state = json.loads(self.get("/api/state"))
            if state.get("followup_revision"):
                break
            time.sleep(0.04)
        result = state["followups"]["alert-io"]
        self.assertEqual(result["status"], "complete")
        self.assertIn("process", result["limits"])
        self.assertIn("cpu_iowait_ticks", result["metrics"])
        report = json.loads(self.get("/api/diagnosis"))
        self.assertIn("继续排查", report["text"])
        self.assertIn("等待应用取回", report["text"])
        self.assertIn("CPU iowait", report["text"])

    def test_bailian_deepseek_requests_structured_reviews(self):
        rows = {"anomalies": [anomaly("NET_LATENCY", "UDP 响应变慢")]}
        content = '{"reviews":[{"id":"a0","verdict":"agreement","explanation":"证据吻合"}]}'
        reply = {"choices": [{"message": {"content": content}}]}
        with patch.dict(os.environ, {
            "OSMEDIC_LLM_API_KEY": "fake-test-key", "OSMEDIC_LLM_MODEL": "deepseek-v4.1-flash",
            "OSMEDIC_LLM_BASE_URL": "https://public-test.cn-beijing.maas.aliyuncs.com/compatible-mode/v1",
        }), patch("report.llm_review.urllib.request.build_opener") as opener:
            open_call = opener.return_value.open
            open_call.return_value = BytesIO(json.dumps(reply).encode())
            llm_review.annotate(rows)
        request = json.loads(open_call.call_args.args[0].data)
        self.assertIs(request.get("enable_thinking"), False)
        self.assertEqual(request["response_format"]["type"], "json_schema")
        self.assertEqual(rows["anomalies"][0]["llm_review"]["status"], "agreement")


if __name__ == "__main__":
    unittest.main()
