import json
import os
import sys
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from unittest.mock import MagicMock, patch

import requests
from click.testing import CliRunner

from scripts.cli import cli
from src.core.csrf_handler import CsrfTokenHandler
from src.core.integrations import export_junit_xml, send_webhook_notification
from src.core.posture_checks import check_graphql_posture, check_http_methods
from src.core.scanner import VulnerabilityScanner

try:
    from werkzeug.serving import make_server

    PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    VULN_APP_DIR = os.path.join(PROJECT_ROOT, "vulnerable_app")
    if VULN_APP_DIR not in sys.path:
        sys.path.insert(0, VULN_APP_DIR)
    import qa_lab_server

    HAS_FLASK = True
except ImportError:
    qa_lab_server = None
    make_server = None
    HAS_FLASK = False


class _ServerThread(threading.Thread):
    def __init__(self, app):
        super().__init__(daemon=True)
        self.server = make_server("127.0.0.1", 0, app)
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def run(self):
        self.server.serve_forever()

    def shutdown(self):
        self.server.shutdown()


class DevSecOpsUnitTest(unittest.TestCase):
    def test_csrf_handler_extracts_and_applies_form_json_and_header(self):
        fake_resp = MagicMock()
        fake_resp.text = '<form><input type="hidden" name="_csrf_token" value="tok-999"></form>'
        fake_resp.cookies = {}
        fake_session = MagicMock()
        fake_session.get.return_value = fake_resp
        fake_session.cookies = {}

        handler = CsrfTokenHandler(
            enabled=True,
            token_url="http://example.local/login",
            field_name="_csrf_token",
            header_name="X-CSRF-Token",
        )

        # GET não dispara renovação
        h_get, d_get = handler.apply_to_request("GET", {}, "a=1", fake_session)
        self.assertNotIn("X-CSRF-Token", h_get)
        self.assertEqual(d_get, "a=1")
        fake_session.get.assert_not_called()

        # POST form atualiza header + corpo form
        h_form, d_form = handler.apply_to_request(
            "POST",
            {"Content-Type": "application/x-www-form-urlencoded"},
            "username=admin&_csrf_token=stale",
            fake_session,
        )
        self.assertEqual(h_form["X-CSRF-Token"], "tok-999")
        self.assertIn("_csrf_token=tok-999", d_form)
        self.assertNotIn("stale", d_form)

        # POST JSON atualiza header + corpo JSON
        h_json, d_json = handler.apply_to_request(
            "POST",
            {"Content-Type": "application/json"},
            json.dumps({"name": "alice"}),
            fake_session,
        )
        self.assertEqual(h_json["X-CSRF-Token"], "tok-999")
        self.assertEqual(json.loads(d_json)["_csrf_token"], "tok-999")

    def test_check_http_methods_trace_enabled_vs_disabled(self):
        session = MagicMock()
        resp_200 = MagicMock()
        resp_200.status_code = 200
        resp_200.headers = {"Content-Type": "message/http"}
        resp_200.text = "TRACE / HTTP/1.1\r\nHost: alvo.local\r\n"
        session.request.return_value = resp_200
        findings = check_http_methods("http://alvo.local", session)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "HTTP TRACE Method Enabled")

        resp_405 = MagicMock()
        resp_405.status_code = 405
        resp_405.headers = {}
        resp_405.text = "Method Not Allowed"
        session.request.return_value = resp_405
        self.assertEqual(check_http_methods("http://alvo.local", session), [])

    def test_passive_scanner_detects_weak_csp(self):
        scanner = VulnerabilityScanner()
        entry = {
            "method": "GET",
            "url": "https://alvo.local/",
            "request_headers": {},
            "request_body": "",
            "response_headers": {
                "Content-Type": "text/html",
                "Content-Security-Policy": "default-src 'self' 'unsafe-inline' 'unsafe-eval'",
            },
            "response_body": "<html><body>ok</body></html>",
        }
        vulns = scanner.scan_entry(entry)
        types = [v.get("type") for v in vulns]
        self.assertIn("Weak Content-Security-Policy", types)

    def test_export_junit_xml_and_webhook_notification(self):
        result = {
            "target_url": "https://staging.local",
            "generated_at": "2026-12-24T19:00:00",
            "fail_on": "High",
            "failed_gate": True,
            "summary": {"suppressed_findings": 1},
            "severity_counts": {"Critical": 0, "High": 1, "Medium": 0, "Low": 1, "Info": 0},
            "findings": [
                {
                    "type": "SQL Injection <test>",
                    "severity": "High",
                    "source": "Active",
                    "method": "POST",
                    "url": "https://staging.local/login",
                    "parameter": "username",
                    "description": "Erro SQL detectado",
                    "evidence": "sqlite3",
                },
                {
                    "type": "GraphQL Query Batching Enabled",
                    "severity": "Low",
                    "source": "Posture",
                    "method": "POST",
                    "url": "https://staging.local/graphql",
                },
            ],
            "suppressed_findings": [{"type": "Missing Security Header"}],
        }

        with tempfile.TemporaryDirectory() as directory:
            junit_path = os.path.join(directory, "dast-junit.xml")
            export_junit_xml(result, junit_path)
            tree = ET.parse(junit_path)
            suite = tree.getroot().find("testsuite")
            self.assertIsNotNone(suite)
            self.assertEqual(suite.attrib["tests"], "2")
            self.assertEqual(suite.attrib["failures"], "1")
            self.assertEqual(suite.attrib["skipped"], "1")

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        with patch("src.core.integrations.requests.post", return_value=mock_resp) as mock_post:
            wh = send_webhook_notification("https://hooks.example.local/abc", result)
            self.assertTrue(wh["ok"])
            self.assertEqual(wh["status_code"], 200)
            sent_payload = mock_post.call_args.kwargs["json"]
            self.assertIn("FAILED", sent_payload["text"])
            self.assertIn("content", sent_payload)


@unittest.skipUnless(HAS_FLASK, "Flask nao instalado")
class DevSecOpsQaLabIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.app = qa_lab_server.create_qa_lab_app(files_dir=os.path.join(cls._tmpdir.name, "files"))
        cls.server = _ServerThread(cls.app)
        cls.server.start()
        cls.base_url = cls.server.base_url

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls._tmpdir.cleanup()

    def test_graphql_posture_and_cli_junit_csrf(self):
        with requests.Session() as session:
            gql_findings = check_graphql_posture(f"{self.base_url}/graphql", session)
        gql_types = {f["type"] for f in gql_findings}
        self.assertIn("GraphQL Introspection Enabled", gql_types)
        self.assertIn("GraphQL Query Batching Enabled", gql_types)

        runner = CliRunner()
        with tempfile.TemporaryDirectory() as directory:
            junit_path = os.path.join(directory, "junit.xml")
            res = runner.invoke(
                cli,
                [
                    "dast",
                    self.base_url,
                    "--max-pages",
                    "10",
                    "--no-active",
                    "--graphql-url",
                    f"{self.base_url}/graphql",
                    "--csrf-url",
                    f"{self.base_url}/login",
                    "--csrf-field",
                    "_csrf_token",
                    "--junit",
                    junit_path,
                    "--json",
                ],
            )
            self.assertEqual(res.exit_code, 0, res.stdout or res.output)
            data = json.loads(res.stdout)
            finding_types = {f.get("type") for f in data["findings"]}
            self.assertIn("GraphQL Introspection Enabled", finding_types)
            self.assertIn("GraphQL Query Batching Enabled", finding_types)
            self.assertTrue(os.path.exists(junit_path))
            ET.parse(junit_path)


if __name__ == "__main__":
    unittest.main()
