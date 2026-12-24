import json
import os
import sys
import tempfile
import threading
import unittest

import requests
from click.testing import CliRunner
from flask import Flask, Response, jsonify, make_response

from scripts.cli import cli
from src.core.dast_runner import _fill_form_data
from src.core.posture_checks import check_cors_policy, check_exposed_artifacts
from src.core.spider import FormParser
from src.core.suppression import (
    apply_suppressions,
    finding_matches_rule,
    load_suppression_rules,
)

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


class SuppressionAndCsrfUnitTest(unittest.TestCase):
    def test_suppression_glob_rules_and_empty_rule_safety(self):
        findings = [
            {
                "type": "Cabeçalho de segurança ausente (Strict-Transport-Security)",
                "severity": "Low",
                "source": "Passive",
                "method": "GET",
                "url": "http://127.0.0.1:5050/login",
                "parameter": "",
            },
            {
                "type": "SQL Injection",
                "severity": "High",
                "source": "Active",
                "method": "POST",
                "url": "http://127.0.0.1:5050/login",
                "parameter": "username",
            },
        ]
        # Regra vazia nunca deve fazer match acidental
        self.assertFalse(finding_matches_rule(findings[1], {"reason": "empty"}))

        with tempfile.TemporaryDirectory() as directory:
            ignore_path = os.path.join(directory, ".proxyhunter-ignore.json")
            with open(ignore_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "rules": [
                            {
                                "type": "Cabeçalho de segurança ausente*",
                                "url_pattern": "http://127.0.0.1*",
                                "reason": "Staging local usa HTTP sem HSTS.",
                            },
                            {"reason": "regra vazia ignorada"},
                        ]
                    },
                    f,
                )
            rules = load_suppression_rules(ignore_path)

        active, suppressed = apply_suppressions(findings, rules)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["type"], "SQL Injection")
        self.assertEqual(len(suppressed), 1)
        self.assertEqual(suppressed[0]["suppressed_reason"], "Staging local usa HTTP sem HSTS.")

    def test_form_parser_and_fill_preserve_csrf_and_hidden_values(self):
        html_doc = """
        <form method="post" action="/save">
            <input type="hidden" name="_csrf_token" value="server-issued-xyz">
            <input type="hidden" name="form_id" value="42">
            <input type="text" name="username" value="">
            <input type="password" name="password" value="">
            <input type="submit" value="Enviar">
        </form>
        """
        parser = FormParser()
        parser.feed(html_doc)
        self.assertEqual(len(parser.forms), 1)
        filled = _fill_form_data(parser.forms[0]["inputs"])
        self.assertEqual(filled["_csrf_token"], "server-issued-xyz")
        self.assertEqual(filled["form_id"], "42")
        self.assertEqual(filled["username"], "testuser")
        self.assertEqual(filled["password"], "testpass123")


@unittest.skipUnless(HAS_FLASK, "Flask nao instalado")
class PostureAndDastCiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.qa_app = qa_lab_server.create_qa_lab_app(files_dir=os.path.join(cls._tmpdir.name, "files"))
        cls.qa_server = _ServerThread(cls.qa_app)
        cls.qa_server.start()
        cls.qa_url = cls.qa_server.base_url

        # App SPA/safe com CORS restrito e catch-all soft-404 para garantir 0 falsos positivos
        safe_app = Flask(__name__)

        @safe_app.route("/safe-api")
        def safe_api():
            resp = make_response(jsonify({"ok": True}), 200)
            resp.headers["Access-Control-Allow-Origin"] = "https://trusted.example.com"
            return resp

        @safe_app.route("/", defaults={"path": ""})
        @safe_app.route("/<path:path>")
        def spa_catch_all(path):
            return Response("<html><body><div id='root'>SPA Fallback</div></body></html>", mimetype="text/html")

        cls.safe_server = _ServerThread(safe_app)
        cls.safe_server.start()
        cls.safe_url = cls.safe_server.base_url

    @classmethod
    def tearDownClass(cls):
        cls.qa_server.shutdown()
        cls.safe_server.shutdown()
        cls._tmpdir.cleanup()

    def test_cors_and_exposed_artifacts_accuracy_and_soft404_protection(self):
        with requests.Session() as session:
            session.verify = False
            qa_cors = check_cors_policy([f"{self.qa_url}/api/cors-misconfig"], session)
            self.assertEqual(len(qa_cors), 1)
            self.assertEqual(qa_cors[0]["severity"], "High")
            self.assertIn("Reflected Origin + Credentials", qa_cors[0]["type"])

            qa_env = check_exposed_artifacts(self.qa_url, session)
            self.assertTrue(any("/.env" in f["type"] for f in qa_env), qa_env)
            # Evidência nunca deve expor valores, apenas chaves
            env_finding = next(f for f in qa_env if "/.env" in f["type"])
            self.assertIn("APP_ENV", env_finding["evidence"])
            self.assertNotIn("qa_lab", env_finding["evidence"])

            safe_cors = check_cors_policy([f"{self.safe_url}/safe-api"], session)
            self.assertEqual(safe_cors, [])

            safe_env = check_exposed_artifacts(self.safe_url, session)
            self.assertEqual(safe_env, [])

    def test_cli_dast_ignore_file_workers_cookie_and_auth_url(self):
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as directory:
            ignore_path = os.path.join(directory, ".proxyhunter-ignore.json")
            sarif_path = os.path.join(directory, "filtered.sarif")
            with open(ignore_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "rules": [
                            {"type": "CORS Misconfiguration*", "reason": "Test ignore CORS"},
                            {"type": "Sensitive Artifact Exposure*", "reason": "Test ignore .env"},
                        ]
                    },
                    f,
                )

            # 1) Posture + --ignore-file suprime os 2 High e permite passar gate High
            res_ignored = runner.invoke(
                cli,
                [
                    "dast",
                    self.qa_url,
                    "--max-pages",
                    "10",
                    "--no-active",
                    "--ignore-file",
                    ignore_path,
                    "--sarif",
                    sarif_path,
                    "--fail-on",
                    "High",
                    "--json",
                ],
            )
            data_ignored = json.loads(res_ignored.stdout)
            self.assertGreaterEqual(data_ignored["summary"]["posture_findings"], 2)
            self.assertGreaterEqual(data_ignored["summary"]["suppressed_findings"], 2)
            active_types = " | ".join(str(f.get("type", "")) for f in data_ignored["findings"])
            self.assertNotIn("CORS Misconfiguration", active_types)
            self.assertNotIn("Sensitive Artifact Exposure", active_types)

            with open(sarif_path, "r", encoding="utf-8") as f:
                sarif = json.load(f)
            sarif_rules = " | ".join(str(r.get("ruleId", "")) for r in sarif["runs"][0]["results"])
            self.assertNotIn("CORS Misconfiguration", sarif_rules)
            self.assertNotIn("Sensitive Artifact Exposure", sarif_rules)

            # 2) --workers 3 + --cookie + --auth-url / --auth-body / --auth-token-path
            res_workers = runner.invoke(
                cli,
                [
                    "dast",
                    self.qa_url,
                    "--max-pages",
                    "15",
                    "--max-forms",
                    "8",
                    "--workers",
                    "3",
                    "--cookie",
                    "qa_extra=1",
                    "--auth-url",
                    f"{self.qa_url}/api/auth/token",
                    "--auth-body",
                    json.dumps({"username": "admin", "password": "admin123"}),
                    "--auth-token-path",
                    "access_token",
                    "--no-posture",
                    "--json",
                ],
            )
            self.assertEqual(res_workers.exit_code, 0, res_workers.stdout or res_workers.output)
            data_workers = json.loads(res_workers.stdout)
            self.assertEqual(data_workers["summary"]["workers"], 3)
            self.assertEqual(data_workers["summary"]["posture_findings"], 0)
            self.assertGreaterEqual(data_workers["summary"]["testable_routes_scanned"], 2)
            self.assertGreaterEqual(
                data_workers["severity_counts"]["High"] + data_workers["severity_counts"]["Critical"],
                1,
            )


if __name__ == "__main__":
    unittest.main()
