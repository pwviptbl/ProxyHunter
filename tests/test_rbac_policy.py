import json
import os
import tempfile
import threading
import unittest

from click.testing import CliRunner

from scripts.cli import cli
from src.core.project_store import ProjectStore
from src.core.rbac_policy import (
    AccessProfile,
    RbacPolicyVerifier,
    _looks_denied,
    _response_similarity,
    format_rbac_report_markdown,
)

try:
    from flask import Flask, jsonify, request
    from werkzeug.serving import make_server

    HAS_FLASK = True
except ImportError:
    Flask = None
    jsonify = None
    request = None
    make_server = None
    HAS_FLASK = False


class RbacUnitTest(unittest.TestCase):
    def test_profile_serialization_and_helpers(self):
        profile = AccessProfile(name="admin", headers={"Authorization": "Bearer abc"}, cookies={"sid": "1"})
        restored = AccessProfile.from_dict(profile.to_dict())
        self.assertEqual(restored.name, "admin")
        self.assertEqual(restored.headers["Authorization"], "Bearer abc")
        self.assertEqual(restored.cookies["sid"], "1")

        self.assertTrue(_looks_denied(403, {}, ""))
        self.assertTrue(_looks_denied(302, {"Location": "https://app.local/login"}, ""))
        self.assertTrue(_looks_denied(200, {}, "Acesso negado para este usuário."))
        self.assertFalse(_looks_denied(200, {}, '{"status":"ok","items":[1,2,3]}'))

        self.assertEqual(_response_similarity("abc", "abc"), 1.0)
        self.assertLess(_response_similarity("admin dashboard full", "user summary"), 0.7)

    def test_markdown_formatter_renders_summary_and_rows(self):
        report = {
            "summary": {"total_checks": 2, "pass": 1, "fail": 1, "review": 0, "error": 0},
            "results": [
                {
                    "verdict": "PASS",
                    "method": "GET",
                    "url": "http://127.0.0.1/api/admin",
                    "baseline_profile": "admin",
                    "tested_profile": "user",
                    "baseline_status": 200,
                    "tested_status": 403,
                    "similarity": 0.1,
                    "reason": "Bloqueado.",
                },
                {
                    "verdict": "FAIL",
                    "method": "GET",
                    "url": "http://127.0.0.1/api/internal",
                    "baseline_profile": "admin",
                    "tested_profile": "user",
                    "baseline_status": 200,
                    "tested_status": 200,
                    "similarity": 1.0,
                    "reason": "Regressão RBAC.",
                },
            ],
        }
        md = format_rbac_report_markdown(report)
        self.assertIn("FAIL (regressão de permissão): 1", md)
        self.assertIn("PASS (bloqueio confirmado): 1", md)
        self.assertIn("/api/internal", md)


def _create_rbac_test_app():
    app = Flask(__name__)

    @app.route("/api/admin/settings")
    def admin_settings():
        auth = request.headers.get("Authorization", "")
        if auth == "Bearer admin-token":
            return jsonify({"secret_flag": True, "debug_mode": False}), 200
        return jsonify({"error": "Acesso negado"}), 403

    @app.route("/api/internal/report")
    def internal_report():
        # Bug simulado: rota esqueceu de validar role/autenticação
        return jsonify({"report_id": 99, "totals": [10, 20, 30], "owner": "corp"}), 200

    @app.route("/api/profile")
    def profile():
        auth = request.headers.get("Authorization", "")
        if auth == "Bearer admin-token":
            return jsonify({"user": "admin", "permissions": ["all", "audit", "manage_users"], "email": "admin@corp.local"}), 200
        if auth == "Bearer user-token":
            return jsonify({"user": "alice", "tier": "free"}), 200
        return jsonify({"error": "Não autenticado"}), 401

    return app


class _ServerThread(threading.Thread):
    def __init__(self, app):
        super().__init__(daemon=True)
        self.server = make_server("127.0.0.1", 0, app)
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def run(self):
        self.server.serve_forever()

    def shutdown(self):
        self.server.shutdown()


@unittest.skipUnless(HAS_FLASK, "Flask nao instalado")
class RbacEndToEndTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = _ServerThread(_create_rbac_test_app())
        cls.server.start()
        cls.base_url = cls.server.base_url

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_verifier_classifies_pass_fail_and_review(self):
        baseline = AccessProfile(name="admin", headers={"Authorization": "Bearer admin-token"})
        restricted = [
            AccessProfile(name="user", headers={"Authorization": "Bearer user-token"}),
            AccessProfile(name="anonymous", strip_auth=True),
        ]
        routes = [
            {"id": 1, "method": "GET", "url": f"{self.base_url}/api/admin/settings"},
            {"id": 2, "method": "GET", "url": f"{self.base_url}/api/internal/report"},
            {"id": 3, "method": "GET", "url": f"{self.base_url}/api/profile"},
        ]

        verifier = RbacPolicyVerifier(similarity_threshold=0.85)
        report = verifier.verify_routes(routes, baseline, restricted)

        by_key = {(r["url"].split(self.base_url, 1)[1], r["tested_profile"]): r for r in report["results"]}
        self.assertEqual(by_key[("/api/admin/settings", "user")]["verdict"], "PASS")
        self.assertEqual(by_key[("/api/admin/settings", "anonymous")]["verdict"], "PASS")
        self.assertEqual(by_key[("/api/internal/report", "user")]["verdict"], "FAIL")
        self.assertEqual(by_key[("/api/internal/report", "anonymous")]["verdict"], "FAIL")
        self.assertEqual(by_key[("/api/profile", "user")]["verdict"], "REVIEW")
        self.assertEqual(by_key[("/api/profile", "anonymous")]["verdict"], "PASS")

        fail_item = by_key[("/api/internal/report", "user")]
        self.assertIn("baseline_entry", fail_item)
        self.assertIn("tested_entry", fail_item)
        self.assertEqual(fail_item["tested_entry"]["status"], 200)

    def test_cli_policy_check_exit_codes_project_and_markdown(self):
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as directory:
            pass_policy = os.path.join(directory, "pass_policy.json")
            with open(pass_policy, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "baseline_profile": {"name": "admin", "headers": {"Authorization": "Bearer admin-token"}},
                        "restricted_profiles": [
                            {"name": "user", "headers": {"Authorization": "Bearer user-token"}},
                            {"name": "anonymous", "strip_auth": True},
                        ],
                        "routes": [{"id": 1, "method": "GET", "url": f"{self.base_url}/api/admin/settings"}],
                    },
                    f,
                )

            res_pass = runner.invoke(cli, ["policy", "check", "--policy-file", pass_policy, "--json"])
            self.assertEqual(res_pass.exit_code, 0, res_pass.output)
            pass_data = json.loads(res_pass.output)
            self.assertEqual(pass_data["summary"]["fail"], 0)
            self.assertEqual(pass_data["summary"]["pass"], 2)

            db_path = os.path.join(directory, "app.pxh")
            with ProjectStore(db_path, name="RBAC Demo") as store:
                store.save_history_entry(
                    {
                        "id": 10,
                        "host": "127.0.0.1",
                        "method": "GET",
                        "url": f"{self.base_url}/api/internal/report",
                        "path": "/api/internal/report",
                        "status": 200,
                        "request_headers": {"Authorization": "Bearer admin-token"},
                        "request_body": "",
                        "response_headers": {},
                        "response_body": "{}",
                        "vulnerabilities": [],
                    }
                )

            fail_policy = os.path.join(directory, "fail_policy.json")
            with open(fail_policy, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "baseline_profile": {"name": "admin", "headers": {"Authorization": "Bearer admin-token"}},
                        "restricted_profiles": [{"name": "user", "headers": {"Authorization": "Bearer user-token"}}],
                    },
                    f,
                )

            report_md = os.path.join(directory, "rbac_report.md")
            res_fail = runner.invoke(
                cli,
                [
                    "policy",
                    "check",
                    "--policy-file",
                    fail_policy,
                    "--project",
                    db_path,
                    "--report-md",
                    report_md,
                    "--json",
                ],
            )
            self.assertEqual(res_fail.exit_code, 1, res_fail.output)
            fail_data = json.loads(res_fail.output)
            self.assertEqual(fail_data["summary"]["fail"], 1)
            self.assertTrue(os.path.exists(report_md))
            with open(report_md, encoding="utf-8") as f:
                self.assertIn("FAIL", f.read())


if __name__ == "__main__":
    unittest.main()
