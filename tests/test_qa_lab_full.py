import json
import os
import sys
import tempfile
import threading
import unittest

import requests
from click.testing import CliRunner

from scripts.cli import cli
from src.core.project_store import ProjectStore
from src.core.session_handler import SessionHandler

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


class _QaLabServerThread(threading.Thread):
    def __init__(self, app):
        super().__init__(daemon=True)
        self.server = make_server("127.0.0.1", 0, app)
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def run(self):
        self.server.serve_forever()

    def shutdown(self):
        self.server.shutdown()


@unittest.skipUnless(HAS_FLASK, "Flask nao instalado")
class QaLabFullEndToEndTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.app = qa_lab_server.create_qa_lab_app(files_dir=os.path.join(cls._tmpdir.name, "files"))
        cls.server = _QaLabServerThread(cls.app)
        cls.server.start()
        cls.base_url = cls.server.base_url

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls._tmpdir.cleanup()

    def test_qa_lab_policy_file_is_valid(self):
        policy_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "vulnerable_app",
            "qa_lab_policy.json",
        )
        with open(policy_path, "r", encoding="utf-8") as f:
            policy = json.load(f)
        self.assertEqual(policy["baseline_profile"]["name"], "admin")
        self.assertEqual(len(policy["restricted_profiles"]), 2)
        urls = [r["url"] for r in policy["routes"]]
        self.assertIn("http://127.0.0.1:5050/api/admin/audit", urls)
        self.assertIn("http://127.0.0.1:5050/api/internal/metrics", urls)

    def test_full_proxyhunter_suite_against_qa_lab(self):
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as directory:
            pxh_path = os.path.join(directory, "qa_lab.pxh")
            report_md = os.path.join(directory, "qa_report.md")
            sarif_path = os.path.join(directory, "qa_report.sarif")

            # 1) DAST completo (discovery -> passivo -> ativo -> .pxh / MD / SARIF / fail-on High)
            dast_res = runner.invoke(
                cli,
                [
                    "dast",
                    self.base_url,
                    "--max-pages",
                    "20",
                    "--max-forms",
                    "10",
                    "--project",
                    pxh_path,
                    "--report-md",
                    report_md,
                    "--sarif",
                    sarif_path,
                    "--fail-on",
                    "High",
                    "--json",
                ],
            )
            self.assertEqual(dast_res.exit_code, 1, dast_res.stdout or dast_res.output)
            dast_data = json.loads(dast_res.stdout)
            self.assertTrue(dast_data["failed_gate"])
            self.assertGreaterEqual(dast_data["summary"]["pages_visited"], 4)
            self.assertGreaterEqual(dast_data["severity_counts"]["High"] + dast_data["severity_counts"]["Critical"], 1)
            finding_types = " | ".join(str(f.get("type", "")) for f in dast_data["findings"]).lower()
            self.assertTrue(
                any(k in finding_types for k in ("sql injection", "xss", "cross-site scripting", "path traversal", "ssti")),
                f"Esperava achado real critico/alto, obtido: {finding_types}",
            )
            self.assertTrue(os.path.exists(pxh_path))
            self.assertTrue(os.path.exists(report_md))
            self.assertTrue(os.path.exists(sarif_path))

            # 2) OpenAPI 3.0.3 import
            spec_resp = requests.get(f"{self.base_url}/openapi.json", timeout=5)
            self.assertEqual(spec_resp.status_code, 200)
            spec_path = os.path.join(directory, "openapi.json")
            with open(spec_path, "w", encoding="utf-8") as f:
                f.write(spec_resp.text)

            api_res = runner.invoke(
                cli,
                ["api", "import", spec_path, "--project", pxh_path, "--json"],
            )
            self.assertEqual(api_res.exit_code, 0, api_res.stdout or api_res.output)
            api_data = json.loads(api_res.stdout)
            self.assertEqual(api_data["format"], "openapi3")
            self.assertGreaterEqual(api_data["count"], 8)

            # 3) GraphQL Introspection
            gql_res = runner.invoke(
                cli,
                ["api", "graphql-introspect", f"{self.base_url}/graphql", "--project", pxh_path, "--json"],
            )
            self.assertEqual(gql_res.exit_code, 0, gql_res.stdout or gql_res.output)
            gql_data = json.loads(gql_res.stdout)
            self.assertTrue(gql_data["ok"])
            self.assertEqual(gql_data["queries"], 2)
            self.assertEqual(gql_data["mutations"], 1)

            # 4) RBAC Policy Check (PASS em /api/admin/audit, FAIL em /api/internal/metrics)
            base_policy = {
                "similarity_threshold": 0.85,
                "baseline_profile": {"name": "admin", "headers": {"Authorization": "Bearer lab-admin-token"}},
                "restricted_profiles": [
                    {"name": "user", "headers": {"Authorization": "Bearer lab-user-token"}},
                    {"name": "anonymous", "strip_auth": True},
                ],
            }
            pass_policy_path = os.path.join(directory, "policy_pass.json")
            with open(pass_policy_path, "w", encoding="utf-8") as f:
                json.dump({**base_policy, "routes": [{"id": 1, "method": "GET", "url": f"{self.base_url}/api/admin/audit"}]}, f)

            fail_policy_path = os.path.join(directory, "policy_fail.json")
            with open(fail_policy_path, "w", encoding="utf-8") as f:
                json.dump({**base_policy, "routes": [{"id": 2, "method": "GET", "url": f"{self.base_url}/api/internal/metrics"}]}, f)

            pass_res = runner.invoke(cli, ["policy", "check", "--policy-file", pass_policy_path, "--json"])
            self.assertEqual(pass_res.exit_code, 0, pass_res.stdout or pass_res.output)
            pass_data = json.loads(pass_res.stdout)
            self.assertEqual(pass_data["summary"]["pass"], 2)
            self.assertEqual(pass_data["summary"]["fail"], 0)

            fail_res = runner.invoke(cli, ["policy", "check", "--policy-file", fail_policy_path, "--json"])
            self.assertEqual(fail_res.exit_code, 1, fail_res.stdout or fail_res.output)
            fail_data = json.loads(fail_res.stdout)
            self.assertEqual(fail_data["summary"]["fail"], 2)
            self.assertEqual(fail_data["summary"]["pass"], 0)

            # 5) Session Handler (refresh_session + acesso autenticado)
            handler = SessionHandler(
                enabled=True,
                macro_method="POST",
                macro_url=f"{self.base_url}/api/auth/token",
                macro_headers={"Content-Type": "application/json"},
                macro_body=json.dumps({"username": "admin", "password": "admin123"}),
                json_token_path="access_token",
                capture_cookies=True,
                inject_header_name="Authorization",
                inject_header_prefix="Bearer ",
            )
            refresh = handler.refresh_session()
            self.assertTrue(refresh["ok"], refresh)
            self.assertEqual(handler.injected_headers.get("Authorization"), "Bearer lab-admin-token")
            self.assertEqual(handler.cookies.get("lab_session"), "admin-session")

            auth_headers = handler.apply_to_headers(f"{self.base_url}/api/admin/audit", {})
            audit_resp = requests.get(f"{self.base_url}/api/admin/audit", headers=auth_headers, timeout=5)
            self.assertEqual(audit_resp.status_code, 200)

            # 6) Análise de entropia de tokens (WEAK vs STRONG)
            weak_tokens = requests.get(f"{self.base_url}/api/tokens/weak", timeout=5).json()
            strong_tokens = requests.get(f"{self.base_url}/api/tokens/strong", timeout=5).json()

            weak_args = ["tokens", "analyze", "--json"]
            for tok in weak_tokens:
                weak_args.extend(["--token", tok])
            weak_res = runner.invoke(cli, weak_args)
            self.assertEqual(weak_res.exit_code, 0, weak_res.stdout or weak_res.output)
            self.assertEqual(json.loads(weak_res.stdout)["quality"], "WEAK")

            strong_args = ["tokens", "analyze", "--json"]
            for tok in strong_tokens:
                strong_args.extend(["--token", tok])
            strong_res = runner.invoke(cli, strong_args)
            self.assertEqual(strong_res.exit_code, 0, strong_res.stdout or strong_res.output)
            self.assertEqual(json.loads(strong_res.stdout)["quality"], "STRONG")

            # 7) Project sitemap e project info
            sitemap_res = runner.invoke(cli, ["project", "sitemap", pxh_path])
            self.assertEqual(sitemap_res.exit_code, 0, sitemap_res.stdout or sitemap_res.output)
            self.assertIn("api", sitemap_res.stdout)
            self.assertIn("graphql", sitemap_res.stdout)

            info_res = runner.invoke(cli, ["project", "info", pxh_path, "--json"])
            self.assertEqual(info_res.exit_code, 0, info_res.stdout or info_res.output)
            info_data = json.loads(info_res.stdout)
            self.assertGreaterEqual(info_data["history_count"], 12)

            with ProjectStore(pxh_path) as store:
                self.assertGreaterEqual(store.count_history(), 12)


if __name__ == "__main__":
    unittest.main()
