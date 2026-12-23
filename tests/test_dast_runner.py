import json
import os
import sqlite3
import sys
import tempfile
import threading
import types
import unittest
from unittest.mock import patch

from click.testing import CliRunner

from scripts.cli import cli
from src.core.dast_runner import DastRunner
from src.core.history import RequestHistory
from src.core.project_store import ProjectStore

try:
    from werkzeug.serving import make_server

    PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    VULN_APP_DIR = os.path.join(PROJECT_ROOT, "vulnerable_app")
    if VULN_APP_DIR not in sys.path:
        sys.path.insert(0, VULN_APP_DIR)
    import vulnerable_server

    HAS_FLASK = True
except ImportError:
    vulnerable_server = None
    make_server = None
    HAS_FLASK = False


class _LabServerThread(threading.Thread):
    def __init__(self, app):
        super().__init__(daemon=True)
        self.server = make_server("127.0.0.1", 0, app)
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def run(self):
        self.server.serve_forever()

    def shutdown(self):
        self.server.shutdown()


@unittest.skipUnless(HAS_FLASK, "Flask nao instalado")
class DastRunnerEndToEndTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls._orig_db = vulnerable_server.DATABASE
        cls._orig_files = vulnerable_server.FILES_DIR

        temp_db = os.path.join(cls._tmpdir.name, "database.db")
        temp_files = os.path.join(cls._tmpdir.name, "files")
        os.makedirs(temp_files, exist_ok=True)
        with open(os.path.join(temp_files, "welcome.txt"), "w", encoding="utf-8") as f:
            f.write("Bem-vindo ao lab DAST.")
        with open(os.path.join(temp_files, "secret.txt"), "w", encoding="utf-8") as f:
            f.write("Segredo de teste.")

        conn = sqlite3.connect(temp_db)
        conn.execute("DROP TABLE IF EXISTS users")
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
        conn.execute("INSERT INTO users (username, password) VALUES ('admin', 'password123')")
        conn.execute("INSERT INTO users (username, password) VALUES ('user', 'password')")
        conn.commit()
        conn.close()

        vulnerable_server.DATABASE = temp_db
        vulnerable_server.FILES_DIR = temp_files
        vulnerable_server.app.config["TESTING"] = False

        cls.server = _LabServerThread(vulnerable_server.app)
        cls.server.start()
        cls.base_url = cls.server.base_url

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        vulnerable_server.DATABASE = cls._orig_db
        vulnerable_server.FILES_DIR = cls._orig_files
        cls._tmpdir.cleanup()

    def test_dast_full_scan_discovers_scans_exports_and_gates_ci(self):
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as directory:
            db_path = os.path.join(directory, "dast.pxh")
            report_md = os.path.join(directory, "dast_report.md")
            sarif_path = os.path.join(directory, "dast.sarif")

            res = runner.invoke(
                cli,
                [
                    "dast",
                    self.base_url,
                    "--max-pages",
                    "15",
                    "--max-forms",
                    "10",
                    "--project",
                    db_path,
                    "--report-md",
                    report_md,
                    "--sarif",
                    sarif_path,
                    "--fail-on",
                    "High",
                    "--json",
                ],
            )
            self.assertEqual(res.exit_code, 1, res.stdout or res.output)
            data = json.loads(res.stdout)

            self.assertTrue(data["failed_gate"])
            self.assertGreaterEqual(data["summary"]["pages_visited"], 4)
            self.assertGreaterEqual(data["summary"]["forms_submitted"], 1)
            self.assertGreaterEqual(data["summary"]["testable_routes_scanned"], 2)
            self.assertGreaterEqual(data["severity_counts"]["High"] + data["severity_counts"]["Critical"], 1)

            finding_types = " | ".join(str(f.get("type", "")) for f in data["findings"]).lower()
            self.assertTrue(
                any(k in finding_types for k in ("sql injection", "xss", "cross-site scripting", "path traversal", "ssti")),
                f"Esperava achado critico/alto real, obtido: {finding_types}",
            )

            self.assertTrue(os.path.exists(db_path))
            with ProjectStore(db_path) as store:
                self.assertGreaterEqual(store.count_history(), 4)

            self.assertTrue(os.path.exists(report_md))
            with open(report_md, encoding="utf-8") as f:
                self.assertIn("Relatório DAST - ProxyHunter", f.read())

            self.assertTrue(os.path.exists(sarif_path))
            with open(sarif_path, encoding="utf-8") as f:
                sarif = json.load(f)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 1)

    def test_dast_baseline_passive_only_passes_critical_gate(self):
        runner = CliRunner()
        res = runner.invoke(
            cli,
            [
                "dast",
                self.base_url,
                "--max-pages",
                "10",
                "--no-active",
                "--fail-on",
                "Critical",
                "--json",
            ],
        )
        self.assertEqual(res.exit_code, 0, res.stdout or res.output)
        data = json.loads(res.stdout)
        self.assertFalse(data["failed_gate"])
        self.assertEqual(data["summary"]["testable_routes_scanned"], 0)
        self.assertEqual(data["summary"]["discovery_mode"], "http")

    def _make_fake_playwright_module(self, base_url):
        class _FakeRequest:
            def __init__(self, method, url, headers=None, post_data=""):
                self.method = method
                self.url = url
                self.headers = headers or {}
                self.post_data = post_data

        class _FakeResponse:
            def __init__(self, method, url, status, headers, text_body):
                self.request = _FakeRequest(method, url)
                self.url = url
                self.status = status
                self.headers = headers
                self._text = text_body

            async def text(self):
                return self._text

        class _FakePage:
            def __init__(self):
                self._listeners = {}
                self._current_url = ""

            def on(self, event, callback):
                self._listeners.setdefault(event, []).append(callback)

            async def goto(self, url, wait_until="networkidle", timeout=10000):
                self._current_url = url
                if url.rstrip("/") == base_url.rstrip("/"):
                    resp = _FakeResponse(
                        "GET",
                        url,
                        200,
                        {"Content-Type": "text/html"},
                        f'<html><body><a href="{base_url}/spa-view">SPA</a></body></html>',
                    )
                    xhr = _FakeResponse(
                        "GET",
                        f"{base_url}/api/spa-data?q=1",
                        200,
                        {"Content-Type": "application/json"},
                        '{"ok": true, "token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"}',
                    )
                    for cb in self._listeners.get("response", []):
                        cb(resp)
                        cb(xhr)
                else:
                    resp = _FakeResponse(
                        "GET",
                        url,
                        200,
                        {"Content-Type": "text/html"},
                        "<html><body><h1>SPA View</h1></body></html>",
                    )
                    for cb in self._listeners.get("response", []):
                        cb(resp)

            async def content(self):
                if self._current_url.rstrip("/") == base_url.rstrip("/"):
                    return f'<html><body><a href="{base_url}/spa-view">SPA</a></body></html>'
                return "<html><body><h1>SPA View</h1></body></html>"

            async def evaluate(self, _script):
                if self._current_url.rstrip("/") == base_url.rstrip("/"):
                    return [f"{base_url}/dom-only"]
                return []

        class _FakeContext:
            def __init__(self):
                self.page = _FakePage()

            async def new_page(self):
                return self.page

            async def cookies(self):
                return []

            async def close(self):
                return None

        class _FakeBrowser:
            async def new_context(self, **_kwargs):
                return _FakeContext()

            async def close(self):
                return None

        class _FakeChromium:
            async def launch(self, **_kwargs):
                return _FakeBrowser()

        class _FakePlaywrightCM:
            async def __aenter__(self):
                return types.SimpleNamespace(chromium=_FakeChromium())

            async def __aexit__(self, *_args):
                return False

        mod = types.ModuleType("playwright.async_api")
        mod.async_playwright = lambda: _FakePlaywrightCM()
        return mod

    def test_dast_browser_mode_captures_xhr_and_dom_links(self):
        fake_mod = self._make_fake_playwright_module(self.base_url)
        progress = []
        with patch.dict(sys.modules, {"playwright.async_api": fake_mod}):
            runner = DastRunner(
                target_url=self.base_url,
                max_depth=1,
                max_pages=10,
                run_passive=True,
                run_active=False,
                use_browser=True,
                progress_callback=progress.append,
            )
            result = runner.run()

        self.assertEqual(result["summary"]["discovery_mode"], "browser")
        self.assertGreaterEqual(result["summary"]["pages_visited"], 3)
        self.assertGreaterEqual(result["summary"]["total_requests"], 4)
        self.assertIn("api", result["sitemap_tree"])
        self.assertIn("dom-only", result["sitemap_tree"])
        self.assertTrue(any("[Browser]" in msg for msg in progress))

    def test_cli_dast_browser_flag_and_runtime_error_handling(self):
        cli_runner = CliRunner()
        fake_mod = self._make_fake_playwright_module(self.base_url)
        with patch.dict(sys.modules, {"playwright.async_api": fake_mod}):
            res = cli_runner.invoke(
                cli,
                ["dast", self.base_url, "--browser", "--no-active", "--json"],
            )
        self.assertEqual(res.exit_code, 0, res.stdout or res.output)
        data = json.loads(res.stdout)
        self.assertEqual(data["summary"]["discovery_mode"], "browser")
        self.assertGreaterEqual(data["summary"]["total_requests"], 3)

        failing_mod = types.ModuleType("playwright.async_api")

        class _FailingCM:
            async def __aenter__(self):
                raise RuntimeError("Chromium ausente")

            async def __aexit__(self, *_args):
                return False

        failing_mod.async_playwright = lambda: _FailingCM()
        with patch.dict(sys.modules, {"playwright.async_api": failing_mod}):
            err_res = cli_runner.invoke(
                cli,
                ["dast", self.base_url, "--browser", "--no-active"],
            )
        self.assertEqual(err_res.exit_code, 1)
        self.assertIn("Playwright/Chromium indisponível", err_res.output)

    def test_dast_reuses_external_history_and_isolates_current_run(self):
        shared_history = RequestHistory()
        shared_history.add_raw_request(
            method="GET",
            url="http://outro-alvo.local/antigo",
            host="outro-alvo.local",
            path="/antigo",
            status=200,
            request_headers={},
            request_body="",
            response_headers={"Content-Type": "text/html"},
            response_body="<html></html>",
            vulnerabilities=[{"type": "Old Finding", "severity": "Critical", "source": "Manual"}],
        )

        runner = DastRunner(
            target_url=self.base_url,
            max_pages=5,
            run_passive=True,
            run_active=False,
            history=shared_history,
        )
        result = runner.run(fail_on="Critical")

        self.assertFalse(result["failed_gate"])
        finding_types = [f.get("type") for f in result["findings"]]
        self.assertNotIn("Old Finding", finding_types)
        self.assertGreater(shared_history.get_total_count(), 1)


if __name__ == "__main__":
    unittest.main()
