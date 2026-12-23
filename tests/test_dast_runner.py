import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest

from click.testing import CliRunner

from scripts.cli import cli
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


if __name__ == "__main__":
    unittest.main()
