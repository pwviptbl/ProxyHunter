import os
import sqlite3
import sys
import tempfile
import threading
import unittest
from urllib.parse import urljoin

import requests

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

from src.core.active_scanner import ActiveScanner
from src.core.scanner import VulnerabilityScanner


class _LabServerThread(threading.Thread):
    def __init__(self, app, host="127.0.0.1", port=0):
        super().__init__(daemon=True)
        self.server = make_server(host, port, app)
        self.port = self.server.server_port
        self.base_url = f"http://{host}:{self.port}"

    def run(self):
        self.server.serve_forever()

    def shutdown(self):
        self.server.shutdown()


@unittest.skipUnless(HAS_FLASK, "Flask nao instalado")
class LabReliabilityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls._orig_db = vulnerable_server.DATABASE
        cls._orig_files = vulnerable_server.FILES_DIR

        temp_db = os.path.join(cls._tmpdir.name, "database.db")
        temp_files = os.path.join(cls._tmpdir.name, "files")
        os.makedirs(temp_files, exist_ok=True)
        with open(os.path.join(temp_files, "welcome.txt"), "w", encoding="utf-8") as f:
            f.write("Este e um arquivo de boas-vindas.")
        with open(os.path.join(temp_files, "secret.txt"), "w", encoding="utf-8") as f:
            f.write("Esta e a informacao secreta que o Path Traversal pode encontrar.")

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
        cls.passive = VulnerabilityScanner()
        cls.active = ActiveScanner(use_tor=False, oast_client=None)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        vulnerable_server.DATABASE = cls._orig_db
        vulnerable_server.FILES_DIR = cls._orig_files
        cls._tmpdir.cleanup()

    def _fetch_entry(self, path):
        url = urljoin(self.base_url, path)
        resp = requests.get(url, timeout=5)
        return {
            "method": "GET",
            "url": url,
            "path": path,
            "status": resp.status_code,
            "request_headers": dict(resp.request.headers),
            "request_body": "",
            "response_headers": dict(resp.headers),
            "response_body": resp.text,
        }

    def test_passive_detects_exposed_secrets_and_missing_headers(self):
        entry = self._fetch_entry("/api/config")
        findings = self.passive.scan_entry(entry)
        secret_findings = [f for f in findings if f.get("type") == "Exposição de Dados Sensíveis"]
        header_findings = [f for f in findings if f.get("type") == "Missing Security Header"]

        self.assertEqual(len(secret_findings), 3)
        self.assertGreaterEqual(len(header_findings), 4)

    def test_passive_login_has_no_plaintext_password_false_positive(self):
        entry = self._fetch_entry("/login")
        findings = self.passive.scan_entry(entry)
        password_fps = [
            f for f in findings
            if f.get("type") == "Informação Sensível Exposta"
            and "senha em texto claro" in str(f.get("description", "")).lower()
        ]
        self.assertEqual(password_fps, [])

    def test_active_detects_login_sqli_auth_bypass_with_parameter(self):
        findings = self.active.scan_request(
            {
                "id": 1,
                "method": "POST",
                "url": urljoin(self.base_url, "/login"),
                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                "body": "username=user&password=wrong",
            }
        )
        sqli_bypass = [
            f for f in findings
            if f.get("type") == "SQL Injection (Authentication Bypass)"
        ]
        self.assertGreaterEqual(len(sqli_bypass), 1)
        for finding in sqli_bypass:
            self.assertIn(finding.get("parameter"), {"username", "password"})

    def test_active_search_detects_xss_and_ssti_without_false_positives(self):
        findings = self.active.scan_request(
            {
                "id": 2,
                "method": "GET",
                "url": urljoin(self.base_url, "/search?q=teste"),
                "headers": {},
                "body": "",
            }
        )
        types = [f.get("type", "") for f in findings]
        xss_findings = [t for t in types if "xss" in t.lower() or "cross-site scripting" in t.lower()]
        ssti_findings = [t for t in types if "ssti" in t.lower()]
        cmd_fps = [t for t in types if "command injection" in t.lower()]
        bool_sqli_fps = [t for t in types if "boolean-based" in t.lower()]

        self.assertEqual(len(xss_findings), 1, f"Esperado XSS unico, obtido: {findings}")
        self.assertGreaterEqual(len(ssti_findings), 1, f"Esperado SSTI em /search, obtido: {findings}")
        self.assertEqual(cmd_fps, [], f"Falso positivo de Command Injection: {findings}")
        self.assertEqual(bool_sqli_fps, [], f"Falso positivo de SQLi Boolean-Based: {findings}")

    def test_active_view_file_detects_path_traversal_on_name_param(self):
        findings = self.active.scan_request(
            {
                "id": 3,
                "method": "GET",
                "url": urljoin(self.base_url, "/view-file?name=welcome.txt"),
                "headers": {},
                "body": "",
            }
        )
        lfi_findings = [
            f for f in findings
            if f.get("type") in {"Path Traversal", "Local File Inclusion (LFI)"}
        ]
        self.assertEqual(len(lfi_findings), 1, f"Esperado achado unico de Path Traversal/LFI, obtido: {findings}")
        self.assertEqual(lfi_findings[0].get("parameter"), "name")


if __name__ == "__main__":
    unittest.main()
