import json
import unittest
from unittest.mock import MagicMock, patch

from src.core.scanner import VulnerabilityScanner
from src.scanners.lfi_module import LfiModule
from src.scanners.open_redirect_module import OpenRedirectModule
from src.scanners.xss_module import XssModule


class PassiveScannerTest(unittest.TestCase):
    def setUp(self):
        self.scanner = VulnerabilityScanner()

    def test_detects_sql_error_in_response(self):
        entry = {
            "url": "https://alvo.local/user?id=1'",
            "method": "GET",
            "request_headers": {},
            "request_body": "",
            "response_headers": {"Content-Type": "text/html"},
            "response_body": "You have an error in your SQL syntax near '' at line 1",
            "status": 500,
        }

        vulns = self.scanner.scan_entry(entry)
        types = {v.get("type", "").lower() for v in vulns}

        self.assertTrue(any("sql" in t for t in types), f"Expected SQLi finding, got: {vulns}")

    def test_detects_missing_security_headers_and_insecure_cookie(self):
        entry = {
            "url": "https://alvo.local/login",
            "method": "GET",
            "request_headers": {},
            "request_body": "",
            "response_headers": {
                "Content-Type": "text/html",
                "Set-Cookie": "SESSIONID=12345; Path=/",
            },
            "response_body": "<html><body>Login</body></html>",
            "status": 200,
        }

        vulns = self.scanner.scan_entry(entry)
        descriptions = " ".join(str(v) for v in vulns).lower()

        self.assertIn("cookie", descriptions)
        self.assertTrue(
            any("header" in str(v).lower() or "cabeçalho" in str(v).lower() or "security" in str(v).lower() for v in vulns),
            f"Expected security header findings, got: {vulns}",
        )


class ActiveScannerModulesTest(unittest.TestCase):
    def _node(self, url="https://alvo.local/search?q=hello", method="GET", body=b""):
        return {
            "id": 42,
            "method": method,
            "url": url,
            "headers": json.dumps({"User-Agent": "ProxyHunterTest"}),
            "request_body_blob": body,
        }

    def test_xss_module_detects_reflected_marker(self):
        module = XssModule()
        node = self._node()
        point = {"id": 7, "location": "QUERY", "parameter_name": "q", "original_value": "hello"}

        fake_resp = MagicMock()
        fake_resp.text = f"<html>Resultados para <svg/onload=alert(1)>{XssModule.MARKER}</html>"

        with patch("requests.Session.send", return_value=fake_resp):
            findings = module.run_test(node, point, oast_client=None)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].name, "Cross-Site Scripting (Reflected)")
        self.assertEqual(findings[0].request_node_id, 42)
        self.assertEqual(findings[0].injection_point_id, 7)

    def test_xss_module_ignores_unsupported_location(self):
        module = XssModule()
        node = self._node()
        point = {"id": 7, "location": "HEADER", "parameter_name": "User-Agent", "original_value": "ProxyHunterTest"}

        self.assertEqual(module.run_test(node, point, oast_client=None), [])

    def test_lfi_module_detects_etc_passwd_and_filters_param_name(self):
        module = LfiModule()
        node = self._node(url="https://alvo.local/view?file=home.html")
        valid_point = {"id": 8, "location": "QUERY", "parameter_name": "file", "original_value": "home.html"}
        ignored_point = {"id": 9, "location": "QUERY", "parameter_name": "sort", "original_value": "asc"}

        fake_resp = MagicMock()
        fake_resp.text = "root:x:0:0:root:/root:/bin/bash"

        with patch("requests.Session.send", return_value=fake_resp):
            findings = module.run_test(node, valid_point, oast_client=None)
            ignored = module.run_test(node, ignored_point, oast_client=None)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].name, "Local File Inclusion (LFI)")
        self.assertEqual(ignored, [])

    def test_open_redirect_module_detects_external_location(self):
        module = OpenRedirectModule()
        node = self._node(url="https://alvo.local/out?next=/home")
        point = {"id": 10, "location": "QUERY", "parameter_name": "next", "original_value": "/home"}

        fake_resp = MagicMock()
        fake_resp.status_code = 302
        fake_resp.headers = {"Location": "https://example.com/pxh-redirect"}

        with patch("requests.Session.send", return_value=fake_resp):
            findings = module.run_test(node, point, oast_client=None)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].name, "Open Redirect")


if __name__ == "__main__":
    unittest.main()
