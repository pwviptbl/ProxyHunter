import json
import os
import secrets
import tempfile
import unittest

from click.testing import CliRunner

from scripts.cli import cli
from src.core.plugin_loader import PluginManager
from src.core.project_store import ProjectStore
from src.core.sarif_exporter import SARIF_VERSION, build_sarif_from_history, export_sarif_file
from src.core.scanner import VulnerabilityScanner
from src.core.token_analyzer import analyze_tokens, format_token_analysis_text, shannon_entropy


class TokenAnalyzerTest(unittest.TestCase):
    def test_detects_strong_random_tokens(self):
        samples = [secrets.token_hex(16) for _ in range(20)]
        report = analyze_tokens(samples)

        self.assertEqual(report["count"], 20)
        self.assertEqual(report["uniqueness_ratio"], 1.0)
        self.assertEqual(report["charset"], "hex")
        self.assertFalse(report["sequential_detected"])
        self.assertEqual(report["quality"], "STRONG")
        self.assertGreater(shannon_entropy(samples[0]), 2.5)
        self.assertIn("STRONG", format_token_analysis_text(report))

    def test_detects_weak_sequential_and_duplicate_tokens(self):
        report_seq = analyze_tokens(["1001", "1002", "1003", "1004", "1005"])
        self.assertTrue(report_seq["sequential_detected"])
        self.assertEqual(report_seq["quality"], "WEAK")

        report_dup = analyze_tokens(["abc", "abc", "abc", "def"])
        self.assertLess(report_dup["uniqueness_ratio"], 1.0)
        self.assertEqual(report_dup["quality"], "WEAK")

        self.assertEqual(analyze_tokens([])["quality"], "EMPTY")


class PluginLoaderTest(unittest.TestCase):
    def test_loads_valid_plugin_isolates_broken_and_integrates_with_scanner(self):
        with tempfile.TemporaryDirectory() as directory:
            valid_plugin = os.path.join(directory, "debug_header.py")
            with open(valid_plugin, "w", encoding="utf-8") as f:
                f.write(
                    "from src.core.plugin_loader import PassivePlugin\n"
                    "class DebugHeaderPlugin(PassivePlugin):\n"
                    "    name = 'debug-header'\n"
                    "    description = 'Detecta X-Debug-Mode'\n"
                    "    version = '1.2.0'\n"
                    "    def analyze(self, request_data, response_data):\n"
                    "        hdrs = {k.lower(): v for k, v in (response_data.get('headers') or {}).items()}\n"
                    "        if 'x-debug-mode' in hdrs:\n"
                    "            return [{'type': 'Debug Mode Header', 'severity': 'Low', 'description': 'Ativo', 'evidence': hdrs['x-debug-mode']}]\n"
                    "        return []\n"
                )

            broken_plugin = os.path.join(directory, "broken.py")
            with open(broken_plugin, "w", encoding="utf-8") as f:
                f.write("def invalid(:\n")

            manager = PluginManager(plugins_dir=directory)
            health = manager.load_plugins()
            self.assertEqual(health["loaded_count"], 1)
            self.assertIn("broken.py", health["errors"])

            scanner = VulnerabilityScanner(plugin_manager=manager)
            findings = scanner.scan_entry(
                {
                    "method": "GET",
                    "url": "https://alvo.local/api",
                    "request_headers": {},
                    "request_body": "",
                    "response_headers": {"X-Debug-Mode": "true"},
                    "response_body": "{}",
                    "status": 200,
                }
            )
            plugin_findings = [f for f in findings if f.get("type") == "Debug Mode Header"]
            self.assertEqual(len(plugin_findings), 1)
            self.assertEqual(plugin_findings[0]["source"], "Plugin:debug-header")


class SarifExporterTest(unittest.TestCase):
    def test_builds_and_exports_valid_sarif_210(self):
        entries = [
            {
                "id": 1,
                "method": "GET",
                "url": "https://alvo.local/search?q=1",
                "vulnerabilities": [
                    {
                        "type": "SQL Injection",
                        "severity": "Critical",
                        "source": "Active",
                        "parameter": "q",
                        "description": "Erro SQL",
                        "evidence": "syntax error",
                    },
                    {
                        "type": "Missing HSTS",
                        "severity": "Low",
                        "source": "Passive",
                        "description": "Header ausente",
                    },
                ],
            }
        ]
        doc = build_sarif_from_history(entries)
        self.assertEqual(doc["version"], SARIF_VERSION)
        run = doc["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "ProxyHunter")
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 2)
        self.assertEqual(len(run["results"]), 2)
        self.assertEqual(run["results"][0]["level"], "error")
        self.assertEqual(run["results"][1]["level"], "note")
        artifact_uri = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertFalse(artifact_uri.startswith("http"))
        self.assertEqual(artifact_uri, "dast/search")
        self.assertEqual(run["results"][0]["properties"]["url"], "https://alvo.local/search?q=1")
        self.assertIn("primaryLocationLineHash", run["results"][0]["partialFingerprints"])
        self.assertEqual(run["tool"]["driver"]["rules"][0]["properties"]["security-severity"], "9.5")

        with tempfile.TemporaryDirectory() as directory:
            out_path = os.path.join(directory, "nested", "findings.sarif")
            export_sarif_file(entries, out_path)
            self.assertTrue(os.path.exists(out_path))
            with open(out_path, encoding="utf-8") as f:
                loaded = json.load(f)
            self.assertEqual(loaded["version"], "2.1.0")


class Milestone5CLITest(unittest.TestCase):
    def test_cli_tokens_plugins_and_export_sarif(self):
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as directory:
            res_tok = runner.invoke(
                cli,
                ["tokens", "analyze", "--token", "1001", "--token", "1002", "--token", "1003", "--json"],
            )
            self.assertEqual(res_tok.exit_code, 0, res_tok.output)
            tok_data = json.loads(res_tok.output)
            self.assertEqual(tok_data["quality"], "WEAK")

            res_plugins = runner.invoke(cli, ["plugins", "list", "--dir", directory, "--json"])
            self.assertEqual(res_plugins.exit_code, 0, res_plugins.output)
            p_data = json.loads(res_plugins.output)
            self.assertEqual(p_data["loaded_count"], 0)

            db_path = os.path.join(directory, "sarif.pxh")
            sarif_path = os.path.join(directory, "report.sarif")
            with ProjectStore(db_path, name="SARIF Demo") as store:
                store.save_history_entry(
                    {
                        "id": 1,
                        "host": "alvo.local",
                        "method": "GET",
                        "url": "https://alvo.local/x",
                        "path": "/x",
                        "status": 200,
                        "request_headers": {},
                        "request_body": "",
                        "response_headers": {},
                        "response_body": "",
                        "vulnerabilities": [{"type": "XSS", "severity": "Medium", "source": "Active"}],
                    }
                )

            res_sarif = runner.invoke(cli, ["project", "export-sarif", db_path, "--out", sarif_path])
            self.assertEqual(res_sarif.exit_code, 0, res_sarif.output)
            with open(sarif_path, encoding="utf-8") as f:
                sarif_json = json.load(f)
            self.assertEqual(sarif_json["runs"][0]["results"][0]["level"], "warning")


if __name__ == "__main__":
    unittest.main()
