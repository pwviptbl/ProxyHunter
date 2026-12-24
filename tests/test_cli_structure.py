import json
import os
import tempfile
import unittest

from click.testing import CliRunner

from scripts.cli import cli


class CliStructureTest(unittest.TestCase):
    def test_root_help_lists_only_compact_commands(self):
        runner = CliRunner()
        res = runner.invoke(cli, ["--help"])
        self.assertEqual(res.exit_code, 0, res.stdout)

        visible_commands = set()
        in_commands = False
        for line in res.stdout.splitlines():
            if line.strip() == "Commands:":
                in_commands = True
                continue
            if in_commands and line.startswith("  "):
                parts = line.split()
                if parts:
                    visible_commands.add(parts[0])

        self.assertEqual(
            visible_commands,
            {"agent", "check", "config", "dast", "project", "proxy", "scan"},
        )

    def test_new_grouped_commands_and_unified_scan(self):
        runner = CliRunner()
        self.assertEqual(runner.invoke(cli, ["proxy", "port"]).exit_code, 0)
        self.assertEqual(runner.invoke(cli, ["proxy", "rules", "list"]).exit_code, 0)
        self.assertEqual(runner.invoke(cli, ["check", "info"]).exit_code, 0)
        self.assertEqual(runner.invoke(cli, ["check", "health", "--json"]).exit_code, 0)

        with tempfile.TemporaryDirectory() as directory:
            cfg_path = os.path.join(directory, "cfg.json")
            self.assertEqual(
                runner.invoke(cli, ["config", "session", "status", "--config", cfg_path, "--json"]).exit_code,
                0,
            )
            self.assertEqual(
                runner.invoke(cli, ["config", "ratelimit", "show", "--config", cfg_path, "--json"]).exit_code,
                0,
            )
            res_plugins = runner.invoke(cli, ["check", "plugins", "--dir", directory, "--json"])
            self.assertEqual(res_plugins.exit_code, 0, res_plugins.stdout)
            self.assertEqual(json.loads(res_plugins.stdout)["loaded_count"], 0)

            examples_dir = os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                "examples",
                "plugins",
            )
            res_ex_plugins = runner.invoke(cli, ["check", "plugins", "--dir", examples_dir, "--json"])
            self.assertEqual(res_ex_plugins.exit_code, 0, res_ex_plugins.stdout)
            ex_data = json.loads(res_ex_plugins.stdout)
            self.assertEqual(ex_data["loaded_count"], 1)
            self.assertEqual(ex_data["plugins"][0]["name"], "debug-header-detector")

            hist_path = os.path.join(directory, "hist.json")
            report_path = os.path.join(directory, "report.md")
            with open(hist_path, "w", encoding="utf-8") as f:
                json.dump(
                    [
                        {
                            "id": 1,
                            "method": "GET",
                            "url": "http://example.local/page",
                            "status": 200,
                            "request_headers": {},
                            "request_body": "",
                            "response_headers": {"Content-Type": "text/html"},
                            "response_body": "<html><body>ok</body></html>",
                            "vulnerabilities": [],
                        }
                    ],
                    f,
                )

            res_bad = runner.invoke(cli, ["scan", "--file", hist_path])
            self.assertEqual(res_bad.exit_code, 1)

            res_scan = runner.invoke(
                cli,
                ["scan", "--id", "1", "--mode", "passive", "--file", hist_path, "--report-md", report_path],
            )
            self.assertEqual(res_scan.exit_code, 0, res_scan.stdout)
            self.assertTrue(os.path.exists(report_path))

            res_domain = runner.invoke(
                cli,
                ["scan", "--domain", "example.local", "--mode", "passive", "--file", hist_path],
            )
            self.assertEqual(res_domain.exit_code, 0, res_domain.stdout)

    def test_legacy_hidden_aliases_remain_functional(self):
        runner = CliRunner()
        self.assertEqual(runner.invoke(cli, ["get-port"]).exit_code, 0)
        self.assertEqual(runner.invoke(cli, ["healthcheck", "--json"]).exit_code, 0)
        self.assertEqual(runner.invoke(cli, ["info"]).exit_code, 0)
        res_tok = runner.invoke(cli, ["tokens", "analyze", "--token", "1001", "--token", "1002", "--token", "1003", "--json"])
        self.assertEqual(res_tok.exit_code, 0, res_tok.stdout)
        self.assertEqual(json.loads(res_tok.stdout)["quality"], "WEAK")


if __name__ == "__main__":
    unittest.main()
