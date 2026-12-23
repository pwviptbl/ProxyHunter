import json
import os
import tempfile
import unittest
from datetime import datetime

from click.testing import CliRunner

from scripts.cli import cli
from src.core.history import RequestHistory
from src.core.project_store import ProjectStore
from src.core.sitemap import build_sitemap, format_sitemap_tree, sitemap_to_dict
from src.core.technology_manager import TechnologyManager


class ProjectStoreTest(unittest.TestCase):
    def test_persists_more_than_1000_entries_with_pagination_and_reopen(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = os.path.join(directory, "audit.pxh")
            with ProjectStore(db_path, name="Auditoria Grande") as store:
                bulk = [
                    {
                        "id": idx,
                        "timestamp": datetime(2026, 1, 1, 12, 0, 0),
                        "host": "alvo.local",
                        "method": "GET" if idx % 2 == 0 else "POST",
                        "url": f"https://alvo.local/api/item?id={idx}",
                        "path": f"/api/item?id={idx}",
                        "status": 200,
                        "elapsed_ms": 15,
                        "request_headers": {"User-Agent": "PXH"},
                        "request_body": "",
                        "response_headers": {"Content-Type": "application/json"},
                        "response_body": "{}",
                        "vulnerabilities": [],
                    }
                    for idx in range(1, 1051)
                ]
                saved = store.save_history_bulk(bulk)
                self.assertEqual(saved, 1050)
                self.assertEqual(store.count_history(), 1050)

                page = store.list_history(limit=25, offset=1025)
                self.assertEqual(len(page), 25)
                self.assertEqual(page[0]["id"], 1026)
                self.assertEqual(page[-1]["id"], 1050)

            with ProjectStore(db_path) as reopened:
                summary = reopened.get_summary()
                self.assertEqual(summary["name"], "Auditoria Grande")
                self.assertEqual(summary["history_count"], 1050)
                self.assertEqual(reopened.get_max_history_id(), 1050)

    def test_scope_technologies_notes_and_vulnerabilities_crud(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = os.path.join(directory, "crud.pxh")
            with ProjectStore(db_path, name="CRUD") as store:
                store.save_scope(["alvo.local", "api.alvo.local"])
                self.assertEqual(store.load_scope(), ["alvo.local", "api.alvo.local"])

                store.add_technology("alvo.local", "Nginx 1.24")
                store.add_technology("alvo.local", "Python")
                techs = store.load_technologies()
                self.assertEqual(techs["alvo.local"], {"Nginx 1.24", "Python"})

                store.save_history_entry(
                    {
                        "id": 1,
                        "host": "alvo.local",
                        "method": "GET",
                        "url": "https://alvo.local/login",
                        "path": "/login",
                        "status": 200,
                        "request_headers": {},
                        "request_body": "",
                        "response_headers": {},
                        "response_body": "ok",
                        "vulnerabilities": [],
                    }
                )
                self.assertTrue(
                    store.update_entry_vulnerabilities(
                        1,
                        [{"type": "XSS", "severity": "Medium", "source": "Active"}],
                    )
                )
                entry = store.get_history_entry(1)
                self.assertEqual(len(entry["vulnerabilities"]), 1)

                store.set_note("endpoint", "https://alvo.local/login", "Testar brute force")
                self.assertEqual(store.get_note("endpoint", "https://alvo.local/login"), "Testar brute force")
                self.assertEqual(len(store.list_notes(target_type="endpoint")), 1)
                self.assertTrue(store.delete_note("endpoint", "https://alvo.local/login"))
                self.assertEqual(store.get_note("endpoint", "https://alvo.local/login"), "")

    def test_history_and_technology_manager_integration(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = os.path.join(directory, "integration.pxh")
            with ProjectStore(db_path, name="Integracao") as store:
                history = RequestHistory()
                history.max_items = 2
                history.attach_project_store(store, load_existing=True)

                techs = TechnologyManager()
                techs.attach_project_store(store, load_existing=True)
                techs.add_technology("alvo.local", "Flask")

                for idx in range(1, 5):
                    history.add_raw_request(
                        "GET",
                        f"https://alvo.local/r{idx}?p={idx}",
                        "alvo.local",
                        f"/r{idx}?p={idx}",
                        200,
                        {},
                        "",
                        {},
                        "ok",
                    )
                history.add_vulnerabilities_to_entry(4, [{"type": "SSTI", "severity": "High"}])

                # Memoria respeita max_items=2, mas SQLite mantem todas as 4
                self.assertEqual(len(history.get_history()), 2)
                self.assertEqual(history.get_total_count(), 4)
                self.assertEqual(len(history.get_persisted_history()), 4)

                # Recarregar em novas instancias
                h2 = RequestHistory()
                h2.attach_project_store(store, load_existing=True)
                self.assertEqual(h2.current_id, 4)
                self.assertEqual(len(h2.get_persisted_history()), 4)
                self.assertEqual(len(h2.get_entry_by_id(4)["vulnerabilities"]), 1)

                t2 = TechnologyManager()
                t2.attach_project_store(store, load_existing=True)
                self.assertEqual(t2.get_technologies_for_host("alvo.local"), {"Flask"})

                h2.clear_history()
                self.assertEqual(store.count_history(), 0)


class SiteMapTest(unittest.TestCase):
    def test_build_format_and_serialize_sitemap(self):
        entries = [
            {
                "id": 1,
                "host": "alvo.local",
                "method": "GET",
                "url": "https://alvo.local/api/v1/users?page=1&sort=asc",
                "path": "/api/v1/users?page=1&sort=asc",
                "status": 200,
                "request_headers": {},
                "request_body": "",
                "vulnerabilities": [{"type": "IDOR", "severity": "High"}],
            },
            {
                "id": 2,
                "host": "alvo.local",
                "method": "POST",
                "url": "https://alvo.local/api/v1/users",
                "path": "/api/v1/users",
                "status": 201,
                "request_headers": {"Content-Type": "application/json"},
                "request_body": json.dumps({"user": {"name": "alice"}}),
                "vulnerabilities": [],
            },
            {
                "id": 3,
                "host": "alvo.local",
                "method": "POST",
                "url": "https://alvo.local/login",
                "path": "/login",
                "status": 302,
                "request_headers": {"Content-Type": "application/x-www-form-urlencoded"},
                "request_body": "username=admin&password=123",
                "vulnerabilities": [{"type": "SQLi", "severity": "Critical"}],
            },
            {
                "id": 4,
                "host": "outro.local",
                "method": "GET",
                "url": "https://outro.local/",
                "path": "/",
                "status": 200,
                "request_headers": {},
                "request_body": "",
                "vulnerabilities": [],
            },
        ]

        sitemap = build_sitemap(entries, technologies={"alvo.local": ["Flask", "SQLite"]})
        self.assertEqual(sitemap["stats"]["hosts"], 2)
        self.assertEqual(sitemap["stats"]["endpoints"], 3)
        self.assertEqual(sitemap["stats"]["requests"], 4)
        self.assertEqual(sitemap["stats"]["vulnerabilities"], 2)

        alvo = sitemap["hosts"]["https://alvo.local"]
        self.assertEqual(alvo["total_request_count"], 3)
        self.assertEqual(alvo["total_vuln_count"], 2)
        self.assertEqual(alvo["technologies"], ["Flask", "SQLite"])

        users_node = alvo["children"]["api"]["children"]["v1"]["children"]["users"]
        self.assertEqual(users_node["methods"], ["GET", "POST"])
        self.assertEqual(users_node["parameters"], ["page", "sort", "user.name"])

        login_node = alvo["children"]["login"]
        self.assertEqual(login_node["parameters"], ["password", "username"])

        tree_text = format_sitemap_tree(sitemap)
        self.assertIn("https://alvo.local", tree_text)
        self.assertIn("users", tree_text)
        self.assertIn("vulns=2", tree_text)

        serialized = sitemap_to_dict(sitemap)
        self.assertEqual(serialized["stats"]["requests"], 4)


class ProjectCLITest(unittest.TestCase):
    def test_project_cli_workflow(self):
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as directory:
            db_path = os.path.join(directory, "cli_demo.pxh")
            hist_path = os.path.join(directory, "history.json")
            with open(hist_path, "w", encoding="utf-8") as f:
                json.dump(
                    [
                        {
                            "id": 1,
                            "host": "alvo.local",
                            "method": "GET",
                            "url": "https://alvo.local/search?q=abc",
                            "path": "/search?q=abc",
                            "status": 200,
                            "request_headers": {},
                            "request_body": "",
                            "response_headers": {},
                            "response_body": "ok",
                            "vulnerabilities": [{"type": "XSS", "severity": "Medium"}],
                        }
                    ],
                    f,
                )

            res_init = runner.invoke(cli, ["project", "init", db_path, "--name", "Demo CLI", "--scope", "alvo.local"])
            self.assertEqual(res_init.exit_code, 0, res_init.output)

            res_imp = runner.invoke(cli, ["project", "import-history", db_path, "--file", hist_path])
            self.assertEqual(res_imp.exit_code, 0, res_imp.output)
            self.assertIn("1 requisição(ões) importada(s)", res_imp.output)

            res_note = runner.invoke(
                cli,
                ["project", "note", db_path, "--target-type", "host", "--target-key", "alvo.local", "--text", "Priorizar XSS"],
            )
            self.assertEqual(res_note.exit_code, 0, res_note.output)

            res_info = runner.invoke(cli, ["project", "info", db_path, "--json"])
            self.assertEqual(res_info.exit_code, 0, res_info.output)
            info = json.loads(res_info.output)
            self.assertEqual(info["name"], "Demo CLI")
            self.assertEqual(info["history_count"], 1)
            self.assertEqual(info["vulnerabilities_count"], 1)
            self.assertEqual(info["notes_count"], 1)
            self.assertEqual(info["scope"], ["alvo.local"])

            res_map = runner.invoke(cli, ["project", "sitemap", db_path])
            self.assertEqual(res_map.exit_code, 0, res_map.output)
            self.assertIn("https://alvo.local", res_map.output)
            self.assertIn("search", res_map.output)

            res_notes_list = runner.invoke(cli, ["project", "note", db_path, "--list"])
            self.assertEqual(res_notes_list.exit_code, 0, res_notes_list.output)
            self.assertIn("Priorizar XSS", res_notes_list.output)


if __name__ == "__main__":
    unittest.main()
