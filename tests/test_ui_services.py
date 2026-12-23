import queue
import unittest
from unittest.mock import MagicMock

from src.core.campaign_service import (
    CampaignScanWorker,
    build_campaign_markdown_report,
)
from src.core.report_filters import (
    collect_vulnerabilities_from_history,
    filter_history_entries,
)


class CampaignServiceTest(unittest.TestCase):
    def test_build_campaign_markdown_report_respects_source_filters(self):
        campaign = {
            "name": "auditoria-demo",
            "routes": [
                {
                    "id": 1,
                    "method": "GET",
                    "url": "https://alvo.local/search?q=1",
                    "status": 200,
                    "vulnerabilities": [
                        {"type": "XSS", "severity": "Medium", "source": "Active", "evidence": "marker"},
                        {"type": "Missing HSTS", "severity": "Info", "source": "Passive"},
                    ],
                }
            ],
        }

        active_only = build_campaign_markdown_report(campaign, include_active=True, include_passive=False)
        self.assertIn("Campanha: auditoria-demo", active_only)
        self.assertIn("XSS", active_only)
        self.assertNotIn("Missing HSTS", active_only)
        self.assertIn("Vulnerabilidades: 1", active_only)

    def test_campaign_scan_worker_runs_and_deduplicates_findings(self):
        fake_active = MagicMock()
        fake_active.log_callback = None
        finding = {"type": "SQLi", "severity": "High", "source": "Active"}
        fake_active.scan_request.return_value = [finding, finding]

        routes = [
            {
                "id": 1,
                "method": "GET",
                "url": "https://alvo.local/item?id=1",
                "request_headers": {},
                "request_body": "",
                "response_headers": {},
                "response_body": "",
                "status": 200,
            }
        ]
        events = queue.Queue()
        worker = CampaignScanWorker(routes, fake_active, events, run_passive=False, run_active=True)
        worker.run()

        self.assertEqual(len(routes[0]["vulnerabilities"]), 1)
        event_types = []
        while not events.empty():
            event_types.append(events.get()["type"])
        self.assertIn("route_started", event_types)
        self.assertIn("route_done", event_types)
        self.assertIn("finished_summary", event_types)
        self.assertIn("worker_finished", event_types)


class ReportFiltersTest(unittest.TestCase):
    def test_filter_history_entries_by_method_domain_and_status(self):
        history = [
            {"id": 1, "method": "GET", "url": "https://api.alvo.local/v1", "status": 200},
            {"id": 2, "method": "POST", "url": "https://api.alvo.local/v1", "status": 500},
            {"id": 3, "method": "POST", "url": "https://outro.local/v1", "status": 502},
        ]

        filtered = filter_history_entries(
            history,
            {"domain": "*.alvo.local", "status_code": "5xx", "methods": ["POST"]},
        )

        self.assertEqual([e["id"] for e in filtered], [2])

    def test_collect_vulnerabilities_groups_by_type(self):
        history = [
            {
                "id": 1,
                "method": "GET",
                "url": "https://alvo.local/a",
                "vulnerabilities": [{"type": "XSS", "severity": "Medium", "source": "Active"}],
            },
            {
                "id": 2,
                "method": "POST",
                "url": "https://alvo.local/b",
                "vulnerabilities": [{"type": "XSS", "severity": "High", "source": "Active"}],
            },
        ]

        grouped = collect_vulnerabilities_from_history(history)
        self.assertEqual(list(grouped.keys()), ["XSS"])
        self.assertEqual(len(grouped["XSS"]), 2)
        self.assertEqual(grouped["XSS"][0]["url"], "https://alvo.local/a")


if __name__ == "__main__":
    unittest.main()
