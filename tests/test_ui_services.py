import unittest

from src.core.report_filters import (
    collect_vulnerabilities_from_history,
    filter_history_entries,
)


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

        self.assertIn("XSS", grouped)
        self.assertEqual(len(grouped["XSS"]), 2)


if __name__ == "__main__":
    unittest.main()
