import unittest

from src.core.campaign import (
    adapt_ecidade_window_cookie,
    build_campaign,
    has_testable_surface,
    is_static_resource,
    parse_raw_http_headers,
    update_campaign_auth,
)


class CampaignTest(unittest.TestCase):
    def test_filters_static_resources_and_non_testable_routes(self):
        static_js = {"method": "GET", "url": "https://alvo.local/app.js?v=1", "response_headers": {}}
        static_ct = {
            "method": "GET",
            "url": "https://alvo.local/asset?id=1",
            "response_headers": {"Content-Type": "image/png"},
        }
        plain_get = {"method": "GET", "url": "https://alvo.local/dashboard"}
        get_with_query = {"method": "GET", "url": "https://alvo.local/search?q=abc"}
        post_with_form = {
            "method": "POST",
            "url": "https://alvo.local/save",
            "request_headers": {"Content-Type": "application/x-www-form-urlencoded"},
            "request_body": "nome=teste",
        }

        self.assertTrue(is_static_resource(static_js))
        self.assertTrue(is_static_resource(static_ct))
        self.assertFalse(has_testable_surface(plain_get))
        self.assertTrue(has_testable_surface(get_with_query))
        self.assertTrue(has_testable_surface(post_with_form))

    def test_build_campaign_applies_scope_and_deduplicates(self):
        entries = [
            {"id": 1, "method": "GET", "url": "https://alvo.local/item?id=1"},
            {"id": 2, "method": "GET", "url": "https://alvo.local/item?id=2"},
            {"id": 3, "method": "GET", "url": "https://alvo.local/style.css?v=1"},
            {"id": 4, "method": "GET", "url": "https://alvo.local/home"},
            {"id": 5, "method": "GET", "url": "https://outro.local/item?id=1"},
        ]

        campaign = build_campaign(entries, name="demo", scope=["alvo.local"])

        self.assertEqual(campaign["stats"]["input"], 5)
        self.assertEqual(campaign["stats"]["in_scope"], 4)
        self.assertEqual(campaign["stats"]["routes"], 1)
        self.assertEqual(campaign["stats"]["ignored_duplicate"], 1)
        self.assertEqual(campaign["stats"]["ignored_static"], 1)
        self.assertEqual(campaign["stats"]["ignored_no_surface"], 1)
        self.assertEqual(campaign["routes"][0]["campaign_metadata"]["source_history_id"], 1)

    def test_parse_raw_http_headers(self):
        raw = (
            "GET /e-cidade/w/2/menu.php HTTP/1.1\r\n"
            "Host: alvo.local\r\n"
            "Cookie: PHPSESSID=abc; ECIDADEWINDOW2=win2\r\n"
            "X-Test: value\r\n"
        )
        parsed = parse_raw_http_headers(raw)

        self.assertEqual(parsed["Host"], "alvo.local")
        self.assertEqual(parsed["Cookie"], "PHPSESSID=abc; ECIDADEWINDOW2=win2")
        self.assertEqual(parsed["X-Test"], "value")

    def test_adapt_ecidade_window_cookie_and_update_campaign_auth(self):
        adapted = adapt_ecidade_window_cookie(
            "PHPSESSID=novo; ECIDADEWINDOW5=token5",
            "https://alvo.local/e-cidade/w/2/rotina.php?a=1",
        )
        self.assertIn("PHPSESSID=novo", adapted)
        self.assertIn("ECIDADEWINDOW2=token5", adapted)
        self.assertNotIn("ECIDADEWINDOW5", adapted)

        campaign = build_campaign(
            [
                {
                    "id": 10,
                    "method": "GET",
                    "url": "https://alvo.local/e-cidade/w/3/rotina.php?a=1",
                    "request_headers": {"Cookie": "PHPSESSID=antigo"},
                }
            ],
            name="ecidade",
        )

        updated = update_campaign_auth(
            campaign,
            update_headers={"Authorization": "Bearer tok"},
            cookie_header="PHPSESSID=novo; ECIDADEWINDOW9=xyz",
            adapt_ecidade_window=True,
        )

        self.assertEqual(updated, 1)
        headers = campaign["routes"][0]["request_headers"]
        self.assertEqual(headers["Authorization"], "Bearer tok")
        self.assertIn("ECIDADEWINDOW3=xyz", headers["Cookie"])


if __name__ == "__main__":
    unittest.main()
