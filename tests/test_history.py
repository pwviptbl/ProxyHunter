import unittest

from src.core.history import RequestHistory, _decode_body_for_history


class RequestHistoryTest(unittest.TestCase):
    def test_decode_body_omits_binary_content(self):
        text, meta = _decode_body_for_history(b"\x89PNG\r\n\x1a\n" + b"0" * 50, {"Content-Type": "image/png"}, 1024)

        self.assertTrue(meta["binary_omitted"])
        self.assertEqual(meta["stored_bytes"], 0)
        self.assertIn("conteudo binario omitido", text)

    def test_decode_body_truncates_large_text(self):
        payload = b"A" * 100
        text, meta = _decode_body_for_history(payload, {"Content-Type": "text/plain"}, 20)

        self.assertTrue(meta["truncated"])
        self.assertEqual(meta["stored_bytes"], 20)
        self.assertEqual(meta["original_bytes"], 100)
        self.assertIn("truncado pelo ProxyHunter", text)

    def test_add_raw_request_and_incremental_queries(self):
        history = RequestHistory()
        history.add_raw_request("GET", "https://a.local/1", "a.local", "/1", 200, {}, "", {}, "ok1")
        history.add_raw_request("POST", "https://a.local/2", "a.local", "/2", 201, {}, "k=v", {}, "ok2")

        self.assertEqual(len(history.get_history()), 2)
        self.assertEqual(history.get_latest_entry()["id"], 2)
        self.assertEqual(history.get_entry_by_id(1)["path"], "/1")
        self.assertIsNone(history.get_entry_by_id(999))

        new_entries = history.get_new_entries(last_id=1)
        self.assertEqual([e["id"] for e in new_entries], [2])
        self.assertEqual(history.get_new_entries(last_id=2), [])

    def test_max_items_evicts_oldest_entries(self):
        history = RequestHistory()
        history.max_items = 3
        for idx in range(5):
            history.add_raw_request("GET", f"https://a.local/{idx}", "a.local", f"/{idx}", 200, {}, "", {}, "")

        ids = [entry["id"] for entry in history.get_history()]
        self.assertEqual(ids, [3, 4, 5])

    def test_add_vulnerabilities_deduplicates_entries(self):
        history = RequestHistory()
        history.add_raw_request("GET", "https://a.local/q?x=1", "a.local", "/q?x=1", 200, {}, "", {}, "")

        vuln = {"type": "XSS", "severity": "Medium"}
        self.assertTrue(history.add_vulnerabilities_to_entry(1, [vuln, vuln]))
        self.assertTrue(history.add_vulnerabilities_to_entry(1, [vuln]))
        self.assertFalse(history.add_vulnerabilities_to_entry(999, [vuln]))

        entry = history.get_entry_by_id(1)
        self.assertEqual(len(entry["vulnerabilities"]), 1)

    def test_clear_history_resets_state(self):
        history = RequestHistory()
        history.add_raw_request("GET", "https://a.local/1", "a.local", "/1", 200, {}, "", {}, "")
        history.clear_history()

        self.assertEqual(history.get_history(), [])
        self.assertIsNone(history.get_latest_entry())
        self.assertEqual(history.current_id, 0)

    def test_form_urlencoded_is_not_treated_as_binary(self):
        from src.core.history import _decode_body_for_history

        text, meta = _decode_body_for_history(
            b"username=admin&password=123",
            {"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"},
            max_bytes=4096,
        )
        self.assertFalse(meta["binary_omitted"])
        self.assertEqual(text, "username=admin&password=123")

        bin_text, bin_meta = _decode_body_for_history(
            b"\x1f\x8b\x08",
            {"Content-Type": "application/x-gzip"},
            max_bytes=4096,
        )
        self.assertTrue(bin_meta["binary_omitted"])
        self.assertIn("[conteudo binario omitido:", bin_text)


if __name__ == "__main__":
    unittest.main()
