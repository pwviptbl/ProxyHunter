import json
import unittest
from urllib.parse import parse_qs, urlparse

from src.core.request_rebuilder import rebuild_attack_request


class RequestRebuilderTest(unittest.TestCase):
    def _base_node(self, method="GET", url="https://example.com/items?id=1&sort=asc", headers=None, body=b""):
        return {
            "id": 1,
            "method": method,
            "url": url,
            "headers": json.dumps(headers or {"User-Agent": "ProxyHunterTest"}),
            "request_body_blob": body,
        }

    def test_rebuilds_query_parameter(self):
        node = self._base_node()
        point = {"location": "QUERY", "parameter_name": "id", "original_value": "1"}

        prepared = rebuild_attack_request(node, point, "' OR 1=1--")
        qs = parse_qs(urlparse(prepared.url).query)

        self.assertEqual(qs["id"], ["' OR 1=1--"])
        self.assertEqual(qs["sort"], ["asc"])

    def test_rebuilds_header_parameter(self):
        node = self._base_node(headers={"X-Custom": "alpha-123"})
        point = {"location": "HEADER", "parameter_name": "X-Custom", "original_value": "alpha-123"}

        prepared = rebuild_attack_request(node, point, "injected")

        self.assertEqual(prepared.headers["X-Custom"], "injected")

    def test_rebuilds_cookie_parameter(self):
        node = self._base_node(headers={"Cookie": "session=abc; theme=dark"})
        point = {"location": "COOKIE", "parameter_name": "session", "original_value": "abc"}

        prepared = rebuild_attack_request(node, point, "xyz")

        self.assertEqual(prepared.headers["Cookie"], "session=xyz; theme=dark")

    def test_rebuilds_body_form_and_sets_content_type(self):
        node = self._base_node(method="POST", url="https://example.com/login", body=b"user=admin&pass=123")
        point = {"location": "BODY_FORM", "parameter_name": "user", "original_value": "admin"}

        prepared = rebuild_attack_request(node, point, "<svg/onload=alert(1)>")
        form = parse_qs(prepared.body)

        self.assertEqual(form["user"], ["<svg/onload=alert(1)>"])
        self.assertEqual(form["pass"], ["123"])
        self.assertEqual(prepared.headers["Content-Type"], "application/x-www-form-urlencoded")

    def test_rebuilds_body_form_json_nested_field(self):
        payload_json = json.dumps({"filter": {"q": "old"}})
        body = f"json={payload_json}&other=1".encode("utf-8")
        node = self._base_node(method="POST", url="https://example.com/rpc", body=body)
        point = {
            "location": "BODY_FORM_JSON",
            "container_parameter": "json",
            "parameter_name": "filter.q",
            "json_path": "filter.q",
            "original_value": "old",
        }

        prepared = rebuild_attack_request(node, point, "new_val")
        form = parse_qs(prepared.body)
        decoded = json.loads(form["json"][0])

        self.assertEqual(decoded["filter"]["q"], "new_val")
        self.assertEqual(form["other"], ["1"])

    def test_rebuilds_body_json_nested_path(self):
        node = self._base_node(
            method="POST",
            url="https://example.com/api/profile",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"user": {"name": "alice", "role": "user"}}).encode("utf-8"),
        )
        point = {"location": "BODY_JSON", "parameter_name": "user.role", "original_value": "user"}

        prepared = rebuild_attack_request(node, point, "admin")
        parsed = json.loads(prepared.body.decode("utf-8"))

        self.assertEqual(parsed["user"]["role"], "admin")
        self.assertEqual(parsed["user"]["name"], "alice")

    def test_body_json_falls_back_to_raw_replacement_on_invalid_json(self):
        node = self._base_node(
            method="POST",
            url="https://example.com/api/raw",
            body=b"not-json-value-here",
        )
        point = {"location": "BODY_JSON", "parameter_name": "x", "original_value": "value"}

        prepared = rebuild_attack_request(node, point, "PAYLOAD")

        self.assertEqual(prepared.body, b"not-json-PAYLOAD-here")


if __name__ == "__main__":
    unittest.main()
