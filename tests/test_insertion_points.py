import json
import unittest

from src.core.insertion_points import (
    allowed_injection_locations,
    build_request_node_for_modules,
    derive_injection_points_for_modules,
    get_insertion_points,
    is_likely_path_param,
    parse_multipart_body,
    sanitize_headers,
    should_skip_param,
)


class InsertionPointsTest(unittest.TestCase):
    def test_should_skip_control_and_csrf_params(self):
        self.assertTrue(should_skip_param("csrf_token"))
        self.assertTrue(should_skip_param("__VIEWSTATE"))
        self.assertTrue(should_skip_param("exec"))
        self.assertTrue(should_skip_param("payload.action"))
        self.assertFalse(should_skip_param("username"))

    def test_is_likely_path_param_and_sanitize_headers(self):
        self.assertTrue(is_likely_path_param("template_file"))
        self.assertFalse(is_likely_path_param("username"))

        cleaned = sanitize_headers({"Host": "a.local", "Content-Length": "42", "Proxy-Connection": "keep-alive"})
        self.assertEqual(cleaned, {"Host": "a.local"})

    def test_parse_multipart_body_skips_file_uploads(self):
        body = (
            "--BOUND\r\n"
            'Content-Disposition: form-data; name="title"\r\n\r\n'
            "relatorio\r\n"
            "--BOUND\r\n"
            'Content-Disposition: form-data; name="anexo"; filename="a.pdf"\r\n\r\n'
            "%PDF-1.4\r\n"
            "--BOUND--\r\n"
        )
        fields = parse_multipart_body(body, "BOUND")
        self.assertEqual(fields, {"title": "relatorio"})

    def test_get_insertion_points_extracts_query_and_form(self):
        req = {
            "url": "https://alvo.local/save?id=10&_token=xyz",
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            "body": "nome=marcio&csrf=123",
        }
        points = get_insertion_points(req)
        self.assertEqual(
            points,
            [
                {"type": "url", "name": "id", "value": "10"},
                {"type": "body", "name": "nome", "value": "marcio"},
            ],
        )

    def test_derive_injection_points_supports_nested_form_json_headers_and_cookies(self):
        req = {
            "id": 9,
            "method": "POST",
            "url": "https://alvo.local/rpc?q=abc",
            "headers": {
                "Content-Type": "application/x-www-form-urlencoded",
                "X-Tenant": "demo",
                "Cookie": "sid=123; lang=pt",
            },
            "body": 'json={"filter":{"name":"alice"},"exec":"list"}',
        }
        points = derive_injection_points_for_modules(req)
        locations = {(p["location"], p["parameter_name"]) for p in points}

        self.assertIn(("QUERY", "q"), locations)
        self.assertIn(("BODY_FORM_JSON", "json.filter.name"), locations)
        self.assertNotIn(("BODY_FORM_JSON", "json.exec"), locations)
        self.assertIn(("HEADER", "X-Tenant"), locations)
        self.assertIn(("COOKIE", "sid"), locations)

    def test_allowed_injection_locations_filters_output(self):
        req = {
            "method": "POST",
            "url": "https://alvo.local/api?q=1",
            "headers": {"Content-Type": "application/json", "X-Trace": "t1"},
            "body": json.dumps({"user": {"email": "a@b.com"}}),
            "injection_locations": ["BODY"],
        }
        self.assertEqual(allowed_injection_locations(req), {"BODY"})
        points = derive_injection_points_for_modules(req)

        self.assertEqual(len(points), 1)
        self.assertEqual(points[0]["location"], "BODY_JSON")
        self.assertEqual(points[0]["parameter_name"], "user.email")

    def test_build_request_node_normalizes_headers_and_body(self):
        node = build_request_node_for_modules(
            {
                "id": 5,
                "method": "POST",
                "url": "https://alvo.local/api",
                "headers": {"content-type": "application/json", "cookie": "a=1"},
                "body": '{"k":"v"}',
            }
        )
        headers = json.loads(node["headers"])
        self.assertEqual(headers["Content-Type"], "application/json")
        self.assertEqual(headers["Cookie"], "a=1")
        self.assertEqual(node["request_body_blob"], b'{"k":"v"}')

    def test_get_insertion_points_preserves_blank_query_and_form_values(self):
        req = {
            "url": "http://127.0.0.1:5050/login?next=",
            "headers": {"Content-Type": "Application/X-WWW-Form-Urlencoded"},
            "body": "_csrf_token=tok123&username=&password=",
        }
        points = get_insertion_points(req)
        self.assertEqual(
            points,
            [
                {"type": "url", "name": "next", "value": ""},
                {"type": "body", "name": "username", "value": ""},
                {"type": "body", "name": "password", "value": ""},
            ],
        )

    def test_ignores_omitted_binary_placeholder_body(self):
        req = {
            "id": 3,
            "method": "POST",
            "url": "http://127.0.0.1:5050/upload",
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            "body": "[conteudo binario omitido: 1 bytes, content-type: application/x-www-form-urlencoded]",
        }
        self.assertEqual(get_insertion_points(req), [])
        body_points = [p for p in derive_injection_points_for_modules(req) if p["location"].startswith("BODY")]
        self.assertEqual(body_points, [])

    def test_excludes_browser_transport_headers_from_injection_points(self):
        req = {
            "id": 4,
            "method": "POST",
            "url": "http://127.0.0.1:5050/login",
            "headers": {
                "Content-Type": "application/x-www-form-urlencoded",
                "Upgrade-Insecure-Requests": "1",
                "Priority": "u=0, i",
                "X-Custom-Header": "keep-me",
            },
            "body": "username=admin&password=123",
        }
        header_names = {
            p["parameter_name"]
            for p in derive_injection_points_for_modules(req)
            if p["location"] == "HEADER"
        }
        self.assertEqual(header_names, {"X-Custom-Header"})


if __name__ == "__main__":
    unittest.main()
