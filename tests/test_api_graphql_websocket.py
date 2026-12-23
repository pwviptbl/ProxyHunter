import json
import os
import tempfile
import unittest
from unittest.mock import MagicMock

from click.testing import CliRunner

from scripts.cli import cli
from src.core.api_importer import detect_spec_format, import_api_spec
from src.core.graphql_helper import (
    build_graphql_entries,
    introspect_endpoint,
    parse_introspection_schema,
)
from src.core.project_store import ProjectStore
from src.core.sitemap import build_sitemap
from src.core.websocket_history import WebSocketHistory


class ApiImporterTest(unittest.TestCase):
    def test_imports_openapi3_and_populates_sitemap(self):
        spec = {
            "openapi": "3.0.3",
            "info": {"title": "Demo API", "version": "1.0"},
            "servers": [{"url": "https://api.alvo.local/v1"}],
            "paths": {
                "/users/{id}": {
                    "get": {
                        "parameters": [
                            {"name": "id", "in": "path", "schema": {"type": "integer", "example": 42}},
                            {"name": "detail", "in": "query", "schema": {"type": "boolean"}},
                            {"name": "X-Tenant", "in": "header", "schema": {"type": "string", "example": "demo"}},
                        ]
                    }
                },
                "/users": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "email": {"type": "string", "format": "email"},
                                            "active": {"type": "boolean"},
                                        },
                                    }
                                }
                            }
                        }
                    }
                },
            },
        }

        self.assertEqual(detect_spec_format(spec), "openapi3")
        res = import_api_spec(spec)
        self.assertEqual(res["count"], 2)

        get_entry = res["entries"][0]
        self.assertEqual(get_entry["method"], "GET")
        self.assertIn("/v1/users/42", get_entry["url"])
        self.assertIn("detail=True", get_entry["url"])
        self.assertEqual(get_entry["request_headers"]["X-Tenant"], "demo")

        post_entry = res["entries"][1]
        self.assertEqual(post_entry["method"], "POST")
        body = json.loads(post_entry["request_body"])
        self.assertEqual(body["email"], "user@example.local")

        sitemap = build_sitemap(res["entries"])
        self.assertEqual(sitemap["stats"]["hosts"], 1)
        self.assertEqual(sitemap["stats"]["requests"], 2)

    def test_imports_swagger2(self):
        spec = {
            "swagger": "2.0",
            "schemes": ["https"],
            "host": "legacy.alvo.local",
            "basePath": "/api",
            "paths": {
                "/login": {
                    "post": {
                        "parameters": [
                            {"name": "username", "in": "formData", "type": "string", "example": "alice"},
                            {"name": "password", "in": "formData", "type": "string", "example": "secret"},
                        ]
                    }
                }
            },
        }
        res = import_api_spec(spec)
        self.assertEqual(res["format"], "swagger2")
        self.assertEqual(res["count"], 1)
        entry = res["entries"][0]
        self.assertEqual(entry["url"], "https://legacy.alvo.local/api/login")
        self.assertEqual(entry["request_headers"]["Content-Type"], "application/x-www-form-urlencoded")
        self.assertIn("username=alice", entry["request_body"])

    def test_imports_postman_collection_with_folders_and_vars(self):
        collection = {
            "info": {"name": "Demo Collection", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
            "variable": [{"key": "baseUrl", "value": "https://postman.alvo.local"}],
            "item": [
                {
                    "name": "Users",
                    "item": [
                        {
                            "name": "Create User",
                            "request": {
                                "method": "POST",
                                "header": [{"key": "Authorization", "value": "Bearer tok"}],
                                "url": {"raw": "{{baseUrl}}/users"},
                                "body": {"mode": "raw", "raw": '{"name":"bob"}'},
                            },
                        }
                    ],
                }
            ],
        }
        res = import_api_spec(collection)
        self.assertEqual(res["format"], "postman")
        self.assertEqual(res["count"], 1)
        entry = res["entries"][0]
        self.assertEqual(entry["url"], "https://postman.alvo.local/users")
        self.assertEqual(entry["request_headers"]["Authorization"], "Bearer tok")
        self.assertEqual(entry["request_body"], '{"name":"bob"}')

    def test_cli_api_import_to_project_and_json(self):
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as directory:
            spec_path = os.path.join(directory, "openapi.json")
            db_path = os.path.join(directory, "api.pxh")
            out_path = os.path.join(directory, "entries.json")
            with open(spec_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "openapi": "3.0.0",
                        "info": {"title": "CLI Spec", "version": "1"},
                        "servers": [{"url": "https://cli.alvo.local"}],
                        "paths": {"/health": {"get": {}}},
                    },
                    f,
                )

            res = runner.invoke(cli, ["api", "import", spec_path, "--project", db_path, "--out", out_path, "--json"])
            self.assertEqual(res.exit_code, 0, res.output)
            data = json.loads(res.output)
            self.assertEqual(data["count"], 1)
            self.assertTrue(os.path.exists(out_path))

            with ProjectStore(db_path) as store:
                self.assertEqual(store.count_history(), 1)


class GraphQLHelperTest(unittest.TestCase):
    def test_parse_schema_build_entries_and_introspect(self):
        payload = {
            "data": {
                "__schema": {
                    "queryType": {"name": "Query"},
                    "mutationType": {"name": "Mutation"},
                    "types": [
                        {
                            "kind": "OBJECT",
                            "name": "Query",
                            "fields": [
                                {
                                    "name": "user",
                                    "args": [{"name": "id", "type": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "ID"}}}],
                                    "type": {"kind": "OBJECT", "name": "User"},
                                }
                            ],
                        },
                        {
                            "kind": "OBJECT",
                            "name": "Mutation",
                            "fields": [
                                {
                                    "name": "logout",
                                    "args": [],
                                    "type": {"kind": "SCALAR", "name": "Boolean"},
                                }
                            ],
                        },
                        {"kind": "OBJECT", "name": "User", "fields": []},
                    ],
                }
            }
        }

        schema = parse_introspection_schema(payload)
        self.assertEqual(len(schema["queries"]), 1)
        self.assertEqual(len(schema["mutations"]), 1)
        self.assertEqual(schema["custom_types"], ["User"])

        entries = build_graphql_entries("https://api.alvo.local/graphql", schema)
        self.assertEqual(len(entries), 2)
        q_body = json.loads(entries[0]["request_body"])
        self.assertEqual(q_body["operationName"], "user")
        self.assertEqual(q_body["variables"], {"id": "1"})

        fake_session = MagicMock()
        fake_resp = MagicMock(status_code=200)
        fake_resp.json.return_value = payload
        fake_session.post.return_value = fake_resp

        res = introspect_endpoint("https://api.alvo.local/graphql", session=fake_session)
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["schema"]["queries"]), 1)


class WebSocketHistoryEnhancementsTest(unittest.TestCase):
    def test_filter_and_export_connections(self):
        ws = WebSocketHistory()
        ws.add_connection("flow-1", "wss://alvo.local/ws", "alvo.local")
        ws.add_message("flow-1", b'{"event":"ping"}', from_client=True)
        ws.add_message("flow-1", b'{"event":"pong"}', from_client=False)
        ws.add_message("flow-1", b"\x00\xff\x01\x02", from_client=False)

        self.assertEqual(len(ws.filter_messages("flow-1", direction="client")), 1)
        self.assertEqual(len(ws.filter_messages("flow-1", msg_type="binary")), 1)
        self.assertEqual(len(ws.filter_messages("flow-1", query="pong", direction="server", msg_type="text")), 1)

        exported = ws.export_connection("flow-1")
        self.assertIsNotNone(exported)
        self.assertEqual(len(exported["messages"]), 3)
        # Deve ser 100% serializável em JSON
        raw_json = json.dumps(ws.export_all())
        self.assertIn("flow-1", raw_json)


if __name__ == "__main__":
    unittest.main()
