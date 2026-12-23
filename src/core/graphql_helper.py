"""
Suporte a introspecção GraphQL e geração de operações (queries/mutations) para análise DAST.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests


INTROSPECTION_QUERY = """
query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    types {
      kind
      name
      fields {
        name
        args {
          name
          type {
            kind
            name
            ofType {
              kind
              name
              ofType { kind name }
            }
          }
        }
        type {
          kind
          name
          ofType { kind name }
        }
      }
    }
  }
}
""".strip()


def _unwrap_type_name(type_obj: Optional[Dict[str, Any]]) -> str:
    current = type_obj
    while isinstance(current, dict):
        if current.get("name"):
            return str(current["name"])
        current = current.get("ofType")
    return "String"


def _sample_value_for_gql_type(type_name: str) -> Any:
    mapping = {
        "Int": 1,
        "Float": 1.0,
        "Boolean": True,
        "ID": "1",
        "String": "sample",
    }
    return mapping.get(type_name, "sample")


def parse_introspection_schema(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Extrai queries, mutations e tipos customizados de uma resposta de introspecção GraphQL."""
    schema = (payload.get("data") or {}).get("__schema") if isinstance(payload, dict) else None
    if not isinstance(schema, dict):
        schema = payload.get("__schema") if isinstance(payload, dict) else None
    if not isinstance(schema, dict):
        raise ValueError("Payload não contém '__schema' de introspecção GraphQL.")

    query_type_name = (schema.get("queryType") or {}).get("name")
    mutation_type_name = (schema.get("mutationType") or {}).get("name")
    types_list = schema.get("types") or []

    queries: List[Dict[str, Any]] = []
    mutations: List[Dict[str, Any]] = []
    custom_types: List[str] = []

    for type_def in types_list:
        if not isinstance(type_def, dict):
            continue
        t_name = str(type_def.get("name") or "")
        if t_name.startswith("__"):
            continue
        if t_name not in (query_type_name, mutation_type_name) and type_def.get("kind") in ("OBJECT", "INPUT_OBJECT"):
            custom_types.append(t_name)

        fields = type_def.get("fields") or []
        if t_name == query_type_name:
            for field in fields:
                queries.append(_parse_field(field))
        elif t_name == mutation_type_name:
            for field in fields:
                mutations.append(_parse_field(field))

    return {
        "query_type": query_type_name,
        "mutation_type": mutation_type_name,
        "queries": queries,
        "mutations": mutations,
        "custom_types": sorted(set(custom_types)),
    }


def _parse_field(field: Dict[str, Any]) -> Dict[str, Any]:
    args = []
    for arg in field.get("args") or []:
        if isinstance(arg, dict) and arg.get("name"):
            args.append(
                {
                    "name": str(arg["name"]),
                    "type": _unwrap_type_name(arg.get("type")),
                }
            )
    return {
        "name": str(field.get("name") or ""),
        "args": args,
        "return_type": _unwrap_type_name(field.get("type")),
    }


def build_graphql_entries(
    endpoint_url: str,
    schema_info: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
    start_id: int = 1,
) -> List[Dict[str, Any]]:
    """Gera entradas HTTP POST para cada query e mutation descoberta no schema GraphQL."""
    parsed = urlparse(endpoint_url)
    host = parsed.netloc or parsed.hostname or "unknown"
    base_path = parsed.path or "/graphql"

    base_headers = dict(headers or {})
    base_headers.setdefault("Content-Type", "application/json")

    entries: List[Dict[str, Any]] = []
    next_id = start_id

    for op_kind, ops in (("query", schema_info.get("queries") or []), ("mutation", schema_info.get("mutations") or [])):
        for op in ops:
            op_name = op.get("name") or ""
            if not op_name:
                continue
            args = op.get("args") or []
            if args:
                var_defs = ", ".join(f"${a['name']}: {a['type']}" for a in args)
                arg_pass = ", ".join(f"{a['name']}: ${a['name']}" for a in args)
                gql = f"{op_kind} {op_name}({var_defs}) {{ {op_name}({arg_pass}) }}"
                variables = {a["name"]: _sample_value_for_gql_type(a["type"]) for a in args}
            else:
                gql = f"{op_kind} {op_name} {{ {op_name} }}"
                variables = {}

            body = json.dumps(
                {
                    "operationName": op_name,
                    "query": gql,
                    "variables": variables,
                },
                ensure_ascii=False,
            )
            op_url = f"{endpoint_url}?op={op_name}" if "?" not in endpoint_url else f"{endpoint_url}&op={op_name}"
            entries.append(
                {
                    "id": next_id,
                    "timestamp": datetime.now(),
                    "host": host,
                    "method": "POST",
                    "url": op_url,
                    "path": f"{base_path}?op={op_name}",
                    "status": 0,
                    "elapsed_ms": None,
                    "request_headers": dict(base_headers),
                    "request_body": body,
                    "response_headers": {},
                    "response_body": "",
                    "vulnerabilities": [],
                }
            )
            next_id += 1

    return entries


def introspect_endpoint(
    endpoint_url: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 10.0,
    session: Optional[requests.Session] = None,
) -> Dict[str, Any]:
    """Executa consulta de introspecção GraphQL em um endpoint."""
    owns_session = session is None
    client = session or requests.Session()
    req_headers = dict(headers or {})
    req_headers.setdefault("Content-Type", "application/json")
    try:
        resp = client.post(
            endpoint_url,
            headers=req_headers,
            json={"query": INTROSPECTION_QUERY},
            timeout=timeout,
            verify=False,
        )
        if resp.status_code >= 400:
            return {"ok": False, "status_code": resp.status_code, "schema": None, "error": f"HTTP {resp.status_code}"}
        payload = resp.json()
        schema = parse_introspection_schema(payload)
        return {"ok": True, "status_code": resp.status_code, "schema": schema, "error": ""}
    except Exception as exc:
        return {"ok": False, "status_code": None, "schema": None, "error": str(exc)}
    finally:
        if owns_session:
            client.close()
