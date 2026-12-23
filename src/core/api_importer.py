"""
Importador de especificações de API (OpenAPI 3.x, Swagger 2.0 e Postman Collection v2.1).
Converte endpoints em entradas compatíveis com RequestHistory, ProjectStore e Site Map.
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode, urljoin, urlparse

try:
    import yaml  # type: ignore
except ImportError:
    yaml = None


HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def detect_spec_format(data: Dict[str, Any]) -> str:
    """Identifica o formato da especificação: openapi3, swagger2 ou postman."""
    if not isinstance(data, dict):
        raise ValueError("Especificação de API deve ser um objeto JSON/YAML.")
    if "openapi" in data and "paths" in data:
        return "openapi3"
    if "swagger" in data and "paths" in data:
        return "swagger2"
    if "info" in data and "item" in data:
        return "postman"
    raise ValueError("Formato de especificação não reconhecido (suportados: OpenAPI 3, Swagger 2, Postman v2).")


def _sample_from_schema(schema: Optional[Dict[str, Any]], depth: int = 0) -> Any:
    if not isinstance(schema, dict) or depth > 4:
        return "sample"
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    if "enum" in schema and isinstance(schema["enum"], list) and schema["enum"]:
        return schema["enum"][0]

    schema_type = schema.get("type")
    if schema_type == "integer":
        return 1
    if schema_type == "number":
        return 1.0
    if schema_type == "boolean":
        return True
    if schema_type == "array":
        return [_sample_from_schema(schema.get("items"), depth + 1)]
    if schema_type == "object" or "properties" in schema:
        props = schema.get("properties") or {}
        return {k: _sample_from_schema(v, depth + 1) for k, v in props.items()}
    fmt = schema.get("format", "")
    if fmt == "email":
        return "user@example.local"
    if fmt == "uuid":
        return "00000000-0000-0000-0000-000000000001"
    return "sample"


def _make_entry(
    entry_id: int,
    method: str,
    url: str,
    headers: Optional[Dict[str, str]] = None,
    body: str = "",
) -> Dict[str, Any]:
    parsed = urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return {
        "id": entry_id,
        "timestamp": datetime.now(),
        "host": parsed.netloc or parsed.hostname or "unknown",
        "method": method.upper(),
        "url": url,
        "path": path,
        "status": 0,
        "elapsed_ms": None,
        "request_headers": dict(headers or {}),
        "request_body": body,
        "response_headers": {},
        "response_body": "",
        "vulnerabilities": [],
    }


def _build_url(base_url: str, raw_path: str, path_params: Dict[str, str], query_params: Dict[str, str]) -> str:
    resolved_path = raw_path
    for name, val in path_params.items():
        resolved_path = resolved_path.replace(f"{{{name}}}", str(val))
    # Substitui quaisquer placeholders restantes {param}
    resolved_path = re.sub(r"\{[^}]+\}", "1", resolved_path)

    base = (base_url or "https://api.example.local").rstrip("/")
    if resolved_path.startswith("http://") or resolved_path.startswith("https://"):
        full_url = resolved_path
    else:
        full_url = f"{base}/{resolved_path.lstrip('/')}"
    if query_params:
        sep = "&" if "?" in full_url else "?"
        full_url = f"{full_url}{sep}{urlencode(query_params)}"
    return full_url


def _import_openapi3(data: Dict[str, Any], base_url: Optional[str], start_id: int) -> List[Dict[str, Any]]:
    servers = data.get("servers") or []
    default_base = base_url or (servers[0].get("url") if servers and isinstance(servers[0], dict) else "https://api.example.local")
    entries: List[Dict[str, Any]] = []
    next_id = start_id

    for raw_path, path_item in (data.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        common_params = path_item.get("parameters") or []
        for method, op in path_item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(op, dict):
                continue
            params = list(common_params) + list(op.get("parameters") or [])
            path_params: Dict[str, str] = {}
            query_params: Dict[str, str] = {}
            headers: Dict[str, str] = {}

            for p in params:
                if not isinstance(p, dict) or not p.get("name"):
                    continue
                sample = str(_sample_from_schema(p.get("schema")))
                loc = p.get("in")
                if loc == "path":
                    path_params[p["name"]] = sample
                elif loc == "query":
                    query_params[p["name"]] = sample
                elif loc == "header":
                    headers[p["name"]] = sample

            body = ""
            req_body = op.get("requestBody")
            if isinstance(req_body, dict):
                content = req_body.get("content") or {}
                if "application/json" in content:
                    headers.setdefault("Content-Type", "application/json")
                    schema = content["application/json"].get("schema")
                    body = json.dumps(_sample_from_schema(schema), ensure_ascii=False)
                elif "application/x-www-form-urlencoded" in content:
                    headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
                    schema = content["application/x-www-form-urlencoded"].get("schema")
                    sample_obj = _sample_from_schema(schema)
                    if isinstance(sample_obj, dict):
                        body = urlencode({k: str(v) for k, v in sample_obj.items()})

            url = _build_url(default_base, raw_path, path_params, query_params)
            entries.append(_make_entry(next_id, method, url, headers=headers, body=body))
            next_id += 1
    return entries


def _import_swagger2(data: Dict[str, Any], base_url: Optional[str], start_id: int) -> List[Dict[str, Any]]:
    schemes = data.get("schemes") or ["https"]
    host = data.get("host") or "api.example.local"
    base_path = data.get("basePath") or ""
    default_base = base_url or f"{schemes[0]}://{host}{base_path}"
    entries: List[Dict[str, Any]] = []
    next_id = start_id

    for raw_path, path_item in (data.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        common_params = path_item.get("parameters") or []
        for method, op in path_item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(op, dict):
                continue
            params = list(common_params) + list(op.get("parameters") or [])
            path_params: Dict[str, str] = {}
            query_params: Dict[str, str] = {}
            form_params: Dict[str, str] = {}
            headers: Dict[str, str] = {}
            body = ""

            for p in params:
                if not isinstance(p, dict) or not p.get("name"):
                    continue
                loc = p.get("in")
                if loc == "body":
                    headers.setdefault("Content-Type", "application/json")
                    body = json.dumps(_sample_from_schema(p.get("schema")), ensure_ascii=False)
                else:
                    sample = str(_sample_from_schema(p))
                    if loc == "path":
                        path_params[p["name"]] = sample
                    elif loc == "query":
                        query_params[p["name"]] = sample
                    elif loc == "header":
                        headers[p["name"]] = sample
                    elif loc == "formData":
                        form_params[p["name"]] = sample

            if form_params and not body:
                headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
                body = urlencode(form_params)

            url = _build_url(default_base, raw_path, path_params, query_params)
            entries.append(_make_entry(next_id, method, url, headers=headers, body=body))
            next_id += 1
    return entries


def _resolve_postman_vars(text: str, variables: Dict[str, str]) -> str:
    result = str(text or "")
    for key, val in variables.items():
        result = result.replace(f"{{{{{key}}}}}", str(val))
    return result


def _walk_postman_items(
    items: List[Any],
    variables: Dict[str, str],
    base_url: Optional[str],
    entries: List[Dict[str, Any]],
    next_id_ref: List[int],
) -> None:
    for item in items or []:
        if not isinstance(item, dict):
            continue
        if "item" in item and isinstance(item["item"], list):
            _walk_postman_items(item["item"], variables, base_url, entries, next_id_ref)
            continue

        req = item.get("request")
        if not isinstance(req, dict):
            continue
        method = str(req.get("method") or "GET").upper()
        headers: Dict[str, str] = {}
        for h in req.get("header") or []:
            if isinstance(h, dict) and h.get("key") and not h.get("disabled"):
                headers[str(h["key"])] = _resolve_postman_vars(h.get("value", ""), variables)

        url_obj = req.get("url")
        raw_url = ""
        if isinstance(url_obj, str):
            raw_url = _resolve_postman_vars(url_obj, variables)
        elif isinstance(url_obj, dict):
            raw_url = _resolve_postman_vars(url_obj.get("raw", ""), variables)
            if not raw_url:
                host_part = ".".join(url_obj.get("host") or [])
                path_part = "/".join(url_obj.get("path") or [])
                protocol = url_obj.get("protocol") or "https"
                raw_url = _resolve_postman_vars(f"{protocol}://{host_part}/{path_part}", variables)

        if base_url and raw_url and not raw_url.startswith(("http://", "https://")):
            raw_url = urljoin(base_url.rstrip("/") + "/", raw_url.lstrip("/"))
        elif not raw_url:
            continue

        body = ""
        body_obj = req.get("body")
        if isinstance(body_obj, dict):
            mode = body_obj.get("mode")
            if mode == "raw":
                body = _resolve_postman_vars(body_obj.get("raw", ""), variables)
            elif mode == "urlencoded":
                pairs = {
                    str(p["key"]): _resolve_postman_vars(p.get("value", ""), variables)
                    for p in (body_obj.get("urlencoded") or [])
                    if isinstance(p, dict) and p.get("key") and not p.get("disabled")
                }
                if pairs:
                    headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
                    body = urlencode(pairs)

        entries.append(_make_entry(next_id_ref[0], method, raw_url, headers=headers, body=body))
        next_id_ref[0] += 1


def _import_postman(data: Dict[str, Any], base_url: Optional[str], start_id: int) -> List[Dict[str, Any]]:
    variables: Dict[str, str] = {}
    for var in data.get("variable") or []:
        if isinstance(var, dict) and var.get("key"):
            variables[str(var["key"])] = str(var.get("value", ""))
    if base_url:
        variables.setdefault("baseUrl", base_url.rstrip("/"))
        variables.setdefault("base_url", base_url.rstrip("/"))

    entries: List[Dict[str, Any]] = []
    _walk_postman_items(data.get("item") or [], variables, base_url, entries, [start_id])
    return entries


def import_api_spec(
    data: Dict[str, Any],
    base_url: Optional[str] = None,
    start_id: int = 1,
) -> Dict[str, Any]:
    """Importa uma especificação OpenAPI 3, Swagger 2 ou Postman e retorna formato + entradas."""
    spec_format = detect_spec_format(data)
    if spec_format == "openapi3":
        entries = _import_openapi3(data, base_url=base_url, start_id=start_id)
    elif spec_format == "swagger2":
        entries = _import_swagger2(data, base_url=base_url, start_id=start_id)
    else:
        entries = _import_postman(data, base_url=base_url, start_id=start_id)
    return {"format": spec_format, "count": len(entries), "entries": entries}


def load_api_spec_file(
    path: str,
    base_url: Optional[str] = None,
    start_id: int = 1,
) -> Dict[str, Any]:
    """Carrega arquivo JSON (ou YAML se PyYAML estiver disponível) e converte em entradas."""
    with open(path, "r", encoding="utf-8") as f:
        raw_text = f.read()

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        if yaml is None:
            raise ValueError("Arquivo não é JSON válido e PyYAML não está instalado para ler YAML.")
        data = yaml.safe_load(raw_text)

    return import_api_spec(data, base_url=base_url, start_id=start_id)
