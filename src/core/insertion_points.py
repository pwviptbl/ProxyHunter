"""
Helpers puros para extração de pontos de inserção e injeção HTTP.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Optional, Set
from urllib.parse import parse_qs, urlparse


CONTROL_PARAMETER_NAMES: Set[str] = {
    "exec",
    "action",
    "method",
    "rotina",
    "callback",
    "opcao",
}

SKIP_PARAM_FRAGMENTS = (
    "_token",
    "csrf",
    "xsrf",
    "authenticity",
    "viewstate",
    "eventvalidation",
    "recaptcha",
    "captcha",
    "g-recaptcha",
    "_method",
)

PATH_PARAM_KEYWORDS = (
    "file",
    "path",
    "dir",
    "folder",
    "filename",
    "document",
    "doc",
    "include",
    "template",
    "attachment",
    "image",
    "img",
    "avatar",
    "download",
    "upload",
)

EXCLUDED_INJECTION_HEADERS = {
    "content-length", "content-type", "host", "connection", "accept", "accept-encoding",
    "accept-language", "user-agent", "cache-control", "pragma",
    "authorization", "cookie", "referer", "origin", "proxy-connection",
    "upgrade-insecure-requests", "priority", "dnt", "te", "upgrade",
    "if-modified-since", "if-none-match", "sec-gpc", "sec-purpose",
    "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user",
    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
}


def parse_multipart_body(body: str, boundary: str) -> Dict[str, str]:
    """Extrai campos de texto de um body multipart/form-data ignorando uploads (filename=)."""
    fields: Dict[str, str] = {}
    if not body or not boundary:
        return fields
    boundary = boundary.strip()
    delimiter = f"--{boundary}"
    for part in body.split(delimiter):
        if not part or part.strip() in ("", "--", "--\r\n", "--\n"):
            continue
        if "\r\n\r\n" in part:
            headers_block, value = part.split("\r\n\r\n", 1)
        elif "\n\n" in part:
            headers_block, value = part.split("\n\n", 1)
        else:
            continue
        if "filename=" in headers_block.lower():
            continue
        name_match = re.search(r'name="([^"]+)"', headers_block, re.IGNORECASE)
        if not name_match:
            name_match = re.search(r"name='([^']+)'", headers_block, re.IGNORECASE)
        if not name_match:
            continue
        name = name_match.group(1)
        value = value.rstrip("\r\n").rstrip("-")
        fields[name] = value
    return fields


def should_skip_param(name: str, control_names: Optional[Iterable[str]] = None) -> bool:
    """Retorna True para parâmetros de controle, tokens anti-CSRF ou campos internos."""
    if not name:
        return True
    lower = name.lower()
    base_name = lower.split(".")[-1]
    controls = CONTROL_PARAMETER_NAMES if control_names is None else set(control_names)
    if base_name in controls:
        return True
    if lower.startswith("__"):
        return True
    return any(fragment in lower for fragment in SKIP_PARAM_FRAGMENTS)


FILE_VALUE_EXTENSIONS = (
    ".txt", ".html", ".htm", ".php", ".pdf", ".log", ".ini", ".conf", ".cfg",
    ".xml", ".json", ".csv", ".yml", ".yaml", ".jpg", ".jpeg", ".png", ".svg", ".md",
)


def is_likely_path_param(name: str, value: str = "") -> bool:
    """Heurística para identificar parâmetros associados a caminhos ou nomes de arquivos."""
    if not name:
        return False
    lower = name.lower()
    if any(keyword in lower for keyword in PATH_PARAM_KEYWORDS):
        return True
    val = str(value or "").strip().lower()
    if val:
        if any(val.endswith(ext) for ext in FILE_VALUE_EXTENSIONS):
            return True
        if "/" in val or "\\" in val:
            return True
    if lower == "name" and val and "." in val:
        return True
    return False


def sanitize_headers(headers: Optional[Dict[str, str]]) -> Dict[str, str]:
    """Remove cabeçalhos gerenciados pelo cliente HTTP antes do reenvio."""
    sanitized = dict(headers or {})
    for key in list(sanitized.keys()):
        if key.lower() in ("content-length", "proxy-connection"):
            sanitized.pop(key, None)
    return sanitized


def get_insertion_points(
    request: Dict[str, Any],
    control_names: Optional[Iterable[str]] = None,
) -> List[Dict[str, Any]]:
    """Extrai pontos de inserção (query string, form urlencoded e multipart) de um request."""
    points: List[Dict[str, Any]] = []
    parsed_url = urlparse(request["url"])
    query_params = parse_qs(parsed_url.query, keep_blank_values=True)
    for name, values in query_params.items():
        for value in values:
            if not should_skip_param(name, control_names):
                points.append({"type": "url", "name": name, "value": value})

    headers = {k.lower(): v for k, v in request.get("headers", {}).items()}
    content_type = str(headers.get("content-type", "")).lower()

    body_raw = request.get("body")
    body_text = body_raw.decode("utf-8", errors="ignore") if isinstance(body_raw, bytes) else str(body_raw or "")
    if body_text.startswith("[conteudo binario omitido:"):
        body_text = ""

    if "application/x-www-form-urlencoded" in content_type:
        if body_text:
            body_params = parse_qs(body_text, keep_blank_values=True)
            for name, values in body_params.items():
                for value in values:
                    if not should_skip_param(name, control_names):
                        points.append({"type": "body", "name": name, "value": value})

    elif "multipart/form-data" in content_type:
        boundary_match = re.search(r"boundary=([^;\s]+)", content_type, re.IGNORECASE)
        if boundary_match and body_text:
            boundary = boundary_match.group(1).strip('"')
            fields = parse_multipart_body(body_text, boundary)
            for name, value in fields.items():
                if not should_skip_param(name, control_names):
                    points.append({"type": "body", "name": name, "value": value})

    return points


def build_request_node_for_modules(base_request: Dict[str, Any]) -> Dict[str, Any]:
    """Converte um request do scanner ativo no formato RequestNode esperado pelos módulos."""
    headers = base_request.get("headers", {}) or {}
    normalized_headers = dict(headers)
    for key, value in headers.items():
        lower = key.lower()
        if lower == "cookie" and key != "Cookie":
            normalized_headers["Cookie"] = value
        if lower == "content-type" and key != "Content-Type":
            normalized_headers["Content-Type"] = value
    body = base_request.get("body", "") or ""
    if isinstance(body, str):
        body_blob = body.encode("utf-8", errors="ignore")
    else:
        body_blob = body or b""
    return {
        "id": base_request.get("id") or 0,
        "method": base_request.get("method"),
        "url": base_request.get("url"),
        "headers": json.dumps(normalized_headers),
        "request_body_blob": body_blob,
    }


def iter_json_points(data: Any, parent_key: str = "") -> List[Dict[str, str]]:
    """Achata recursivamente um objeto/lista JSON em pares {name, value}."""
    points: List[Dict[str, str]] = []
    if isinstance(data, dict):
        for key, value in data.items():
            new_key = f"{parent_key}.{key}" if parent_key else key
            if isinstance(value, (dict, list)):
                points.extend(iter_json_points(value, new_key))
            else:
                points.append({"name": new_key, "value": str(value)})
    elif isinstance(data, list):
        for i, item in enumerate(data):
            new_key = f"{parent_key}[{i}]"
            if isinstance(item, (dict, list)):
                points.extend(iter_json_points(item, new_key))
            else:
                points.append({"name": new_key, "value": str(item)})
    return points


def try_parse_json_object(value: Any):
    """Tenta interpretar uma string como objeto ou array JSON."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or text[0] not in "[{":
        return None
    try:
        parsed = json.loads(text)
    except Exception:
        return None
    return parsed if isinstance(parsed, (dict, list)) else None


def allowed_injection_locations(base_request: Dict[str, Any]) -> Optional[Set[str]]:
    """Retorna o conjunto de localizações permitidas para injeção, ou None para todas."""
    if "_injection_locations" in base_request:
        locations = base_request.get("_injection_locations")
    else:
        locations = base_request.get("injection_locations")
    if not locations:
        return None
    normalized = {str(item).upper() for item in locations}
    if (
        base_request.get("method", "").upper() == "GET"
        and "BODY" in normalized
        and "QUERY" not in normalized
    ):
        normalized.add("QUERY")
    return normalized


def location_allowed(location: str, allowed_locations: Optional[Set[str]]) -> bool:
    """Verifica se uma localização específica (ex.: BODY_JSON) está autorizada."""
    if not allowed_locations:
        return True
    location = str(location).upper()
    if location in allowed_locations:
        return True
    if location.startswith("BODY_") and "BODY" in allowed_locations:
        return True
    return False


def derive_injection_points_for_modules(
    base_request: Dict[str, Any],
    control_names: Optional[Iterable[str]] = None,
) -> List[Dict[str, Any]]:
    """Deriva todos os pontos de injeção tipados (QUERY, BODY_*, HEADER, COOKIE) para os módulos."""
    points: List[Dict[str, Any]] = []
    point_id = 1
    allowed = allowed_injection_locations(base_request)

    url = base_request.get("url", "")
    headers = base_request.get("headers", {}) or {}
    body = base_request.get("body", "") or ""

    parsed_url = urlparse(url)
    if location_allowed("QUERY", allowed):
        query_params = parse_qs(parsed_url.query, keep_blank_values=True)
        for name, values in query_params.items():
            if should_skip_param(name, control_names):
                continue
            for value in values:
                points.append({
                    "id": point_id,
                    "location": "QUERY",
                    "parameter_name": name,
                    "original_value": value,
                })
                point_id += 1

    content_type = ""
    for key, value in headers.items():
        if key.lower() == "content-type":
            content_type = value
            break

    body_text = body.decode("utf-8", errors="ignore") if isinstance(body, bytes) else body
    if isinstance(body_text, str) and body_text.startswith("[conteudo binario omitido:"):
        body_text = ""

    if "application/x-www-form-urlencoded" in (content_type or "") and body_text and location_allowed("BODY_FORM", allowed):
        form_params = parse_qs(body_text, keep_blank_values=True)
        for name, values in form_params.items():
            if should_skip_param(name, control_names):
                continue
            for value in values:
                nested_json = try_parse_json_object(value)
                if nested_json is not None:
                    for item in iter_json_points(nested_json):
                        if should_skip_param(item["name"], control_names):
                            continue
                        points.append({
                            "id": point_id,
                            "location": "BODY_FORM_JSON",
                            "parameter_name": f"{name}.{item['name']}",
                            "container_parameter": name,
                            "json_path": item["name"],
                            "original_value": item["value"],
                        })
                        point_id += 1
                else:
                    points.append({
                        "id": point_id,
                        "location": "BODY_FORM",
                        "parameter_name": name,
                        "original_value": value,
                    })
                    point_id += 1

    elif "multipart/form-data" in (content_type or "") and body_text and location_allowed("BODY_FORM", allowed):
        boundary_match = re.search(r"boundary=([^;\s]+)", content_type, re.IGNORECASE)
        if boundary_match:
            boundary = boundary_match.group(1).strip('"')
            fields = parse_multipart_body(body_text, boundary)
            for name, value in fields.items():
                if not should_skip_param(name, control_names):
                    points.append({
                        "id": point_id,
                        "location": "BODY_FORM",
                        "parameter_name": name,
                        "original_value": value,
                    })
                    point_id += 1

    if "application/json" in (content_type or "") and body_text and location_allowed("BODY_JSON", allowed):
        try:
            json_body = json.loads(body_text)
            for item in iter_json_points(json_body):
                if should_skip_param(item["name"], control_names):
                    continue
                points.append({
                    "id": point_id,
                    "location": "BODY_JSON",
                    "parameter_name": item["name"],
                    "original_value": item["value"],
                })
                point_id += 1
        except Exception:
            pass

    if location_allowed("HEADER", allowed):
        for name, value in headers.items():
            if name.lower() in EXCLUDED_INJECTION_HEADERS:
                continue
            points.append({
                "id": point_id,
                "location": "HEADER",
                "parameter_name": name,
                "original_value": value,
            })
            point_id += 1

    if location_allowed("COOKIE", allowed):
        cookie_header = None
        for name, value in headers.items():
            if name.lower() == "cookie":
                cookie_header = value
                break
        if cookie_header:
            cookie_parts = [c.strip() for c in cookie_header.split(";") if "=" in c]
            for part in cookie_parts:
                key, value = part.split("=", 1)
                points.append({
                    "id": point_id,
                    "location": "COOKIE",
                    "parameter_name": key.strip(),
                    "original_value": value.strip(),
                })
                point_id += 1

    return points
