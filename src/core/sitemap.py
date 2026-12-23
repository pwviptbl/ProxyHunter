"""
Construção e formatação da árvore hierárquica de Site Map (sem dependência de UI).
"""
from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List, Optional, Set
from urllib.parse import parse_qs, urlparse

from src.core.insertion_points import iter_json_points


def _get_header_ci(headers: Optional[Dict[str, Any]], target: str) -> str:
    if not headers or not isinstance(headers, dict):
        return ""
    target_lower = target.lower()
    for key, value in headers.items():
        if str(key).lower() == target_lower:
            return str(value or "")
    return ""


def _extract_entry_parameters(entry: Dict[str, Any]) -> Set[str]:
    """Extrai nomes de parâmetros de query string, form-urlencoded e JSON."""
    params: Set[str] = set()
    url = str(entry.get("url") or "")
    if url:
        parsed = urlparse(url)
        if parsed.query:
            params.update(parse_qs(parsed.query, keep_blank_values=True).keys())

    body = entry.get("request_body") or entry.get("body") or ""
    if isinstance(body, bytes):
        body = body.decode("utf-8", errors="ignore")
    body_text = str(body or "").strip()
    if not body_text:
        return params

    headers = entry.get("request_headers") or entry.get("headers") or {}
    content_type = _get_header_ci(headers, "content-type").lower()

    if "application/x-www-form-urlencoded" in content_type:
        params.update(parse_qs(body_text, keep_blank_values=True).keys())
    elif "application/json" in content_type:
        try:
            payload = json.loads(body_text)
            for item in iter_json_points(payload):
                name = item.get("name")
                if name:
                    params.add(name)
        except Exception:
            pass
    return params


def _new_node(name: str, full_path: str, host: str, host_key: str) -> Dict[str, Any]:
    return {
        "name": name,
        "full_path": full_path,
        "host": host,
        "host_key": host_key,
        "methods": set(),
        "statuses": set(),
        "parameters": set(),
        "request_ids": [],
        "request_count": 0,
        "vuln_count": 0,
        "total_request_count": 0,
        "total_vuln_count": 0,
        "children": {},
    }


def _finalize_node(node: Dict[str, Any]) -> Dict[str, Any]:
    total_reqs = int(node["request_count"])
    total_vulns = int(node["vuln_count"])
    sorted_children: Dict[str, Dict[str, Any]] = {}
    for child_name in sorted(node["children"].keys()):
        child = _finalize_node(node["children"][child_name])
        total_reqs += child["total_request_count"]
        total_vulns += child["total_vuln_count"]
        sorted_children[child_name] = child

    finalized = {
        "name": node["name"],
        "full_path": node["full_path"],
        "host": node["host"],
        "host_key": node["host_key"],
        "methods": sorted(node["methods"]),
        "statuses": sorted(node["statuses"]),
        "parameters": sorted(node["parameters"]),
        "request_ids": list(node["request_ids"]),
        "request_count": int(node["request_count"]),
        "vuln_count": int(node["vuln_count"]),
        "total_request_count": total_reqs,
        "total_vuln_count": total_vulns,
        "children": sorted_children,
    }
    if "technologies" in node:
        finalized["technologies"] = sorted(set(node["technologies"]))
    return finalized


def _count_endpoints(node: Dict[str, Any]) -> int:
    count = 1 if node["request_count"] > 0 else 0
    for child in node["children"].values():
        count += _count_endpoints(child)
    return count


def build_sitemap(
    entries: Iterable[Dict[str, Any]],
    technologies: Optional[Dict[str, Iterable[str]]] = None,
) -> Dict[str, Any]:
    """Constrói uma árvore hierárquica host → pasta → endpoint a partir do histórico."""
    raw_hosts: Dict[str, Dict[str, Any]] = {}
    tech_map = technologies or {}
    total_requests = 0
    total_vulns = 0

    for entry in entries or []:
        url = str(entry.get("url") or "")
        parsed = urlparse(url)
        if parsed.scheme and parsed.netloc:
            host_key = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
            host_name = parsed.hostname or parsed.netloc.lower()
        else:
            host_name = str(entry.get("host") or "unknown").lower()
            host_key = host_name

        if host_key not in raw_hosts:
            host_node = _new_node(host_key, "/", host_name, host_key)
            matched_techs: Set[str] = set()
            for t_host in (host_name, parsed.netloc.lower() if parsed.netloc else "", host_key):
                if t_host and t_host in tech_map:
                    matched_techs.update(str(t) for t in tech_map[t_host])
            host_node["technologies"] = matched_techs
            raw_hosts[host_key] = host_node

        host_node = raw_hosts[host_key]
        raw_path = parsed.path or str(entry.get("path") or "/")
        if "?" in raw_path:
            raw_path = raw_path.split("?", 1)[0]
        segments = [seg for seg in raw_path.split("/") if seg]

        current = host_node
        built_path = ""
        for seg in segments:
            built_path = f"{built_path}/{seg}"
            if seg not in current["children"]:
                current["children"][seg] = _new_node(seg, built_path, host_name, host_key)
            current = current["children"][seg]

        method = str(entry.get("method") or "").upper()
        if method:
            current["methods"].add(method)
        status = entry.get("status")
        if status is not None and status != "":
            try:
                current["statuses"].add(int(status))
            except (TypeError, ValueError):
                pass
        current["parameters"].update(_extract_entry_parameters(entry))
        if entry.get("id") is not None:
            current["request_ids"].append(int(entry["id"]))
        current["request_count"] += 1
        vulns = entry.get("vulnerabilities") or []
        vuln_len = len(vulns) if isinstance(vulns, list) else 0
        current["vuln_count"] += vuln_len

        total_requests += 1
        total_vulns += vuln_len

    finalized_hosts: Dict[str, Dict[str, Any]] = {}
    endpoints_count = 0
    for host_key in sorted(raw_hosts.keys()):
        node = _finalize_node(raw_hosts[host_key])
        finalized_hosts[host_key] = node
        endpoints_count += _count_endpoints(node)

    return {
        "hosts": finalized_hosts,
        "stats": {
            "hosts": len(finalized_hosts),
            "endpoints": endpoints_count,
            "requests": total_requests,
            "vulnerabilities": total_vulns,
        },
    }


def _format_node_suffix(node: Dict[str, Any]) -> str:
    parts: List[str] = []
    if node.get("methods"):
        parts.append(",".join(node["methods"]))
    if node.get("parameters"):
        parts.append(f"params: {', '.join(node['parameters'])}")
    req_total = node.get("total_request_count", node.get("request_count", 0))
    vuln_total = node.get("total_vuln_count", node.get("vuln_count", 0))
    parts.append(f"reqs={req_total}")
    if vuln_total:
        parts.append(f"vulns={vuln_total}")
    return f" [{ ' | '.join(parts) }]" if parts else ""


def _render_children(children: Dict[str, Dict[str, Any]], prefix: str, lines: List[str]) -> None:
    items = list(children.items())
    for idx, (name, child) in enumerate(items):
        is_last = idx == len(items) - 1
        connector = "└── " if is_last else "├── "
        lines.append(f"{prefix}{connector}{name}{_format_node_suffix(child)}")
        next_prefix = f"{prefix}{'    ' if is_last else '│   '}"
        if child.get("children"):
            _render_children(child["children"], next_prefix, lines)


def format_sitemap_tree(sitemap: Dict[str, Any]) -> str:
    """Renderiza o Site Map em árvore ASCII legível."""
    hosts = sitemap.get("hosts") or {}
    if not hosts:
        return "Site Map vazio."

    lines: List[str] = []
    for host_key, host_node in hosts.items():
        header = f"{host_key}{_format_node_suffix(host_node)}"
        techs = host_node.get("technologies") or []
        if techs:
            header += f" (tech: {', '.join(techs)})"
        lines.append(header)
        if host_node.get("children"):
            _render_children(host_node["children"], "", lines)
    return "\n".join(lines)


def sitemap_to_dict(sitemap: Dict[str, Any]) -> Dict[str, Any]:
    """Garante estrutura 100% serializável em JSON."""
    return json.loads(json.dumps(sitemap, ensure_ascii=False, default=list))
