"""
Helpers puros para filtragem de histórico e consolidação de vulnerabilidades em relatórios.
"""
from __future__ import annotations

import fnmatch
from typing import Any, Dict, Iterable, List
from urllib.parse import urlparse


def filter_history_entries(
    history: Iterable[Dict[str, Any]],
    filters: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Filtra entradas de histórico por método, domínios (glob) e padrões de status."""
    domain_raw = (filters.get("domain") or "").strip()
    domain_patterns = [p.strip() for p in domain_raw.split(",") if p.strip()] if domain_raw else []

    status_patterns = (filters.get("status_code") or "").replace("x", "*").split(",")
    methods = filters.get("methods") or []

    filtered_entries: List[Dict[str, Any]] = []
    for entry in history:
        entry_method = entry.get("method", "")
        if methods and entry_method not in methods:
            continue

        if domain_patterns:
            hostname = urlparse(entry.get("url", "")).hostname or ""
            if not any(fnmatch.fnmatch(hostname, pat) for pat in domain_patterns):
                continue

        if not any(p.strip() for p in status_patterns):
            status_match = True
        else:
            status_str = str(entry.get("status", ""))
            status_match = any(fnmatch.fnmatch(status_str, pattern.strip()) for pattern in status_patterns)

        if not status_match:
            continue

        filtered_entries.append(entry)

    return filtered_entries


def collect_vulnerabilities_from_history(
    history_entries: Iterable[Dict[str, Any]],
) -> Dict[str, List[Dict[str, Any]]]:
    """Agrupa vulnerabilidades encontradas nas entradas de histórico por tipo."""
    vulnerabilities_dict: Dict[str, List[Dict[str, Any]]] = {}

    for entry in history_entries:
        if entry.get("vulnerabilities"):
            for vuln in entry["vulnerabilities"]:
                vuln_type = vuln.get("type", "Unknown")
                if vuln_type not in vulnerabilities_dict:
                    vulnerabilities_dict[vuln_type] = []

                vulnerabilities_dict[vuln_type].append(
                    {
                        "url": vuln.get("url", entry.get("url", "N/A")),
                        "method": vuln.get("method", entry.get("method", "N/A")),
                        "severity": vuln.get("severity", "Unknown"),
                        "source": vuln.get("source", "Unknown"),
                        "evidence": vuln.get("evidence", "N/A"),
                        "description": vuln.get("description", "N/A"),
                    }
                )

    return vulnerabilities_dict
