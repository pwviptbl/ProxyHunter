"""
Exportador SARIF 2.1.0 para os achados do ProxyHunter.

Permite enviar resultados para GitHub Code Scanning, VS Code e pipelines de CI/CD.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, Iterable, List


SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

_SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(value or "unknown").lower()).strip("-")
    return slug or "unknown"


def _severity_to_level(severity: str) -> str:
    return _SEVERITY_TO_LEVEL.get(str(severity or "").strip().lower(), "warning")


def build_sarif_from_history(
    entries: Iterable[Dict[str, Any]],
    tool_version: str = "1.0.0",
) -> Dict[str, Any]:
    """Converte entradas de histórico com vulnerabilidades em um documento SARIF 2.1.0."""
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for entry in entries or []:
        vulns = entry.get("vulnerabilities") or []
        if not isinstance(vulns, list):
            continue
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            vtype = str(vuln.get("type") or vuln.get("name") or "Unknown")
            severity = str(vuln.get("severity") or "Medium")
            rule_id = f"proxyhunter/{_slugify(vtype)}"
            level = _severity_to_level(severity)

            if rule_id not in rules_map:
                rules_map[rule_id] = {
                    "id": rule_id,
                    "name": vtype,
                    "shortDescription": {"text": vtype},
                    "defaultConfiguration": {"level": level},
                }

            uri = str(vuln.get("url") or entry.get("url") or "unknown")
            description = str(vuln.get("description") or vtype)
            evidence = str(vuln.get("evidence") or "")
            message = f"{vtype}: {description}"
            if evidence:
                message = f"{message} (Evidência: {evidence[:300]})"

            results.append(
                {
                    "ruleId": rule_id,
                    "level": level,
                    "message": {"text": message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri}
                            }
                        }
                    ],
                    "properties": {
                        "severity": severity,
                        "source": str(vuln.get("source") or "Unknown"),
                        "method": str(vuln.get("method") or entry.get("method") or ""),
                        "parameter": str(vuln.get("parameter") or ""),
                        "evidence": evidence[:500],
                    },
                }
            )

    return {
        "version": SARIF_VERSION,
        "$schema": SARIF_SCHEMA,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ProxyHunter",
                        "version": str(tool_version),
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def export_sarif_file(
    entries: Iterable[Dict[str, Any]],
    output_path: str,
    tool_version: str = "1.0.0",
) -> str:
    """Grava o documento SARIF 2.1.0 no caminho indicado."""
    parent = os.path.dirname(output_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    document = build_sarif_from_history(entries, tool_version=tool_version)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(document, f, indent=2, ensure_ascii=False)
    return output_path
