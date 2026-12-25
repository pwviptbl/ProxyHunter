"""
Exportador SARIF 2.1.0 para os achados do ProxyHunter.

Permite enviar resultados para GitHub Code Scanning, VS Code e pipelines de CI/CD.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any, Dict, Iterable, List
from urllib.parse import urlparse


SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

_SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

_SEVERITY_TO_SCORE = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.5",
    "low": "3.0",
    "info": "1.0",
}


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(value or "unknown").lower()).strip("-")
    return slug or "unknown"


def _severity_to_level(severity: str) -> str:
    return _SEVERITY_TO_LEVEL.get(str(severity or "").strip().lower(), "warning")


def _severity_to_score(severity: str) -> str:
    return _SEVERITY_TO_SCORE.get(str(severity or "").strip().lower(), "5.0")


def _url_to_artifact_uri(raw_url: str) -> str:
    """
    Converte URLs HTTP(S) em caminhos relativos compatíveis com GitHub Code Scanning.

    O GitHub Code Scanning rejeita URIs com esquema 'http'/'https' em
    artifactLocation.uri (exige caminhos relativos ao repositório).
    """
    text = str(raw_url or "").strip()
    if not text:
        return "dast/unknown"

    parsed = urlparse(text)
    if parsed.scheme in ("http", "https"):
        raw_path = parsed.path or ""
        segments = []
        for seg in raw_path.split("/"):
            cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", seg).strip()
            if not cleaned or cleaned in (".", ".."):
                continue
            segments.append(cleaned)
        if not segments:
            return "dast/index"
        return "dast/" + "/".join(segments)

    # Já é um caminho relativo (ou sem esquema http/https)
    segments = []
    for seg in text.replace("\\", "/").split("/"):
        cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", seg).strip()
        if not cleaned or cleaned in (".", ".."):
            continue
        segments.append(cleaned)
    return "/".join(segments) if segments else "dast/unknown"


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
            score = _severity_to_score(severity)

            if rule_id not in rules_map:
                rules_map[rule_id] = {
                    "id": rule_id,
                    "name": vtype,
                    "shortDescription": {"text": vtype},
                    "fullDescription": {
                        "text": f"Achado DAST detectado pelo ProxyHunter: {vtype} (severidade {severity})."
                    },
                    "help": {
                        "text": f"Investigue e corrija a vulnerabilidade '{vtype}' no endpoint reportado pelo ProxyHunter DAST."
                    },
                    "defaultConfiguration": {"level": level},
                    "properties": {
                        "tags": ["security", "dast", "proxyhunter"],
                        "security-severity": score,
                    },
                }

            raw_url = str(vuln.get("url") or entry.get("url") or "unknown")
            artifact_uri = _url_to_artifact_uri(raw_url)
            method = str(vuln.get("method") or entry.get("method") or "").upper()
            parameter = str(vuln.get("parameter") or "")
            source = str(vuln.get("source") or "Unknown")
            description = str(vuln.get("description") or vtype)
            evidence = str(vuln.get("evidence") or "")

            endpoint_label = f"{method} {raw_url}".strip()
            param_label = f" | param: {parameter}" if parameter else ""
            message = f"{vtype} em {endpoint_label}{param_label}: {description}"
            if evidence:
                message = f"{message} (Evidência: {evidence[:300]})"

            fp_seed = f"{rule_id}|{method}|{raw_url}|{parameter}|{source}"
            fp_hash = hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:32]

            results.append(
                {
                    "ruleId": rule_id,
                    "level": level,
                    "message": {"text": message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": artifact_uri},
                                "region": {"startLine": 1},
                            },
                            "logicalLocations": [
                                {
                                    "name": raw_url,
                                    "fullyQualifiedName": endpoint_label,
                                    "kind": "endpoint",
                                }
                            ],
                        }
                    ],
                    "partialFingerprints": {
                        "primaryLocationLineHash": fp_hash,
                    },
                    "properties": {
                        "severity": severity,
                        "source": source,
                        "method": method,
                        "url": raw_url,
                        "parameter": parameter,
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
                        "informationUri": "https://github.com/pwviptbl/ProxyHunter",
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
