"""
Integrações DevSecOps para CI/CD:
- Exportação JUnit XML (GitLab CI, Jenkins, Azure DevOps, GitHub Actions).
- Notificação via webhook JSON compatível com Slack, Discord e endpoints genéricos.
"""
from __future__ import annotations

import os
import xml.etree.ElementTree as ET
from typing import Any, Dict

import requests


_DEFAULT_FAILURE_SEVERITIES = {"critical", "high", "medium"}


def export_junit_xml(result: Dict[str, Any], out_path: str) -> str:
    """Exporta o resultado consolidado do DAST em formato JUnit XML válido."""
    findings = result.get("findings") or []
    target_url = str(result.get("target_url") or "")
    fail_on = str(result.get("fail_on") or "").strip().lower()

    severity_order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    gate_rank = severity_order.get(fail_on, 0) if fail_on and fail_on != "none" else 0

    testsuites = ET.Element("testsuites")
    suite = ET.SubElement(
        testsuites,
        "testsuite",
        attrib={
            "name": "ProxyHunter DAST",
            "tests": str(max(1, len(findings))),
            "errors": "0",
            "skipped": str(len(result.get("suppressed_findings") or [])),
        },
    )

    failures = 0
    if not findings:
        ET.SubElement(
            suite,
            "testcase",
            attrib={
                "classname": target_url or "proxyhunter.dast",
                "name": "No active vulnerabilities found",
            },
        )
    else:
        for idx, item in enumerate(findings, start=1):
            severity = str(item.get("severity") or "Info").capitalize()
            sev_lower = severity.lower()
            vtype = str(item.get("type") or "Finding")
            method = str(item.get("method") or "")
            url = str(item.get("url") or target_url)
            param = str(item.get("parameter") or "")
            desc = str(item.get("description") or "")
            evidence = str(item.get("evidence") or "")

            name = f"[{severity}] {vtype} ({method} {url})"
            if param:
                name += f" [param={param}]"

            testcase = ET.SubElement(
                suite,
                "testcase",
                attrib={
                    "classname": str(item.get("source") or "ProxyHunter"),
                    "name": f"{idx}. {name}",
                },
            )

            is_failure = (
                severity_order.get(sev_lower, 0) >= gate_rank
                if gate_rank > 0
                else sev_lower in _DEFAULT_FAILURE_SEVERITIES
            )
            if is_failure:
                failures += 1
                failure = ET.SubElement(
                    testcase,
                    "failure",
                    attrib={
                        "type": severity,
                        "message": f"{vtype} em {method} {url}".strip(),
                    },
                )
                details = "\n".join(
                    part for part in [desc, f"Evidência: {evidence}" if evidence else ""] if part
                )
                failure.text = details or vtype

    suite.set("failures", str(failures))

    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tree = ET.ElementTree(testsuites)
    ET.indent(tree, space="  ")
    tree.write(out_path, encoding="utf-8", xml_declaration=True)
    return out_path


def send_webhook_notification(
    webhook_url: str,
    result: Dict[str, Any],
    *,
    timeout: float = 8.0,
) -> Dict[str, Any]:
    """Envia resumo do DAST para Slack/Discord/webhook genérico sem quebrar o pipeline em erro."""
    url = str(webhook_url or "").strip()
    if not url:
        return {"ok": False, "status_code": None, "error": "webhook_url vazia."}

    summary = result.get("summary") or {}
    sev = result.get("severity_counts") or {}
    gate_label = "FAILED" if result.get("failed_gate") else "PASSED"
    target = str(result.get("target_url") or "")

    text = (
        f"[ProxyHunter DAST] {gate_label} | Alvo: {target} | "
        f"Critical: {sev.get('Critical', 0)}, High: {sev.get('High', 0)}, "
        f"Medium: {sev.get('Medium', 0)}, Low: {sev.get('Low', 0)}, Info: {sev.get('Info', 0)} | "
        f"Suprimidos: {summary.get('suppressed_findings', 0)}"
    )

    payload = {
        "text": text,
        "content": text,
        "proxyhunter_dast": {
            "target_url": target,
            "generated_at": result.get("generated_at"),
            "gate": gate_label,
            "fail_on": result.get("fail_on"),
            "summary": summary,
            "severity_counts": sev,
        },
    }

    try:
        resp = requests.post(url, json=payload, timeout=max(1.0, float(timeout)))
        ok = 200 <= int(resp.status_code) < 300
        return {
            "ok": ok,
            "status_code": int(resp.status_code),
            "error": None if ok else f"HTTP {resp.status_code}",
        }
    except requests.RequestException as exc:
        return {"ok": False, "status_code": None, "error": str(exc)}
