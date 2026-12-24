"""
Engine declarativo de supressão / baseline de achados para CI/CD (.proxyhunter-ignore.json).

Permite aceitar riscos conhecidos ou silenciar falsos positivos pontuais de forma
auditável, antes da avaliação do gate (--fail-on) e da exportação Markdown/SARIF.
"""
from __future__ import annotations

import fnmatch
import json
from typing import Any, Dict, Iterable, List, Tuple


_FILTER_FIELD_MAP = (
    ("type", "type"),
    ("url_pattern", "url"),
    ("url", "url"),
    ("parameter", "parameter"),
    ("method", "method"),
    ("severity", "severity"),
    ("source", "source"),
)


def load_suppression_rules(path: str) -> List[Dict[str, Any]]:
    """Carrega regras de supressão a partir de um arquivo JSON."""
    with open(path, "r", encoding="utf-8") as f:
        payload = json.load(f)

    if isinstance(payload, list):
        raw_rules = payload
    elif isinstance(payload, dict) and isinstance(payload.get("rules"), list):
        raw_rules = payload["rules"]
    else:
        raise ValueError("Arquivo de supressão deve ser uma lista JSON ou objeto com chave 'rules'.")

    return [r for r in raw_rules if isinstance(r, dict)]


def finding_matches_rule(finding: Dict[str, Any], rule: Dict[str, Any]) -> bool:
    """Retorna True se o achado atender a todos os filtros (glob case-insensitive) da regra."""
    if not isinstance(finding, dict) or not isinstance(rule, dict):
        return False

    checked_any = False
    for rule_key, finding_key in _FILTER_FIELD_MAP:
        pattern = rule.get(rule_key)
        if pattern is None:
            continue
        pattern_str = str(pattern).strip()
        if not pattern_str:
            continue
        checked_any = True
        value = str(finding.get(finding_key) or "").strip()
        if not fnmatch.fnmatch(value.lower(), pattern_str.lower()):
            return False

    # Regra sem nenhum filtro preenchido nunca faz match acidental
    return checked_any


def apply_suppressions(
    findings: Iterable[Dict[str, Any]],
    rules: Iterable[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Separa achados em (ativos, suprimidos), preservando o motivo em 'suppressed_reason'."""
    rule_list = [r for r in (rules or []) if isinstance(r, dict)]
    active: List[Dict[str, Any]] = []
    suppressed: List[Dict[str, Any]] = []

    for item in findings or []:
        if not isinstance(item, dict):
            continue
        matched_rule = next((r for r in rule_list if finding_matches_rule(item, r)), None)
        if matched_rule is None:
            active.append(item)
        else:
            copy_item = dict(item)
            reason = str(matched_rule.get("reason") or "Suprimido por arquivo de baseline (.proxyhunter-ignore.json).")
            copy_item["suppressed_reason"] = reason
            suppressed.append(copy_item)

    return active, suppressed
