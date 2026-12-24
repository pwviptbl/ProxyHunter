"""
Verificações defensivas de postura HTTP/configuração para pipelines DAST/CI:
- Política CORS permissiva (Origin refletido e/ou Allow-Credentials).
- Exposição acidental de artefatos de configuração/diagnóstico em staging
  com proteção contra falsos positivos de soft-404 / SPA catch-all.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urljoin, urlparse, urlunparse

import requests

from src.core.rate_limiter import HostRateLimiter


UNTRUSTED_TEST_ORIGIN = "https://untrusted-audit.invalid"
MAX_CORS_UNIQUE_PATHS = 20

EXPOSED_ARTIFACT_CHECKS: Tuple[Dict[str, str], ...] = (
    {"path": "/.env", "label": "Arquivo .env exposto", "kind": "dotenv"},
    {"path": "/.git/HEAD", "label": "Metadados .git/HEAD expostos", "kind": "git_head"},
    {"path": "/actuator/env", "label": "Spring Actuator /actuator/env exposto", "kind": "actuator_env"},
    {"path": "/server-status", "label": "Apache /server-status exposto", "kind": "server_status"},
    {"path": "/config.json.bak", "label": "Backup config.json.bak exposto", "kind": "json_backup"},
)

_DOTENV_LINE_RE = re.compile(r"^[A-Z_][A-Z0-9_]{1,63}\s*=", re.MULTILINE)
_GIT_HEAD_RE = re.compile(r"^(?:ref:\s*refs/|[0-9a-f]{40}\s*$)", re.IGNORECASE | re.MULTILINE)


def _send_get(
    session: requests.Session,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    rate_limiter: Optional[HostRateLimiter] = None,
    timeout: float = 8.0,
) -> requests.Response:
    if rate_limiter is not None:
        with rate_limiter.acquire(url):
            return session.get(
                url,
                headers=headers or {},
                timeout=timeout,
                allow_redirects=False,
                verify=False,
            )
    return session.get(
        url,
        headers=headers or {},
        timeout=timeout,
        allow_redirects=False,
        verify=False,
    )


def _get_header_ci(headers: Dict[str, Any], name: str) -> str:
    target = name.lower()
    for key, value in (headers or {}).items():
        if str(key).lower() == target:
            return str(value or "")
    return ""


def check_cors_policy(
    urls: Iterable[str],
    session: requests.Session,
    *,
    rate_limiter: Optional[HostRateLimiter] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 8.0,
    max_paths: int = MAX_CORS_UNIQUE_PATHS,
) -> List[Dict[str, Any]]:
    """Testa refletividade insegura de Origin e uso de Allow-Credentials em URLs únicas."""
    findings: List[Dict[str, Any]] = []
    seen_paths: set[Tuple[str, str, str]] = set()
    base_headers = dict(headers or {})

    for raw_url in urls or []:
        if len(seen_paths) >= max_paths:
            break
        parsed = urlparse(str(raw_url or "").strip())
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            continue
        path = parsed.path or "/"
        key = (parsed.scheme.lower(), parsed.netloc.lower(), path)
        if key in seen_paths:
            continue
        seen_paths.add(key)

        target_url = urlunparse((parsed.scheme, parsed.netloc, path, "", "", ""))
        req_headers = dict(base_headers)
        req_headers["Origin"] = UNTRUSTED_TEST_ORIGIN

        try:
            resp = _send_get(
                session,
                target_url,
                headers=req_headers,
                rate_limiter=rate_limiter,
                timeout=timeout,
            )
        except requests.RequestException:
            continue

        acao = _get_header_ci(dict(resp.headers), "Access-Control-Allow-Origin").strip()
        acac = _get_header_ci(dict(resp.headers), "Access-Control-Allow-Credentials").strip().lower()
        allows_creds = acac == "true"

        if not acao:
            continue

        if acao.lower() == UNTRUSTED_TEST_ORIGIN.lower() and allows_creds:
            findings.append(
                {
                    "type": "CORS Misconfiguration (Reflected Origin + Credentials)",
                    "severity": "High",
                    "source": "Posture",
                    "method": "GET",
                    "url": target_url,
                    "parameter": "Origin",
                    "description": (
                        "Endpoint reflete um Origin arbitrário em Access-Control-Allow-Origin "
                        "com Access-Control-Allow-Credentials: true."
                    ),
                    "evidence": f"ACAO={acao} | ACAC={acac}",
                }
            )
        elif acao == "*" and allows_creds:
            findings.append(
                {
                    "type": "CORS Misconfiguration (Wildcard + Credentials)",
                    "severity": "Medium",
                    "source": "Posture",
                    "method": "GET",
                    "url": target_url,
                    "parameter": "Origin",
                    "description": (
                        "Endpoint combina Access-Control-Allow-Origin: * com "
                        "Access-Control-Allow-Credentials: true."
                    ),
                    "evidence": f"ACAO={acao} | ACAC={acac}",
                }
            )
        elif acao.lower() == UNTRUSTED_TEST_ORIGIN.lower():
            findings.append(
                {
                    "type": "CORS Misconfiguration (Reflected Arbitrary Origin)",
                    "severity": "Low",
                    "source": "Posture",
                    "method": "GET",
                    "url": target_url,
                    "parameter": "Origin",
                    "description": "Endpoint reflete um Origin arbitrário em Access-Control-Allow-Origin.",
                    "evidence": f"ACAO={acao}",
                }
            )

    return findings


def _matches_artifact_signature(kind: str, content_type: str, body: str) -> Optional[str]:
    """Valida indicador estrutural sem expor valores sensíveis na evidência."""
    ct_lower = (content_type or "").lower()
    if kind == "dotenv":
        if "text/html" in ct_lower:
            return None
        matches = _DOTENV_LINE_RE.findall(body[:4000])
        if len(matches) >= 1:
            keys = [m.split("=", 1)[0].strip() for m in matches[:5]]
            return f"Chaves dotenv detectadas: {', '.join(keys)}"
        return None

    if kind == "git_head":
        if "text/html" in ct_lower:
            return None
        if _GIT_HEAD_RE.search(body[:256].strip()):
            return "Assinatura de .git/HEAD detectada"
        return None

    if kind == "actuator_env":
        if "text/html" in ct_lower:
            return None
        if "propertySources" in body or "activeProfiles" in body:
            return "Estrutura JSON do Spring Actuator detectada"
        return None

    if kind == "server_status":
        if "Apache Server Status" in body or "Server Version:" in body:
            return "Página Apache Server Status detectada"
        return None

    if kind == "json_backup":
        if "text/html" in ct_lower:
            return None
        stripped = body.strip()
        if not stripped.startswith(("{", "[")):
            return None
        try:
            parsed = json.loads(stripped)
        except (ValueError, TypeError):
            return None
        if isinstance(parsed, dict) and parsed:
            keys = [str(k) for k in list(parsed.keys())[:5]]
            return f"JSON de backup válido (chaves: {', '.join(keys)})"
        if isinstance(parsed, list) and parsed:
            return "JSON de backup válido (lista não vazia)"
        return None

    return None


def _response_fingerprint(status: int, body: str) -> Tuple[int, str]:
    sample = (body or "")[:4096]
    digest = hashlib.sha256(sample.encode("utf-8", errors="replace")).hexdigest()
    return (status, digest)


def check_exposed_artifacts(
    base_url: str,
    session: requests.Session,
    *,
    rate_limiter: Optional[HostRateLimiter] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 8.0,
) -> List[Dict[str, Any]]:
    """Verifica artefatos sensíveis expostos acidentalmente, ignorando soft-404/SPA catch-all."""
    parsed = urlparse(str(base_url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return []

    origin = urlunparse((parsed.scheme, parsed.netloc, "/", "", "", ""))
    req_headers = dict(headers or {})
    findings: List[Dict[str, Any]] = []

    baseline_fp: Optional[Tuple[int, str]] = None
    baseline_len = -1
    try:
        baseline_resp = _send_get(
            session,
            urljoin(origin, "__pxh_nonexistent_posture_check__"),
            headers=req_headers,
            rate_limiter=rate_limiter,
            timeout=timeout,
        )
        baseline_body = baseline_resp.text or ""
        baseline_fp = _response_fingerprint(int(baseline_resp.status_code), baseline_body)
        baseline_len = len(baseline_body)
    except requests.RequestException:
        baseline_fp = None

    for item in EXPOSED_ARTIFACT_CHECKS:
        target_url = urljoin(origin, item["path"].lstrip("/"))
        try:
            resp = _send_get(
                session,
                target_url,
                headers=req_headers,
                rate_limiter=rate_limiter,
                timeout=timeout,
            )
        except requests.RequestException:
            continue

        if int(resp.status_code) != 200:
            continue

        body = resp.text or ""
        if not body.strip():
            continue

        # Ignora respostas idênticas ao fallback soft-404 / SPA catch-all
        if baseline_fp is not None and baseline_fp[0] == 200:
            cand_fp = _response_fingerprint(200, body)
            if cand_fp == baseline_fp or (baseline_len > 0 and abs(len(body) - baseline_len) <= 16 and "<html" in body.lower()):
                continue

        content_type = _get_header_ci(dict(resp.headers), "Content-Type")
        evidence = _matches_artifact_signature(item["kind"], content_type, body)
        if not evidence:
            continue

        findings.append(
            {
                "type": f"Sensitive Artifact Exposure ({item['path']})",
                "severity": "High",
                "source": "Posture",
                "method": "GET",
                "url": target_url,
                "parameter": "",
                "description": (
                    f"{item['label']}. Restrinja o acesso no servidor web ou remova o arquivo do ambiente publicado."
                ),
                "evidence": evidence,
            }
        )

    return findings


def _send_request(
    session: requests.Session,
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    json_payload: Any = None,
    rate_limiter: Optional[HostRateLimiter] = None,
    timeout: float = 8.0,
) -> requests.Response:
    if rate_limiter is not None:
        with rate_limiter.acquire(url):
            return session.request(
                method,
                url,
                headers=headers or {},
                json=json_payload,
                timeout=timeout,
                allow_redirects=False,
                verify=False,
            )
    return session.request(
        method,
        url,
        headers=headers or {},
        json=json_payload,
        timeout=timeout,
        allow_redirects=False,
        verify=False,
    )


def check_graphql_posture(
    endpoint_url: str,
    session: requests.Session,
    *,
    rate_limiter: Optional[HostRateLimiter] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 8.0,
) -> List[Dict[str, Any]]:
    """Verifica configurações defensivas de GraphQL (introspecção exposta e query batching)."""
    target = str(endpoint_url or "").strip()
    if not target:
        return []

    req_headers = dict(headers or {})
    req_headers.setdefault("Content-Type", "application/json")
    findings: List[Dict[str, Any]] = []

    # 1) Introspecção habilitada
    try:
        resp = _send_request(
            session,
            "POST",
            target,
            headers=req_headers,
            json_payload={"query": "{ __schema { queryType { name } } }"},
            rate_limiter=rate_limiter,
            timeout=timeout,
        )
        if int(resp.status_code) == 200:
            payload = resp.json()
            if isinstance(payload, dict) and isinstance((payload.get("data") or {}).get("__schema"), dict):
                findings.append(
                    {
                        "type": "GraphQL Introspection Enabled",
                        "severity": "Medium",
                        "source": "Posture",
                        "method": "POST",
                        "url": target,
                        "parameter": "query",
                        "description": (
                            "Introspecção GraphQL está habilitada no endpoint, expondo schema, queries e mutations."
                        ),
                        "evidence": "Campo data.__schema retornado com HTTP 200.",
                    }
                )
    except (requests.RequestException, ValueError, TypeError):
        pass

    # 2) Query batching irrestrito
    try:
        batch_payload = [{"query": "{ __typename }"}, {"query": "{ __typename }"}]
        resp_batch = _send_request(
            session,
            "POST",
            target,
            headers=req_headers,
            json_payload=batch_payload,
            rate_limiter=rate_limiter,
            timeout=timeout,
        )
        if int(resp_batch.status_code) == 200:
            parsed = resp_batch.json()
            if isinstance(parsed, list) and len(parsed) == 2:
                findings.append(
                    {
                        "type": "GraphQL Query Batching Enabled",
                        "severity": "Low",
                        "source": "Posture",
                        "method": "POST",
                        "url": target,
                        "parameter": "",
                        "description": (
                            "Endpoint aceita múltiplas operações GraphQL em lote (batching). "
                            "Avalie limites de profundidade, custo e quantidade por requisição."
                        ),
                        "evidence": "Resposta em lista JSON com 2 resultados para array de 2 queries.",
                    }
                )
    except (requests.RequestException, ValueError, TypeError):
        pass

    return findings


def check_http_methods(
    base_url: str,
    session: requests.Session,
    *,
    rate_limiter: Optional[HostRateLimiter] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 8.0,
) -> List[Dict[str, Any]]:
    """Verifica se o método HTTP TRACE está habilitado no servidor."""
    parsed = urlparse(str(base_url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return []

    target = urlunparse((parsed.scheme, parsed.netloc, "/", "", "", ""))
    try:
        resp = _send_request(
            session,
            "TRACE",
            target,
            headers=dict(headers or {}),
            rate_limiter=rate_limiter,
            timeout=timeout,
        )
    except requests.RequestException:
        return []

    body = resp.text or ""
    if int(resp.status_code) == 200 and ("TRACE /" in body.upper() or "message/http" in _get_header_ci(dict(resp.headers), "Content-Type").lower()):
        return [
            {
                "type": "HTTP TRACE Method Enabled",
                "severity": "Medium",
                "source": "Posture",
                "method": "TRACE",
                "url": target,
                "parameter": "",
                "description": (
                    "O método HTTP TRACE está habilitado e ecoa a requisição recebida (risco de XST)."
                ),
                "evidence": f"HTTP {resp.status_code} ao enviar TRACE {target}",
            }
        ]
    return []
