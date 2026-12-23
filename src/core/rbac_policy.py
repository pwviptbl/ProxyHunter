"""
Verificador declarativo de políticas de controle de acesso (RBAC Compliance) para QA defensivo.

Valida se endpoints de uma aplicação respeitam corretamente as restrições entre perfis
(ex.: perfil autorizado vs. perfil padrão vs. anônimo), identificando regressões de
permissão antes do deploy.
"""
from __future__ import annotations

import difflib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlparse

import requests

from src.core.rate_limiter import HostRateLimiter


DEFAULT_DENY_STATUS_CODES = {401, 403, 404}
DEFAULT_DENY_BODY_PATTERNS = (
    r"acesso\s+negado",
    r"n[aã]o\s+autenticado",
    r"n[aã]o\s+autorizado",
    r"forbidden",
    r"unauthorized",
    r"access\s+denied",
    r"permission\s+denied",
)


@dataclass
class AccessProfile:
    """Perfil de teste com credenciais (headers e/ou cookies) para validação RBAC."""

    name: str
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    strip_auth: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "headers": dict(self.headers),
            "cookies": dict(self.cookies),
            "strip_auth": self.strip_auth,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AccessProfile":
        return cls(
            name=str(data.get("name") or "profile"),
            headers=dict(data.get("headers") or {}),
            cookies=dict(data.get("cookies") or {}),
            strip_auth=bool(data.get("strip_auth", False)),
        )


def _strip_auth_headers(headers: Dict[str, str]) -> Dict[str, str]:
    auth_keys = {"authorization", "cookie", "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token"}
    return {k: v for k, v in (headers or {}).items() if str(k).lower() not in auth_keys}


def _apply_profile_headers(base_headers: Dict[str, str], profile: AccessProfile) -> Dict[str, str]:
    # Sempre remove credenciais originais antes de aplicar o perfil de teste
    headers = _strip_auth_headers(base_headers)
    headers = {
        k: v for k, v in headers.items()
        if str(k).lower() not in {"content-length", "host", "proxy-connection"}
    }
    if profile.strip_auth:
        return headers

    for key, value in profile.headers.items():
        headers[str(key)] = str(value)

    if profile.cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in profile.cookies.items())
        existing_cookie_key = next((k for k in headers.keys() if k.lower() == "cookie"), "Cookie")
        headers[existing_cookie_key] = cookie_str

    return headers


def _response_similarity(left: str, right: str) -> float:
    if left == right:
        return 1.0
    if not left or not right:
        return 0.0
    # Limita tamanho para manter comparação rápida em respostas extensas
    return round(difflib.SequenceMatcher(None, left[:8000], right[:8000]).ratio(), 4)


def _looks_denied(
    status_code: int,
    headers: Dict[str, str],
    body: str,
    deny_status_codes: Optional[Iterable[int]] = None,
    login_redirect_regex: str = r"login|signin|auth",
) -> bool:
    deny_codes = set(deny_status_codes if deny_status_codes is not None else DEFAULT_DENY_STATUS_CODES)
    if status_code in deny_codes:
        return True
    if status_code in (301, 302, 303, 307, 308):
        location = next((str(v) for k, v in (headers or {}).items() if str(k).lower() == "location"), "")
        if location and login_redirect_regex and re.search(login_redirect_regex, location, re.IGNORECASE):
            return True
    if body:
        for pattern in DEFAULT_DENY_BODY_PATTERNS:
            if re.search(pattern, body, re.IGNORECASE):
                return True
    return False


def _make_comparator_entry(
    entry_id: int,
    method: str,
    url: str,
    req_headers: Dict[str, str],
    req_body: str,
    status: int,
    resp_headers: Dict[str, str],
    resp_body: str,
) -> Dict[str, Any]:
    parsed = urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return {
        "id": entry_id,
        "host": parsed.netloc or parsed.hostname or "",
        "method": method,
        "url": url,
        "path": path,
        "status": status,
        "request_headers": dict(req_headers),
        "request_body": req_body,
        "response_headers": dict(resp_headers),
        "response_body": resp_body,
    }


class RbacPolicyVerifier:
    """Executa verificações comparativas de política de acesso entre perfis de teste."""

    def __init__(
        self,
        timeout: float = 10.0,
        similarity_threshold: float = 0.85,
        rate_limiter: Optional[HostRateLimiter] = None,
        verify_ssl: bool = False,
    ):
        self.timeout = max(1.0, float(timeout))
        self.similarity_threshold = float(similarity_threshold)
        self.rate_limiter = rate_limiter
        self.verify_ssl = bool(verify_ssl)

    def _send(
        self,
        session: requests.Session,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Any,
    ) -> requests.Response:
        if self.rate_limiter is not None:
            with self.rate_limiter.acquire(url):
                return session.request(
                    method,
                    url,
                    headers=headers,
                    data=body or None,
                    timeout=self.timeout,
                    allow_redirects=False,
                    verify=self.verify_ssl,
                )
        return session.request(
            method,
            url,
            headers=headers,
            data=body or None,
            timeout=self.timeout,
            allow_redirects=False,
            verify=self.verify_ssl,
        )

    def verify_route(
        self,
        route: Dict[str, Any],
        baseline_profile: AccessProfile,
        restricted_profiles: Iterable[AccessProfile],
        session: Optional[requests.Session] = None,
    ) -> List[Dict[str, Any]]:
        """
        Compara uma rota usando o perfil autorizado (baseline) contra perfis restritos.

        Retorna uma lista de resultados (um por perfil restrito) com status:
        - PASS: acesso restrito foi devidamente bloqueado (401/403/redirect ou negação explícita)
        - FAIL: perfil restrito recebeu resposta bem-sucedida equivalente à baseline (regressão RBAC)
        - REVIEW: resposta 2xx diferente da baseline ou baseline não retornou 2xx
        - ERROR: erro de rede ao consultar o endpoint
        """
        method = str(route.get("method") or "GET").upper()
        url = str(route.get("url") or "").strip()
        base_headers = dict(route.get("request_headers") or route.get("headers") or {})
        raw_body = route.get("request_body") if "request_body" in route else route.get("body", "")
        body_text = raw_body.decode("utf-8", errors="replace") if isinstance(raw_body, bytes) else str(raw_body or "")
        body_payload = body_text.encode("utf-8") if body_text else None
        route_id = int(route.get("id") or 0)

        owns_session = session is None
        client = session or requests.Session()
        results: List[Dict[str, Any]] = []

        try:
            baseline_headers = _apply_profile_headers(base_headers, baseline_profile)
            try:
                base_resp = self._send(client, method, url, baseline_headers, body_payload)
            except requests.RequestException as exc:
                for prof in restricted_profiles:
                    results.append(
                        {
                            "route_id": route_id,
                            "method": method,
                            "url": url,
                            "baseline_profile": baseline_profile.name,
                            "tested_profile": prof.name,
                            "verdict": "ERROR",
                            "reason": f"Falha na requisição baseline: {exc}",
                            "baseline_status": 0,
                            "tested_status": 0,
                            "similarity": 0.0,
                        }
                    )
                return results

            base_status = int(base_resp.status_code)
            base_resp_headers = dict(base_resp.headers)
            base_body = base_resp.text or ""
            base_entry = _make_comparator_entry(
                route_id or 1,
                method,
                url,
                baseline_headers,
                body_text,
                base_status,
                base_resp_headers,
                base_body,
            )

            for prof in restricted_profiles:
                test_headers = _apply_profile_headers(base_headers, prof)
                try:
                    test_resp = self._send(client, method, url, test_headers, body_payload)
                except requests.RequestException as exc:
                    results.append(
                        {
                            "route_id": route_id,
                            "method": method,
                            "url": url,
                            "baseline_profile": baseline_profile.name,
                            "tested_profile": prof.name,
                            "verdict": "ERROR",
                            "reason": f"Falha na requisição do perfil '{prof.name}': {exc}",
                            "baseline_status": base_status,
                            "tested_status": 0,
                            "similarity": 0.0,
                            "baseline_entry": base_entry,
                        }
                    )
                    continue

                test_status = int(test_resp.status_code)
                test_resp_headers = dict(test_resp.headers)
                test_body = test_resp.text or ""
                similarity = _response_similarity(base_body, test_body)
                test_entry = _make_comparator_entry(
                    (route_id or 1) * 1000 + 1,
                    method,
                    url,
                    test_headers,
                    body_text,
                    test_status,
                    test_resp_headers,
                    test_body,
                )

                denied = _looks_denied(test_status, test_resp_headers, test_body)
                base_ok = 200 <= base_status < 300 and not _looks_denied(base_status, base_resp_headers, base_body)

                if not base_ok:
                    verdict = "REVIEW"
                    reason = f"Baseline '{baseline_profile.name}' não retornou sucesso claro (status {base_status})."
                elif denied:
                    verdict = "PASS"
                    reason = f"Acesso corretamente negado para '{prof.name}' (status {test_status})."
                elif 200 <= test_status < 300 and similarity >= self.similarity_threshold:
                    verdict = "FAIL"
                    reason = (
                        f"Regressão RBAC: perfil '{prof.name}' recebeu status {test_status} "
                        f"com similaridade {similarity:.0%} em relação à baseline '{baseline_profile.name}'."
                    )
                elif 200 <= test_status < 300:
                    verdict = "REVIEW"
                    reason = (
                        f"Perfil '{prof.name}' recebeu status {test_status}, mas conteúdo difere "
                        f"(similaridade {similarity:.0%}). Revisar no Comparador."
                    )
                else:
                    verdict = "PASS"
                    reason = f"Resposta não autorizada/divergente para '{prof.name}' (status {test_status})."

                results.append(
                    {
                        "route_id": route_id,
                        "method": method,
                        "url": url,
                        "baseline_profile": baseline_profile.name,
                        "tested_profile": prof.name,
                        "verdict": verdict,
                        "reason": reason,
                        "baseline_status": base_status,
                        "tested_status": test_status,
                        "baseline_length": len(base_body),
                        "tested_length": len(test_body),
                        "similarity": similarity,
                        "baseline_entry": base_entry,
                        "tested_entry": test_entry,
                    }
                )
        finally:
            if owns_session:
                client.close()

        return results

    def verify_routes(
        self,
        routes: Iterable[Dict[str, Any]],
        baseline_profile: AccessProfile,
        restricted_profiles: Iterable[AccessProfile],
        session: Optional[requests.Session] = None,
    ) -> Dict[str, Any]:
        """Executa verificação em lote e retorna sumário estruturado."""
        restricted_list = list(restricted_profiles)
        all_results: List[Dict[str, Any]] = []
        owns_session = session is None
        client = session or requests.Session()
        try:
            for route in routes:
                all_results.extend(
                    self.verify_route(route, baseline_profile, restricted_list, session=client)
                )
        finally:
            if owns_session:
                client.close()

        counts = {"PASS": 0, "FAIL": 0, "REVIEW": 0, "ERROR": 0}
        for item in all_results:
            verdict = item.get("verdict", "ERROR")
            counts[verdict] = counts.get(verdict, 0) + 1

        return {
            "summary": {
                "total_checks": len(all_results),
                "pass": counts["PASS"],
                "fail": counts["FAIL"],
                "review": counts["REVIEW"],
                "error": counts["ERROR"],
            },
            "results": all_results,
        }


def format_rbac_report_markdown(report: Dict[str, Any]) -> str:
    """Formata o relatório de conformidade RBAC em Markdown."""
    summary = report.get("summary") or {}
    results = report.get("results") or []
    lines = [
        "# Relatório de Conformidade de Controle de Acesso (RBAC)",
        "",
        f"- Total de verificações: {summary.get('total_checks', len(results))}",
        f"- PASS (bloqueio confirmado): {summary.get('pass', 0)}",
        f"- FAIL (regressão de permissão): {summary.get('fail', 0)}",
        f"- REVIEW (revisão manual): {summary.get('review', 0)}",
        f"- ERROR: {summary.get('error', 0)}",
        "",
        "## Detalhes",
        "",
        "| Veredito | Método | URL | Baseline | Perfil Testado | Status (Base/Teste) | Similaridade | Motivo |",
        "|----------|--------|-----|----------|----------------|---------------------|--------------|--------|",
    ]
    for item in results:
        lines.append(
            f"| **{item.get('verdict')}** | `{item.get('method')}` | `{item.get('url')}` | "
            f"{item.get('baseline_profile')} | {item.get('tested_profile')} | "
            f"{item.get('baseline_status')}/{item.get('tested_status')} | "
            f"{float(item.get('similarity', 0.0)):.0%} | {item.get('reason', '')} |"
        )
    return "\n".join(lines) + "\n"


def load_policy_file(path: str) -> Dict[str, Any]:
    """Carrega um arquivo JSON de política RBAC contendo perfis e rotas."""
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("Arquivo de política RBAC deve ser um objeto JSON.")
    return data
