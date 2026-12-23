"""
Pipeline DAST unificado do ProxyHunter (estilo zap-full-scan / ReconForge run.sh).

Em uma única execução:
1. Navega automaticamente pela aplicação alvo (BFS HTML + submissão de formulários)
   e/ou importa uma especificação de API (OpenAPI / Swagger / Postman).
2. Executa o scanner passivo (incluindo plugins externos).
3. Filtra superfície testável (sem estáticos nem duplicatas) e executa o scanner ativo
   respeitando HostRateLimiter e SessionHandler.
4. Salva tudo opcionalmente em um projeto SQLite (.pxh), gera relatório Markdown e
   exporta SARIF 2.1.0, avaliando gate de severidade (--fail-on) para CI/CD.
"""
from __future__ import annotations

import os
from collections import Counter, deque
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlencode, urljoin, urlparse, urlunparse

import requests

from src.core.active_scanner import ActiveScanner
from src.core.api_importer import load_api_spec_file
from src.core.campaign import build_campaign, campaign_routes, is_static_resource
from src.core.history import RequestHistory
from src.core.plugin_loader import PluginManager
from src.core.project_store import ProjectStore
from src.core.rate_limiter import HostRateLimiter
from src.core.sarif_exporter import export_sarif_file
from src.core.scanner import VulnerabilityScanner
from src.core.session_handler import SessionHandler
from src.core.sitemap import build_sitemap, format_sitemap_tree
from src.core.spider import FormParser, LinkParser


SEVERITY_RANK = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "info": 1,
}


def _normalize_url(url: str) -> str:
    parsed = urlparse(str(url or "").strip())
    if not parsed.scheme:
        parsed = urlparse(f"http://{str(url).strip()}")
    # Remove fragmento (#...)
    return urlunparse(parsed._replace(fragment=""))


def _same_scope(url: str, target_netloc: str) -> bool:
    parsed = urlparse(url)
    return parsed.scheme in ("http", "https") and parsed.netloc.lower() == target_netloc.lower()


def _fill_form_data(inputs: List[Dict[str, str]]) -> Dict[str, str]:
    data: Dict[str, str] = {}
    for field in inputs or []:
        name = str(field.get("name") or "").strip()
        if not name:
            continue
        ftype = str(field.get("type") or "text").lower()
        lower_name = name.lower()
        if "email" in lower_name or ftype == "email":
            data[name] = "qa@example.local"
        elif "pass" in lower_name or ftype == "password":
            data[name] = "testpass123"
        elif "user" in lower_name:
            data[name] = "testuser"
        elif ftype == "number":
            data[name] = "1"
        else:
            data[name] = "test"
    return data


class DastRunner:
    """Orquestrador DAST completo (discovery → passivo → ativo → .pxh / MD / SARIF)."""

    def __init__(
        self,
        target_url: str,
        *,
        max_depth: int = 2,
        max_pages: int = 50,
        max_forms: int = 50,
        timeout: float = 10.0,
        run_passive: bool = True,
        run_active: bool = True,
        submit_forms: bool = True,
        api_spec_path: Optional[str] = None,
        project_path: Optional[str] = None,
        plugins_dir: Optional[str] = None,
        rate_limiter: Optional[HostRateLimiter] = None,
        session_handler: Optional[SessionHandler] = None,
        enabled_modules: Optional[Dict[str, bool]] = None,
        headers: Optional[Dict[str, str]] = None,
    ):
        self.target_url = _normalize_url(target_url)
        parsed = urlparse(self.target_url)
        self.target_netloc = parsed.netloc.lower()
        self.target_host = (parsed.hostname or self.target_netloc).lower()

        self.max_depth = max(0, int(max_depth))
        self.max_pages = max(1, int(max_pages))
        self.max_forms = max(0, int(max_forms))
        self.timeout = max(1.0, float(timeout))
        self.run_passive = bool(run_passive)
        self.run_active = bool(run_active)
        self.submit_forms = bool(submit_forms)
        self.api_spec_path = api_spec_path
        self.project_path = project_path
        self.plugins_dir = plugins_dir
        self.rate_limiter = rate_limiter
        self.session_handler = session_handler
        self.enabled_modules = enabled_modules
        self.base_headers = dict(headers or {})

    def _http_request(
        self,
        session: requests.Session,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        data: Any = None,
    ) -> requests.Response:
        req_headers = dict(self.base_headers)
        if headers:
            req_headers.update(headers)

        def _do_send(effective_headers: Dict[str, str]) -> requests.Response:
            if self.rate_limiter is not None:
                with self.rate_limiter.acquire(url):
                    return session.request(
                        method,
                        url,
                        headers=effective_headers,
                        data=data,
                        timeout=self.timeout,
                        allow_redirects=False,
                        verify=False,
                    )
            return session.request(
                method,
                url,
                headers=effective_headers,
                data=data,
                timeout=self.timeout,
                allow_redirects=False,
                verify=False,
            )

        if self.session_handler is not None and self.session_handler.enabled:
            return self.session_handler.execute_with_retry(_do_send, url, headers=req_headers, session=session)
        return _do_send(req_headers)

    def _record_response(
        self,
        history: RequestHistory,
        method: str,
        url: str,
        req_headers: Dict[str, str],
        req_body: str,
        resp: requests.Response,
    ) -> None:
        parsed = urlparse(url)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        elapsed_ms = int(resp.elapsed.total_seconds() * 1000) if getattr(resp, "elapsed", None) else None
        history.add_raw_request(
            method=method.upper(),
            url=url,
            host=parsed.netloc or self.target_netloc,
            path=path,
            status=int(resp.status_code),
            request_headers=dict(req_headers),
            request_body=req_body,
            response_headers=dict(resp.headers),
            response_body=resp.text or "",
            elapsed_ms=elapsed_ms,
        )

    def _discover_http(self, history: RequestHistory) -> Dict[str, int]:
        visited: Set[str] = set()
        submitted_forms: Set[Tuple[str, str, Tuple[str, ...]]] = set()
        queue: deque[Tuple[str, int]] = deque([(self.target_url, 0)])
        pages_visited = 0
        forms_submitted = 0

        with requests.Session() as session:
            session.verify = False
            while queue and pages_visited < self.max_pages:
                current_url, depth = queue.popleft()
                current_url = _normalize_url(current_url)
                if current_url in visited or not _same_scope(current_url, self.target_netloc):
                    continue
                if is_static_resource({"url": current_url}):
                    continue

                visited.add(current_url)
                try:
                    resp = self._http_request(session, "GET", current_url)
                except requests.RequestException:
                    continue

                pages_visited += 1
                self._record_response(history, "GET", current_url, self.base_headers, "", resp)

                content_type = (resp.headers.get("Content-Type") or "").lower()
                if "text/html" not in content_type:
                    continue
                body = resp.text or ""

                # Segue links descobertos
                if depth < self.max_depth:
                    link_parser = LinkParser()
                    try:
                        link_parser.feed(body)
                    except Exception:
                        pass
                    for raw_link in link_parser.links:
                        if not raw_link or raw_link.startswith(("javascript:", "mailto:", "tel:", "#")):
                            continue
                        next_url = _normalize_url(urljoin(current_url, raw_link))
                        if next_url not in visited and _same_scope(next_url, self.target_netloc):
                            if not is_static_resource({"url": next_url}):
                                queue.append((next_url, depth + 1))

                # Submete formulários descobertos
                if self.submit_forms and forms_submitted < self.max_forms:
                    form_parser = FormParser()
                    try:
                        form_parser.feed(body)
                    except Exception:
                        pass
                    for form in form_parser.forms:
                        if forms_submitted >= self.max_forms:
                            break
                        method = str(form.get("method") or "GET").upper()
                        action = form.get("action") or current_url
                        action_url = _normalize_url(urljoin(current_url, action))
                        if not _same_scope(action_url, self.target_netloc):
                            continue
                        fields = form.get("inputs") or []
                        sig = (method, action_url, tuple(sorted(str(f.get("name", "")) for f in fields)))
                        if sig in submitted_forms:
                            continue
                        submitted_forms.add(sig)
                        form_data = _fill_form_data(fields)
                        if not form_data:
                            continue

                        try:
                            if method == "POST":
                                encoded = urlencode(form_data)
                                req_headers = {"Content-Type": "application/x-www-form-urlencoded"}
                                form_resp = self._http_request(session, "POST", action_url, headers=req_headers, data=encoded)
                                self._record_response(history, "POST", action_url, req_headers, encoded, form_resp)
                            else:
                                sep = "&" if "?" in action_url else "?"
                                get_url = f"{action_url}{sep}{urlencode(form_data)}"
                                form_resp = self._http_request(session, "GET", get_url)
                                self._record_response(history, "GET", get_url, self.base_headers, "", form_resp)
                            forms_submitted += 1
                        except requests.RequestException:
                            continue

        return {"pages_visited": pages_visited, "forms_submitted": forms_submitted}

    def run(
        self,
        *,
        fail_on: Optional[str] = None,
        report_md: Optional[str] = None,
        sarif_out: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Executa o fluxo DAST completo e retorna o relatório consolidado."""
        store = None
        history = RequestHistory()

        if self.project_path:
            store = ProjectStore(self.project_path, name=f"DAST - {self.target_host}")
            store.save_scope([self.target_host])
            history.attach_project_store(store, load_existing=True)

        try:
            # 1. Descoberta
            discovery = self._discover_http(history)

            # Importação opcional de especificação OpenAPI/Swagger/Postman
            imported_api_count = 0
            if self.api_spec_path:
                spec_res = load_api_spec_file(
                    self.api_spec_path,
                    base_url=self.target_url,
                    start_id=history.current_id + 1,
                )
                for entry in spec_res["entries"]:
                    history.add_raw_request(
                        method=entry["method"],
                        url=entry["url"],
                        host=entry["host"],
                        path=entry["path"],
                        status=entry["status"],
                        request_headers=entry["request_headers"],
                        request_body=entry["request_body"],
                        response_headers=entry["response_headers"],
                        response_body=entry["response_body"],
                        vulnerabilities=[],
                    )
                imported_api_count = spec_res["count"]

            entries = history.get_persisted_history()

            # 2. Scan Passivo (+ Plugins)
            if self.run_passive:
                plugin_mgr = None
                if self.plugins_dir:
                    plugin_mgr = PluginManager(plugins_dir=self.plugins_dir)
                    plugin_mgr.load_plugins()
                passive = VulnerabilityScanner(plugin_manager=plugin_mgr)
                for entry in entries:
                    vulns = passive.scan_entry(entry) or []
                    if vulns and entry.get("id") is not None:
                        history.add_vulnerabilities_to_entry(int(entry["id"]), vulns)

            # 3. Filtro de superfície + Scan Ativo
            testable_routes_count = 0
            if self.run_active:
                entries = history.get_persisted_history()
                campaign = build_campaign(entries, name="dast", scope=[self.target_netloc])
                routes = campaign_routes(campaign)
                testable_routes_count = len(routes)

                active = ActiveScanner(
                    use_tor=False,
                    oast_client=None,
                    enabled_modules=self.enabled_modules,
                    rate_limiter=self.rate_limiter,
                    session_handler=self.session_handler,
                )
                for route in routes:
                    meta = route.get("campaign_metadata") or {}
                    source_id = meta.get("source_history_id") or route.get("id")
                    req_data = {
                        "id": source_id,
                        "method": route.get("method"),
                        "url": route.get("url"),
                        "headers": route.get("request_headers") or route.get("headers") or {},
                        "body": route.get("request_body") or route.get("body") or "",
                    }
                    vulns = active.scan_request(req_data) or []
                    if vulns and source_id is not None:
                        history.add_vulnerabilities_to_entry(int(source_id), vulns)

            # 4. Consolidação
            final_entries = history.get_persisted_history()
            sitemap = build_sitemap(final_entries)
            all_findings: List[Dict[str, Any]] = []
            severity_counter: Counter = Counter()

            for entry in final_entries:
                for vuln in entry.get("vulnerabilities") or []:
                    if not isinstance(vuln, dict):
                        continue
                    item = dict(vuln)
                    item.setdefault("url", entry.get("url", ""))
                    item.setdefault("method", entry.get("method", ""))
                    sev = str(item.get("severity") or "Info").capitalize()
                    severity_counter[sev] += 1
                    all_findings.append(item)

            normalized_fail_on = None
            failed_gate = False
            if fail_on and str(fail_on).strip().lower() != "none":
                normalized_fail_on = str(fail_on).strip().capitalize()
                gate_rank = SEVERITY_RANK.get(normalized_fail_on.lower(), 99)
                failed_gate = any(
                    SEVERITY_RANK.get(str(f.get("severity") or "").lower(), 0) >= gate_rank
                    for f in all_findings
                )

            result: Dict[str, Any] = {
                "target_url": self.target_url,
                "generated_at": datetime.now().isoformat(timespec="seconds"),
                "summary": {
                    "pages_visited": discovery["pages_visited"],
                    "forms_submitted": discovery["forms_submitted"],
                    "api_endpoints_imported": imported_api_count,
                    "total_requests": len(final_entries),
                    "testable_routes_scanned": testable_routes_count,
                    "total_findings": len(all_findings),
                },
                "severity_counts": {
                    sev: severity_counter.get(sev, 0)
                    for sev in ("Critical", "High", "Medium", "Low", "Info")
                },
                "fail_on": normalized_fail_on,
                "failed_gate": failed_gate,
                "sitemap_stats": sitemap.get("stats") or {},
                "sitemap_tree": format_sitemap_tree(sitemap),
                "findings": all_findings,
                "artifacts": {
                    "project": self.project_path,
                    "report_md": report_md,
                    "sarif": sarif_out,
                },
            }

            if report_md:
                parent = os.path.dirname(report_md)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(report_md, "w", encoding="utf-8") as f:
                    f.write(format_dast_markdown_report(result))

            if sarif_out:
                export_sarif_file(final_entries, sarif_out)

            return result
        finally:
            if store is not None:
                store.close()


def format_dast_markdown_report(result: Dict[str, Any]) -> str:
    """Formata o relatório consolidado do comando DAST em Markdown."""
    summary = result.get("summary") or {}
    sev_counts = result.get("severity_counts") or {}
    findings = result.get("findings") or []

    lines = [
        "# Relatório DAST - ProxyHunter",
        "",
        f"- Alvo: `{result.get('target_url', '')}`",
        f"- Gerado em: {result.get('generated_at', '')}",
        f"- Páginas visitadas: {summary.get('pages_visited', 0)}",
        f"- Formulários submetidos: {summary.get('forms_submitted', 0)}",
        f"- Endpoints de API importados: {summary.get('api_endpoints_imported', 0)}",
        f"- Rotas testáveis escaneadas (ativo): {summary.get('testable_routes_scanned', 0)}",
        f"- Total de achados: {summary.get('total_findings', 0)}",
        f"- Gate (`--fail-on {result.get('fail_on') or 'None'}`): **{'FAILED' if result.get('failed_gate') else 'PASSED'}**",
        "",
        "## Severidades",
        "",
        f"- Critical: {sev_counts.get('Critical', 0)}",
        f"- High: {sev_counts.get('High', 0)}",
        f"- Medium: {sev_counts.get('Medium', 0)}",
        f"- Low: {sev_counts.get('Low', 0)}",
        f"- Info: {sev_counts.get('Info', 0)}",
        "",
        "## Achados",
        "",
    ]

    if not findings:
        lines.append("Nenhuma vulnerabilidade encontrada.")
    else:
        for sev in ("Critical", "High", "Medium", "Low", "Info"):
            group = [f for f in findings if str(f.get("severity") or "").capitalize() == sev]
            if not group:
                continue
            lines.extend([f"### {sev}", ""])
            for item in group:
                param = item.get("parameter")
                param_str = f" | param: `{param}`" if param else ""
                lines.append(
                    f"- **{item.get('type', 'Unknown')}** (`{item.get('source', 'Unknown')}`) — "
                    f"`{item.get('method', '')} {item.get('url', '')}`{param_str}"
                )
                if item.get("description"):
                    lines.append(f"  - {item['description']}")
            lines.append("")

    tree = result.get("sitemap_tree") or ""
    if tree:
        lines.extend(["## Site Map", "", "```text", tree, "```", ""])

    return "\n".join(lines).strip() + "\n"
