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

import asyncio
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
from collections import Counter, deque
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlencode, urljoin, urlparse, urlunparse

import requests

from src.core.active_scanner import ActiveScanner
from src.core.api_importer import load_api_spec_file
from src.core.campaign import build_campaign, campaign_routes, is_static_resource
from src.core.csrf_handler import CsrfTokenHandler
from src.core.history import RequestHistory
from src.core.integrations import export_junit_xml, send_webhook_notification
from src.core.oast_client import OASTClient
from src.core.plugin_loader import PluginManager
from src.core.posture_checks import (
    check_cors_policy,
    check_exposed_artifacts,
    check_graphql_posture,
    check_http_methods,
)
from src.core.project_store import ProjectStore
from src.core.rate_limiter import HostRateLimiter
from src.core.sarif_exporter import export_sarif_file
from src.core.scanner import VulnerabilityScanner
from src.core.session_handler import SessionHandler
from src.core.sitemap import build_sitemap, format_sitemap_tree
from src.core.spider import FormParser, LinkParser
from src.core.suppression import apply_suppressions, load_suppression_rules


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


_CSRF_FIELD_TOKENS = (
    "csrf",
    "xsrf",
    "_token",
    "authenticity_token",
    "nonce",
    "__requestverificationtoken",
)


def _fill_form_data(inputs: List[Dict[str, str]]) -> Dict[str, str]:
    data: Dict[str, str] = {}
    for field in inputs or []:
        name = str(field.get("name") or "").strip()
        if not name:
            continue
        ftype = str(field.get("type") or "text").lower()
        lower_name = name.lower()
        raw_value = str(field.get("value") or "")
        # Preserva tokens anti-CSRF e campos ocultos emitidos pelo servidor
        if raw_value and (ftype == "hidden" or any(tok in lower_name for tok in _CSRF_FIELD_TOKENS)):
            data[name] = raw_value
        elif "email" in lower_name or ftype == "email":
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
        use_browser: bool = False,
        headless: bool = True,
        history: Optional[RequestHistory] = None,
        progress_callback: Optional[Callable[[str], None]] = None,
        workers: int = 1,
        oast_client: Optional[OASTClient] = None,
        ignore_file: Optional[str] = None,
        run_posture_checks: bool = True,
        graphql_url: Optional[str] = None,
        csrf_handler: Optional[CsrfTokenHandler] = None,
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
        self.use_browser = bool(use_browser)
        self.headless = bool(headless)
        self._external_history = history
        self.progress_callback = progress_callback
        self.workers = max(1, int(workers or 1))
        self.oast_client = oast_client
        self.ignore_file = ignore_file
        self.run_posture_checks = bool(run_posture_checks)
        self.graphql_url = str(graphql_url or "").strip() or None
        self.csrf_handler = csrf_handler

    def _emit_progress(self, message: str) -> None:
        if not self.progress_callback:
            return
        try:
            self.progress_callback(str(message))
        except Exception:
            pass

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

    def _discover_browser(self, history: RequestHistory) -> Dict[str, int]:
        return asyncio.run(self._discover_browser_async(history))

    async def _discover_browser_async(self, history: RequestHistory) -> Dict[str, int]:
        try:
            from playwright.async_api import async_playwright
        except Exception as exc:
            raise RuntimeError(f"Playwright/Chromium indisponível: {exc}") from exc

        visited: Set[str] = set()
        submitted_forms: Set[Tuple[str, str, Tuple[str, ...]]] = set()
        seen_responses: Set[Tuple[str, str, str]] = set()
        pending_tasks: List[asyncio.Task] = []
        queue: deque[Tuple[str, int]] = deque([(self.target_url, 0)])
        pages_visited = 0
        forms_submitted = 0

        async def _capture_response(response) -> None:
            try:
                req = response.request
                url = _normalize_url(getattr(response, "url", "") or getattr(req, "url", ""))
                if not url or not _same_scope(url, self.target_netloc):
                    return
                if is_static_resource({"url": url}):
                    return

                method = str(getattr(req, "method", "GET") or "GET").upper()
                req_body = str(getattr(req, "post_data", "") or "")
                dedup_key = (method, url, req_body)
                if dedup_key in seen_responses:
                    return
                seen_responses.add(dedup_key)

                req_headers = dict(getattr(req, "headers", None) or {})
                resp_headers = dict(getattr(response, "headers", None) or {})
                status = int(getattr(response, "status", 0) or 0)
                body_text = ""
                try:
                    raw_text = await response.text()
                    body_text = str(raw_text or "")
                except Exception:
                    body_text = ""

                parsed = urlparse(url)
                path = parsed.path or "/"
                if parsed.query:
                    path = f"{path}?{parsed.query}"

                history.add_raw_request(
                    method=method,
                    url=url,
                    host=parsed.netloc or self.target_netloc,
                    path=path,
                    status=status,
                    request_headers=req_headers,
                    request_body=req_body,
                    response_headers=resp_headers,
                    response_body=body_text,
                )
            except Exception:
                return

        def _on_response(response) -> None:
            task = asyncio.create_task(_capture_response(response))
            pending_tasks.append(task)

        try:
            async with async_playwright() as p:
                try:
                    browser = await p.chromium.launch(
                        headless=self.headless,
                        args=["--ignore-certificate-errors"],
                    )
                except Exception as exc:
                    raise RuntimeError(f"Playwright/Chromium indisponível: {exc}") from exc

                context = await browser.new_context(
                    ignore_https_errors=True,
                    extra_http_headers=self.base_headers or None,
                )
                page = await context.new_page()
                page.on("response", _on_response)

                with requests.Session() as form_session:
                    form_session.verify = False
                    while queue and pages_visited < self.max_pages:
                        current_url, depth = queue.popleft()
                        current_url = _normalize_url(current_url)
                        if current_url in visited or not _same_scope(current_url, self.target_netloc):
                            continue
                        if is_static_resource({"url": current_url}):
                            continue

                        visited.add(current_url)
                        self._emit_progress(f"[Browser] Visitando {current_url}")
                        try:
                            await page.goto(
                                current_url,
                                wait_until="networkidle",
                                timeout=int(self.timeout * 1000),
                            )
                        except Exception:
                            try:
                                await page.goto(
                                    current_url,
                                    wait_until="load",
                                    timeout=int(self.timeout * 1000),
                                )
                            except Exception:
                                continue

                        pages_visited += 1
                        try:
                            html_body = await page.content()
                        except Exception:
                            html_body = ""

                        if depth < self.max_depth:
                            discovered_links: List[str] = []
                            link_parser = LinkParser()
                            try:
                                link_parser.feed(html_body)
                                discovered_links.extend(link_parser.links)
                            except Exception:
                                pass
                            try:
                                dom_links = await page.evaluate(
                                    "() => Array.from(document.querySelectorAll('a[href]')).map(a => a.href)"
                                )
                                if isinstance(dom_links, list):
                                    discovered_links.extend(str(l) for l in dom_links if l)
                            except Exception:
                                pass

                            for raw_link in discovered_links:
                                if not raw_link or raw_link.startswith(("javascript:", "mailto:", "tel:", "#")):
                                    continue
                                next_url = _normalize_url(urljoin(current_url, raw_link))
                                if next_url not in visited and _same_scope(next_url, self.target_netloc):
                                    if not is_static_resource({"url": next_url}):
                                        queue.append((next_url, depth + 1))

                        if self.submit_forms and forms_submitted < self.max_forms and html_body:
                            form_parser = FormParser()
                            try:
                                form_parser.feed(html_body)
                            except Exception:
                                pass
                            if form_parser.forms:
                                try:
                                    ctx_cookies = await context.cookies()
                                    for c in ctx_cookies or []:
                                        if c.get("name"):
                                            form_session.cookies.set(
                                                c["name"],
                                                c.get("value", ""),
                                                domain=c.get("domain") or "",
                                            )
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
                                        form_resp = self._http_request(
                                            form_session,
                                            "POST",
                                            action_url,
                                            headers=req_headers,
                                            data=encoded,
                                        )
                                        self._record_response(history, "POST", action_url, req_headers, encoded, form_resp)
                                    else:
                                        sep = "&" if "?" in action_url else "?"
                                        get_url = f"{action_url}{sep}{urlencode(form_data)}"
                                        form_resp = self._http_request(form_session, "GET", get_url)
                                        self._record_response(history, "GET", get_url, self.base_headers, "", form_resp)
                                    forms_submitted += 1
                                except requests.RequestException:
                                    continue

                if pending_tasks:
                    await asyncio.gather(*pending_tasks, return_exceptions=True)
                await context.close()
                await browser.close()
        except RuntimeError as exc:
            msg = str(exc)
            if "Playwright/Chromium indisponível" in msg:
                raise
            raise RuntimeError(f"Playwright/Chromium indisponível: {msg}") from exc
        except Exception as exc:
            raise RuntimeError(f"Playwright/Chromium indisponível: {exc}") from exc

        return {"pages_visited": pages_visited, "forms_submitted": forms_submitted}

    def run(
        self,
        *,
        fail_on: Optional[str] = None,
        report_md: Optional[str] = None,
        sarif_out: Optional[str] = None,
        junit_out: Optional[str] = None,
        webhook_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Executa o fluxo DAST completo e retorna o relatório consolidado."""
        store = None
        uses_external_history = self._external_history is not None
        history = self._external_history if uses_external_history else RequestHistory()
        start_history_id = history.current_id if uses_external_history else 0

        if self.project_path and not uses_external_history:
            store = ProjectStore(self.project_path, name=f"DAST - {self.target_host}")
            store.save_scope([self.target_host])
            history.attach_project_store(store, load_existing=True)

        def _scoped_entries() -> List[Dict[str, Any]]:
            all_entries = history.get_persisted_history()
            if not uses_external_history:
                return all_entries
            return [
                e for e in all_entries
                if int(e.get("id") or 0) > start_history_id
                and _same_scope(str(e.get("url") or ""), self.target_netloc)
            ]

        discovery_mode = "browser" if self.use_browser else "http"

        try:
            # 0. Autenticação inicial (quando SessionHandler possui macro_url e ainda sem credenciais)
            if (
                self.session_handler is not None
                and self.session_handler.enabled
                and self.session_handler.macro_url
                and not self.session_handler.cookies
                and not self.session_handler.injected_headers
            ):
                self._emit_progress(f"Autenticando via {self.session_handler.macro_url}...")
                self.session_handler.refresh_session()

            # 1. Descoberta
            self._emit_progress(f"Iniciando discovery ({discovery_mode}) em {self.target_url}...")
            if self.use_browser:
                discovery = self._discover_browser(history)
            else:
                discovery = self._discover_http(history)
            self._emit_progress(
                f"Discovery concluído: {discovery['pages_visited']} página(s), "
                f"{discovery['forms_submitted']} formulário(s)."
            )

            # Importação opcional de especificação OpenAPI/Swagger/Postman
            imported_api_count = 0
            if self.api_spec_path:
                self._emit_progress(f"Importando especificação de API: {self.api_spec_path}...")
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
                self._emit_progress(f"API importada: {imported_api_count} endpoint(s).")

            entries = _scoped_entries()

            # 2. Scan Passivo (+ Plugins)
            if self.run_passive:
                self._emit_progress(f"Executando scan passivo em {len(entries)} requisição(ões)...")
                plugin_mgr = None
                if self.plugins_dir:
                    plugin_mgr = PluginManager(plugins_dir=self.plugins_dir)
                    plugin_mgr.load_plugins()
                passive = VulnerabilityScanner(plugin_manager=plugin_mgr)
                for entry in entries:
                    vulns = passive.scan_entry(entry) or []
                    if vulns and entry.get("id") is not None:
                        history.add_vulnerabilities_to_entry(int(entry["id"]), vulns)

            # 2.5. Checks defensivos de postura (CORS + artefatos sensíveis expostos)
            posture_findings_count = 0
            if self.run_posture_checks:
                entries = _scoped_entries()
                self._emit_progress("Executando verificações defensivas de postura (CORS / artefatos expostos)...")
                effective_headers = dict(self.base_headers)
                if self.session_handler is not None and self.session_handler.enabled:
                    effective_headers = self.session_handler.apply_to_headers(self.target_url, effective_headers)
                posture_urls = [self.target_url] + [str(e.get("url") or "") for e in entries]
                with requests.Session() as posture_session:
                    posture_session.verify = False
                    posture_findings = []
                    posture_findings.extend(
                        check_cors_policy(
                            posture_urls,
                            posture_session,
                            rate_limiter=self.rate_limiter,
                            headers=effective_headers,
                            timeout=self.timeout,
                        )
                    )
                    posture_findings.extend(
                        check_exposed_artifacts(
                            self.target_url,
                            posture_session,
                            rate_limiter=self.rate_limiter,
                            headers=effective_headers,
                            timeout=self.timeout,
                        )
                    )
                    posture_findings.extend(
                        check_http_methods(
                            self.target_url,
                            posture_session,
                            rate_limiter=self.rate_limiter,
                            headers=effective_headers,
                            timeout=self.timeout,
                        )
                    )
                    gql_targets = []
                    if self.graphql_url:
                        gql_targets.append(self.graphql_url)
                    for discovered_url in posture_urls:
                        if urlparse(discovered_url).path.rstrip("/").lower().endswith("/graphql"):
                            gql_targets.append(discovered_url)
                    seen_gql = set()
                    for gql_url in gql_targets:
                        norm_gql = _normalize_url(gql_url)
                        if norm_gql in seen_gql:
                            continue
                        seen_gql.add(norm_gql)
                        posture_findings.extend(
                            check_graphql_posture(
                                norm_gql,
                                posture_session,
                                rate_limiter=self.rate_limiter,
                                headers=effective_headers,
                                timeout=self.timeout,
                            )
                        )

                posture_findings_count = len(posture_findings)
                if posture_findings:
                    url_to_id = {
                        _normalize_url(str(e.get("url") or "")): int(e["id"])
                        for e in entries
                        if e.get("id") is not None
                    }
                    for pf in posture_findings:
                        pf_url = _normalize_url(str(pf.get("url") or self.target_url))
                        if pf_url in url_to_id:
                            history.add_vulnerabilities_to_entry(url_to_id[pf_url], [pf])
                        else:
                            parsed_pf = urlparse(pf_url)
                            history.add_raw_request(
                                method=str(pf.get("method") or "GET"),
                                url=pf_url,
                                host=parsed_pf.netloc or self.target_netloc,
                                path=parsed_pf.path or "/",
                                status=200,
                                request_headers={},
                                request_body="",
                                response_headers={},
                                response_body="",
                                vulnerabilities=[pf],
                            )

            # 3. Filtro de superfície + Scan Ativo (sequencial ou paralelo)
            testable_routes_count = 0
            if self.run_active:
                entries = _scoped_entries()
                campaign = build_campaign(entries, name="dast", scope=[self.target_netloc])
                routes = campaign_routes(campaign)
                testable_routes_count = len(routes)
                self._emit_progress(
                    f"Executando scan ativo em {testable_routes_count} rota(s) testável(is) "
                    f"(workers={self.workers})..."
                )

                def _scan_one(idx: int, route: Dict[str, Any]) -> Tuple[Optional[int], List[Dict[str, Any]]]:
                    meta = route.get("campaign_metadata") or {}
                    source_id = meta.get("source_history_id") or route.get("id")
                    req_data = {
                        "id": source_id,
                        "method": route.get("method"),
                        "url": route.get("url"),
                        "headers": route.get("request_headers") or route.get("headers") or {},
                        "body": route.get("request_body") or route.get("body") or "",
                    }
                    self._emit_progress(
                        f"[Ativo {idx}/{testable_routes_count}] {req_data['method']} {req_data['url']}"
                    )
                    scanner_instance = ActiveScanner(
                        use_tor=False,
                        oast_client=self.oast_client,
                        enabled_modules=self.enabled_modules,
                        rate_limiter=self.rate_limiter,
                        session_handler=self.session_handler,
                        csrf_handler=self.csrf_handler,
                    )
                    found = scanner_instance.scan_request(req_data) or []
                    return (int(source_id) if source_id is not None else None, found)

                if self.workers > 1 and testable_routes_count > 1:
                    max_workers = min(self.workers, testable_routes_count)
                    with ThreadPoolExecutor(max_workers=max_workers) as executor:
                        futures = [
                            executor.submit(_scan_one, idx, route)
                            for idx, route in enumerate(routes, start=1)
                        ]
                        for future in as_completed(futures):
                            source_id, vulns = future.result()
                            if vulns and source_id is not None:
                                history.add_vulnerabilities_to_entry(source_id, vulns)
                else:
                    active = ActiveScanner(
                        use_tor=False,
                        oast_client=self.oast_client,
                        enabled_modules=self.enabled_modules,
                        rate_limiter=self.rate_limiter,
                        session_handler=self.session_handler,
                        csrf_handler=self.csrf_handler,
                    )
                    for idx, route in enumerate(routes, start=1):
                        meta = route.get("campaign_metadata") or {}
                        source_id = meta.get("source_history_id") or route.get("id")
                        req_data = {
                            "id": source_id,
                            "method": route.get("method"),
                            "url": route.get("url"),
                            "headers": route.get("request_headers") or route.get("headers") or {},
                            "body": route.get("request_body") or route.get("body") or "",
                        }
                        self._emit_progress(
                            f"[Ativo {idx}/{testable_routes_count}] {req_data['method']} {req_data['url']}"
                        )
                        vulns = active.scan_request(req_data) or []
                        if vulns and source_id is not None:
                            history.add_vulnerabilities_to_entry(int(source_id), vulns)

            # 4. Consolidação + Baseline / Supressão
            self._emit_progress("Consolidando achados e Site Map...")
            final_entries = _scoped_entries()
            sitemap = build_sitemap(final_entries)
            suppression_rules = load_suppression_rules(self.ignore_file) if self.ignore_file else []

            raw_findings: List[Dict[str, Any]] = []
            filtered_entries_for_sarif: List[Dict[str, Any]] = []
            all_suppressed: List[Dict[str, Any]] = []

            for entry in final_entries:
                entry_vulns: List[Dict[str, Any]] = []
                for vuln in entry.get("vulnerabilities") or []:
                    if not isinstance(vuln, dict):
                        continue
                    item = dict(vuln)
                    item.setdefault("url", entry.get("url", ""))
                    item.setdefault("method", entry.get("method", ""))
                    entry_vulns.append(item)

                if suppression_rules:
                    kept_vulns, ignored_vulns = apply_suppressions(entry_vulns, suppression_rules)
                    all_suppressed.extend(ignored_vulns)
                else:
                    kept_vulns = entry_vulns

                raw_findings.extend(kept_vulns)
                entry_copy = dict(entry)
                entry_copy["vulnerabilities"] = kept_vulns
                filtered_entries_for_sarif.append(entry_copy)

            all_findings = raw_findings
            severity_counter: Counter = Counter()
            for item in all_findings:
                sev = str(item.get("severity") or "Info").capitalize()
                severity_counter[sev] += 1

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
                    "discovery_mode": discovery_mode,
                    "workers": self.workers,
                    "pages_visited": discovery["pages_visited"],
                    "forms_submitted": discovery["forms_submitted"],
                    "api_endpoints_imported": imported_api_count,
                    "total_requests": len(final_entries),
                    "testable_routes_scanned": testable_routes_count,
                    "posture_findings": posture_findings_count,
                    "total_findings": len(all_findings),
                    "suppressed_findings": len(all_suppressed),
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
                "suppressed_findings": all_suppressed,
                "artifacts": {
                    "project": self.project_path,
                    "report_md": report_md,
                    "sarif": sarif_out,
                    "junit": junit_out,
                    "ignore_file": self.ignore_file,
                },
            }

            if report_md:
                parent = os.path.dirname(report_md)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(report_md, "w", encoding="utf-8") as f:
                    f.write(format_dast_markdown_report(result))

            if sarif_out:
                export_sarif_file(filtered_entries_for_sarif, sarif_out)

            if junit_out:
                export_junit_xml(result, junit_out)

            if webhook_url:
                result["artifacts"]["webhook"] = send_webhook_notification(webhook_url, result, timeout=self.timeout)

            self._emit_progress(
                f"DAST concluído: {len(all_findings)} achado(s) ativo(s), "
                f"{len(all_suppressed)} suprimido(s), em {len(final_entries)} requisição(ões)."
            )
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
        f"- Workers ativos: {summary.get('workers', 1)}",
        f"- Achados de postura (CORS / artefatos): {summary.get('posture_findings', 0)}",
        f"- Total de achados: {summary.get('total_findings', 0)}",
        f"- Achados suprimidos (baseline): {summary.get('suppressed_findings', 0)}",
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
