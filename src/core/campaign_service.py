"""
Serviços de execução de scans e geração de relatórios de campanhas (sem dependência de UI).
"""
from __future__ import annotations

import queue
import threading
from collections import Counter
from datetime import datetime
from typing import Any, Dict, Iterable, Optional, Set

from src.core.active_scanner import ActiveScanner
from src.core.campaign import campaign_routes
from src.core.scanner import VulnerabilityScanner


def report_allowed_sources(include_active: bool = True, include_passive: bool = True) -> Set[str]:
    """Retorna o conjunto de origens permitidas no relatório de campanha."""
    sources: Set[str] = set()
    if include_active:
        sources.add("Active")
        # Compatibilidade com campanhas antigas geradas antes de normalizar
        # achados dos módulos ativos para source=Active.
        sources.add("Module")
    if include_passive:
        sources.add("Passive")
    return sources


def report_source_label(include_active: bool = True, include_passive: bool = True) -> str:
    """Rótulo legível das origens incluídas no relatório."""
    labels = []
    if include_active:
        labels.append("Active")
    if include_passive:
        labels.append("Passive")
    return ", ".join(labels) if labels else "nenhum"


def vulnerability_source_allowed(vuln: Dict[str, Any], allowed_sources: Set[str]) -> bool:
    if not allowed_sources:
        return False
    return (vuln.get("source") or "Unknown") in allowed_sources


def format_counter(counter: Counter) -> str:
    if not counter:
        return "nenhum"
    return ", ".join(f"{key}: {count}" for key, count in counter.most_common())


def build_campaign_markdown_report(
    campaign: Optional[Dict[str, Any]],
    include_active: bool = True,
    include_passive: bool = True,
) -> str:
    """Gera o relatório técnico em Markdown para uma campanha."""
    campaign = campaign or {}
    routes = campaign_routes(campaign)
    allowed_sources = report_allowed_sources(include_active=include_active, include_passive=include_passive)

    vulnerabilities = []
    for route in routes:
        for vuln in route.get("vulnerabilities", []) or []:
            if not vulnerability_source_allowed(vuln, allowed_sources):
                continue
            item = dict(vuln)
            item.setdefault("url", route.get("url", "N/A"))
            item.setdefault("method", route.get("method", "N/A"))
            vulnerabilities.append(item)

    severity_counts = Counter(v.get("severity", "Unknown") for v in vulnerabilities)
    type_counts = Counter(v.get("type", "Unknown") for v in vulnerabilities)
    source_counts = Counter(v.get("source", "Unknown") for v in vulnerabilities)
    method_counts = Counter(route.get("method", "N/A") for route in routes)
    status_counts = Counter(str(route.get("status", "N/A")) for route in routes)

    lines = [
        "# Relatorio de Campanha - ProxyHunter",
        "",
        f"- Campanha: {campaign.get('name', 'N/A')}",
        f"- Gerado em: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- Filtro de origem: {report_source_label(include_active=include_active, include_passive=include_passive)}",
        f"- Rotas testaveis: {len(routes)}",
        f"- Vulnerabilidades: {len(vulnerabilities)}",
        "",
        "## Resumo",
        "",
        f"- Metodos: {format_counter(method_counts)}",
        f"- Status: {format_counter(status_counts)}",
        f"- Origem dos achados: {format_counter(source_counts) if vulnerabilities else 'nenhuma'}",
        f"- Severidades: {format_counter(severity_counts) if vulnerabilities else 'nenhuma'}",
        f"- Tipos: {format_counter(type_counts) if vulnerabilities else 'nenhum'}",
        "",
        "## Achados",
        "",
    ]

    if not vulnerabilities:
        lines.append("Nenhuma vulnerabilidade registrada na campanha.")
    else:
        severity_order = ["Critical", "High", "Medium", "Low", "Info", "Unknown"]
        for severity in severity_order:
            items = [v for v in vulnerabilities if v.get("severity", "Unknown") == severity]
            if not items:
                continue
            lines.extend([f"### {severity}", ""])
            for vuln in items:
                lines.append(f"- **{vuln.get('type', 'Unknown')}**")
                lines.append(f"  - Metodo: `{vuln.get('method', 'N/A')}`")
                lines.append(f"  - URL: `{vuln.get('url', 'N/A')}`")
                lines.append(f"  - Origem: `{vuln.get('source', 'N/A')}`")
                if vuln.get("parameter") or vuln.get("location"):
                    lines.append(f"  - Parametro: `{vuln.get('parameter', 'N/A')}` (`{vuln.get('location', 'N/A')}`)")
                if vuln.get("description"):
                    lines.append(f"  - Descricao: {vuln.get('description')}")
                if vuln.get("evidence"):
                    lines.append(f"  - Evidencia: `{str(vuln.get('evidence'))[:500]}`")
                lines.append("")

    lines.extend(["", "## Rotas Testadas", ""])
    for route in routes:
        vuln_count = len([
            vuln for vuln in (route.get("vulnerabilities", []) or [])
            if vulnerability_source_allowed(vuln, allowed_sources)
        ])
        lines.append(
            f"- `{route.get('method', '')}` `{route.get('url', '')}` | Status: `{route.get('status', '')}` | Achados: `{vuln_count}`"
        )

    return "\n".join(lines).strip() + "\n"


class CampaignScanWorker:
    """Executa scans passivo/ativo em lote sobre rotas de uma campanha em thread dedicada."""

    def __init__(
        self,
        routes,
        active_scanner: ActiveScanner,
        event_queue: queue.Queue,
        run_passive=True,
        run_active=True,
        enabled_modules=None,
        enabled_builtin_checks=None,
        insertion_locations=None,
    ):
        self.routes = routes
        self.active_scanner = active_scanner
        self.event_queue = event_queue
        self.run_passive = run_passive
        self.run_active = run_active
        self.enabled_modules = enabled_modules
        self.enabled_builtin_checks = enabled_builtin_checks
        self.insertion_locations = insertion_locations
        self.passive_scanner = VulnerabilityScanner() if run_passive else None
        self._stop_event = threading.Event()
        self._thread = None

    def start(self):
        self._thread = threading.Thread(target=self.run, daemon=True)
        self._thread.start()

    def isRunning(self):
        return bool(self._thread and self._thread.is_alive())

    def requestInterruption(self):
        self._stop_event.set()

    def wait(self, timeout_ms=None):
        if not self._thread:
            return
        timeout = None if timeout_ms is None else timeout_ms / 1000
        self._thread.join(timeout=timeout)

    def _emit(self, event_type, *args):
        self.event_queue.put({"type": event_type, "args": args})

    def run(self):
        total_added = 0
        total = len(self.routes)
        old_callback = self.active_scanner.log_callback
        try:
            if self.run_active:
                self.active_scanner.log_callback = lambda msg: self._emit("log_message", msg)

            for index, route in enumerate(self.routes):
                if self._stop_event.is_set():
                    break

                label = f"{route.get('method', '')} {route.get('url', '')}"
                self._emit("route_started", index + 1, total, label)
                vulnerabilities = []

                if self.passive_scanner:
                    vulnerabilities.extend(self.passive_scanner.scan_entry(route) or [])

                if self.run_active:
                    label = self._route_label(index + 1, total, route)
                    request_data = {
                        "id": route.get("id"),
                        "method": route.get("method"),
                        "url": route.get("url"),
                        "headers": route.get("request_headers", {}) or route.get("headers", {}) or {},
                        "body": route.get("request_body", "") or route.get("body", "") or "",
                        "_scan_label": label,
                        "_enabled_modules": self.enabled_modules,
                        "_enabled_builtin_checks": self.enabled_builtin_checks,
                        "_injection_locations": self.insertion_locations,
                    }
                    vulnerabilities.extend(self.active_scanner.scan_request(request_data) or [])

                added = self._merge_vulnerabilities(route, vulnerabilities)
                total_added += added
                self._emit("route_done", route, route.get("vulnerabilities", []))

        finally:
            self.active_scanner.log_callback = old_callback
            self._emit("finished_summary", total, total_added)
            self._emit("worker_finished")

    @staticmethod
    def _merge_vulnerabilities(route, vulnerabilities):
        if not vulnerabilities:
            return 0
        existing = route.get("vulnerabilities") or []
        existing_set = {str(v) for v in existing}
        added = 0
        for vuln in vulnerabilities:
            if str(vuln) not in existing_set:
                existing.append(vuln)
                existing_set.add(str(vuln))
                added += 1
        route["vulnerabilities"] = existing
        return added

    @staticmethod
    def _route_label(index, total, route):
        metadata = route.get("campaign_metadata") or {}
        source_id = metadata.get("source_history_id") or route.get("id", "")
        return f"[Campanha {index}/{total} ID {source_id} {route.get('method', '')} {route.get('url', '')}]"
