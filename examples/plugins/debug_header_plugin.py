"""
Exemplo comunitário de plugin passivo para o ProxyHunter.

Detecta cabeçalhos de depuração expostos em respostas HTTP (ex.: X-Debug-Token,
X-Debug-Mode) sem alterar o código principal do scanner.

Uso:
    proxyhunter check plugins --dir examples/plugins
    proxyhunter dast http://127.0.0.1:5050 --plugins-dir examples/plugins
"""
from __future__ import annotations

from typing import Any, Dict, List

from src.core.plugin_loader import PassivePlugin


_DEBUG_HEADERS = ("x-debug-token", "x-debug-mode", "x-profiler-token")


class DebugHeaderPlugin(PassivePlugin):
    name = "debug-header-detector"
    description = "Detecta cabeçalhos de debug/profiler expostos em respostas HTTP."
    version = "1.0.0"

    def analyze(
        self,
        request_data: Dict[str, Any],
        response_data: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        headers = response_data.get("headers") or {}
        findings: List[Dict[str, Any]] = []
        for key, value in headers.items():
            if str(key).lower() in _DEBUG_HEADERS:
                findings.append(
                    {
                        "type": "Debug Header Exposed",
                        "severity": "Low",
                        "description": (
                            f"Cabeçalho de depuração '{key}' exposto na resposta HTTP. "
                            "Desative recursos de debug fora de desenvolvimento."
                        ),
                        "evidence": f"{key}: {str(value)[:80]}",
                        "url": str(request_data.get("url") or ""),
                        "method": str(request_data.get("method") or "GET"),
                    }
                )
        return findings
