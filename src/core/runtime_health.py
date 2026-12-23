"""
Diagnóstico de saúde do ambiente de execução do ProxyHunter.
"""
from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.core.config import AI_CONFIG_FILE, InterceptConfig
from src.core.logger_config import get_log_file_path


REQUIRED_PACKAGES = (
    ("mitmproxy", "mitmproxy"),
    ("requests", "requests"),
    ("click", "click"),
)

OPTIONAL_PACKAGES = (
    ("PySide6", "PySide6"),
    ("playwright", "playwright"),
    ("PyJWT", "jwt"),
    ("fpdf2", "fpdf"),
    ("stem", "stem"),
)


def _check_packages(packages) -> Dict[str, bool]:
    return {
        label: importlib.util.find_spec(module_name) is not None
        for label, module_name in packages
    }


def _is_writable_path(path: Path) -> bool:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        return os.access(path.parent, os.W_OK)
    except OSError:
        return False


def collect_runtime_health(config: Optional[InterceptConfig] = None) -> Dict[str, Any]:
    """Coleta informações de saúde do ambiente, dependências e configurações."""
    cfg = config or InterceptConfig()
    required = _check_packages(REQUIRED_PACKAGES)
    optional = _check_packages(OPTIONAL_PACKAGES)
    log_path = get_log_file_path()
    log_writable = _is_writable_path(log_path)

    oast_configured = bool(cfg.oast_api_url and cfg.oast_api_key and cfg.oast_base_domain)
    enabled_modules = sorted(name for name, active in (cfg.active_scan_modules or {}).items() if active)
    disabled_modules = sorted(name for name, active in (cfg.active_scan_modules or {}).items() if not active)

    missing_required = [name for name, ok in required.items() if not ok]
    status = "ok" if not missing_required and log_writable else "degraded"

    return {
        "status": status,
        "python_executable": sys.executable,
        "python_version": sys.version.split()[0],
        "dependencies": {
            "required": required,
            "optional": optional,
            "missing_required": missing_required,
        },
        "config": {
            "intercept_config_path": cfg.config_file,
            "intercept_config_exists": os.path.exists(cfg.config_file),
            "ai_config_path": AI_CONFIG_FILE,
            "ai_config_exists": os.path.exists(AI_CONFIG_FILE),
            "proxy_port": cfg.port,
            "oast_configured": oast_configured,
            "tor_enabled": bool(cfg.tor_enabled),
            "tor_port": cfg.tor_port,
        },
        "logging": {
            "log_file": str(log_path),
            "writable": log_writable,
        },
        "active_scan_modules": {
            "enabled_count": len(enabled_modules),
            "enabled": enabled_modules,
            "disabled": disabled_modules,
        },
    }


def format_runtime_health_text(health: Dict[str, Any]) -> str:
    """Formata o relatório de saúde em texto legível para terminal."""
    deps = health.get("dependencies", {})
    cfg = health.get("config", {})
    logging_info = health.get("logging", {})
    modules = health.get("active_scan_modules", {})

    lines: List[str] = [
        f"Status: {health.get('status', 'unknown')}",
        f"Python: {health.get('python_version', 'N/A')} ({health.get('python_executable', 'N/A')})",
        "",
        "Dependências obrigatórias",
    ]
    for name, ok in deps.get("required", {}).items():
        lines.append(f"  {name}: {'ok' if ok else 'missing'}")

    lines.append("")
    lines.append("Dependências opcionais")
    for name, ok in deps.get("optional", {}).items():
        lines.append(f"  {name}: {'ok' if ok else 'missing'}")

    lines.extend(
        [
            "",
            "Configuração",
            f"  Porta do proxy: {cfg.get('proxy_port', 'N/A')}",
            f"  intercept_config.json: {'ok' if cfg.get('intercept_config_exists') else 'default (não salvo)'}",
            f"  ai_config.json: {'ok' if cfg.get('ai_config_exists') else 'não configurado'}",
            f"  OAST: {'configurado' if cfg.get('oast_configured') else 'desativado (não configurado)'}",
            f"  Tor: {'ativo' if cfg.get('tor_enabled') else 'desativado'} (porta {cfg.get('tor_port', 'N/A')})",
            "",
            "Logs e Módulos",
            f"  Log: {logging_info.get('log_file', 'N/A')} ({'gravável' if logging_info.get('writable') else 'sem permissão'})",
            f"  Módulos ativos habilitados: {modules.get('enabled_count', 0)}",
        ]
    )

    disabled = modules.get("disabled", [])
    if disabled:
        lines.append(f"  Módulos desabilitados: {', '.join(disabled)}")

    return "\n".join(lines)
