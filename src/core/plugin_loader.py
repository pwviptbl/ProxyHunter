"""
API de plugins passivos externos da comunidade (inspirada na arquitetura modular do ReconForge).
"""
from __future__ import annotations

import importlib.util
import inspect
import os
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.core.constants import BASE_DIR
from src.core.logger_config import log


class PassivePlugin(ABC):
    """Classe base para plugins passivos carregados dinamicamente da pasta plugins/."""

    name: str = "unnamed"
    description: str = ""
    version: str = "1.0.0"

    @abstractmethod
    def analyze(self, request_data: Dict[str, Any], response_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Analisa uma transação HTTP e retorna uma lista de achados no formato padrão:
        {
            "type": str,
            "severity": "Critical" | "High" | "Medium" | "Low" | "Info",
            "description": str,
            "evidence": str,
            "url": str,
            "method": str,
        }
        """
        raise NotImplementedError


class PluginManager:
    """Descobre, valida, carrega e executa plugins PassivePlugin em plugins/."""

    def __init__(self, plugins_dir: Optional[str] = None):
        self.plugins_dir = str(plugins_dir or (BASE_DIR / "plugins"))
        self.plugins: List[PassivePlugin] = []
        self.errors: Dict[str, str] = {}

    def load_plugins(self) -> Dict[str, Any]:
        """Carrega todos os arquivos *.py (exceto _*.py) contendo subclasses de PassivePlugin."""
        self.plugins = []
        self.errors = {}
        dir_path = Path(self.plugins_dir)
        if not dir_path.exists() or not dir_path.is_dir():
            return self.get_health()

        for file_path in sorted(dir_path.glob("*.py")):
            if file_path.name.startswith("_"):
                continue
            module_name = f"proxyhunter_plugin_{file_path.stem}"
            try:
                spec = importlib.util.spec_from_file_location(module_name, str(file_path))
                if spec is None or spec.loader is None:
                    self.errors[file_path.name] = "Não foi possível criar spec do módulo."
                    continue
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)

                found_any = False
                for _, obj in inspect.getmembers(module, inspect.isclass):
                    if obj is PassivePlugin or not issubclass(obj, PassivePlugin):
                        continue
                    if inspect.isabstract(obj):
                        continue
                    instance = obj()
                    self.plugins.append(instance)
                    found_any = True
                if not found_any:
                    self.errors[file_path.name] = "Nenhuma subclasse concreta de PassivePlugin encontrada."
            except Exception as exc:
                self.errors[file_path.name] = str(exc)
                log.warning(f"Falha ao carregar plugin '{file_path.name}': {exc}")

        return self.get_health()

    def list_plugins(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": getattr(plugin, "name", plugin.__class__.__name__),
                "class": plugin.__class__.__name__,
                "version": getattr(plugin, "version", "1.0.0"),
                "description": getattr(plugin, "description", ""),
            }
            for plugin in self.plugins
        ]

    def get_health(self) -> Dict[str, Any]:
        return {
            "plugins_dir": self.plugins_dir,
            "loaded_count": len(self.plugins),
            "plugins": self.list_plugins(),
            "errors": dict(self.errors),
        }

    def run_passive_plugins(
        self,
        request_data: Dict[str, Any],
        response_data: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        for plugin in self.plugins:
            try:
                results = plugin.analyze(request_data, response_data) or []
                for item in results:
                    if not isinstance(item, dict):
                        continue
                    normalized = dict(item)
                    normalized.setdefault("source", f"Plugin:{getattr(plugin, 'name', plugin.__class__.__name__)}")
                    normalized.setdefault("url", request_data.get("url", ""))
                    normalized.setdefault("method", request_data.get("method", ""))
                    findings.append(normalized)
            except Exception as exc:
                log.warning(f"Erro ao executar plugin '{getattr(plugin, 'name', plugin.__class__.__name__)}': {exc}")
        return findings
