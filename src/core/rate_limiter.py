"""
Rate-limit e controle de concorrência por host (thread-safe, sem dependências externas).
"""
from __future__ import annotations

import fnmatch
import threading
import time
from contextlib import contextmanager
from typing import Any, Dict, Iterator, Optional, Tuple
from urllib.parse import urlparse


def _extract_host(url_or_host: str) -> str:
    text = str(url_or_host or "").strip()
    if not text:
        return "default"
    if "://" in text:
        parsed = urlparse(text)
        host = parsed.hostname or parsed.netloc
    else:
        host = text.split("/", 1)[0].split(":", 1)[0]
    return (host or "default").lower()


class HostRateLimiter:
    """Controla requisições por segundo (RPS) e concorrência máxima por host."""

    def __init__(
        self,
        requests_per_second: float = 0.0,
        max_concurrency: int = 0,
        host_overrides: Optional[Dict[str, Dict[str, Any]]] = None,
    ):
        self._lock = threading.RLock()
        self.requests_per_second = max(0.0, float(requests_per_second or 0.0))
        self.max_concurrency = max(0, int(max_concurrency or 0))
        self.host_overrides: Dict[str, Dict[str, Any]] = {}
        self._next_slot: Dict[str, float] = {}
        self._semaphores: Dict[Tuple[str, int], threading.BoundedSemaphore] = {}
        self._stats: Dict[str, Dict[str, Any]] = {}

        if host_overrides:
            for pattern, cfg in host_overrides.items():
                if isinstance(cfg, dict):
                    self.set_host_override(
                        pattern,
                        requests_per_second=cfg.get("requests_per_second"),
                        max_concurrency=cfg.get("max_concurrency"),
                    )

    def resolve_limits(self, url_or_host: str) -> Tuple[float, int]:
        """Retorna (requests_per_second, max_concurrency) aplicáveis ao host."""
        host = _extract_host(url_or_host)
        with self._lock:
            rps = self.requests_per_second
            conc = self.max_concurrency

            if host in self.host_overrides:
                override = self.host_overrides[host]
                if override.get("requests_per_second") is not None:
                    rps = max(0.0, float(override["requests_per_second"]))
                if override.get("max_concurrency") is not None:
                    conc = max(0, int(override["max_concurrency"]))
                return rps, conc

            for pattern, override in self.host_overrides.items():
                if fnmatch.fnmatch(host, pattern.lower()):
                    if override.get("requests_per_second") is not None:
                        rps = max(0.0, float(override["requests_per_second"]))
                    if override.get("max_concurrency") is not None:
                        conc = max(0, int(override["max_concurrency"]))
                    break
            return rps, conc

    def wait(self, url_or_host: str) -> float:
        """Impõe pacing mínimo 1/rps por host reservando o slot antes de dormir."""
        host = _extract_host(url_or_host)
        rps, _ = self.resolve_limits(host)
        sleep_time = 0.0

        with self._lock:
            now = time.monotonic()
            if rps > 0:
                min_interval = 1.0 / rps
                next_allowed = self._next_slot.get(host, now)
                if next_allowed > now:
                    sleep_time = next_allowed - now
                    self._next_slot[host] = next_allowed + min_interval
                else:
                    self._next_slot[host] = now + min_interval

            stats = self._stats.setdefault(host, {"requests": 0, "total_wait_seconds": 0.0})
            stats["requests"] += 1
            stats["total_wait_seconds"] += sleep_time

        if sleep_time > 0:
            time.sleep(sleep_time)
        return sleep_time

    @contextmanager
    def acquire(self, url_or_host: str) -> Iterator[None]:
        """Adquire semáforo de concorrência do host (se configurado) e aplica pacing."""
        host = _extract_host(url_or_host)
        _, max_conc = self.resolve_limits(host)
        semaphore: Optional[threading.BoundedSemaphore] = None

        if max_conc > 0:
            key = (host, max_conc)
            with self._lock:
                semaphore = self._semaphores.get(key)
                if semaphore is None:
                    semaphore = threading.BoundedSemaphore(max_conc)
                    self._semaphores[key] = semaphore

        if semaphore is not None:
            semaphore.acquire()
        try:
            self.wait(host)
            yield
        finally:
            if semaphore is not None:
                semaphore.release()

    def set_host_override(
        self,
        host: str,
        requests_per_second: Optional[float] = None,
        max_concurrency: Optional[int] = None,
    ) -> None:
        pattern = str(host or "").strip().lower()
        if not pattern:
            return
        with self._lock:
            entry = dict(self.host_overrides.get(pattern, {}))
            if requests_per_second is not None:
                entry["requests_per_second"] = max(0.0, float(requests_per_second))
            if max_concurrency is not None:
                entry["max_concurrency"] = max(0, int(max_concurrency))
            self.host_overrides[pattern] = entry
            # Limpa semáforos antigos para refletir novos limites imediatamente
            self._semaphores = {
                k: v for k, v in self._semaphores.items() if k[0] != pattern
            }

    def remove_host_override(self, host: str) -> bool:
        pattern = str(host or "").strip().lower()
        with self._lock:
            removed = self.host_overrides.pop(pattern, None) is not None
            return removed

    def update_from_dict(self, data: Dict[str, Any]) -> None:
        if not isinstance(data, dict):
            return
        with self._lock:
            if "requests_per_second" in data and data["requests_per_second"] is not None:
                self.requests_per_second = max(0.0, float(data["requests_per_second"]))
            if "max_concurrency" in data and data["max_concurrency"] is not None:
                self.max_concurrency = max(0, int(data["max_concurrency"]))
            if "host_overrides" in data and isinstance(data["host_overrides"], dict):
                self.host_overrides = {}
                for pattern, cfg in data["host_overrides"].items():
                    if isinstance(cfg, dict):
                        self.set_host_override(
                            pattern,
                            requests_per_second=cfg.get("requests_per_second"),
                            max_concurrency=cfg.get("max_concurrency"),
                        )
            self._semaphores.clear()

    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "requests_per_second": self.requests_per_second,
                "max_concurrency": self.max_concurrency,
                "host_overrides": {k: dict(v) for k, v in self.host_overrides.items()},
            }

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "HostRateLimiter":
        if not isinstance(data, dict):
            return cls()
        return cls(
            requests_per_second=data.get("requests_per_second", 0.0),
            max_concurrency=data.get("max_concurrency", 0),
            host_overrides=data.get("host_overrides") or {},
        )

    def get_stats(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {
                host: {
                    "requests": int(values["requests"]),
                    "total_wait_seconds": round(float(values["total_wait_seconds"]), 4),
                }
                for host, values in self._stats.items()
            }
