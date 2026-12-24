"""
Gerenciador automático de renovação de tokens anti-CSRF para requisições mutantes
(POST, PUT, PATCH, DELETE) durante varreduras DAST em aplicações web/APIs.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qsl, urlencode

import requests


_MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_META_CSRF_RE = re.compile(
    r'<meta[^>]+name=["\'](?:csrf-token|_csrf|xsrf-token)["\'][^>]+content=["\']([^"\']+)["\']',
    re.IGNORECASE,
)


def _find_header_ci(headers: Dict[str, str], target: str) -> Optional[str]:
    lower = target.lower()
    for key in headers:
        if str(key).lower() == lower:
            return key
    return None


class CsrfTokenHandler:
    """Busca e reaplica tokens anti-CSRF atualizados antes de cada requisição mutante."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        token_url: str = "",
        field_name: str = "_csrf_token",
        header_name: str = "",
        cookie_name: str = "",
        regex: str = "",
        timeout: float = 8.0,
    ):
        self.enabled = bool(enabled)
        self.token_url = str(token_url or "").strip()
        self.field_name = str(field_name or "_csrf_token").strip()
        self.header_name = str(header_name or "").strip()
        self.cookie_name = str(cookie_name or "").strip()
        self.regex = str(regex or "").strip()
        self.timeout = max(1.0, float(timeout or 8.0))

    def _extract_from_response(self, response: requests.Response, session: requests.Session) -> Optional[str]:
        if self.cookie_name:
            val = response.cookies.get(self.cookie_name) or session.cookies.get(self.cookie_name)
            if val:
                return str(val)

        body = getattr(response, "text", "") or ""
        if self.regex and body:
            match = re.search(self.regex, body)
            if match:
                return match.group(1) if match.lastindex else match.group(0)

        if self.field_name and body:
            escaped = re.escape(self.field_name)
            patterns = (
                rf'<input[^>]+name=["\']{escaped}["\'][^>]*value=["\']([^"\']+)["\']',
                rf'<input[^>]+value=["\']([^"\']+)["\'][^>]*name=["\']{escaped}["\']',
            )
            for pattern in patterns:
                match = re.search(pattern, body, re.IGNORECASE)
                if match:
                    return match.group(1)

        if body:
            meta_match = _META_CSRF_RE.search(body)
            if meta_match:
                return meta_match.group(1)

        return None

    def fetch_token(
        self,
        session: requests.Session,
        headers: Optional[Dict[str, str]] = None,
    ) -> Optional[str]:
        """Executa GET em token_url e extrai o token anti-CSRF atualizado."""
        if not self.enabled or not self.token_url:
            return None
        try:
            resp = session.get(
                self.token_url,
                headers=dict(headers or {}),
                timeout=self.timeout,
                allow_redirects=True,
                verify=False,
            )
        except requests.RequestException:
            return None
        return self._extract_from_response(resp, session)

    def apply_to_request(
        self,
        method: str,
        headers: Optional[Dict[str, str]],
        data: Any,
        session: requests.Session,
    ) -> Tuple[Dict[str, str], Any]:
        """Renova e injeta o token anti-CSRF em requisições mutantes."""
        effective_headers = dict(headers or {})
        if not self.enabled or not self.token_url:
            return effective_headers, data
        if str(method or "").upper() not in _MUTATING_METHODS:
            return effective_headers, data

        token = self.fetch_token(session, headers=effective_headers)
        if not token:
            return effective_headers, data

        if self.header_name:
            key = _find_header_ci(effective_headers, self.header_name) or self.header_name
            effective_headers[key] = token

        if not self.field_name or data is None:
            return effective_headers, data

        ct_key = _find_header_ci(effective_headers, "Content-Type")
        content_type = str(effective_headers.get(ct_key, "")).lower() if ct_key else ""

        if isinstance(data, dict):
            updated = dict(data)
            updated[self.field_name] = token
            return effective_headers, updated

        if isinstance(data, (bytes, bytearray)):
            text = data.decode("utf-8", errors="replace")
            was_bytes = True
        elif isinstance(data, str):
            text = data
            was_bytes = False
        else:
            return effective_headers, data

        if "application/json" in content_type or text.lstrip().startswith("{"):
            try:
                parsed = json.loads(text)
            except (ValueError, TypeError):
                return effective_headers, data
            if isinstance(parsed, dict):
                parsed[self.field_name] = token
                serialized = json.dumps(parsed)
                return effective_headers, (serialized.encode("utf-8") if was_bytes else serialized)
            return effective_headers, data

        if "application/x-www-form-urlencoded" in content_type or ("=" in text and "<" not in text):
            pairs = parse_qsl(text, keep_blank_values=True)
            replaced = False
            new_pairs = []
            for k, v in pairs:
                if k == self.field_name:
                    new_pairs.append((k, token))
                    replaced = True
                else:
                    new_pairs.append((k, v))
            if not replaced:
                new_pairs.append((self.field_name, token))
            encoded = urlencode(new_pairs)
            return effective_headers, (encoded.encode("utf-8") if was_bytes else encoded)

        return effective_headers, data
