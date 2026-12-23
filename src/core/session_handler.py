"""
Gerenciador de sessão e macros de reautenticação automática (cookies, JWT e tokens CSRF).
"""
from __future__ import annotations

import fnmatch
import json
import re
import threading
from http.cookies import SimpleCookie
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

import requests


def _extract_json_path(data: Any, path: str) -> Optional[str]:
    if not path:
        return None
    current = data
    for part in path.split("."):
        part = part.strip()
        if not part:
            continue
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list):
            try:
                current = current[int(part)]
            except (ValueError, IndexError):
                return None
        else:
            return None
    if current is None or isinstance(current, (dict, list)):
        return None
    return str(current)


def _parse_cookie_string(cookie_header: str) -> Dict[str, str]:
    cookies: Dict[str, str] = {}
    if not cookie_header:
        return cookies
    for item in cookie_header.split(";"):
        item = item.strip()
        if "=" in item:
            key, value = item.split("=", 1)
            cookies[key.strip()] = value.strip()
    return cookies


def _format_cookie_string(cookies: Dict[str, str]) -> str:
    return "; ".join(f"{k}={v}" for k, v in cookies.items())


def _find_header_key_ci(headers: Dict[str, str], name: str) -> Optional[str]:
    target = name.lower()
    for key in headers.keys():
        if str(key).lower() == target:
            return key
    return None


class SessionHandler:
    """Detecta sessão expirada, executa macro de renovação e reaplica credenciais."""

    def __init__(
        self,
        enabled: bool = False,
        name: str = "default",
        scope_hosts: Optional[List[str]] = None,
        expire_status_codes: Optional[List[int]] = None,
        expire_redirect_regex: str = "",
        expire_body_regex: str = "",
        macro_method: str = "POST",
        macro_url: str = "",
        macro_headers: Optional[Dict[str, str]] = None,
        macro_body: str = "",
        macro_timeout: float = 10.0,
        capture_cookies: bool = True,
        json_token_path: str = "",
        header_token_name: str = "",
        body_token_regex: str = "",
        inject_header_name: str = "Authorization",
        inject_header_prefix: str = "Bearer ",
        max_retries: int = 1,
        cookie_manager=None,
    ):
        self._lock = threading.RLock()
        self._refresh_lock = threading.Lock()

        self.enabled = bool(enabled)
        self.name = str(name or "default")
        self.scope_hosts = [str(h).strip() for h in (scope_hosts or []) if str(h).strip()]
        self.expire_status_codes = [int(c) for c in (expire_status_codes if expire_status_codes is not None else [401])]
        self.expire_redirect_regex = str(expire_redirect_regex or "")
        self.expire_body_regex = str(expire_body_regex or "")

        self.macro_method = str(macro_method or "POST").upper()
        self.macro_url = str(macro_url or "").strip()
        self.macro_headers = dict(macro_headers or {})
        self.macro_body = str(macro_body or "")
        self.macro_timeout = max(1.0, float(macro_timeout or 10.0))

        self.capture_cookies = bool(capture_cookies)
        self.json_token_path = str(json_token_path or "").strip()
        self.header_token_name = str(header_token_name or "").strip()
        self.body_token_regex = str(body_token_regex or "")
        self.inject_header_name = str(inject_header_name or "Authorization").strip()
        self.inject_header_prefix = str(inject_header_prefix if inject_header_prefix is not None else "Bearer ")
        self.max_retries = max(0, int(max_retries if max_retries is not None else 1))

        self.cookie_manager = cookie_manager
        self.cookies: Dict[str, str] = {}
        self.injected_headers: Dict[str, str] = {}
        self.refresh_count: int = 0
        self.last_refresh_status: Optional[int] = None

    def matches_url(self, url: str) -> bool:
        if not self.scope_hosts:
            return True
        hostname = (urlparse(str(url or "")).hostname or "").lower()
        if not hostname:
            return False
        return any(fnmatch.fnmatch(hostname, pattern.lower()) for pattern in self.scope_hosts)

    def is_session_expired(self, response: Any) -> bool:
        if response is None:
            return False
        status = int(getattr(response, "status_code", 0) or 0)
        if status in self.expire_status_codes:
            return True

        headers = getattr(response, "headers", None) or {}
        if self.expire_redirect_regex and status in (301, 302, 303, 307, 308):
            location = ""
            if hasattr(headers, "items"):
                key = _find_header_key_ci(dict(headers), "Location")
                if key:
                    location = str(headers.get(key, ""))
            if location and re.search(self.expire_redirect_regex, location, re.IGNORECASE):
                return True

        if self.expire_body_regex:
            body_text = getattr(response, "text", "") or ""
            if body_text and re.search(self.expire_body_regex, body_text, re.IGNORECASE):
                return True

        return False

    def apply_to_headers(self, url: str, headers: Optional[Dict[str, str]]) -> Dict[str, str]:
        effective = dict(headers or {})
        with self._lock:
            if not self.enabled or (url and not self.matches_url(url)):
                return effective

            if self.cookies:
                cookie_key = _find_header_key_ci(effective, "Cookie") or "Cookie"
                merged = _parse_cookie_string(str(effective.get(cookie_key, "")))
                merged.update(self.cookies)
                effective[cookie_key] = _format_cookie_string(merged)

            for key, value in self.injected_headers.items():
                existing_key = _find_header_key_ci(effective, key) or key
                effective[existing_key] = value

        return effective

    def apply_to_raw_request(self, raw_request: str, url: str = "") -> str:
        """Aplica cookies e cabeçalhos renovados em uma requisição HTTP bruta."""
        with self._lock:
            if not self.enabled:
                return raw_request
            if not self.cookies and not self.injected_headers:
                return raw_request

        line_sep = "\r\n" if "\r\n" in raw_request else "\n"
        parts = raw_request.split(f"{line_sep}{line_sep}", 1)
        head = parts[0]
        body = parts[1] if len(parts) > 1 else ""
        head_lines = head.split(line_sep)
        if not head_lines:
            return raw_request

        request_line = head_lines[0]
        headers: Dict[str, str] = {}
        for line in head_lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip()] = v.strip()

        target_url = url
        if not target_url:
            host_key = _find_header_key_ci(headers, "Host")
            host = headers.get(host_key, "") if host_key else ""
            req_parts = request_line.split()
            path = req_parts[1] if len(req_parts) >= 2 else "/"
            if host:
                target_url = f"http://{host}{path}"

        updated_headers = self.apply_to_headers(target_url, headers)
        new_lines = [request_line] + [f"{k}: {v}" for k, v in updated_headers.items()]
        rebuilt_head = line_sep.join(new_lines)
        if len(parts) > 1:
            return f"{rebuilt_head}{line_sep}{line_sep}{body}"
        return rebuilt_head

    def _extract_cookies(self, response: Any) -> Dict[str, str]:
        captured: Dict[str, str] = {}
        resp_cookies = getattr(response, "cookies", None)
        if resp_cookies is not None:
            try:
                for key, value in resp_cookies.items():
                    if key:
                        captured[str(key)] = str(value)
            except Exception:
                pass

        headers = getattr(response, "headers", None) or {}
        raw_set_cookie = ""
        if hasattr(headers, "items"):
            set_cookie_key = _find_header_key_ci(dict(headers), "Set-Cookie")
            if set_cookie_key:
                raw_set_cookie = str(headers.get(set_cookie_key, ""))

        if raw_set_cookie:
            try:
                jar = SimpleCookie()
                jar.load(raw_set_cookie)
                for key, morsel in jar.items():
                    captured[key] = morsel.value
            except Exception:
                pass
        return captured

    def _extract_token(self, response: Any) -> Optional[str]:
        if self.json_token_path:
            try:
                payload = response.json()
                token = _extract_json_path(payload, self.json_token_path)
                if token:
                    return token
            except Exception:
                pass

        if self.header_token_name:
            headers = getattr(response, "headers", None) or {}
            if hasattr(headers, "items"):
                key = _find_header_key_ci(dict(headers), self.header_token_name)
                if key and headers.get(key):
                    return str(headers.get(key)).strip()

        if self.body_token_regex:
            body_text = getattr(response, "text", "") or ""
            match = re.search(self.body_token_regex, body_text)
            if match:
                return match.group(1) if match.lastindex else match.group(0)

        return None

    def refresh_session(self, session: Optional[requests.Session] = None) -> Dict[str, Any]:
        """Executa a macro HTTP de reautenticação e atualiza cookies/headers."""
        if not self.macro_url:
            return {
                "ok": False,
                "status_code": None,
                "cookies": {},
                "headers": {},
                "error": "macro_url não configurada.",
            }

        with self._refresh_lock:
            owns_session = session is None
            client = session or requests.Session()
            if owns_session:
                client.verify = False

            try:
                data: Any = self.macro_body or None
                headers = dict(self.macro_headers or {})
                resp = client.request(
                    self.macro_method,
                    self.macro_url,
                    headers=headers,
                    data=data,
                    timeout=self.macro_timeout,
                    allow_redirects=False,
                )
            except requests.RequestException as exc:
                return {
                    "ok": False,
                    "status_code": None,
                    "cookies": {},
                    "headers": {},
                    "error": str(exc),
                }
            finally:
                if owns_session:
                    client.close()

            status = int(getattr(resp, "status_code", 0) or 0)
            captured_cookies = self._extract_cookies(resp) if self.capture_cookies else {}
            token = self._extract_token(resp)
            captured_headers: Dict[str, str] = {}
            if token and self.inject_header_name:
                captured_headers[self.inject_header_name] = f"{self.inject_header_prefix}{token}"

            ok = 200 <= status < 400 and (bool(captured_cookies) or bool(captured_headers) or not self._expects_credentials())
            with self._lock:
                self.last_refresh_status = status
                if captured_cookies:
                    self.cookies.update(captured_cookies)
                if captured_headers:
                    self.injected_headers.update(captured_headers)
                if ok:
                    self.refresh_count += 1

            if self.cookie_manager is not None and captured_cookies:
                for ck, cv in captured_cookies.items():
                    self.cookie_manager.add_to_jar(ck, cv)

            return {
                "ok": ok,
                "status_code": status,
                "cookies": captured_cookies,
                "headers": captured_headers,
                "error": "" if ok else "Macro executada sem credenciais válidas extraídas.",
            }

    def _expects_credentials(self) -> bool:
        return bool(self.json_token_path or self.header_token_name or self.body_token_regex)

    def execute_with_retry(
        self,
        send_fn: Callable[[Dict[str, str]], Any],
        url: str,
        headers: Optional[Dict[str, str]] = None,
        session: Optional[requests.Session] = None,
    ) -> Any:
        """Aplica sessão, envia requisição e tenta renovar/reenviar caso expire."""
        effective_headers = self.apply_to_headers(url, headers)
        response = send_fn(effective_headers)

        if not self.enabled or not self.macro_url or not self.matches_url(url):
            return response

        attempts = 0
        while attempts < self.max_retries and self.is_session_expired(response):
            refresh_result = self.refresh_session(session=session)
            attempts += 1
            if not refresh_result.get("ok"):
                break
            effective_headers = self.apply_to_headers(url, headers)
            response = send_fn(effective_headers)

        return response

    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.enabled,
                "name": self.name,
                "scope_hosts": list(self.scope_hosts),
                "expire_status_codes": list(self.expire_status_codes),
                "expire_redirect_regex": self.expire_redirect_regex,
                "expire_body_regex": self.expire_body_regex,
                "macro_method": self.macro_method,
                "macro_url": self.macro_url,
                "macro_headers": dict(self.macro_headers),
                "macro_body": self.macro_body,
                "macro_timeout": self.macro_timeout,
                "capture_cookies": self.capture_cookies,
                "json_token_path": self.json_token_path,
                "header_token_name": self.header_token_name,
                "body_token_regex": self.body_token_regex,
                "inject_header_name": self.inject_header_name,
                "inject_header_prefix": self.inject_header_prefix,
                "max_retries": self.max_retries,
            }

    def update_from_dict(self, data: Dict[str, Any]) -> None:
        if not isinstance(data, dict):
            return
        with self._lock:
            if "enabled" in data:
                self.enabled = bool(data["enabled"])
            if "name" in data:
                self.name = str(data["name"] or "default")
            if "scope_hosts" in data and isinstance(data["scope_hosts"], list):
                self.scope_hosts = [str(h).strip() for h in data["scope_hosts"] if str(h).strip()]
            if "expire_status_codes" in data and isinstance(data["expire_status_codes"], list):
                self.expire_status_codes = [int(c) for c in data["expire_status_codes"]]
            if "expire_redirect_regex" in data:
                self.expire_redirect_regex = str(data["expire_redirect_regex"] or "")
            if "expire_body_regex" in data:
                self.expire_body_regex = str(data["expire_body_regex"] or "")
            if "macro_method" in data:
                self.macro_method = str(data["macro_method"] or "POST").upper()
            if "macro_url" in data:
                self.macro_url = str(data["macro_url"] or "").strip()
            if "macro_headers" in data and isinstance(data["macro_headers"], dict):
                self.macro_headers = dict(data["macro_headers"])
            if "macro_body" in data:
                self.macro_body = str(data["macro_body"] or "")
            if "macro_timeout" in data and data["macro_timeout"] is not None:
                self.macro_timeout = max(1.0, float(data["macro_timeout"]))
            if "capture_cookies" in data:
                self.capture_cookies = bool(data["capture_cookies"])
            if "json_token_path" in data:
                self.json_token_path = str(data["json_token_path"] or "").strip()
            if "header_token_name" in data:
                self.header_token_name = str(data["header_token_name"] or "").strip()
            if "body_token_regex" in data:
                self.body_token_regex = str(data["body_token_regex"] or "")
            if "inject_header_name" in data:
                self.inject_header_name = str(data["inject_header_name"] or "Authorization").strip()
            if "inject_header_prefix" in data:
                self.inject_header_prefix = str(data["inject_header_prefix"] or "")
            if "max_retries" in data and data["max_retries"] is not None:
                self.max_retries = max(0, int(data["max_retries"]))

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]], cookie_manager=None) -> "SessionHandler":
        if not isinstance(data, dict):
            return cls(cookie_manager=cookie_manager)
        return cls(
            enabled=data.get("enabled", False),
            name=data.get("name", "default"),
            scope_hosts=data.get("scope_hosts") or [],
            expire_status_codes=data.get("expire_status_codes", [401]),
            expire_redirect_regex=data.get("expire_redirect_regex", ""),
            expire_body_regex=data.get("expire_body_regex", ""),
            macro_method=data.get("macro_method", "POST"),
            macro_url=data.get("macro_url", ""),
            macro_headers=data.get("macro_headers") or {},
            macro_body=data.get("macro_body", ""),
            macro_timeout=data.get("macro_timeout", 10.0),
            capture_cookies=data.get("capture_cookies", True),
            json_token_path=data.get("json_token_path", ""),
            header_token_name=data.get("header_token_name", ""),
            body_token_regex=data.get("body_token_regex", ""),
            inject_header_name=data.get("inject_header_name", "Authorization"),
            inject_header_prefix=data.get("inject_header_prefix", "Bearer "),
            max_retries=data.get("max_retries", 1),
            cookie_manager=cookie_manager,
        )
