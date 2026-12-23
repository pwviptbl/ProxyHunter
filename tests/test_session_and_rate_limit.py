import json
import os
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from click.testing import CliRunner

from scripts.cli import cli
from src.core.active_scanner import ActiveScanner
from src.core.config import InterceptConfig
from src.core.cookie_manager import CookieManager
from src.core.rate_limiter import HostRateLimiter
from src.core.session_handler import SessionHandler


class HostRateLimiterTest(unittest.TestCase):
    def test_unlimited_mode_does_not_sleep(self):
        limiter = HostRateLimiter()
        waited = limiter.wait("https://alvo.local/api")
        self.assertEqual(waited, 0.0)
        stats = limiter.get_stats()
        self.assertEqual(stats["alvo.local"]["requests"], 1)

    def test_pacing_by_host_and_glob_override(self):
        limiter = HostRateLimiter(requests_per_second=0.0)
        limiter.set_host_override("*.alvo.local", requests_per_second=25.0, max_concurrency=2)

        t0 = time.monotonic()
        limiter.wait("https://api.alvo.local/1")
        waited = limiter.wait("https://api.alvo.local/2")
        elapsed = time.monotonic() - t0

        self.assertGreater(waited, 0.02)
        self.assertGreaterEqual(elapsed, 0.03)
        self.assertEqual(limiter.resolve_limits("https://outro.local/x"), (0.0, 0))

    def test_max_concurrency_serializes_access(self):
        limiter = HostRateLimiter(max_concurrency=1)
        active = 0
        peak = 0
        guard = threading.Lock()

        def worker():
            nonlocal active, peak
            with limiter.acquire("https://alvo.local/item"):
                with guard:
                    active += 1
                    peak = max(peak, active)
                time.sleep(0.03)
                with guard:
                    active -= 1

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(peak, 1)

    def test_serialization_roundtrip(self):
        limiter = HostRateLimiter(
            requests_per_second=5.0,
            max_concurrency=3,
            host_overrides={"api.alvo.local": {"requests_per_second": 1.5, "max_concurrency": 1}},
        )
        restored = HostRateLimiter.from_dict(limiter.to_dict())
        self.assertEqual(restored.resolve_limits("https://outro.local"), (5.0, 3))
        self.assertEqual(restored.resolve_limits("https://api.alvo.local"), (1.5, 1))


class SessionHandlerTest(unittest.TestCase):
    def test_detects_expiration_by_status_redirect_and_body(self):
        handler = SessionHandler(
            enabled=True,
            expire_status_codes=[401],
            expire_redirect_regex=r"/login",
            expire_body_regex=r"sessao expirada",
        )

        r401 = MagicMock(status_code=401, headers={}, text="")
        r302 = MagicMock(status_code=302, headers={"Location": "https://alvo.local/login?next=/"}, text="")
        rbody = MagicMock(status_code=200, headers={}, text="Erro: sessao expirada, faca login.")
        rok = MagicMock(status_code=200, headers={}, text="ok")

        self.assertTrue(handler.is_session_expired(r401))
        self.assertTrue(handler.is_session_expired(r302))
        self.assertTrue(handler.is_session_expired(rbody))
        self.assertFalse(handler.is_session_expired(rok))

    def test_refresh_extracts_cookies_json_token_header_token_and_csrf_regex(self):
        cookie_mgr = CookieManager()
        handler = SessionHandler(
            enabled=True,
            macro_url="https://alvo.local/auth",
            json_token_path="auth.token",
            inject_header_name="Authorization",
            inject_header_prefix="Bearer ",
            cookie_manager=cookie_mgr,
        )

        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.cookies = {"PHPSESSID": "sess999"}
        fake_resp.headers = {"Set-Cookie": "CSRF=abc123; Path=/"}
        fake_resp.json.return_value = {"auth": {"token": "jwt-123"}}
        fake_resp.text = '{"auth":{"token":"jwt-123"}}'

        fake_session = MagicMock()
        fake_session.request.return_value = fake_resp

        result = handler.refresh_session(session=fake_session)
        self.assertTrue(result["ok"])
        self.assertEqual(handler.cookies["PHPSESSID"], "sess999")
        self.assertEqual(handler.cookies["CSRF"], "abc123")
        self.assertEqual(handler.injected_headers["Authorization"], "Bearer jwt-123")
        self.assertEqual(cookie_mgr.cookie_jar["PHPSESSID"], "sess999")

        # Token via header
        handler_hdr = SessionHandler(
            enabled=True,
            macro_url="https://alvo.local/auth",
            header_token_name="X-Session-Token",
            inject_header_name="X-Session-Token",
            inject_header_prefix="",
            capture_cookies=False,
        )
        fake_hdr_resp = MagicMock(status_code=200, cookies={}, headers={"X-Session-Token": "tok-hdr"}, text="")
        fake_session.request.return_value = fake_hdr_resp
        self.assertTrue(handler_hdr.refresh_session(session=fake_session)["ok"])
        self.assertEqual(handler_hdr.injected_headers["X-Session-Token"], "tok-hdr")

        # Token via regex no body
        handler_rx = SessionHandler(
            enabled=True,
            macro_url="https://alvo.local/form",
            body_token_regex=r'name="csrf" value="([^"]+)"',
            inject_header_name="X-CSRF-Token",
            inject_header_prefix="",
            capture_cookies=False,
        )
        fake_rx_resp = MagicMock(status_code=200, cookies={}, headers={}, text='<input name="csrf" value="csrf-42">')
        fake_session.request.return_value = fake_rx_resp
        self.assertTrue(handler_rx.refresh_session(session=fake_session)["ok"])
        self.assertEqual(handler_rx.injected_headers["X-CSRF-Token"], "csrf-42")

    def test_execute_with_retry_refreshes_once_and_avoids_infinite_loop(self):
        handler = SessionHandler(
            enabled=True,
            macro_url="https://alvo.local/auth",
            json_token_path="token",
            max_retries=1,
        )
        r401 = MagicMock(status_code=401, headers={}, text="expired")
        r200 = MagicMock(status_code=200, headers={}, text="ok")
        calls = []

        def send_fn(headers):
            calls.append(dict(headers))
            return r401 if len(calls) == 1 else r200

        fake_macro_resp = MagicMock(status_code=200, cookies={}, headers={})
        fake_macro_resp.json.return_value = {"token": "new-tok"}
        fake_session = MagicMock()
        fake_session.request.return_value = fake_macro_resp

        resp = handler.execute_with_retry(send_fn, "https://alvo.local/private", headers={}, session=fake_session)
        self.assertIs(resp, r200)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1]["Authorization"], "Bearer new-tok")

        # Sempre 401: deve tentar no maximo 1 retry (2 chamadas)
        always_calls = []

        def always_401(headers):
            always_calls.append(headers)
            return r401

        resp2 = handler.execute_with_retry(always_401, "https://alvo.local/private", headers={}, session=fake_session)
        self.assertIs(resp2, r401)
        self.assertEqual(len(always_calls), 2)

    def test_apply_to_raw_request(self):
        handler = SessionHandler(enabled=True)
        handler.cookies = {"sid": "new"}
        handler.injected_headers = {"Authorization": "Bearer abc"}

        raw = "GET /api/me HTTP/1.1\r\nHost: alvo.local\r\nCookie: sid=old; theme=dark\r\n\r\n"
        updated = handler.apply_to_raw_request(raw)

        self.assertIn("sid=new", updated)
        self.assertIn("theme=dark", updated)
        self.assertIn("Authorization: Bearer abc", updated)

    def test_active_scanner_uses_rate_limiter_and_session_handler(self):
        limiter = HostRateLimiter(requests_per_second=100.0)
        handler = SessionHandler(enabled=True, scope_hosts=["alvo.local"])
        handler.injected_headers = {"Authorization": "Bearer active-tok"}

        scanner = ActiveScanner(rate_limiter=limiter, session_handler=handler)
        fake_resp = MagicMock(status_code=200, headers={}, text="ok")

        with patch.object(scanner.session, "request", return_value=fake_resp) as mock_req:
            scanner._send_request("GET", "https://alvo.local/check", headers={"X-Test": "1"})

        called_headers = mock_req.call_args.kwargs["headers"]
        self.assertEqual(called_headers["Authorization"], "Bearer active-tok")
        self.assertEqual(called_headers["X-Test"], "1")
        self.assertEqual(limiter.get_stats()["alvo.local"]["requests"], 1)


class ConfigAndCLITest(unittest.TestCase):
    def test_intercept_config_persists_rate_limit_and_session_handler(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg_path = os.path.join(directory, "intercept_config.json")
            cfg = InterceptConfig(cfg_path)

            ok_rl, _ = cfg.set_rate_limit_config(
                {"requests_per_second": 4.0, "max_concurrency": 2, "host_overrides": {}}
            )
            ok_sh, _ = cfg.set_session_handler_config(
                {"enabled": True, "macro_url": "https://alvo.local/login"}
            )
            self.assertTrue(ok_rl)
            self.assertTrue(ok_sh)

            reloaded = InterceptConfig(cfg_path)
            self.assertEqual(reloaded.get_rate_limit_config()["requests_per_second"], 4.0)
            self.assertTrue(reloaded.get_session_handler_config()["enabled"])
            self.assertEqual(reloaded.get_session_handler_config()["macro_url"], "https://alvo.local/login")

    def test_cli_session_and_ratelimit_commands(self):
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as directory:
            cfg_path = os.path.join(directory, "intercept_config.json")

            res_s_cfg = runner.invoke(
                cli,
                [
                    "session",
                    "configure",
                    "--config",
                    cfg_path,
                    "--enable",
                    "--macro-url",
                    "https://alvo.local/auth",
                    "--json-token-path",
                    "data.token",
                    "--scope",
                    "alvo.local",
                ],
            )
            self.assertEqual(res_s_cfg.exit_code, 0, res_s_cfg.output)

            res_s_status = runner.invoke(cli, ["session", "status", "--config", cfg_path, "--json"])
            self.assertEqual(res_s_status.exit_code, 0, res_s_status.output)
            s_data = json.loads(res_s_status.output)
            self.assertTrue(s_data["enabled"])
            self.assertEqual(s_data["json_token_path"], "data.token")
            self.assertEqual(s_data["scope_hosts"], ["alvo.local"])

            res_rl_set = runner.invoke(
                cli,
                ["ratelimit", "set", "--config", cfg_path, "--host", "api.alvo.local", "--rps", "2.5", "--concurrency", "1"],
            )
            self.assertEqual(res_rl_set.exit_code, 0, res_rl_set.output)

            res_rl_show = runner.invoke(cli, ["ratelimit", "show", "--config", cfg_path, "--json"])
            self.assertEqual(res_rl_show.exit_code, 0, res_rl_show.output)
            rl_data = json.loads(res_rl_show.output)
            self.assertEqual(rl_data["host_overrides"]["api.alvo.local"]["requests_per_second"], 2.5)
            self.assertEqual(rl_data["host_overrides"]["api.alvo.local"]["max_concurrency"], 1)


if __name__ == "__main__":
    unittest.main()
