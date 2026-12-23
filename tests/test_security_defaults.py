import os
import tempfile
import unittest
from unittest.mock import patch

from src.core.config import InterceptConfig
from src.core.logger_config import get_log_file_path
from src.core.oast_client import OASTClient


class SecurityDefaultsTest(unittest.TestCase):
    def test_oast_defaults_are_empty_without_env_or_file(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = os.path.join(directory, "nested", "intercept_config.json")
            with patch.dict(
                os.environ,
                {
                    "PROXYHUNTER_OAST_API_URL": "",
                    "PROXYHUNTER_OAST_API_KEY": "",
                    "PROXYHUNTER_OAST_BASE_DOMAIN": "",
                },
                clear=False,
            ):
                config = InterceptConfig(config_path)

            self.assertEqual(config.oast_api_url, "")
            self.assertEqual(config.oast_api_key, "")
            self.assertEqual(config.oast_base_domain, "")
            self.assertTrue(config.save_config())
            self.assertTrue(os.path.exists(config_path))

    def test_oast_client_requires_explicit_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = os.path.join(directory, "intercept_config.json")
            with patch.dict(
                os.environ,
                {
                    "PROXYHUNTER_OAST_API_URL": "",
                    "PROXYHUNTER_OAST_API_KEY": "",
                    "PROXYHUNTER_OAST_BASE_DOMAIN": "",
                },
                clear=False,
            ):
                config = InterceptConfig(config_path)
            client = OASTClient(config)

            self.assertFalse(client.is_available())
            with self.assertRaises(ValueError):
                client.generate_interaction_id("ssrf")

    def test_oast_client_accepts_env_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = os.path.join(directory, "intercept_config.json")
            with patch.dict(
                os.environ,
                {
                    "PROXYHUNTER_OAST_API_URL": "https://oast.example.local/api",
                    "PROXYHUNTER_OAST_API_KEY": "secret-token",
                    "PROXYHUNTER_OAST_BASE_DOMAIN": "oast.example.local",
                },
                clear=False,
            ):
                config = InterceptConfig(config_path)
            client = OASTClient(config)
            interaction_id, payload_domain = client.generate_interaction_id("ssrf")

            self.assertTrue(interaction_id.startswith("pxh-ssrf-"))
            self.assertEqual(payload_domain, f"{interaction_id}.oast.example.local")

    def test_logger_path_respects_env_override(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"PROXYHUNTER_LOG_DIR": directory}, clear=False):
                log_path = get_log_file_path()
            self.assertEqual(str(log_path), os.path.join(directory, "proxy.log"))


if __name__ == "__main__":
    unittest.main()
