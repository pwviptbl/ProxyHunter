import os
import tempfile
import unittest

from src.core.config import InterceptConfig
from src.core.local_reporter import LocalReportGenerator
from src.core.runtime_health import collect_runtime_health, format_runtime_health_text


class RuntimeHealthTest(unittest.TestCase):
    def test_collect_and_format_runtime_health(self):
        with tempfile.TemporaryDirectory() as directory:
            config = InterceptConfig(os.path.join(directory, "intercept_config.json"))
            health = collect_runtime_health(config=config)
            rendered = format_runtime_health_text(health)

            self.assertIn(health["status"], {"ok", "degraded"})
            self.assertIn("mitmproxy", health["dependencies"]["required"])
            self.assertIn("Status:", rendered)
            self.assertIn("Dependências obrigatórias", rendered)
            self.assertIn("OAST:", rendered)


class LocalReporterTest(unittest.TestCase):
    def test_generate_report_handles_empty_payload(self):
        reporter = LocalReportGenerator()
        report = reporter.generate_report({"history": [], "vulnerabilities": {}, "technologies": {}})
        self.assertIn("Nenhum dado disponivel", report)

    def test_generate_report_summarizes_history_vulns_and_tech(self):
        reporter = LocalReportGenerator()
        data = {
            "history": [
                {"id": 1, "method": "GET", "url": "https://alvo.local/search?q=1", "status": 200},
                {"id": 2, "method": "POST", "url": "https://alvo.local/login", "status": 500},
            ],
            "vulnerabilities": {
                1: [{"type": "XSS", "severity": "Medium", "description": "Reflected XSS"}],
            },
            "technologies": {
                "alvo.local": ["Nginx", "Python"],
            },
        }

        report = reporter.generate_report(data)

        self.assertIn("RELATORIO TECNICO - PROXYHUNTER", report)
        self.assertIn("Requisicoes analisadas: 2", report)
        self.assertIn("Hosts unicos: 1", report)
        self.assertIn("Vulnerabilidades: 1", report)
        self.assertIn("alvo.local", report)

    def test_save_as_pdf_creates_file(self):
        reporter = LocalReportGenerator()
        with tempfile.TemporaryDirectory() as directory:
            pdf_path = reporter.save_as_pdf("RELATORIO DE TESTE\nLinha 2", report_dir=directory)
            self.assertIsNotNone(pdf_path)
            self.assertTrue(os.path.exists(pdf_path))
            self.assertGreater(os.path.getsize(pdf_path), 0)


if __name__ == "__main__":
    unittest.main()
