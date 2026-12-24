"""
Aba rápida de execução DAST na GUI PySide6 (discovery → passivo → ativo → MD/SARIF).
"""
from __future__ import annotations

from typing import Dict, List, Optional

from PySide6.QtCore import QThread, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from src.core.config import InterceptConfig
from src.core.dast_runner import DastRunner, format_dast_markdown_report
from src.core.history import RequestHistory
from src.core.rate_limiter import HostRateLimiter
from src.core.sarif_exporter import export_sarif_file
from src.core.session_handler import SessionHandler


class _DastWorker(QThread):
    progress_changed = Signal(str)
    finished_report = Signal(dict)
    failed = Signal(str)

    def __init__(self, runner_kwargs: Dict):
        super().__init__()
        self.runner_kwargs = runner_kwargs

    def run(self) -> None:
        try:
            runner = DastRunner(
                progress_callback=self.progress_changed.emit,
                **self.runner_kwargs,
            )
            result = runner.run()
            self.finished_report.emit(result)
        except Exception as exc:
            self.failed.emit(str(exc))


class DastTab(QWidget):
    """Permite disparar o pipeline DAST unificado diretamente pela interface gráfica."""

    def __init__(
        self,
        history: RequestHistory,
        config: InterceptConfig,
        rate_limiter: Optional[HostRateLimiter] = None,
        session_handler: Optional[SessionHandler] = None,
    ):
        super().__init__()
        self.history = history
        self.config = config
        self.rate_limiter = rate_limiter
        self.session_handler = session_handler
        self._worker: Optional[_DastWorker] = None
        self._last_result: Optional[dict] = None
        self._run_start_history_id: int = 0
        self._setup_ui()

    def set_rate_limiter(self, rate_limiter: Optional[HostRateLimiter]) -> None:
        self.rate_limiter = rate_limiter

    def set_session_handler(self, session_handler: Optional[SessionHandler]) -> None:
        self.session_handler = session_handler

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)

        cfg_group = QGroupBox("Configuração Rápida DAST")
        form = QFormLayout(cfg_group)

        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("http://127.0.0.1:5050")
        form.addRow("URL Alvo:", self.target_input)

        limits_row = QHBoxLayout()
        self.depth_spin = QSpinBox()
        self.depth_spin.setRange(0, 10)
        self.depth_spin.setValue(2)
        self.max_pages_spin = QSpinBox()
        self.max_pages_spin.setRange(1, 1000)
        self.max_pages_spin.setValue(30)
        self.max_forms_spin = QSpinBox()
        self.max_forms_spin.setRange(0, 500)
        self.max_forms_spin.setValue(20)
        self.timeout_spin = QDoubleSpinBox()
        self.timeout_spin.setRange(1.0, 120.0)
        self.timeout_spin.setValue(10.0)
        self.timeout_spin.setSuffix(" s")
        self.workers_spin = QSpinBox()
        self.workers_spin.setRange(1, 16)
        self.workers_spin.setValue(1)

        limits_row.addWidget(QLabel("Profundidade:"))
        limits_row.addWidget(self.depth_spin)
        limits_row.addWidget(QLabel("Máx. Páginas:"))
        limits_row.addWidget(self.max_pages_spin)
        limits_row.addWidget(QLabel("Máx. Formulários:"))
        limits_row.addWidget(self.max_forms_spin)
        limits_row.addWidget(QLabel("Timeout:"))
        limits_row.addWidget(self.timeout_spin)
        limits_row.addWidget(QLabel("Workers:"))
        limits_row.addWidget(self.workers_spin)
        limits_row.addStretch()
        form.addRow("Limites:", limits_row)

        opts_row = QHBoxLayout()
        self.passive_cb = QCheckBox("Scan Passivo")
        self.passive_cb.setChecked(True)
        self.active_cb = QCheckBox("Scan Ativo")
        self.active_cb.setChecked(True)
        self.posture_cb = QCheckBox("Postura (CORS/Config)")
        self.posture_cb.setChecked(True)
        self.forms_cb = QCheckBox("Submeter Formulários")
        self.forms_cb.setChecked(True)
        self.browser_cb = QCheckBox("Usar Browser (Playwright/SPA)")
        self.headful_cb = QCheckBox("Browser Visível (Headful)")
        self.headful_cb.setEnabled(False)
        self.browser_cb.toggled.connect(self.headful_cb.setEnabled)

        opts_row.addWidget(self.passive_cb)
        opts_row.addWidget(self.active_cb)
        opts_row.addWidget(self.posture_cb)
        opts_row.addWidget(self.forms_cb)
        opts_row.addWidget(self.browser_cb)
        opts_row.addWidget(self.headful_cb)
        opts_row.addStretch()
        form.addRow("Opções:", opts_row)

        spec_row = QHBoxLayout()
        self.api_spec_input = QLineEdit()
        self.api_spec_input.setPlaceholderText("Opcional: OpenAPI 3 / Swagger 2 / Postman v2.1 (.json/.yaml)")
        browse_spec_btn = QPushButton("Selecionar...")
        browse_spec_btn.clicked.connect(self._browse_api_spec)
        spec_row.addWidget(self.api_spec_input)
        spec_row.addWidget(browse_spec_btn)
        form.addRow("Spec API:", spec_row)

        ignore_row = QHBoxLayout()
        self.ignore_file_input = QLineEdit()
        self.ignore_file_input.setPlaceholderText("Opcional: .proxyhunter-ignore.json (baseline/supressão)")
        browse_ignore_btn = QPushButton("Selecionar...")
        browse_ignore_btn.clicked.connect(self._browse_ignore_file)
        ignore_row.addWidget(self.ignore_file_input)
        ignore_row.addWidget(browse_ignore_btn)
        form.addRow("Arquivo Ignore:", ignore_row)

        self.header_input = QLineEdit()
        self.header_input.setPlaceholderText("Opcional: Chave: Valor (ex.: Authorization: Bearer ...)")
        form.addRow("Header Extra:", self.header_input)

        self.cookie_input = QLineEdit()
        self.cookie_input.setPlaceholderText("Opcional: session=abc123; role=admin")
        form.addRow("Cookie:", self.cookie_input)

        layout.addWidget(cfg_group)

        actions_row = QHBoxLayout()
        self.run_btn = QPushButton("Executar DAST")
        self.run_btn.clicked.connect(self._run_dast)
        self.export_md_btn = QPushButton("Exportar Markdown (.md)")
        self.export_md_btn.setEnabled(False)
        self.export_md_btn.clicked.connect(self._export_markdown)
        self.export_sarif_btn = QPushButton("Exportar SARIF (.sarif)")
        self.export_sarif_btn.setEnabled(False)
        self.export_sarif_btn.clicked.connect(self._export_sarif)

        actions_row.addWidget(self.run_btn)
        actions_row.addStretch()
        actions_row.addWidget(self.export_md_btn)
        actions_row.addWidget(self.export_sarif_btn)
        layout.addLayout(actions_row)

        self.status_label = QLabel("Aguardando execução.")
        self.summary_label = QLabel("")
        layout.addWidget(self.status_label)
        layout.addWidget(self.summary_label)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(
            ["Severidade", "Tipo", "Origem", "Método", "URL", "Parâmetro", "Descrição"]
        )
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        layout.addWidget(self.table)

    def _browse_api_spec(self) -> None:
        filepath, _ = QFileDialog.getOpenFileName(
            self,
            "Selecionar Especificação de API",
            "",
            "API Specs (*.json *.yaml *.yml);;Todos os arquivos (*)",
        )
        if filepath:
            self.api_spec_input.setText(filepath)

    def _browse_ignore_file(self) -> None:
        filepath, _ = QFileDialog.getOpenFileName(
            self,
            "Selecionar Arquivo de Supressão (.json)",
            "",
            "JSON (*.json);;Todos os arquivos (*)",
        )
        if filepath:
            self.ignore_file_input.setText(filepath)

    def _parse_extra_headers(self) -> Dict[str, str]:
        headers: Dict[str, str] = {}
        raw = self.header_input.text().strip()
        if raw and ":" in raw:
            key, value = raw.split(":", 1)
            if key.strip():
                headers[key.strip()] = value.strip()
        cookie_val = self.cookie_input.text().strip()
        if cookie_val:
            existing_key = next((k for k in headers if k.lower() == "cookie"), "Cookie")
            merged = "; ".join(p for p in [headers.get(existing_key, "").strip(), cookie_val] if p)
            headers[existing_key] = merged
        return headers

    def _run_dast(self) -> None:
        target = self.target_input.text().strip()
        if not target:
            QMessageBox.warning(self, "DAST", "Informe a URL alvo.")
            return

        api_spec = self.api_spec_input.text().strip() or None
        ignore_file = self.ignore_file_input.text().strip() or None
        self._run_start_history_id = self.history.current_id
        self.run_btn.setEnabled(False)
        self.export_md_btn.setEnabled(False)
        self.export_sarif_btn.setEnabled(False)
        self.table.setRowCount(0)
        self.summary_label.setText("")
        self.status_label.setText(f"Iniciando DAST em {target}...")

        kwargs = {
            "target_url": target,
            "max_depth": self.depth_spin.value(),
            "max_pages": self.max_pages_spin.value(),
            "max_forms": self.max_forms_spin.value(),
            "timeout": self.timeout_spin.value(),
            "run_passive": self.passive_cb.isChecked(),
            "run_active": self.active_cb.isChecked(),
            "run_posture_checks": self.posture_cb.isChecked(),
            "submit_forms": self.forms_cb.isChecked(),
            "use_browser": self.browser_cb.isChecked(),
            "headless": not self.headful_cb.isChecked(),
            "workers": self.workers_spin.value(),
            "api_spec_path": api_spec,
            "ignore_file": ignore_file,
            "rate_limiter": self.rate_limiter,
            "session_handler": self.session_handler,
            "enabled_modules": self.config.get_active_scan_modules(),
            "headers": self._parse_extra_headers(),
            "history": self.history,
        }
        self._worker = _DastWorker(kwargs)
        self._worker.progress_changed.connect(self.status_label.setText)
        self._worker.finished_report.connect(self._on_finished)
        self._worker.failed.connect(self._on_failed)
        self._worker.start()

    def _on_finished(self, result: dict) -> None:
        self.run_btn.setEnabled(True)
        self._last_result = result
        self.export_md_btn.setEnabled(True)
        self.export_sarif_btn.setEnabled(True)

        summary = result.get("summary") or {}
        sev = result.get("severity_counts") or {}
        self.status_label.setText(
            f"Concluído ({summary.get('discovery_mode', 'http')}): "
            f"{summary.get('pages_visited', 0)} página(s), "
            f"{summary.get('forms_submitted', 0)} form(s), "
            f"{summary.get('testable_routes_scanned', 0)} rota(s) testada(s)."
        )
        self.summary_label.setText(
            f"Total: {summary.get('total_findings', 0)} | "
            f"Critical: {sev.get('Critical', 0)} | "
            f"High: {sev.get('High', 0)} | "
            f"Medium: {sev.get('Medium', 0)} | "
            f"Low: {sev.get('Low', 0)} | "
            f"Info: {sev.get('Info', 0)}"
        )

        colors = {
            "Critical": QColor("#f8d7da"),
            "High": QColor("#ffcccc"),
            "Medium": QColor("#fff3cd"),
            "Low": QColor("#d1ecf1"),
            "Info": QColor("#e2e3e5"),
        }

        findings: List[dict] = result.get("findings") or []
        self.table.setRowCount(len(findings))
        for row, item in enumerate(findings):
            severity = str(item.get("severity") or "Info").capitalize()
            bg = colors.get(severity)
            cells = [
                severity,
                str(item.get("type") or ""),
                str(item.get("source") or ""),
                str(item.get("method") or ""),
                str(item.get("url") or ""),
                str(item.get("parameter") or ""),
                str(item.get("description") or ""),
            ]
            for col, text in enumerate(cells):
                cell = QTableWidgetItem(text)
                if bg is not None:
                    cell.setBackground(bg)
                self.table.setItem(row, col, cell)

    def _on_failed(self, message: str) -> None:
        self.run_btn.setEnabled(True)
        self.status_label.setText(f"Erro: {message}")
        QMessageBox.critical(self, "DAST", f"Falha durante o scan DAST:\n{message}")

    def _export_markdown(self) -> None:
        if not self._last_result:
            return
        filepath, _ = QFileDialog.getSaveFileName(
            self,
            "Exportar Relatório DAST",
            "dast_report.md",
            "Markdown (*.md);;Todos os arquivos (*)",
        )
        if not filepath:
            return
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(format_dast_markdown_report(self._last_result))
        QMessageBox.information(self, "DAST", f"Relatório Markdown salvo em:\n{filepath}")

    def _export_sarif(self) -> None:
        if not self._last_result:
            return
        filepath, _ = QFileDialog.getSaveFileName(
            self,
            "Exportar SARIF 2.1.0",
            "dast_report.sarif",
            "SARIF (*.sarif *.json);;Todos os arquivos (*)",
        )
        if not filepath:
            return
        entries = [
            e for e in self.history.get_persisted_history()
            if int(e.get("id") or 0) > self._run_start_history_id
        ]
        if not entries:
            entries = self.history.get_persisted_history()
        path = export_sarif_file(entries, filepath)
        QMessageBox.information(self, "DAST", f"SARIF 2.1.0 salvo em:\n{path}")
