"""
Aba de configuração do Session Handler (macros de reautenticação) e Rate-Limit por Host.
"""
from __future__ import annotations

import json
from typing import Dict

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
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
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from src.core.config import InterceptConfig
from src.core.cookie_manager import CookieManager
from src.core.session_handler import SessionHandler


class _MacroTestWorker(QThread):
    finished_result = Signal(dict)

    def __init__(self, handler_config: dict, cookie_manager: CookieManager = None):
        super().__init__()
        self.handler_config = handler_config
        self.cookie_manager = cookie_manager

    def run(self):
        handler = SessionHandler.from_dict(self.handler_config, cookie_manager=self.cookie_manager)
        result = handler.refresh_session()
        self.finished_result.emit(result)


class SessionTab(QWidget):
    """Permite gerenciar rate-limit por host e macro automática de sessão."""

    rate_limit_updated = Signal(dict)
    session_handler_updated = Signal(dict)

    def __init__(self, config: InterceptConfig, cookie_manager: CookieManager = None):
        super().__init__()
        self.config = config
        self.cookie_manager = cookie_manager
        self._overrides: Dict[str, dict] = {}
        self._macro_worker = None
        self._setup_ui()
        self._load_from_config()

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)

        # --- Seção 1: Rate-Limit e Concorrência ---
        rl_group = QGroupBox("Rate-Limit e Concorrência por Host")
        rl_layout = QVBoxLayout(rl_group)

        global_row = QHBoxLayout()
        global_row.addWidget(QLabel("RPS global (0 = ilimitado):"))
        self.rps_spin = QDoubleSpinBox()
        self.rps_spin.setRange(0.0, 1000.0)
        self.rps_spin.setSingleStep(1.0)
        self.rps_spin.setDecimals(2)
        global_row.addWidget(self.rps_spin)

        global_row.addWidget(QLabel("Concorrência máx. (0 = ilimitada):"))
        self.concurrency_spin = QSpinBox()
        self.concurrency_spin.setRange(0, 100)
        global_row.addWidget(self.concurrency_spin)
        global_row.addStretch()
        rl_layout.addLayout(global_row)

        override_row = QHBoxLayout()
        self.host_override_input = QLineEdit()
        self.host_override_input.setPlaceholderText("Host ou glob (ex.: *.alvo.local)")
        override_row.addWidget(self.host_override_input)

        self.override_rps_spin = QDoubleSpinBox()
        self.override_rps_spin.setRange(0.0, 1000.0)
        self.override_rps_spin.setPrefix("RPS: ")
        override_row.addWidget(self.override_rps_spin)

        self.override_conc_spin = QSpinBox()
        self.override_conc_spin.setRange(0, 100)
        self.override_conc_spin.setPrefix("Conc: ")
        override_row.addWidget(self.override_conc_spin)

        add_override_btn = QPushButton("Adicionar/Atualizar Override")
        add_override_btn.clicked.connect(self._add_or_update_override)
        override_row.addWidget(add_override_btn)

        remove_override_btn = QPushButton("Remover Selecionado")
        remove_override_btn.clicked.connect(self._remove_selected_override)
        override_row.addWidget(remove_override_btn)
        rl_layout.addLayout(override_row)

        self.overrides_table = QTableWidget(0, 3)
        self.overrides_table.setHorizontalHeaderLabels(["Host / Padrão", "RPS", "Concorrência Máx."])
        header = self.overrides_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.overrides_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.overrides_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        rl_layout.addWidget(self.overrides_table)

        save_rl_btn = QPushButton("Salvar Rate-Limit")
        save_rl_btn.clicked.connect(self._save_rate_limit)
        rl_layout.addWidget(save_rl_btn)
        layout.addWidget(rl_group)

        # --- Seção 2: Session Handler ---
        sess_group = QGroupBox("Session Handler (Macro de Reautenticação)")
        sess_layout = QVBoxLayout(sess_group)

        self.enabled_checkbox = QCheckBox("Ativar renovação automática de sessão no scanner ativo")
        sess_layout.addWidget(self.enabled_checkbox)

        form = QFormLayout()
        self.scope_input = QLineEdit()
        self.scope_input.setPlaceholderText("Hosts separados por vírgula (vazio = todos)")
        form.addRow("Escopo de Hosts:", self.scope_input)

        self.expire_status_input = QLineEdit()
        self.expire_status_input.setPlaceholderText("401, 403")
        form.addRow("Status de expiração:", self.expire_status_input)

        self.expire_redirect_input = QLineEdit()
        self.expire_redirect_input.setPlaceholderText(r"ex.: /login")
        form.addRow("Regex redirect (3xx):", self.expire_redirect_input)

        self.expire_body_input = QLineEdit()
        self.expire_body_input.setPlaceholderText(r"ex.: sessão expirada")
        form.addRow("Regex no body:", self.expire_body_input)

        macro_url_row = QHBoxLayout()
        self.macro_method_combo = QComboBox()
        self.macro_method_combo.addItems(["POST", "GET", "PUT"])
        macro_url_row.addWidget(self.macro_method_combo)
        self.macro_url_input = QLineEdit()
        self.macro_url_input.setPlaceholderText("https://alvo.local/api/auth/login")
        macro_url_row.addWidget(self.macro_url_input)
        form.addRow("Macro URL:", macro_url_row)

        self.macro_headers_text = QTextEdit()
        self.macro_headers_text.setPlaceholderText("Content-Type: application/json")
        self.macro_headers_text.setMaximumHeight(70)
        form.addRow("Headers da macro:", self.macro_headers_text)

        self.macro_body_text = QTextEdit()
        self.macro_body_text.setPlaceholderText('{"user":"demo","password":"secret"}')
        self.macro_body_text.setMaximumHeight(70)
        form.addRow("Body da macro:", self.macro_body_text)

        self.capture_cookies_checkbox = QCheckBox("Capturar cookies (Set-Cookie) automaticamente")
        self.capture_cookies_checkbox.setChecked(True)
        form.addRow("", self.capture_cookies_checkbox)

        self.json_token_path_input = QLineEdit()
        self.json_token_path_input.setPlaceholderText("ex.: data.access_token")
        form.addRow("Caminho JSON do token:", self.json_token_path_input)

        self.header_token_name_input = QLineEdit()
        self.header_token_name_input.setPlaceholderText("ex.: X-Auth-Token")
        form.addRow("Header de token na resposta:", self.header_token_name_input)

        self.body_token_regex_input = QLineEdit()
        self.body_token_regex_input.setPlaceholderText(r'ex.: name="csrf" value="([^"]+)"')
        form.addRow("Regex token no body:", self.body_token_regex_input)

        self.inject_header_input = QLineEdit()
        self.inject_header_input.setPlaceholderText("Authorization")
        form.addRow("Header de destino:", self.inject_header_input)

        self.inject_prefix_input = QLineEdit()
        self.inject_prefix_input.setPlaceholderText("Bearer ")
        form.addRow("Prefixo do header:", self.inject_prefix_input)

        sess_layout.addLayout(form)

        actions_row = QHBoxLayout()
        save_sess_btn = QPushButton("Salvar Sessão")
        save_sess_btn.clicked.connect(self._save_session_handler)
        actions_row.addWidget(save_sess_btn)

        self.test_macro_btn = QPushButton("Testar Macro Agora")
        self.test_macro_btn.clicked.connect(self._test_macro)
        actions_row.addWidget(self.test_macro_btn)
        sess_layout.addLayout(actions_row)

        self.status_output = QTextEdit()
        self.status_output.setReadOnly(True)
        self.status_output.setMaximumHeight(90)
        sess_layout.addWidget(self.status_output)

        layout.addWidget(sess_group)

    def _load_from_config(self) -> None:
        rl_cfg = self.config.get_rate_limit_config()
        self.rps_spin.setValue(float(rl_cfg.get("requests_per_second", 0.0)))
        self.concurrency_spin.setValue(int(rl_cfg.get("max_concurrency", 0)))
        self._overrides = dict(rl_cfg.get("host_overrides") or {})
        self._refresh_overrides_table()

        s_cfg = self.config.get_session_handler_config()
        self.enabled_checkbox.setChecked(bool(s_cfg.get("enabled", False)))
        self.scope_input.setText(", ".join(s_cfg.get("scope_hosts") or []))
        self.expire_status_input.setText(", ".join(str(c) for c in (s_cfg.get("expire_status_codes") or [401])))
        self.expire_redirect_input.setText(str(s_cfg.get("expire_redirect_regex") or ""))
        self.expire_body_input.setText(str(s_cfg.get("expire_body_regex") or ""))
        idx = self.macro_method_combo.findText(str(s_cfg.get("macro_method") or "POST").upper())
        if idx >= 0:
            self.macro_method_combo.setCurrentIndex(idx)
        self.macro_url_input.setText(str(s_cfg.get("macro_url") or ""))
        headers = s_cfg.get("macro_headers") or {}
        self.macro_headers_text.setPlainText("\n".join(f"{k}: {v}" for k, v in headers.items()))
        self.macro_body_text.setPlainText(str(s_cfg.get("macro_body") or ""))
        self.capture_cookies_checkbox.setChecked(bool(s_cfg.get("capture_cookies", True)))
        self.json_token_path_input.setText(str(s_cfg.get("json_token_path") or ""))
        self.header_token_name_input.setText(str(s_cfg.get("header_token_name") or ""))
        self.body_token_regex_input.setText(str(s_cfg.get("body_token_regex") or ""))
        self.inject_header_input.setText(str(s_cfg.get("inject_header_name") or "Authorization"))
        self.inject_prefix_input.setText(str(s_cfg.get("inject_header_prefix", "Bearer ")))

    def _refresh_overrides_table(self) -> None:
        self.overrides_table.setRowCount(len(self._overrides))
        for row, (host, values) in enumerate(sorted(self._overrides.items())):
            self.overrides_table.setItem(row, 0, QTableWidgetItem(host))
            self.overrides_table.setItem(row, 1, QTableWidgetItem(str(values.get("requests_per_second", 0.0))))
            self.overrides_table.setItem(row, 2, QTableWidgetItem(str(values.get("max_concurrency", 0))))

    def _add_or_update_override(self) -> None:
        host = self.host_override_input.text().strip().lower()
        if not host:
            QMessageBox.warning(self, "Rate-Limit", "Informe um host ou padrão glob.")
            return
        self._overrides[host] = {
            "requests_per_second": float(self.override_rps_spin.value()),
            "max_concurrency": int(self.override_conc_spin.value()),
        }
        self._refresh_overrides_table()

    def _remove_selected_override(self) -> None:
        row = self.overrides_table.currentRow()
        if row < 0:
            return
        item = self.overrides_table.item(row, 0)
        if item:
            self._overrides.pop(item.text(), None)
            self._refresh_overrides_table()

    def _save_rate_limit(self) -> None:
        data = {
            "requests_per_second": float(self.rps_spin.value()),
            "max_concurrency": int(self.concurrency_spin.value()),
            "host_overrides": dict(self._overrides),
        }
        ok, msg = self.config.set_rate_limit_config(data)
        if ok:
            self.rate_limit_updated.emit(data)
            QMessageBox.information(self, "Rate-Limit", msg)
        else:
            QMessageBox.critical(self, "Rate-Limit", msg)

    def _collect_session_config(self) -> dict:
        scope_hosts = [s.strip() for s in self.scope_input.text().split(",") if s.strip()]
        expire_codes = []
        for token in self.expire_status_input.text().split(","):
            token = token.strip()
            if token.isdigit():
                expire_codes.append(int(token))
        if not expire_codes:
            expire_codes = [401]

        headers = {}
        for line in self.macro_headers_text.toPlainText().splitlines():
            if ":" in line:
                hk, hv = line.split(":", 1)
                headers[hk.strip()] = hv.strip()

        return {
            "enabled": self.enabled_checkbox.isChecked(),
            "name": "default",
            "scope_hosts": scope_hosts,
            "expire_status_codes": expire_codes,
            "expire_redirect_regex": self.expire_redirect_input.text().strip(),
            "expire_body_regex": self.expire_body_input.text().strip(),
            "macro_method": self.macro_method_combo.currentText(),
            "macro_url": self.macro_url_input.text().strip(),
            "macro_headers": headers,
            "macro_body": self.macro_body_text.toPlainText(),
            "macro_timeout": 10.0,
            "capture_cookies": self.capture_cookies_checkbox.isChecked(),
            "json_token_path": self.json_token_path_input.text().strip(),
            "header_token_name": self.header_token_name_input.text().strip(),
            "body_token_regex": self.body_token_regex_input.text().strip(),
            "inject_header_name": self.inject_header_input.text().strip() or "Authorization",
            "inject_header_prefix": self.inject_prefix_input.text(),
            "max_retries": 1,
        }

    def _save_session_handler(self) -> None:
        data = self._collect_session_config()
        ok, msg = self.config.set_session_handler_config(data)
        if ok:
            self.session_handler_updated.emit(data)
            QMessageBox.information(self, "Sessão", msg)
        else:
            QMessageBox.critical(self, "Sessão", msg)

    def _test_macro(self) -> None:
        cfg = self._collect_session_config()
        self.test_macro_btn.setEnabled(False)
        self.status_output.setPlainText("Executando macro...")
        self._macro_worker = _MacroTestWorker(cfg, cookie_manager=self.cookie_manager)
        self._macro_worker.finished_result.connect(self._on_macro_test_finished)
        self._macro_worker.start()

    def _on_macro_test_finished(self, result: dict) -> None:
        self.test_macro_btn.setEnabled(True)
        self.status_output.setPlainText(json.dumps(result, indent=2, ensure_ascii=False))
