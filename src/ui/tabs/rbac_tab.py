"""
Aba de verificação comparativa de políticas de acesso (RBAC Compliance) para QA defensivo.
"""
from __future__ import annotations

from typing import Dict, List, Optional

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QAction, QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from src.core.history import RequestHistory
from src.core.rate_limiter import HostRateLimiter
from src.core.rbac_policy import (
    AccessProfile,
    RbacPolicyVerifier,
    format_rbac_report_markdown,
)


def _parse_cookie_text(cookie_str: str) -> Dict[str, str]:
    cookies: Dict[str, str] = {}
    for part in str(cookie_str or "").split(";"):
        part = part.strip()
        if "=" in part:
            key, value = part.split("=", 1)
            cookies[key.strip()] = value.strip()
    return cookies


class _RbacCheckWorker(QThread):
    finished_report = Signal(dict)

    def __init__(
        self,
        routes: List[dict],
        baseline_profile: AccessProfile,
        restricted_profiles: List[AccessProfile],
        rate_limiter: Optional[HostRateLimiter] = None,
    ):
        super().__init__()
        self.routes = routes
        self.baseline_profile = baseline_profile
        self.restricted_profiles = restricted_profiles
        self.rate_limiter = rate_limiter

    def run(self):
        verifier = RbacPolicyVerifier(rate_limiter=self.rate_limiter)
        report = verifier.verify_routes(
            self.routes,
            self.baseline_profile,
            self.restricted_profiles,
        )
        self.finished_report.emit(report)


class RbacTab(QWidget):
    """Permite validar restrições RBAC entre perfis sobre rotas do histórico."""

    compare_pair_requested = Signal(dict, dict)

    def __init__(self, history: RequestHistory, rate_limiter: Optional[HostRateLimiter] = None):
        super().__init__()
        self.history = history
        self.rate_limiter = rate_limiter
        self._worker: Optional[_RbacCheckWorker] = None
        self._last_report: Optional[dict] = None
        self._setup_ui()

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)

        cfg_group = QGroupBox("Perfis de Validação RBAC")
        cfg_layout = QHBoxLayout(cfg_group)

        base_box = QGroupBox("Perfil Autorizado (Baseline)")
        base_form = QFormLayout(base_box)
        self.base_name_input = QLineEdit("admin")
        self.base_auth_input = QLineEdit()
        self.base_auth_input.setPlaceholderText("Bearer ...")
        self.base_cookie_input = QLineEdit()
        self.base_cookie_input.setPlaceholderText("session=...; role=admin")
        base_form.addRow("Nome:", self.base_name_input)
        base_form.addRow("Authorization:", self.base_auth_input)
        base_form.addRow("Cookie:", self.base_cookie_input)
        cfg_layout.addWidget(base_box)

        rest_box = QGroupBox("Perfil Restrito")
        rest_form = QFormLayout(rest_box)
        self.rest_name_input = QLineEdit("user")
        self.rest_auth_input = QLineEdit()
        self.rest_auth_input.setPlaceholderText("Bearer ...")
        self.rest_cookie_input = QLineEdit()
        self.rest_cookie_input.setPlaceholderText("session=...; role=user")
        rest_form.addRow("Nome:", self.rest_name_input)
        rest_form.addRow("Authorization:", self.rest_auth_input)
        rest_form.addRow("Cookie:", self.rest_cookie_input)
        cfg_layout.addWidget(rest_box)

        layout.addWidget(cfg_group)

        controls_row = QHBoxLayout()
        self.include_anon_checkbox = QCheckBox("Testar também acesso anônimo (sem credenciais)")
        self.include_anon_checkbox.setChecked(True)
        controls_row.addWidget(self.include_anon_checkbox)

        controls_row.addStretch()

        self.run_btn = QPushButton("Verificar Rotas do Histórico")
        self.run_btn.clicked.connect(self._run_verification)
        controls_row.addWidget(self.run_btn)

        self.export_btn = QPushButton("Exportar Relatório (.md)")
        self.export_btn.clicked.connect(self._export_markdown)
        self.export_btn.setEnabled(False)
        controls_row.addWidget(self.export_btn)
        layout.addLayout(controls_row)

        self.summary_label = QLabel("Aguardando execução.")
        layout.addWidget(self.summary_label)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(
            ["Veredito", "Método", "URL", "Perfil", "Status", "Similaridade", "Motivo"]
        )
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.cellDoubleClicked.connect(lambda row, _col: self._emit_compare_for_row(row))
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._show_context_menu)
        layout.addWidget(self.table)

    def _build_profile(self, name: str, auth_header: str, cookie_text: str) -> AccessProfile:
        headers = {}
        auth_val = str(auth_header or "").strip()
        if auth_val:
            headers["Authorization"] = auth_val
        cookies = _parse_cookie_text(cookie_text)
        return AccessProfile(name=name.strip() or "profile", headers=headers, cookies=cookies)

    def _unique_routes_from_history(self) -> List[dict]:
        seen = set()
        routes: List[dict] = []
        for entry in self.history.get_persisted_history():
            method = str(entry.get("method") or "GET").upper()
            url = str(entry.get("url") or "").strip()
            if not url:
                continue
            key = (method, url)
            if key in seen:
                continue
            seen.add(key)
            routes.append(entry)
        return routes

    def _run_verification(self) -> None:
        routes = self._unique_routes_from_history()
        if not routes:
            QMessageBox.information(self, "Política RBAC", "Nenhuma rota disponível no histórico.")
            return

        baseline = self._build_profile(
            self.base_name_input.text(),
            self.base_auth_input.text(),
            self.base_cookie_input.text(),
        )
        restricted: List[AccessProfile] = []
        rest_profile = self._build_profile(
            self.rest_name_input.text(),
            self.rest_auth_input.text(),
            self.rest_cookie_input.text(),
        )
        if rest_profile.headers or rest_profile.cookies:
            restricted.append(rest_profile)
        if self.include_anon_checkbox.isChecked():
            restricted.append(AccessProfile(name="anonymous", strip_auth=True))

        if not restricted:
            QMessageBox.warning(
                self,
                "Política RBAC",
                "Informe credenciais para o perfil restrito ou habilite o teste anônimo.",
            )
            return

        self.run_btn.setEnabled(False)
        self.export_btn.setEnabled(False)
        self.summary_label.setText(f"Verificando {len(routes)} rota(s)...")

        self._worker = _RbacCheckWorker(
            routes=routes,
            baseline_profile=baseline,
            restricted_profiles=restricted,
            rate_limiter=self.rate_limiter,
        )
        self._worker.finished_report.connect(self._on_verification_finished)
        self._worker.start()

    def _on_verification_finished(self, report: dict) -> None:
        self.run_btn.setEnabled(True)
        self._last_report = report
        summary = report.get("summary") or {}
        results = report.get("results") or []
        self.export_btn.setEnabled(bool(results))

        self.summary_label.setText(
            f"Total: {summary.get('total_checks', 0)} | "
            f"PASS: {summary.get('pass', 0)} | "
            f"FAIL: {summary.get('fail', 0)} | "
            f"REVIEW: {summary.get('review', 0)} | "
            f"ERROR: {summary.get('error', 0)}"
        )

        colors = {
            "FAIL": QColor("#ffcccc"),
            "REVIEW": QColor("#fff3cd"),
            "PASS": QColor("#d4edda"),
            "ERROR": QColor("#e2e3e5"),
        }

        self.table.setRowCount(len(results))
        for row, item in enumerate(results):
            verdict = str(item.get("verdict", "ERROR"))
            bg = colors.get(verdict)
            cells = [
                verdict,
                str(item.get("method", "")),
                str(item.get("url", "")),
                str(item.get("tested_profile", "")),
                f"{item.get('baseline_status', 0)}/{item.get('tested_status', 0)}",
                f"{float(item.get('similarity', 0.0)):.0%}",
                str(item.get("reason", "")),
            ]
            for col, text in enumerate(cells):
                cell = QTableWidgetItem(text)
                if bg is not None:
                    cell.setBackground(bg)
                if col == 0:
                    cell.setData(Qt.ItemDataRole.UserRole, item)
                self.table.setItem(row, col, cell)

    def _emit_compare_for_row(self, row: int) -> None:
        if row < 0:
            return
        item = self.table.item(row, 0)
        if not item:
            return
        data = item.data(Qt.ItemDataRole.UserRole) or {}
        base_entry = data.get("baseline_entry")
        test_entry = data.get("tested_entry")
        if base_entry and test_entry:
            self.compare_pair_requested.emit(base_entry, test_entry)

    def _show_context_menu(self, pos) -> None:
        row = self.table.currentRow()
        if row < 0:
            return
        menu = QMenu(self)
        act = QAction("Comparar Baseline vs Perfil no Comparador", self)
        act.triggered.connect(lambda: self._emit_compare_for_row(row))
        menu.addAction(act)
        menu.exec(self.table.viewport().mapToGlobal(pos))

    def _export_markdown(self) -> None:
        if not self._last_report:
            return
        filepath, _ = QFileDialog.getSaveFileName(
            self,
            "Exportar Relatório RBAC",
            "rbac_report.md",
            "Markdown (*.md);;Todos os arquivos (*)",
        )
        if not filepath:
            return
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(format_rbac_report_markdown(self._last_report))
        QMessageBox.information(self, "Política RBAC", f"Relatório exportado para:\n{filepath}")
