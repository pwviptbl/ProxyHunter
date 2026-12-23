"""
Aba de análise de entropia e aleatoriedade de tokens (QA / Sequencer).
"""
from __future__ import annotations

from PySide6.QtWidgets import (
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from src.core.cookie_manager import CookieManager
from src.core.token_analyzer import analyze_tokens, format_token_analysis_text


class SequencerTab(QWidget):
    """Analisa entropia de Shannon, unicidade e padrões sequenciais em amostras de tokens."""

    def __init__(self, cookie_manager: CookieManager = None):
        super().__init__()
        self.cookie_manager = cookie_manager
        self._setup_ui()

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)

        input_group = QGroupBox("Amostra de Tokens (um por linha)")
        input_layout = QVBoxLayout(input_group)
        input_layout.addWidget(QLabel("Cole cookies, IDs de sessão, códigos OTP ou tokens JWT/opacos:"))
        self.tokens_input = QTextEdit()
        self.tokens_input.setPlaceholderText("a1b2c3d4...\ne5f6g7h8...")
        input_layout.addWidget(self.tokens_input)

        btn_row = QHBoxLayout()
        load_cookies_btn = QPushButton("Carregar Cookies do Jar")
        load_cookies_btn.clicked.connect(self._load_cookies_from_jar)
        btn_row.addWidget(load_cookies_btn)

        analyze_btn = QPushButton("Analisar Entropia")
        analyze_btn.clicked.connect(self._run_analysis)
        btn_row.addWidget(analyze_btn)

        clear_btn = QPushButton("Limpar")
        clear_btn.clicked.connect(self._clear)
        btn_row.addWidget(clear_btn)
        btn_row.addStretch()
        input_layout.addLayout(btn_row)
        layout.addWidget(input_group)

        result_group = QGroupBox("Resultado Estatístico")
        result_layout = QVBoxLayout(result_group)
        self.result_output = QTextEdit()
        self.result_output.setReadOnly(True)
        self.result_output.setFontFamily("Courier")
        result_layout.addWidget(self.result_output)
        layout.addWidget(result_group)

    def _load_cookies_from_jar(self) -> None:
        if not self.cookie_manager:
            QMessageBox.information(self, "Entropia", "Cookie Jar não disponível.")
            return
        values = list(self.cookie_manager.cookie_jar.values())
        if not values:
            for host_cookies in self.cookie_manager.get_all_cookies().values():
                values.extend(host_cookies.values())
        if not values:
            QMessageBox.information(self, "Entropia", "Nenhum cookie capturado ainda.")
            return
        self.tokens_input.setPlainText("\n".join(str(v) for v in values))

    def _run_analysis(self) -> None:
        lines = self.tokens_input.toPlainText().splitlines()
        report = analyze_tokens(lines)
        self.result_output.setPlainText(format_token_analysis_text(report))

    def _clear(self) -> None:
        self.tokens_input.clear()
        self.result_output.clear()
