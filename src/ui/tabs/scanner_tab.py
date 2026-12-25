from PySide6.QtCore import Qt, Signal, QAbstractTableModel, QModelIndex, QSortFilterProxyModel, QThread, QTimer
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QPushButton, QLabel, QComboBox,
                               QGroupBox, QHBoxLayout, QTableView, QAbstractItemView,
                               QTextEdit, QTabWidget, QSplitter, QHeaderView, QMessageBox,
                               QLineEdit, QInputDialog)
from urllib.parse import urlparse
from PySide6.QtGui import QBrush, QColor

from src.core.history import RequestHistory
from src.core.active_scanner import ActiveScanner
from src.core.campaign import build_campaign, campaign_routes
from src.core.logger_config import log


class ScanWorker(QThread):
    """Worker thread to run the active scan without freezing the UI."""
    scan_complete = Signal(dict, list)
    scan_log_message = Signal(str)  # Emite mensagens de log para a UI em tempo real

    def __init__(self, scanner: ActiveScanner, request_data: dict):
        super().__init__()
        self.scanner = scanner
        self.request_data = request_data

    def run(self):
        """Executa o scan ativo e emite o resultado."""
        try:
            # Configura o callback de log antes de iniciar o scan
            self.scanner.log_callback = lambda msg: self.scan_log_message.emit(msg)
            results = self.scanner.scan_request(self.request_data)
            self.scanner.log_callback = None
            self.scan_complete.emit(self.request_data, results)
        except Exception as e:
            self.scanner.log_callback = None
            log.error(f"Erro durante a execução do ScanWorker: {e}")
            # Cria uma vulnerabilidade para reportar o erro na UI
            error_vuln = {
                'type': 'Scanner Crash',
                'severity': 'High',
                'source': 'Active',
                'url': self.request_data.get('url', 'N/A'),
                'method': self.request_data.get('method', 'N/A'),
                'description': 'Ocorreu um erro crítico que impediu a execução do scan ativo.',
                'evidence': str(e)
            }
            self.scan_complete.emit(self.request_data, [error_vuln])

class ScannerTab(QWidget):
    """Aba de UI para o Scanner de Vulnerabilidades."""

    def __init__(self, history: RequestHistory, active_scanner: ActiveScanner, config=None):
        super().__init__()
        self.history_manager = history
        self.active_scanner = active_scanner
        self.config = config
        self.scan_worker = None
        self.scan_queue = []
        
        # Timer para refresh debounced/throttled da UI
        self.refresh_timer = QTimer(self)
        self.refresh_timer.setSingleShot(True)
        self.refresh_timer.timeout.connect(self._do_refresh)

        layout = QVBoxLayout(self)

        self._setup_info_section(layout)
        self._setup_active_scanner_section(layout)
        self._setup_filters(layout)

        splitter = QSplitter(Qt.Orientation.Vertical)
        layout.addWidget(splitter)

        self._setup_vulnerability_table(splitter)
        self._setup_details_panel(splitter)

        splitter.setSizes([400, 200])

        self.count_label = QLabel("Total: 0 vulnerabilidade(s)")
        layout.addWidget(self.count_label)

    def _append_scan_log(self, msg: str):
        """Slot thread-safe para adicionar mensagem ao painel de log de testes."""
        self.scan_log_text.append(msg)
        # Rola automaticamente para o final
        sb = self.scan_log_text.verticalScrollBar()
        sb.setValue(sb.maximum())

    def _setup_info_section(self, layout):
        info_group = QGroupBox("Scanner de Vulnerabilidades")
        info_layout = QVBoxLayout()
        info_text = (
            "O scanner detecta automaticamente vulnerabilidades em requisições/respostas (Passivo) "
            "e permite testes ativos em requisições específicas (Ativo)."
        )
        info_label = QLabel(info_text)
        info_label.setWordWrap(True)
        info_layout.addWidget(info_label)
        info_group.setLayout(info_layout)
        layout.addWidget(info_group)

    def _setup_active_scanner_section(self, layout):
        active_group = QGroupBox("Scanner Ativo")
        active_layout = QHBoxLayout()

        self.scan_history_btn = QPushButton("Escanear Histórico Capturado")
        self.scan_history_btn.setToolTip(
            "Filtra recursos estáticos e duplicatas do histórico navegado (respeitando o filtro de Domínio abaixo) e executa scan ativo em lote."
        )
        self.scan_history_btn.clicked.connect(self.scan_captured_history)
        active_layout.addWidget(self.scan_history_btn)

        self.stop_queue_btn = QPushButton("Parar Fila")
        self.stop_queue_btn.setToolTip("Interrompe o scan ativo atual e limpa a fila pendente.")
        self.stop_queue_btn.clicked.connect(self.stop_active_scan)
        active_layout.addWidget(self.stop_queue_btn)

        self.active_scan_status = QLabel("Navegue pelo proxy e clique em 'Escanear Histórico Capturado', ou clique com botão direito em uma requisição.")
        self.active_scan_status.setStyleSheet("color: #6ea8fe;")
        active_layout.addWidget(self.active_scan_status)
        active_layout.addStretch()
        active_group.setLayout(active_layout)
        layout.addWidget(active_group)

    def _setup_filters(self, layout):
        filter_group = QGroupBox("Filtros")
        filter_layout = QHBoxLayout()

        filter_layout.addWidget(QLabel("Severidade:"))
        self.severity_filter = QComboBox()
        self.severity_filter.addItems(["Todas", "Critical", "High", "Medium", "Low"])
        filter_layout.addWidget(self.severity_filter)

        filter_layout.addWidget(QLabel("Origem:"))
        self.source_filter = QComboBox()
        self.source_filter.addItems(["Todas", "Active", "Passive"])
        filter_layout.addWidget(self.source_filter)

        filter_layout.addWidget(QLabel("Tipo:"))
        self.type_filter = QLineEdit()
        self.type_filter.setPlaceholderText("Ex: SQL Injection, XSS")
        filter_layout.addWidget(self.type_filter)

        filter_layout.addWidget(QLabel("Domínio:"))
        self.domain_filter = QLineEdit()
        self.domain_filter.setPlaceholderText("ex: google.com,*.site.com")
        filter_layout.addWidget(self.domain_filter)

        self.severity_filter.currentIndexChanged.connect(self._apply_filters)
        self.source_filter.currentIndexChanged.connect(self._apply_filters)
        self.type_filter.textChanged.connect(self._apply_filters)
        self.domain_filter.textChanged.connect(self._apply_filters)

        clear_button = QPushButton("Limpar Filtros")
        clear_button.clicked.connect(self._clear_filters)
        filter_layout.addWidget(clear_button)

        filter_layout.addStretch()
        filter_group.setLayout(filter_layout)
        layout.addWidget(filter_group)

    def _setup_vulnerability_table(self, parent):
        table_group = QGroupBox("Vulnerabilidades Detectadas")
        table_layout = QVBoxLayout()
        self.vuln_table = QTableView()
        self.vuln_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.vuln_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.vuln_table.setSortingEnabled(True)
        self.vuln_model = VulnerabilityTableModel([])
        self.proxy_model = VulnerabilityFilterProxyModel()
        self.proxy_model.setSourceModel(self.vuln_model)
        self.vuln_table.setModel(self.proxy_model)
        header = self.vuln_table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch) # URL
        self.vuln_table.setColumnWidth(3, 220) # Tipo
        selection_model = self.vuln_table.selectionModel()
        selection_model.selectionChanged.connect(self._on_selection_changed)
        table_layout.addWidget(self.vuln_table)
        table_group.setLayout(table_layout)
        parent.addWidget(table_group)

    def _setup_details_panel(self, parent):
        details_group = QGroupBox("Detalhes")
        details_layout = QVBoxLayout()

        self.details_tabs_widget = QTabWidget()

        # Aba de detalhes da vulnerabilidade
        self.details_text = QTextEdit()
        self.details_text.setReadOnly(True)
        self.details_tabs_widget.addTab(self.details_text, "🔍 Vulnerabilidade")

        # Aba de log de testes em tempo real
        self.scan_log_text = QTextEdit()
        self.scan_log_text.setReadOnly(True)
        self.scan_log_text.setFontFamily("Monospace")
        self.scan_log_text.setStyleSheet(
            "QTextEdit { background-color: #1e1e1e; color: #d4d4d4; font-size: 11px; }"
        )
        self.details_tabs_widget.addTab(self.scan_log_text, "📋 Log de Testes")

        details_layout.addWidget(self.details_tabs_widget)
        details_group.setLayout(details_layout)
        parent.addWidget(details_group)

    def start_batch_scan(self, entries: list, scope=None, label: str = "Histórico", interactive: bool = True) -> int:
        """Filtra rotas testáveis únicas (ignorando JS/CSS/imagens) e enfileira no scanner ativo."""
        campaign = build_campaign(entries or [], name=label, scope=scope or [])
        routes = campaign_routes(campaign)
        if not routes:
            if interactive:
                QMessageBox.information(
                    self,
                    "Scanner Ativo",
                    "Nenhuma rota testável encontrada (com parâmetros na URL ou corpo POST/PUT/PATCH) nas entradas selecionadas.",
                )
            return 0

        for route in routes:
            meta = route.get("campaign_metadata") or {}
            source_id = meta.get("source_history_id") or route.get("id")
            entry_for_scan = {
                "id": source_id,
                "method": route.get("method"),
                "url": route.get("url"),
                "request_headers": route.get("request_headers") or route.get("headers") or {},
                "request_body": route.get("request_body") or route.get("body") or "",
            }
            self.start_scan_from_request(entry_for_scan)

        self.set_active_scan_status(
            f"{len(routes)} rota(s) testável(is) em fila ({label}).",
            "blue",
        )
        return len(routes)

    @staticmethod
    def _extract_hosts_from_entries(entries: list) -> list:
        hosts = []
        seen = set()
        for entry in entries or []:
            url = str(entry.get("url") or "")
            parsed = urlparse(url) if url else None
            host = (parsed.netloc if parsed and parsed.netloc else str(entry.get("host") or "")).strip().lower()
            if host and host not in seen:
                seen.add(host)
                hosts.append(host)
        # Prioriza alvos locais (127.0.0.1 / localhost) no topo da lista
        hosts.sort(key=lambda h: (0 if h.startswith(("127.0.0.1", "localhost")) else 1, h))
        return hosts

    def scan_captured_history(self) -> int:
        """Escaneia em lote rotas testáveis do histórico exigindo host/escopo explícito (evita tráfego de fundo do browser)."""
        entries = self.history_manager.get_persisted_history()
        if not entries:
            QMessageBox.information(self, "Scanner Ativo", "O histórico está vazio.")
            return 0

        raw_domain = self.domain_filter.text().strip() if hasattr(self, "domain_filter") else ""
        scope = [part.strip() for part in raw_domain.split(",") if part.strip()] if raw_domain else []
        if not scope and self.config is not None:
            scope = [str(s).strip() for s in (self.config.get_scope() or []) if str(s).strip()]

        if not scope:
            hosts = self._extract_hosts_from_entries(entries)
            if not hosts:
                QMessageBox.information(self, "Scanner Ativo", "Nenhum host encontrado no histórico.")
                return 0
            selected_host, ok = QInputDialog.getItem(
                self,
                "Selecionar Host Alvo",
                "Nenhum filtro de Domínio ou Escopo definido.\n"
                "Escolha o host autorizado que deseja escanear (evita escanear tráfego de fundo do navegador):",
                hosts,
                0,
                False,
            )
            if not ok or not selected_host:
                return 0
            scope = [selected_host]
            if hasattr(self, "domain_filter"):
                self.domain_filter.setText(selected_host)

        return self.start_batch_scan(entries, scope=scope, label=f"Histórico ({', '.join(scope)})", interactive=True)

    def start_scan_from_request(self, entry: dict):
        """Slot público para iniciar um scan ativo a partir de um sinal externo."""
        if not entry:
            log.warning("ScannerTab recebeu uma requisição vazia para escanear.")
            return
        request_data_for_scanner = {
            'id': entry.get('id'),
            'method': entry.get('method'),
            'url': entry.get('url'),
            'headers': entry.get('request_headers', {}),
            'body': entry.get('request_body', ''),
            '_scan_label': f"[Histórico ID {entry.get('id')} {entry.get('method')} {entry.get('url')}]",
        }
        if self.scan_worker:
            try:
                if self.scan_worker.isRunning():
                    self.scan_queue.append(request_data_for_scanner)
                    self._update_queue_status()
                    log.info(f"Scan ativo enfileirado. Fila atual: {len(self.scan_queue)}")
                    return
            except RuntimeError:
                # Worker já foi destruído pelo Qt; limpa referência
                self.scan_worker = None
        self._start_scan(request_data_for_scanner)

    def _start_scan(self, request_data_for_scanner: dict):
        self.set_active_scan_status(f"Escaneando {request_data_for_scanner['url']}...", "blue")
        # Limpa o log de testes e muda para a aba de log automaticamente
        self.scan_log_text.clear()
        url = request_data_for_scanner.get('url', '')
        method = request_data_for_scanner.get('method', '')
        self.scan_log_text.append(f"=== Iniciando scan: {method} {url} ===")
        self.details_tabs_widget.setCurrentIndex(1)  # Muda para aba "Log de Testes"
        self.scan_worker = ScanWorker(self.active_scanner, request_data_for_scanner)
        self.scan_worker.scan_complete.connect(self._on_scan_complete)
        self.scan_worker.scan_log_message.connect(self._append_scan_log)
        self.scan_worker.finished.connect(lambda: self.set_active_scan_status("Scan finalizado.", "green"))
        self.scan_worker.finished.connect(self._on_scan_worker_finished)
        self.scan_worker.start()

    def _update_queue_status(self):
        if self.scan_queue:
            self.set_active_scan_status(f"Fila de scans: {len(self.scan_queue)}", "orange")

    def _on_scan_worker_finished(self):
        if self.scan_worker:
            self.scan_worker.deleteLater()
            self.scan_worker = None
        if self.scan_queue:
            next_request = self.scan_queue.pop(0)
            self._start_scan(next_request)
        else:
            self._update_queue_status()

    def _on_scan_complete(self, request_data: dict, vulnerabilities: list):
        if not vulnerabilities:
            self._append_scan_log("\n✅ Nenhuma vulnerabilidade encontrada.")
            log.info(f"Nenhuma vulnerabilidade encontrada para {request_data['url']}")
            return
        self._append_scan_log(f"\n🚨 {len(vulnerabilities)} vulnerabilidade(s) encontrada(s)!")
        log.info(f"{len(vulnerabilities)} novas vulnerabilidades ativas encontradas para {request_data['id']}. Atualizando UI.")
        
        # Salva no banco/memória (history manager é thread-safe)
        self.history_manager.add_vulnerabilities_to_entry(request_data['id'], vulnerabilities)
        
        # Envia sinal para a UI atualizar as tabelas de forma thread-safe
        ui_queue = self.history_manager.get_ui_queue() if hasattr(self.history_manager, 'get_ui_queue') else None
        if ui_queue:
            ui_queue.put({"type": "refresh_vulnerabilities", "data": None})
        else:
            # Fallback se não houver fila (não recomendado para threads)
            self.refresh_vulnerabilities()

    def _on_selection_changed(self, selected, deselected):
        if not selected.indexes():
            return
        proxy_index = selected.indexes()[0]
        source_index = self.proxy_model.mapToSource(proxy_index)
        vuln_data = self.vuln_model.get_vulnerability(source_index.row())
        if vuln_data:
            vuln = vuln_data['vuln']
            entry = vuln_data['entry']
            details = f"VULNERABILIDADE DETECTADA\n"
            details += f"{ '='*80}\n\n"
            details += f"Origem: {vuln.get('source', 'N/A')}\n"
            details += f"Tipo: {vuln['type']}\n"
            details += f"Severidade: {vuln['severity']}\n"
            details += f"URL: {vuln.get('url', 'N/A')}\n"
            details += f"Método: {vuln.get('method', 'N/A')}\n\n"
            details += f"Descrição:\n{vuln['description']}\n\n"
            details += f"Evidência:\n{vuln.get('evidence', 'N/A')}\n\n"
            details += f"{ '='*80}\n\n"
            details += f"Requisição Original:\n"
            details += f"ID: {entry['id']}\n"
            details += f"Timestamp: {entry['timestamp']}\n"
            details += f"Host: {entry['host']}\n"
            details += f"Path: {entry['path']}\n"
            details += f"Status: {entry['status']}\n"
            self.details_text.setPlainText(details)

    def _apply_filters(self):
        severity = self.severity_filter.currentText()
        vuln_type = self.type_filter.text().strip()
        source = self.source_filter.currentText()
        domain = self.domain_filter.text().strip()
        self.proxy_model.set_filters(severity, vuln_type, source, domain)
        self._update_count()

    def _clear_filters(self):
        self.severity_filter.setCurrentIndex(0)
        self.source_filter.setCurrentIndex(0)
        self.type_filter.clear()
        self.domain_filter.clear()
        self._apply_filters()

    def refresh_vulnerabilities(self):
        """Agenda um refresh da tabela de vulnerabilidades."""
        if not self.refresh_timer.isActive():
            self.refresh_timer.start(500) # Máximo 2 refreshes por segundo

    def _do_refresh(self):
        """Executa o refresh real dos dados."""
        vulnerabilities = []
        # Obtém histórico de forma thread-safe
        history_data = self.history_manager.get_history()
        for entry in history_data:
            if entry.get('vulnerabilities'):
                for i, vuln in enumerate(entry['vulnerabilities'], 1):
                    vulnerabilities.append({
                        'id': f"{entry['id']}-{i}",
                        'severity': vuln['severity'],
                        'source': vuln.get('source', 'N/A'),
                        'type': vuln['type'],
                        'url': vuln.get('url', 'N/A'),
                        'method': vuln.get('method', 'N/A'),
                        'vuln': vuln,
                        'entry': entry
                    })
        self.vuln_model.update_data(vulnerabilities)
        self._update_count()

    def _update_count(self):
        count = self.proxy_model.rowCount()
        self.count_label.setText(f"Total: {count} vulnerabilidade(s)")

    def set_active_scan_status(self, status: str, color: str = "green"):
        palette_map = {
            "blue": "#6ea8fe",
            "green": "#51cf66",
            "orange": "#ffa94d",
            "red": "#ff6b6b",
        }
        resolved = palette_map.get(color, color)
        self.active_scan_status.setText(status)
        self.active_scan_status.setStyleSheet(f"color: {resolved};")

    def stop_active_scan(self):
        """Finaliza o scan ativo e limpa a fila pendente."""
        self.scan_queue.clear()
        if self.scan_worker and self.scan_worker.isRunning():
            log.info("Aguardando finalização do scan ativo...")
            self.scan_worker.requestInterruption()
            self.scan_worker.wait(3000)
            if self.scan_worker.isRunning():
                log.warning("Scan ativo ainda em execução. Forçando encerramento.")
                self.scan_worker.terminate()
                self.scan_worker.wait(1000)
        self.set_active_scan_status("Fila de scans interrompida.", "orange")


class VulnerabilityTableModel(QAbstractTableModel):
    def __init__(self, data=None):
        super().__init__()
        self._data = data or []
        self._headers = ['ID', 'Severidade', 'Origem', 'Tipo', 'URL', 'Método']

    def data(self, index, role):
        if role == Qt.ItemDataRole.DisplayRole:
            vuln = self._data[index.row()]
            col = index.column()
            if col == 0: return vuln['id']
            elif col == 1: return vuln['severity']
            elif col == 2: return vuln.get('source', '')
            elif col == 3: return vuln['type']
            elif col == 4:
                return vuln['url']
            elif col == 5: return vuln['method']
        
        elif role == Qt.ItemDataRole.ForegroundRole:
            vuln = self._data[index.row()]
            severity = vuln['severity']
            if severity == 'Critical': return QBrush(QColor(255, 0, 0))
            elif severity == 'High': return QBrush(QColor(255, 165, 0))
            elif severity == 'Medium': return QBrush(QColor(218, 165, 32))
            elif severity == 'Low': return QBrush(QColor(128, 128, 128))
        
        return None

    def rowCount(self, index=QModelIndex()):
        return len(self._data)

    def columnCount(self, index=QModelIndex()):
        return len(self._headers)

    def headerData(self, section, orientation, role):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return self._headers[section]
        return None

    def get_vulnerability(self, row):
        if 0 <= row < len(self._data):
            return self._data[row]
        return None

    def update_data(self, new_data):
        self.beginResetModel()
        self._data = new_data
        self.endResetModel()


class VulnerabilityFilterProxyModel(QSortFilterProxyModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.severity_filter = "Todas"
        self.type_filter = ""
        self.source_filter = "Todas"
        self.domain_filter = ""

    def set_filters(self, severity: str, vuln_type: str, source: str, domain: str):
        self.severity_filter = severity
        self.type_filter = vuln_type.lower()
        self.source_filter = source
        self.domain_filter = domain.lower()
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row, source_parent):
        severity_index = self.sourceModel().index(source_row, 1, source_parent)
        source_index = self.sourceModel().index(source_row, 2, source_parent)
        type_index = self.sourceModel().index(source_row, 3, source_parent)
        url_index = self.sourceModel().index(source_row, 4, source_parent)

        severity_data = self.sourceModel().data(severity_index, Qt.ItemDataRole.DisplayRole)
        source_data = self.sourceModel().data(source_index, Qt.ItemDataRole.DisplayRole)
        type_data = self.sourceModel().data(type_index, Qt.ItemDataRole.DisplayRole)
        url_data = self.sourceModel().data(url_index, Qt.ItemDataRole.DisplayRole)

        severity_match = (self.severity_filter == "Todas" or self.severity_filter == severity_data)
        source_match = (self.source_filter == "Todas" or self.source_filter == source_data)
        type_match = (self.type_filter in type_data.lower())
        domain_match = (self.domain_filter in url_data.lower())

        return severity_match and source_match and type_match and domain_match
