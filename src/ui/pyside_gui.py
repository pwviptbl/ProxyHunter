import asyncio
import queue
import sys
import threading
from urllib.parse import urlparse

from PySide6.QtCore import Signal, QAbstractTableModel, Qt, QTimer
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
                               QPushButton, QLabel, QLineEdit, QGroupBox, QMessageBox, QTabWidget,
                               QTableView, QAbstractItemView, QGridLayout, QHeaderView, QDialog,
                               QScrollArea, QFileDialog, QInputDialog)

from mitmproxy import options
from mitmproxy.tools.dump import DumpMaster

from src.core.addon import InterceptAddon
from src.core.config import InterceptConfig, load_ai_config
from src.core.history import RequestHistory
from src.core.cookie_manager import CookieManager
from src.core.spider import Spider
from src.core.websocket_history import WebSocketHistory
from src.core.technology_manager import TechnologyManager
from src.core.active_scanner import ActiveScanner
from src.core.oast_client import OASTClient
from src.core.browser_manager import BrowserManager
from src.core.logger_config import log
from src.core.report_filters import (
    collect_vulnerabilities_from_history,
    filter_history_entries,
)
from src.core.tor_manager import TorManager
from src.ui.widgets.proxy_control_widget import ProxyControlWidget
from src.ui.tabs.rules_tab import RulesTab
from src.ui.tabs.intercept_tab import InterceptTab
from src.ui.tabs.history_tab import HistoryTab
from src.ui.tabs.repeater_tab import RepeaterTab
from src.ui.tabs.attacker_tab import AttackerTab
from src.ui.tabs.decoder_tab import DecoderTab
from src.ui.tabs.jwt_editor_tab import JWTEditorTab
from src.ui.tabs.comparator_tab import ComparatorTab
from src.ui.tabs.cookie_jar_tab import CookieJarTab
from src.ui.tabs.scanner_tab import ScannerTab
from src.ui.tabs.dast_tab import DastTab
from src.ui.tabs.campaign_tab import CampaignTab
from src.ui.tabs.spider_tab import SpiderTab
from src.ui.tabs.websocket_tab import WebSocketTab
from src.ui.tabs.technologies_tab import TechnologiesTab
from src.ui.tabs.browser_automation_tab import BrowserAutomationTab
from src.ui.tabs.sitemap_tab import SiteMapTab
from src.ui.tabs.session_tab import SessionTab
from src.ui.tabs.rbac_tab import RbacTab
from src.ui.tabs.sequencer_tab import SequencerTab

from src.ui.dialogs.ai_config_dialog import AIConfigDialog
from src.ui.dialogs.generate_report_dialog import GenerateReportDialog
from src.ui.workers.report_worker import ReportWorker
from src.core.ai_reporter import AIReportGenerator
from src.core.local_reporter import LocalReportGenerator
from src.core.database import DatabaseManager
from src.core.project_store import ProjectStore
from src.core.rate_limiter import HostRateLimiter
from src.core.session_handler import SessionHandler

class ProxyGUI(QMainWindow):
    """Interface gráfica em PySide6 para o proxy interceptador."""

    proxy_stopped_signal = Signal()
    ui_update_signal = Signal(dict)

    def __init__(self):
        super().__init__()

        self.proxy_stopped_signal.connect(self._set_proxy_stopped_state)
        self.ui_update_signal.connect(self._handle_ui_update)

        # Inicializa a lógica de negócio (backend)
        self.config = InterceptConfig()
        self.history = RequestHistory()
        self.cookie_manager = CookieManager()
        self.spider = Spider()
        self.websocket_history = WebSocketHistory()
        self.technology_manager = TechnologyManager()
        self.rate_limiter = HostRateLimiter.from_dict(self.config.get_rate_limit_config())
        self.session_handler = SessionHandler.from_dict(
            self.config.get_session_handler_config(),
            cookie_manager=self.cookie_manager,
        )
        self.active_scanner = ActiveScanner(
            use_tor=self.config.get_tor_enabled(),
            tor_port=self.config.get_tor_port(),
            oast_client=OASTClient(self.config),
            enabled_modules=self.config.get_active_scan_modules(),
            rate_limiter=self.rate_limiter,
            session_handler=self.session_handler,
        )
        # Estado da aplicação
        self.project_store = None
        self._sitemap_dirty = False
        self.proxy_thread = None
        self.proxy_running = False
        self.proxy_master = None
        self.proxy_loop = None
        self.ui_queue = queue.Queue()
        # Registra a fila de UI nos gerenciadores para que possam enviar notificações de outras threads
        self.config.set_ui_queue(self.ui_queue)
        self.history.set_ui_queue(self.ui_queue)
        self.websocket_history.set_ui_queue(self.ui_queue)
        self.spider.set_ui_queue(self.ui_queue)
        self.cookie_manager.set_ui_queue(self.ui_queue)
        self.browser_manager = BrowserManager(
            proxy_port=self.config.get_port(),
            ui_queue=self.ui_queue
        )

        self.setWindowTitle("ProxyHunter")
        screen = QGuiApplication.primaryScreen()
        if screen:
            available = screen.availableGeometry()
            self.resize(min(1200, available.width()), min(800, available.height()))
        else:
            self.resize(1200, 800)
        self.move(100, 100)

        # Configura o widget central e o layout principal
        self.central_widget = QWidget()
        self.setCentralWidget(self.central_widget)
        self.main_layout = QVBoxLayout(self.central_widget)

        self.setup_ui()
        self.update_ui_state()

        # Inicia o timer para processar a fila de eventos da UI
        self.ui_queue_timer = QTimer(self)
        self.ui_queue_timer.timeout.connect(self._process_ui_queue)
        self.ui_queue_timer.start(100) # Verifica a cada 100ms

        # Timer para atualizar a aba de tecnologias
        self.tech_update_timer = QTimer(self)
        self.tech_update_timer.timeout.connect(self._update_technologies_tab)
        self.tech_update_timer.start(3000) # Atualiza a cada 3 segundos

        # Timer com debounce para atualizar o Site Map sem travar a UI sob tráfego intenso
        self.sitemap_refresh_timer = QTimer(self)
        self.sitemap_refresh_timer.timeout.connect(self._flush_sitemap_refresh)
        self.sitemap_refresh_timer.start(1500)

    def _update_technologies_tab(self):
        """Busca os dados de tecnologias e atualiza a aba correspondente."""
        if self.proxy_running and hasattr(self, 'technologies_tab'):
            all_data = self.technology_manager.get_all_data()
            if all_data:
                self.technologies_tab.update_technologies(all_data)

    def setup_ui(self):
        """Configura os elementos da UI."""
        # 1. Configura a barra de menus
        self._setup_menu()

        # 2. Cria e adiciona o widget de controle do proxy
        self.control_widget = ProxyControlWidget(str(self.config.get_port()))
        self.control_widget.set_tor_enabled(self.config.get_tor_enabled())
        self.control_widget.set_passive_scan_enabled(self.config.get_passive_scan_enabled())
        self.main_layout.addWidget(self.control_widget)

        # Conecta os sinais do widget aos slots da janela principal
        self.control_widget.start_proxy_requested.connect(self.start_proxy)
        self.control_widget.stop_proxy_requested.connect(self.stop_proxy)
        self.control_widget.toggle_pause_requested.connect(self.toggle_pause_proxy)
        self.control_widget.save_port_requested.connect(self.save_port)
        self.control_widget.launch_browser_requested.connect(self.launch_browser)
        self.control_widget.tor_toggled.connect(self.toggle_tor)
        self.control_widget.passive_scan_toggled.connect(self.toggle_passive_scan)

        # 3. Notebook com as abas
        self._setup_tabs()

    def _setup_menu(self):
        """Cria a barra de menus da aplicação."""
        self.menu_bar = self.menuBar()

        # Menu de Projeto (workspace SQLite)
        project_menu = self.menu_bar.addMenu("Projeto")

        new_project_action = project_menu.addAction("Novo Projeto (.pxh)...")
        new_project_action.triggered.connect(self._new_project)

        open_project_action = project_menu.addAction("Abrir Projeto (.pxh)...")
        open_project_action.triggered.connect(self._open_project)

        save_project_as_action = project_menu.addAction("Salvar Projeto Como (.pxh)...")
        save_project_as_action.triggered.connect(self._save_project_as)

        close_project_action = project_menu.addAction("Fechar Projeto")
        close_project_action.triggered.connect(self._close_project)

        project_menu.addSeparator()

        import_api_action = project_menu.addAction("Importar API (OpenAPI / Swagger / Postman)...")
        import_api_action.triggered.connect(self._import_api_spec)

        graphql_action = project_menu.addAction("Introspecção GraphQL...")
        graphql_action.triggered.connect(self._introspect_graphql)

        export_sarif_action = project_menu.addAction("Exportar SARIF 2.1.0 (.sarif)...")
        export_sarif_action.triggered.connect(self._export_sarif)

        # Menu de Relatório
        report_menu = self.menu_bar.addMenu("Relatório")

        # Ação para gerar o relatório local
        generate_report_action = report_menu.addAction("Gerar local")
        generate_report_action.triggered.connect(lambda: self._open_generate_report_dialog(use_ai=False))

        # Ação para gerar o relatório com IA
        generate_ai_report_action = report_menu.addAction("Gerar com IA")
        generate_ai_report_action.triggered.connect(lambda: self._open_generate_report_dialog(use_ai=True))

        # Ação para configurar a IA
        config_ai_action = report_menu.addAction("Configurar IA")
        config_ai_action.triggered.connect(self._open_ai_config_dialog)

        # Menu de Sobre (ao lado do menu de Relatório)
        about_menu = self.menu_bar.addMenu("Sobre")
        
        # Ação para mostrar informações sobre o software
        about_action = about_menu.addAction("ProxyHunter")
        about_action.triggered.connect(self._show_about_dialog)

        # Menu de Banco (limpeza rápida)
        db_menu = self.menu_bar.addMenu("Banco")
        clear_db_action = db_menu.addAction("Limpar Banco")
        clear_db_action.triggered.connect(self._clear_database)

    def _setup_tabs(self):
        """Cria o sistema de abas."""
        self.tab_widget = QTabWidget()
        self.main_layout.addWidget(self.tab_widget)
        self._tab_wrappers = {}

        def wrap_tab(widget: QWidget) -> QWidget:
            scroll = QScrollArea()
            scroll.setWidgetResizable(True)
            scroll.setWidget(widget)
            self._tab_wrappers[widget] = scroll
            return scroll

        def add_tab(widget: QWidget, label: str):
            self.tab_widget.addTab(wrap_tab(widget), label)

        # Cria e adiciona a aba de regras
        rules_tab = RulesTab(self.config)
        add_tab(rules_tab, "Regras")

        # Cria e adiciona a aba de interceptação
        self.intercept_tab = InterceptTab()
        self.intercept_tab.toggle_intercept_requested.connect(self.toggle_intercept)
        self.intercept_tab.forward_requested.connect(self.forward_request)
        self.intercept_tab.drop_requested.connect(self.drop_request)
        add_tab(self.intercept_tab, "Intercept")

        # Cria e adiciona a aba de histórico
        self.history_tab = HistoryTab(self.history, self.config)
        self.history_tab.send_to_repeater_requested.connect(self.send_to_repeater)
        self.history_tab.send_to_attacker_requested.connect(self.send_to_attacker)
        self.history_tab.set_comparator_request_1_requested.connect(self.set_comparator_request_1)
        self.history_tab.set_comparator_request_2_requested.connect(self.set_comparator_request_2)
        self.history_tab.clear_history_requested.connect(self._clear_history)
        self.history_tab.add_host_to_scope_requested.connect(self._add_host_to_scope)
        self.history_tab.send_to_jwt_editor_requested.connect(self.send_to_jwt_editor)
        add_tab(self.history_tab, "Histórico")

        # Cria e adiciona a aba de Site Map hierárquico
        self.sitemap_tab = SiteMapTab(self.history, self.technology_manager, self.project_store)
        self.sitemap_tab.send_to_repeater_requested.connect(self.send_to_repeater)
        self.sitemap_tab.send_to_attacker_requested.connect(self.send_to_attacker)
        add_tab(self.sitemap_tab, "Site Map")

        # Cria e adiciona a aba de repetição
        self.repeater_tab = RepeaterTab(self.cookie_manager)
        add_tab(self.repeater_tab, "Repetição")

        # Cria e adiciona a aba de attacker
        self.attacker_tab = AttackerTab(self.cookie_manager, self.history)
        add_tab(self.attacker_tab, "Attacker")
        
        # Cria e adiciona a aba de decoder
        self.decoder_tab = DecoderTab()
        add_tab(self.decoder_tab, "Decoder")
        
        # Cria e adiciona a aba do Editor de JWT
        self.jwt_editor_tab = JWTEditorTab()
        self.jwt_editor_tab.send_to_repeater_requested.connect(self.send_to_repeater)
        add_tab(self.jwt_editor_tab, "JWT Editor")

        # Cria e adiciona a aba de Entropia de Tokens (Sequencer)
        self.sequencer_tab = SequencerTab(self.cookie_manager)
        add_tab(self.sequencer_tab, "Entropia")

        # Cria e adiciona a aba de comparador
        self.comparator_tab = ComparatorTab()
        add_tab(self.comparator_tab, "Comparador")

        # Cria e adiciona a aba de validação de política RBAC
        self.rbac_tab = RbacTab(self.history, self.rate_limiter)
        self.rbac_tab.compare_pair_requested.connect(self.compare_request_pair)
        add_tab(self.rbac_tab, "Política RBAC")
        
        # Cria e adiciona a aba do Cookie Jar
        self.cookie_jar_tab = CookieJarTab(self.cookie_manager)
        add_tab(self.cookie_jar_tab, "Cookie")

        # Cria e adiciona a aba de Sessão & Rate-Limit
        self.session_tab = SessionTab(self.config, self.cookie_manager)
        self.session_tab.rate_limit_updated.connect(self._on_rate_limit_updated)
        self.session_tab.session_handler_updated.connect(self._on_session_handler_updated)
        add_tab(self.session_tab, "Sessão & Rate-Limit")
        
        # Cria e adiciona a aba do Scanner
        self.scanner_tab = ScannerTab(self.history, self.active_scanner)
        add_tab(self.scanner_tab, "Scanner")

        # Cria e adiciona a aba rápida de DAST
        self.dast_tab = DastTab(self.history, self.config, self.rate_limiter, self.session_handler)
        add_tab(self.dast_tab, "DAST")

        # Cria e adiciona a aba de campanhas
        self.campaign_tab = CampaignTab(self.history, self.active_scanner)
        add_tab(self.campaign_tab, "Campanhas")

        # Cria e adiciona a aba de automacao de cadastro
        self.browser_automation_tab = BrowserAutomationTab(self.browser_manager)
        add_tab(self.browser_automation_tab, "Automacao")
        
        # Cria e adiciona a aba do Spider/Crawler
        self.spider_tab = SpiderTab(self.spider, self.config)
        add_tab(self.spider_tab, "Spider")
        
        # Cria e adiciona a aba de WebSocket
        self.websocket_tab = WebSocketTab(self.websocket_history)
        add_tab(self.websocket_tab, "WebSocket")
        


        # Cria e adiciona a aba de Tecnologias
        self.technologies_tab = TechnologiesTab()
        add_tab(self.technologies_tab, "Tecnologias")

        # Conecta os sinais entre as abas após todas terem sido criadas
        self.history_tab.scan_requested.connect(self.scanner_tab.start_scan_from_request)
        self.sitemap_tab.scan_requested.connect(self.scanner_tab.start_scan_from_request)

    def _show_tab(self, widget: QWidget):
        """Exibe a aba correta mesmo quando está envolvida por QScrollArea."""
        tab_widget = self._tab_wrappers.get(widget, widget)
        self.tab_widget.setCurrentWidget(tab_widget)

    def start_proxy(self):
        """Inicia o servidor proxy em uma thread separada."""
        if self.proxy_running:
            QMessageBox.warning(self, "Aviso", "Proxy já está em execução!")
            return

        log.info("Proxy (PySide6) iniciando...")

        def run_proxy():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)

            async def runner():
                try:
                    port = self.config.get_port()
                    proxy_options = options.Options(listen_host='127.0.0.1', listen_port=port)
                    master = DumpMaster(proxy_options, with_termlog=False, with_dumper=False)

                    addon = InterceptAddon(
                        self.config, self.history, self.cookie_manager,
                        self.spider, self.websocket_history, self.technology_manager,
                        active_scanner=self.active_scanner
                    )
                    master.addons.add(addon)

                    self.proxy_master = master
                    self.proxy_loop = loop
                    await master.run()
                except Exception as err:
                    log.error(f"Falha ao iniciar o proxy (PySide6): {err}", exc_info=True)
                finally:
                    self.proxy_master = None
                    self.proxy_loop = None
                    # Emite o sinal para a thread principal atualizar a UI
                    self.proxy_stopped_signal.emit()

            loop.run_until_complete(runner())

        self.proxy_thread = threading.Thread(target=run_proxy, daemon=True)
        self.proxy_thread.start()
        self.proxy_running = True
        self.update_ui_state()

        #QMessageBox.information(self, "Proxy Iniciado", f"Proxy iniciado na porta {self.config.get_port()}")

    def stop_proxy(self):
        """Para o servidor proxy."""
        if not self.proxy_running or not self.proxy_master:
            QMessageBox.information(self, "Proxy", "Proxy já está parado.")
            return

        log.info("Proxy (PySide6) finalizando...")
        self.browser_manager.close()
        if self.proxy_master and self.proxy_loop:
            self.proxy_loop.call_soon_threadsafe(self.proxy_master.shutdown)

        # A UI será atualizada quando a thread do proxy terminar e chamar _set_proxy_stopped_state

    def _set_proxy_stopped_state(self):
        """Atualiza a UI para o estado de proxy parado."""
        self.proxy_running = False
        self.update_ui_state()

    def toggle_pause_proxy(self):
        """Alterna o estado de pausa do proxy."""
        is_paused = self.config.toggle_pause()
        log.info(f"Proxy pausado: {is_paused}")
        self.update_ui_state()

    def save_port(self, port_str: str):
        """Salva a porta configurada."""
        success, message = self.config.set_port(port_str)
        if success:
            QMessageBox.information(self, "Sucesso", message)
        else:
            QMessageBox.warning(self, "Erro", message)
            self.control_widget.set_port_text(str(self.config.get_port()))

    def toggle_tor(self, enabled: bool):
        """Habilita/desabilita o uso do TOR."""
        if enabled:
            # Verifica se o TOR está rodando antes de habilitar
            tor_port = self.config.get_tor_port()
            tor_manager = TorManager(tor_port=tor_port)
            if not tor_manager.is_tor_running():
                QMessageBox.warning(
                    self, 
                    "Erro TOR", 
                    f"Não foi possível conectar ao TOR na porta {tor_port}.\n\n"
                    "Verifique se o serviço TOR está rodando e se a porta está correta."
                )
                # Reverte o estado do checkbox sem disparar o sinal novamente
                self.control_widget.tor_checkbox.blockSignals(True)
                self.control_widget.set_tor_enabled(False)
                self.control_widget.tor_checkbox.blockSignals(False)
                return

        self.config.set_tor_enabled(enabled)
        status = "habilitado" if enabled else "desabilitado"
        log.info(f"TOR {status}")
        
        if enabled:
            QMessageBox.information(self, "TOR", f"TOR {status} com sucesso!")

    def toggle_passive_scan(self, enabled: bool):
        """Habilita/desabilita o scanner passivo automatico no historico."""
        self.config.set_passive_scan_enabled(enabled)
        status = "habilitado" if enabled else "desabilitado"
        log.info(f"Scanner passivo automatico {status}.")

    def launch_browser(self):
        """Abre o navegador pré-configurado."""
        if not self.proxy_running:
            QMessageBox.warning(self, "Aviso", "O proxy precisa estar em execução para abrir o navegador.")
            return

        log.info("PySide6 GUI: Solicitando abertura do navegador...")
        if self.browser_manager.launch_browser():
            self.control_widget.set_browser_launching()

    def _clear_database(self):
        """Limpa as tabelas do banco (RequestNodes e InjectionPoints)."""
        reply = QMessageBox.question(
            self,
            "Confirmar",
            "Deseja limpar todas as tabelas do banco (RequestNodes e InjectionPoints)?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )

        if reply == QMessageBox.StandardButton.Yes:
            try:
                db = DatabaseManager('data/target.db')
                db.clear_all()
                QMessageBox.information(self, "Banco", "Tabelas limpas com sucesso!")
            except Exception as e:
                QMessageBox.critical(self, "Erro", f"Falha ao limpar banco: {e}")

    def update_ui_state(self):
        """Atualiza o estado dos widgets da UI."""
        self.control_widget.set_proxy_running(self.proxy_running)
        if self.proxy_running:
            self.control_widget.set_proxy_paused(self.config.is_paused())

    def closeEvent(self, event):
        """Handler para o fechamento da janela."""
        log.info("PySide6 GUI: Fechando aplicação...")
        # Adicionar lógica para parar o proxy se estiver rodando
        if self.proxy_running:
            self.stop_proxy()
        if hasattr(self, 'scanner_tab'):
            self.scanner_tab.stop_active_scan()
        if hasattr(self, 'campaign_tab'):
            self.campaign_tab.stop_scan()
        if hasattr(self, 'browser_manager'):
            self.browser_manager.close()
        if self.project_store is not None:
            try:
                self.project_store.save_scope(self.config.get_scope())
                self.project_store.close()
            except Exception as e:
                log.warning(f"Erro ao fechar projeto SQLite: {e}")
            self.project_store = None
        event.accept()

    def _flush_sitemap_refresh(self):
        if self._sitemap_dirty and hasattr(self, 'sitemap_tab'):
            self._sitemap_dirty = False
            self.sitemap_tab.refresh_sitemap()

    def _update_window_title(self):
        if self.project_store is not None:
            meta = self.project_store.get_metadata()
            name = meta.get("name") or self.project_store.db_path
            self.setWindowTitle(f"ProxyHunter - {name}")
        else:
            self.setWindowTitle("ProxyHunter")

    def _new_project(self):
        filepath, _ = QFileDialog.getSaveFileName(
            self,
            "Novo Projeto ProxyHunter",
            "projeto.pxh",
            "Projetos ProxyHunter (*.pxh);;Todos os arquivos (*)",
        )
        if not filepath:
            return
        if not filepath.endswith(".pxh"):
            filepath += ".pxh"
        self._close_project(silent=True)
        store = ProjectStore(filepath)
        self.project_store = store
        self.history.clear_history()
        self.technology_manager.clear()
        self.history.attach_project_store(store, load_existing=True)
        self.technology_manager.attach_project_store(store, load_existing=True)
        store.save_scope(self.config.get_scope())
        if hasattr(self, 'sitemap_tab'):
            self.sitemap_tab.clear_memory_notes()
            self.sitemap_tab.set_project_store(store)
            self.sitemap_tab.refresh_sitemap()
        self.history_tab.refresh_data()
        self.scanner_tab.refresh_vulnerabilities()
        if hasattr(self, 'technologies_tab'):
            self.technologies_tab.update_technologies(self.technology_manager.get_all_data())
        self._update_window_title()
        QMessageBox.information(self, "Projeto", f"Novo projeto criado:\n{filepath}")

    def _open_project(self):
        filepath, _ = QFileDialog.getOpenFileName(
            self,
            "Abrir Projeto ProxyHunter",
            "",
            "Projetos ProxyHunter (*.pxh);;Todos os arquivos (*)",
        )
        if not filepath:
            return
        try:
            store = ProjectStore(filepath)
        except Exception as e:
            QMessageBox.critical(self, "Projeto", f"Não foi possível abrir o projeto:\n{e}")
            return

        self._close_project(silent=True)
        self.project_store = store
        self.history.attach_project_store(store, load_existing=True)
        self.technology_manager.attach_project_store(store, load_existing=True)
        loaded_scope = store.load_scope()
        if loaded_scope:
            self.config.scope = list(loaded_scope)
        if hasattr(self, 'sitemap_tab'):
            self.sitemap_tab.set_project_store(store)
            self.sitemap_tab.refresh_sitemap()
        self.history_tab.refresh_data()
        self.scanner_tab.refresh_vulnerabilities()
        if hasattr(self, 'technologies_tab'):
            self.technologies_tab.update_technologies(self.technology_manager.get_all_data())
        self._update_window_title()
        summary = store.get_summary()
        QMessageBox.information(
            self,
            "Projeto",
            f"Projeto aberto: {summary['name']}\n"
            f"Requisições: {summary['history_count']} | Hosts: {summary['hosts_count']} | Achados: {summary['vulnerabilities_count']}",
        )

    def _save_project_as(self):
        filepath, _ = QFileDialog.getSaveFileName(
            self,
            "Salvar Projeto ProxyHunter Como",
            "projeto.pxh",
            "Projetos ProxyHunter (*.pxh);;Todos os arquivos (*)",
        )
        if not filepath:
            return
        if not filepath.endswith(".pxh"):
            filepath += ".pxh"
        previous_store = self.project_store
        store = ProjectStore(filepath)
        self.project_store = store
        self.history.attach_project_store(store, load_existing=False)
        self.technology_manager.attach_project_store(store, load_existing=False)
        store.save_scope(self.config.get_scope())
        if hasattr(self, 'sitemap_tab'):
            for (target_type, target_key), content in self.sitemap_tab.export_memory_notes().items():
                store.set_note(target_type, target_key, content)
            self.sitemap_tab.clear_memory_notes()
            self.sitemap_tab.set_project_store(store)
            self.sitemap_tab.refresh_sitemap()
        if previous_store is not None:
            previous_store.close()
        self._update_window_title()
        QMessageBox.information(self, "Projeto", f"Projeto salvo em:\n{filepath}")

    def _close_project(self, silent: bool = False):
        if self.project_store is None:
            return
        try:
            self.project_store.save_scope(self.config.get_scope())
        except Exception:
            pass
        self.history.attach_project_store(None)
        self.technology_manager.attach_project_store(None)
        if hasattr(self, 'sitemap_tab'):
            self.sitemap_tab.set_project_store(None)
        self.project_store.close()
        self.project_store = None
        self._update_window_title()
        if not silent:
            QMessageBox.information(self, "Projeto", "Projeto fechado.")

    def _on_rate_limit_updated(self, cfg: dict):
        self.rate_limiter.update_from_dict(cfg)
        if hasattr(self, "dast_tab"):
            self.dast_tab.set_rate_limiter(self.rate_limiter)
        log.info(f"Rate-limit atualizado: {cfg}")

    def _on_session_handler_updated(self, cfg: dict):
        self.session_handler.update_from_dict(cfg)
        if hasattr(self, "dast_tab"):
            self.dast_tab.set_session_handler(self.session_handler)
        log.info("Session Handler atualizado.")

    def _import_api_spec(self):
        from src.core.api_importer import load_api_spec_file

        filepath, _ = QFileDialog.getOpenFileName(
            self,
            "Importar Especificação de API",
            "",
            "API Specs (*.json *.yaml *.yml);;Todos os arquivos (*)",
        )
        if not filepath:
            return
        try:
            result = load_api_spec_file(filepath, start_id=self.history.current_id + 1)
        except Exception as e:
            QMessageBox.critical(self, "Importar API", f"Erro ao importar especificação:\n{e}")
            return

        for entry in result["entries"]:
            self.history.add_raw_request(
                method=entry["method"],
                url=entry["url"],
                host=entry["host"],
                path=entry["path"],
                status=entry["status"],
                request_headers=entry["request_headers"],
                request_body=entry["request_body"],
                response_headers=entry["response_headers"],
                response_body=entry["response_body"],
                vulnerabilities=entry["vulnerabilities"],
                elapsed_ms=entry["elapsed_ms"],
            )

        self.history_tab.refresh_data()
        if hasattr(self, "sitemap_tab"):
            self.sitemap_tab.refresh_sitemap()
        QMessageBox.information(
            self,
            "Importar API",
            f"{result['count']} endpoint(s) importado(s) do formato '{result['format']}'.",
        )

    def _introspect_graphql(self):
        from src.core.graphql_helper import build_graphql_entries, introspect_endpoint

        endpoint_url, ok = QInputDialog.getText(
            self,
            "Introspecção GraphQL",
            "URL do endpoint GraphQL:",
            text="https://alvo.local/graphql",
        )
        if not ok or not endpoint_url.strip():
            return
        result = introspect_endpoint(endpoint_url.strip())
        if not result.get("ok"):
            QMessageBox.warning(self, "GraphQL", f"Falha na introspecção:\n{result.get('error')}")
            return
        schema = result["schema"]
        entries = build_graphql_entries(endpoint_url.strip(), schema, start_id=self.history.current_id + 1)
        for entry in entries:
            self.history.add_raw_request(
                method=entry["method"],
                url=entry["url"],
                host=entry["host"],
                path=entry["path"],
                status=entry["status"],
                request_headers=entry["request_headers"],
                request_body=entry["request_body"],
                response_headers=entry["response_headers"],
                response_body=entry["response_body"],
                vulnerabilities=entry["vulnerabilities"],
                elapsed_ms=entry["elapsed_ms"],
            )
        self.history_tab.refresh_data()
        if hasattr(self, "sitemap_tab"):
            self.sitemap_tab.refresh_sitemap()
        QMessageBox.information(
            self,
            "GraphQL",
            f"Introspecção concluída: {len(schema.get('queries') or [])} query(ies) e "
            f"{len(schema.get('mutations') or [])} mutation(s) adicionadas ao Histórico e Site Map.",
        )

    def _export_sarif(self):
        from src.core.sarif_exporter import export_sarif_file

        entries = self.history.get_persisted_history()
        filepath, _ = QFileDialog.getSaveFileName(
            self,
            "Exportar Achados em SARIF 2.1.0",
            "proxyhunter_findings.sarif",
            "SARIF (*.sarif *.json);;Todos os arquivos (*)",
        )
        if not filepath:
            return
        try:
            export_sarif_file(entries, filepath)
            QMessageBox.information(self, "Exportar SARIF", f"Arquivo SARIF salvo em:\n{filepath}")
        except Exception as e:
            QMessageBox.critical(self, "Exportar SARIF", f"Erro ao exportar SARIF:\n{e}")

    # --- Processamento de Eventos da UI ---
    def _process_ui_queue(self):
        """Verifica a fila de eventos e emite um sinal para a thread principal."""
        processed = 0
        try:
            while processed < 200:
                message = self.ui_queue.get_nowait()
                processed += 1
                self._handle_ui_update(message)
        except queue.Empty:
            pass

    def _handle_ui_update(self, message):
        """Recebe o sinal e atualiza a UI na thread principal."""
        msg_type = message.get("type")
        data = message.get("data")
        if (
            isinstance(msg_type, str)
            and (
                msg_type.startswith("automation_")
                or msg_type in (
                    "browser_launch_ready",
                    "browser_launch_error",
                    "browser_closed",
                    "browser_navigation_ready",
                    "browser_navigation_error",
                )
            )
            and hasattr(self, 'browser_automation_tab')
        ):
            self.browser_automation_tab.handle_ui_update(message)

        if msg_type == "new_history_entry":
            # Adiciona ao histórico thread-safely na thread principal
            self.history_tab.add_history_entry(data)
            self._sitemap_dirty = True
            if hasattr(self, 'campaign_tab'):
                self.campaign_tab.add_captured_entry(data)
            # Atualiza a lista de vulnerabilidades se houver vulnerabilidades detectadas (passivas)
            if data.get('vulnerabilities'):
                self.scanner_tab.refresh_vulnerabilities()
        elif msg_type == "intercepted_request":
            self.intercept_tab.display_request(data)
            self._show_tab(self.intercept_tab)
        elif msg_type == "update_spider_stats":
            if hasattr(self, 'spider_tab'):
                self.spider_tab.apply_stats(data)
        elif msg_type == "update_websocket_list":
            if hasattr(self, 'websocket_tab'):
                self.websocket_tab._update_websocket_list()
        elif msg_type == "refresh_vulnerabilities":
            # Sinal explícito para atualizar vulnerabilidades (ex: após scan ativo)
            self.scanner_tab.refresh_vulnerabilities()
        elif msg_type == "refresh_cookies":
            if hasattr(self, 'cookie_jar_tab'):
                self.cookie_jar_tab._refresh_cookie_views()
        elif msg_type == "browser_install_start":
            self.control_widget.set_browser_installing()
        elif msg_type == "browser_install_finish":
            self.control_widget.set_browser_launching()
        elif msg_type == "browser_launch_ready":
            self.control_widget.set_browser_running()
        elif msg_type in ("browser_launch_error", "browser_closed"):
            self.control_widget.set_browser_idle(self.proxy_running)

    # --- Lógica da Aba de Interceptação ---
    def toggle_intercept(self):
        """Alterna o estado de interceptação manual."""
        if not self.proxy_running:
            QMessageBox.warning(self, "Aviso", "Inicie o proxy primeiro.")
            self.intercept_tab.set_intercept_state(False)
            return

        is_enabled = self.config.toggle_intercept()
        self.intercept_tab.set_intercept_state(is_enabled)
        log.info(f"Interceptação manual alterada para: {is_enabled}")

    def forward_request(self, modified_data: dict):
        """Envia a requisição interceptada (com possíveis modificações)."""
        response_data = {
            'action': 'forward',
            **modified_data
        }
        self.config.add_intercept_response(response_data)
        self.intercept_tab.reset_ui()
        log.info("Requisição interceptada enviada (forward).")

    def drop_request(self):
        """Cancela a requisição interceptada."""
        response_data = {
            'action': 'drop',
            'intercept_id': self.intercept_tab.get_intercept_id(),
        }
        self.config.add_intercept_response(response_data)
        self.intercept_tab.reset_ui()
        log.info("Requisição interceptada cancelada (drop).")

    # --- Lógica da Aba de Histórico ---
    def send_to_repeater(self, entry: dict):
        """Envia uma requisição do histórico para a aba de repetição."""
        log.info(f"Enviando requisição {entry['id']} para o Repeater.")
        self.repeater_tab.set_request_data(entry)
        self._show_tab(self.repeater_tab)

    def send_to_attacker(self, entry: dict):
        """Envia uma requisição do histórico para a aba de attacker."""
        log.info(f"Enviando requisição {entry['id']} para o Attacker.")
        self.attacker_tab.set_request_data(entry)
        self._show_tab(self.attacker_tab)

    def send_to_jwt_editor(self, token: str, entry: dict):
        """Envia um JWT e a entrada da requisição para o editor de JWT."""
        log.info(f"Enviando JWT da requisição {entry['id']} para o Editor de JWT.")
        self.jwt_editor_tab.set_request_data(token, entry)
        self._show_tab(self.jwt_editor_tab)

    def _add_host_to_scope(self, host: str):
        """Adiciona um host à lista de escopo."""
        parsed = urlparse(host) if "://" in host else urlparse(f"//{host}")
        host_only = parsed.hostname or host
        host_with_port = parsed.netloc or host_only
        if not host_only:
            log.warning("Host inválido para escopo.")
            return

        if self.config.add_to_scope(host_only):
            log.info(f"Host '{host_only}' adicionado ao escopo.")
            QMessageBox.information(self, "Escopo", f"Host '{host_only}' adicionado ao escopo.")
        else:
            log.info(f"Host '{host_only}' já está no escopo.")

        # Sempre atualiza a URL inicial do Spider, preservando a porta se existir.
        if hasattr(self, 'spider_tab'):
            self.spider_tab.set_initial_url(host_with_port)

    def _clear_history(self):
        """Limpa o histórico de requisições."""
        # Esvazia a fila de eventos para evitar race conditions
        while not self.ui_queue.empty():
            try:
                self.ui_queue.get_nowait()
            except queue.Empty:
                break

        self.history.clear_history()
        self.history_tab.clear_display()
        log.info("Histórico de requisições limpo.")
        #QMessageBox.information(self, "Sucesso", "Histórico limpo com sucesso!")

    # --- Lógica da Aba de Comparador ---
    def set_comparator_request_1(self, entry: dict):
        """Define a primeira requisição para comparação."""
        log.info(f"Definindo requisição {entry['id']} como Requisição 1 no Comparador.")
        self.comparator_tab.set_comparator_request_1(entry)
        self._show_tab(self.comparator_tab)

    def set_comparator_request_2(self, entry: dict):
        """Define a segunda requisição para comparação."""
        log.info(f"Definindo requisição {entry['id']} como Requisição 2 no Comparador.")
        self.comparator_tab.set_comparator_request_2(entry)
        self._show_tab(self.comparator_tab)

    def compare_request_pair(self, entry1: dict, entry2: dict):
        """Carrega duas requisições diretamente no Comparador e executa o diff."""
        self.comparator_tab.set_comparator_request_1(entry1)
        self.comparator_tab.set_comparator_request_2(entry2)
        self.comparator_tab.compare_requests()
        self._show_tab(self.comparator_tab)

    # --- Lógica do Menu de Relatório ---
    def _open_ai_config_dialog(self):
        """Abre a janela de diálogo para configurar a IA."""
        dialog = AIConfigDialog(self)
        if dialog.exec():
            # A configuração agora é salva pelo próprio diálogo.
            QMessageBox.information(self, "Sucesso", "Configuração da IA salva com sucesso!")
            log.info("Configuração da IA salva com sucesso.")

    def _open_generate_report_dialog(self, use_ai=False):
        """Abre o diálogo para configurar e iniciar a geração de relatórios."""
        # Verifica se há dados para gerar o relatório
        history_count = len(self.history.get_history())
        
        if history_count == 0:
            QMessageBox.warning(
                self, 
                "Aviso", 
                "Não há dados no histórico para gerar um relatório.\n\n"
                "Certifique-se de que:\n"
                "1. O proxy está em execução\n"
                "2. Você capturou algumas requisições HTTP\n"
                "3. Há entradas na aba 'Histórico'"
            )
            return
        
        # Verifica configuração da IA quando solicitado
        if use_ai:
            ai_config = load_ai_config()
            if not ai_config.get("api_key"):
                QMessageBox.warning(
                    self,
                    "Aviso",
                    "A chave de API da IA não está configurada.\n\n"
                    "Por favor, configure-a no menu 'Relatório -> Configurar IA'."
                )
                return

        log.info(f"Abrindo diálogo de geração de relatório ({history_count} entradas no histórico)")
        
        scope_hosts = self.config.get_scope()
        dialog_title = "Gerar Relatório com IA" if use_ai else "Gerar Relatório"
        dialog = GenerateReportDialog(self, scope_hosts=scope_hosts, title=dialog_title)
        if dialog.exec():
            filters = dialog.get_filters()
            self._start_report_generation(filters, use_ai=use_ai)

    def _start_report_generation(self, filters, use_ai=False):
        """Inicia a geração do relatório em uma thread separada."""
        log.info("Iniciando geração de relatório...")
        log.info(f"Filtros aplicados: {filters}")
        
        # 1. Coletar e filtrar os dados
        all_history = self.history.get_history()
        log.info(f"Total de entradas no histórico: {len(all_history)}")
        
        filtered_history = self._filter_history(all_history, filters)
        log.info(f"Entradas após filtro: {len(filtered_history)}")

        if not filtered_history:
            QMessageBox.warning(self, "Aviso", "Nenhum dado do histórico corresponde aos filtros selecionados. Nenhum relatório será gerado.")
            return

        # Dados para o prompt, agora com o histórico filtrado
        vulnerabilities = self._collect_vulnerabilities()
        technologies = self.technology_manager.get_all_data()
        
        log.info(f"Vulnerabilidades coletadas: {len(vulnerabilities)}")
        log.info(f"Tecnologias coletadas: {len(technologies)}")
        
        report_data = {
            "history": filtered_history,
            "vulnerabilities": vulnerabilities,
            "technologies": technologies
        }

        # 2. Configurar e iniciar o worker
        if use_ai:
            ai_config = load_ai_config()
            log.info(f"API Key configurada: {'Sim' if ai_config.get('api_key') else 'Não'}")
            log.info(f"Modelo: {ai_config.get('model')}")

            report_generator = AIReportGenerator(api_key=ai_config['api_key'], model_name=ai_config['model'])
            prompt = ai_config['prompt']
        else:
            report_generator = LocalReportGenerator()
            prompt = ""

        self.report_worker = ReportWorker(report_generator, report_data, prompt)
        self.report_worker.report_finished.connect(self._on_report_finished)
        self.report_worker.report_error.connect(self._on_report_error)
        self.report_worker.start()
        
        QMessageBox.information(self, "Gerando Relatório", "A geração do relatório foi iniciada. Você será notificado quando estiver concluída.")
        log.info("Worker de geração iniciado.")

    def _on_report_finished(self, filepath):
        """Chamado quando o relatório é gerado com sucesso."""
        log.info(f"Relatório salvo em: {filepath}")
        QMessageBox.information(self, "Sucesso", f"Relatório gerado e salvo com sucesso em:\n{filepath}")

    def _on_report_error(self, error_message):
        """Chamado quando ocorre um erro na geração do relatório."""
        log.error(f"Erro ao gerar relatório: {error_message}")
        QMessageBox.critical(self, "Erro", f"Ocorreu um erro ao gerar o relatório:\n{error_message}")

    def _filter_history(self, history, filters):
        """Filtra o histórico de requisições com base nos critérios fornecidos."""
        return filter_history_entries(history, filters)

    def _collect_vulnerabilities(self):
        """Coleta todas as vulnerabilidades do histórico de requisições."""
        vulnerabilities_dict = collect_vulnerabilities_from_history(self.history.get_history())
        log.info(f"Vulnerabilidades agrupadas por tipo: {list(vulnerabilities_dict.keys())}")
        return vulnerabilities_dict

    def _show_about_dialog(self):
        """Mostra o diálogo com informações sobre o software."""
        # Importar o AboutTab aqui para evitar problemas de ciclo de importação
        from src.ui.tabs.about_tab import AboutTab
        
        # Criar um diálogo com o conteúdo do AboutTab
        dialog = QDialog(self)
        dialog.setWindowTitle("Sobre o ProxyHunter")
        dialog.setGeometry(200, 200, 800, 600)
        
        # Criar uma instância do AboutTab e adicioná-la ao diálogo
        about_tab = AboutTab()
        
        # Layout para o diálogo
        layout = QVBoxLayout(dialog)
        layout.addWidget(about_tab)
        
        # Botão de fechar
        close_button = QPushButton("Fechar")
        close_button.clicked.connect(dialog.close)
        layout.addWidget(close_button)
        
        dialog.exec()
