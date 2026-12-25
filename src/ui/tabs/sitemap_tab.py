"""
Aba de Site Map hierárquico (host → pasta → endpoint) e anotações do analista.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QAction
from PySide6.QtWidgets import (
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from src.core.history import RequestHistory
from src.core.sitemap import build_sitemap
from src.core.technology_manager import TechnologyManager


class SiteMapTab(QWidget):
    """Exibe árvore de endpoints capturados, requisições por nó e anotações persistidas."""

    send_to_repeater_requested = Signal(dict)
    send_to_attacker_requested = Signal(dict)
    scan_requested = Signal(dict)
    batch_scan_requested = Signal(list, str)

    def __init__(
        self,
        history: RequestHistory,
        technology_manager: TechnologyManager,
        project_store=None,
    ):
        super().__init__()
        self.history = history
        self.technology_manager = technology_manager
        self.project_store = project_store
        self._memory_notes: Dict[Tuple[str, str], str] = {}
        self._current_note_target: Tuple[str, str] = ("project", "default")
        self._entries_by_id: Dict[int, Dict[str, Any]] = {}
        self._last_sitemap: Dict[str, Any] = {"hosts": {}, "stats": {}}

        self._setup_ui()
        self.refresh_sitemap()

    def _setup_ui(self) -> None:
        main_layout = QVBoxLayout(self)

        top_bar = QHBoxLayout()
        top_bar.addWidget(QLabel("Filtro:"))
        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("Filtrar por host, rota ou parâmetro...")
        self.filter_input.textChanged.connect(self._render_tree)
        top_bar.addWidget(self.filter_input)

        refresh_btn = QPushButton("Atualizar")
        refresh_btn.clicked.connect(self.refresh_sitemap)
        top_bar.addWidget(refresh_btn)

        scan_branch_btn = QPushButton("Escanear Ramo Selecionado")
        scan_branch_btn.setToolTip(
            "Envia todas as rotas testáveis do host ou pasta selecionada na árvore para o Scanner Ativo."
        )
        scan_branch_btn.clicked.connect(self._scan_selected_tree_node)
        top_bar.addWidget(scan_branch_btn)

        self.stats_label = QLabel("Hosts: 0 | Endpoints: 0 | Reqs: 0 | Achados: 0")
        top_bar.addWidget(self.stats_label)
        main_layout.addLayout(top_bar)

        h_splitter = QSplitter(Qt.Orientation.Horizontal)
        main_layout.addWidget(h_splitter)

        # Painel esquerdo: árvore do Site Map
        tree_group = QGroupBox("Árvore de Endpoints")
        tree_layout = QVBoxLayout(tree_group)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Recurso", "Métodos", "Parâmetros", "Reqs", "Achados"])
        header = self.tree.header()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.tree.itemSelectionChanged.connect(self._on_tree_selection_changed)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._show_tree_context_menu)
        tree_layout.addWidget(self.tree)
        h_splitter.addWidget(tree_group)

        # Painel direito: requisições do nó + anotações
        v_splitter = QSplitter(Qt.Orientation.Vertical)
        h_splitter.addWidget(v_splitter)

        req_group = QGroupBox("Requisições do Recurso Selecionado")
        req_layout = QVBoxLayout(req_group)
        self.requests_table = QTableWidget(0, 5)
        self.requests_table.setHorizontalHeaderLabels(["ID", "Método", "Status", "URL", "Achados"])
        req_header = self.requests_table.horizontalHeader()
        req_header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        req_header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        req_header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        req_header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        req_header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.requests_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.requests_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.requests_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.requests_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.requests_table.customContextMenuRequested.connect(self._show_request_context_menu)
        req_layout.addWidget(self.requests_table)
        v_splitter.addWidget(req_group)

        notes_group = QGroupBox("Anotações do Analista")
        notes_layout = QVBoxLayout(notes_group)
        self.note_target_label = QLabel("Alvo: Projeto")
        notes_layout.addWidget(self.note_target_label)

        self.note_editor = QTextEdit()
        self.note_editor.setPlaceholderText("Registre observações sobre o projeto, host ou endpoint selecionado...")
        notes_layout.addWidget(self.note_editor)

        save_note_btn = QPushButton("Salvar Anotação")
        save_note_btn.clicked.connect(self._save_current_note)
        notes_layout.addWidget(save_note_btn)
        v_splitter.addWidget(notes_group)

        h_splitter.setSizes([450, 550])
        v_splitter.setSizes([360, 220])
        self._load_note_for_target("project", "default")

    def set_project_store(self, store) -> None:
        """Atualiza a referência ao ProjectStore ativo."""
        self.project_store = store
        target_type, target_key = self._current_note_target
        self._load_note_for_target(target_type, target_key)

    def export_memory_notes(self) -> Dict[Tuple[str, str], str]:
        """Retorna cópia das anotações mantidas em memória antes de anexar projeto."""
        return dict(self._memory_notes)

    def clear_memory_notes(self) -> None:
        self._memory_notes.clear()

    def refresh_sitemap(self) -> None:
        """Reconstrói o Site Map usando o histórico persistido (ou memória) e tecnologias."""
        entries = self.history.get_persisted_history()
        self._entries_by_id = {int(e["id"]): e for e in entries if e.get("id") is not None}
        technologies = self.technology_manager.get_all_data()
        self._last_sitemap = build_sitemap(entries, technologies=technologies)

        stats = self._last_sitemap.get("stats") or {}
        self.stats_label.setText(
            f"Hosts: {stats.get('hosts', 0)} | "
            f"Endpoints: {stats.get('endpoints', 0)} | "
            f"Reqs: {stats.get('requests', 0)} | "
            f"Achados: {stats.get('vulnerabilities', 0)}"
        )
        self._render_tree()

    def _node_matches_filter(self, node: Dict[str, Any], needle: str) -> bool:
        if not needle:
            return True
        haystack_parts = [
            str(node.get("name", "")),
            str(node.get("host_key", "")),
            str(node.get("full_path", "")),
            " ".join(node.get("parameters") or []),
            " ".join(node.get("methods") or []),
        ]
        if needle in " ".join(haystack_parts).lower():
            return True
        return any(self._node_matches_filter(child, needle) for child in (node.get("children") or {}).values())

    def _render_tree(self) -> None:
        selected_key = None
        current_items = self.tree.selectedItems()
        if current_items:
            meta = current_items[0].data(0, Qt.ItemDataRole.UserRole) or {}
            selected_key = (meta.get("host_key"), meta.get("full_path"))

        self.tree.clear()
        needle = self.filter_input.text().strip().lower()
        hosts = self._last_sitemap.get("hosts") or {}
        item_to_reselect: Optional[QTreeWidgetItem] = None

        for host_key, host_node in hosts.items():
            if not self._node_matches_filter(host_node, needle):
                continue
            host_item = self._make_tree_item(host_node, is_host=True)
            self.tree.addTopLevelItem(host_item)
            if selected_key == (host_node.get("host_key"), host_node.get("full_path")):
                item_to_reselect = host_item

            reselected = self._populate_children(host_item, host_node.get("children") or {}, needle, selected_key)
            if reselected is not None:
                item_to_reselect = reselected
            host_item.setExpanded(True)

        if item_to_reselect is not None:
            self.tree.setCurrentItem(item_to_reselect)

    def _populate_children(
        self,
        parent_item: QTreeWidgetItem,
        children: Dict[str, Dict[str, Any]],
        needle: str,
        selected_key,
    ) -> Optional[QTreeWidgetItem]:
        found: Optional[QTreeWidgetItem] = None
        for _, child_node in children.items():
            if not self._node_matches_filter(child_node, needle):
                continue
            child_item = self._make_tree_item(child_node, is_host=False)
            parent_item.addChild(child_item)
            if selected_key == (child_node.get("host_key"), child_node.get("full_path")):
                found = child_item
            nested = self._populate_children(child_item, child_node.get("children") or {}, needle, selected_key)
            if nested is not None:
                found = nested
            if needle:
                child_item.setExpanded(True)
        return found

    @staticmethod
    def _make_tree_item(node: Dict[str, Any], is_host: bool = False) -> QTreeWidgetItem:
        methods = ", ".join(node.get("methods") or [])
        params = ", ".join(node.get("parameters") or [])
        req_count = str(node.get("total_request_count", 0))
        vuln_count = str(node.get("total_vuln_count", 0))
        label = node.get("host_key", node.get("name", "")) if is_host else node.get("name", "")
        item = QTreeWidgetItem([label, methods, params, req_count, vuln_count])
        item.setData(
            0,
            Qt.ItemDataRole.UserRole,
            {
                "is_host": is_host,
                "host_key": node.get("host_key", ""),
                "full_path": node.get("full_path", "/"),
                "request_ids": list(node.get("request_ids") or []),
                "subtree_request_ids": SiteMapTab._collect_subtree_request_ids(node),
            },
        )
        return item

    @staticmethod
    def _collect_subtree_request_ids(node: Dict[str, Any]) -> List[int]:
        ids = list(node.get("request_ids") or [])
        for child in (node.get("children") or {}).values():
            ids.extend(SiteMapTab._collect_subtree_request_ids(child))
        return ids

    def _on_tree_selection_changed(self) -> None:
        items = self.tree.selectedItems()
        if not items:
            self.requests_table.setRowCount(0)
            self._load_note_for_target("project", "default")
            return

        meta = items[0].data(0, Qt.ItemDataRole.UserRole) or {}
        host_key = meta.get("host_key", "")
        full_path = meta.get("full_path", "/")
        req_ids = meta.get("request_ids") or meta.get("subtree_request_ids") or []
        if meta.get("is_host"):
            req_ids = meta.get("subtree_request_ids") or []
            self._load_note_for_target("host", host_key)
        else:
            self._load_note_for_target("endpoint", f"{host_key}{full_path}")

        entries = [self._entries_by_id[rid] for rid in req_ids if rid in self._entries_by_id]
        self.requests_table.setRowCount(len(entries))
        for row, entry in enumerate(entries):
            id_item = QTableWidgetItem(str(entry.get("id", "")))
            id_item.setData(Qt.ItemDataRole.UserRole, entry)
            self.requests_table.setItem(row, 0, id_item)
            self.requests_table.setItem(row, 1, QTableWidgetItem(str(entry.get("method", ""))))
            self.requests_table.setItem(row, 2, QTableWidgetItem(str(entry.get("status", ""))))
            self.requests_table.setItem(row, 3, QTableWidgetItem(str(entry.get("url", ""))))
            vulns = entry.get("vulnerabilities") or []
            self.requests_table.setItem(row, 4, QTableWidgetItem(str(len(vulns))))

    def _scan_selected_tree_node(self) -> None:
        items = self.tree.selectedItems()
        if not items:
            QMessageBox.information(self, "Site Map", "Selecione um host ou pasta na árvore primeiro.")
            return
        meta = items[0].data(0, Qt.ItemDataRole.UserRole) or {}
        req_ids = meta.get("subtree_request_ids") or meta.get("request_ids") or []
        entries = [self._entries_by_id[rid] for rid in req_ids if rid in self._entries_by_id]
        label = meta.get("host_key", "Site Map")
        if not meta.get("is_host") and meta.get("full_path"):
            label = f"{label}{meta['full_path']}"
        self.batch_scan_requested.emit(entries, f"Site Map ({label})")

    def _show_tree_context_menu(self, pos) -> None:
        item = self.tree.itemAt(pos)
        if not item:
            return
        self.tree.setCurrentItem(item)
        menu = QMenu(self)
        act_scan_branch = QAction("Escanear Ativamente este Host/Ramo", self)
        act_scan_branch.triggered.connect(self._scan_selected_tree_node)
        menu.addAction(act_scan_branch)
        menu.exec(self.tree.viewport().mapToGlobal(pos))

    def _selected_request_entry(self) -> Optional[Dict[str, Any]]:
        row = self.requests_table.currentRow()
        if row < 0:
            return None
        item = self.requests_table.item(row, 0)
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def _show_request_context_menu(self, pos) -> None:
        entry = self._selected_request_entry()
        if not entry:
            return
        menu = QMenu(self)
        act_rep = QAction("Enviar para Repetição", self)
        act_rep.triggered.connect(lambda: self.send_to_repeater_requested.emit(entry))
        menu.addAction(act_rep)

        act_att = QAction("Enviar para o Attacker", self)
        act_att.triggered.connect(lambda: self.send_to_attacker_requested.emit(entry))
        menu.addAction(act_att)

        act_scan = QAction("Escanear no Scanner", self)
        act_scan.triggered.connect(lambda: self.scan_requested.emit(entry))
        menu.addAction(act_scan)

        menu.exec(self.requests_table.viewport().mapToGlobal(pos))

    def _load_note_for_target(self, target_type: str, target_key: str) -> None:
        self._current_note_target = (target_type, target_key)
        if target_type == "project":
            self.note_target_label.setText("Alvo: Projeto")
        elif target_type == "host":
            self.note_target_label.setText(f"Alvo: Host ({target_key})")
        else:
            self.note_target_label.setText(f"Alvo: Endpoint ({target_key})")

        if self.project_store is not None:
            text = self.project_store.get_note(target_type, target_key)
        else:
            text = self._memory_notes.get((target_type, target_key), "")
        self.note_editor.setPlainText(text)

    def _save_current_note(self) -> None:
        target_type, target_key = self._current_note_target
        content = self.note_editor.toPlainText()
        if self.project_store is not None:
            self.project_store.set_note(target_type, target_key, content)
            QMessageBox.information(self, "Anotação", "Anotação salva no projeto.")
        else:
            self._memory_notes[(target_type, target_key)] = content
            QMessageBox.information(
                self,
                "Anotação",
                "Anotação mantida em memória. Salve um projeto (.pxh) para persistir em disco.",
            )
