"""
Persistência de workspace de projeto do ProxyHunter em SQLite (.pxh).
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set


SCHEMA_VERSION = "1"


def _now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _timestamp_to_iso(value: Any) -> str:
    if isinstance(value, datetime):
        return value.isoformat(timespec="seconds")
    if value:
        return str(value)
    return _now_iso()


def _safe_json_loads(raw: Optional[str], default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return default


def _json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


class ProjectStore:
    """Armazena histórico completo, escopo, tecnologias, notas e metadados de um projeto."""

    def __init__(self, db_path: str, name: Optional[str] = None):
        self.db_path = str(db_path)
        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._initialize_db(name=name)

    def __enter__(self) -> "ProjectStore":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _initialize_db(self, name: Optional[str] = None) -> None:
        with self._lock:
            cursor = self.conn.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA synchronous=NORMAL;")

            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS project_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS scope_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pattern TEXT NOT NULL UNIQUE,
                    include INTEGER NOT NULL DEFAULT 1
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS history_entries (
                    id INTEGER PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    host TEXT NOT NULL,
                    method TEXT NOT NULL,
                    url TEXT NOT NULL,
                    path TEXT NOT NULL,
                    status INTEGER NOT NULL DEFAULT 0,
                    elapsed_ms INTEGER,
                    request_headers_json TEXT NOT NULL,
                    request_body TEXT NOT NULL,
                    request_body_meta_json TEXT NOT NULL,
                    response_headers_json TEXT NOT NULL,
                    response_body TEXT NOT NULL,
                    response_body_meta_json TEXT NOT NULL,
                    vulnerabilities_json TEXT NOT NULL
                )
                """
            )
            cursor.execute(
                "CREATE INDEX IF NOT EXISTS idx_history_host_path ON history_entries(host, path)"
            )
            cursor.execute(
                "CREATE INDEX IF NOT EXISTS idx_history_method ON history_entries(method)"
            )
            cursor.execute(
                "CREATE INDEX IF NOT EXISTS idx_history_status ON history_entries(status)"
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS technologies (
                    host TEXT NOT NULL,
                    technology TEXT NOT NULL,
                    PRIMARY KEY (host, technology)
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS notes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_type TEXT NOT NULL,
                    target_key TEXT NOT NULL,
                    content TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(target_type, target_key)
                )
                """
            )

            now = _now_iso()
            default_name = name or Path(self.db_path).stem or "ProxyHunter Project"
            defaults = {
                "schema_version": SCHEMA_VERSION,
                "name": default_name,
                "created_at": now,
                "updated_at": now,
                "description": "",
            }
            for key, value in defaults.items():
                cursor.execute(
                    "INSERT OR IGNORE INTO project_meta (key, value) VALUES (?, ?)",
                    (key, value),
                )
            if name is not None:
                cursor.execute(
                    "INSERT OR REPLACE INTO project_meta (key, value) VALUES (?, ?)",
                    ("name", name),
                )
                cursor.execute(
                    "INSERT OR REPLACE INTO project_meta (key, value) VALUES (?, ?)",
                    ("updated_at", now),
                )
            self.conn.commit()

    def _touch_updated_at(self, cursor: sqlite3.Cursor) -> None:
        cursor.execute(
            "INSERT OR REPLACE INTO project_meta (key, value) VALUES (?, ?)",
            ("updated_at", _now_iso()),
        )

    def get_metadata(self) -> Dict[str, Any]:
        with self._lock:
            rows = self.conn.execute("SELECT key, value FROM project_meta").fetchall()
            return {row["key"]: row["value"] for row in rows}

    def set_metadata(self, key: str, value: str) -> None:
        with self._lock:
            cursor = self.conn.cursor()
            cursor.execute(
                "INSERT OR REPLACE INTO project_meta (key, value) VALUES (?, ?)",
                (str(key), str(value)),
            )
            if key != "updated_at":
                self._touch_updated_at(cursor)
            self.conn.commit()

    @staticmethod
    def _entry_to_row(entry: Dict[str, Any]):
        entry_id = int(entry["id"]) if entry.get("id") is not None else None
        req_body = entry.get("request_body", "")
        if isinstance(req_body, bytes):
            req_body = req_body.decode("utf-8", errors="replace")
        resp_body = entry.get("response_body", "")
        if isinstance(resp_body, bytes):
            resp_body = resp_body.decode("utf-8", errors="replace")

        return (
            entry_id,
            _timestamp_to_iso(entry.get("timestamp")),
            str(entry.get("host") or ""),
            str(entry.get("method") or ""),
            str(entry.get("url") or ""),
            str(entry.get("path") or ""),
            int(entry.get("status") or 0),
            entry.get("elapsed_ms"),
            _json_dumps(entry.get("request_headers") or {}),
            str(req_body or ""),
            _json_dumps(entry.get("request_body_meta") or {}),
            _json_dumps(entry.get("response_headers") or {}),
            str(resp_body or ""),
            _json_dumps(entry.get("response_body_meta") or {}),
            _json_dumps(entry.get("vulnerabilities") or []),
        )

    @staticmethod
    def _row_to_entry(row: sqlite3.Row) -> Dict[str, Any]:
        ts_raw = row["timestamp"]
        try:
            ts_value: Any = datetime.fromisoformat(ts_raw)
        except (TypeError, ValueError):
            ts_value = ts_raw

        entry: Dict[str, Any] = {
            "id": row["id"],
            "timestamp": ts_value,
            "host": row["host"],
            "method": row["method"],
            "url": row["url"],
            "path": row["path"],
            "status": row["status"],
            "elapsed_ms": row["elapsed_ms"],
            "request_headers": _safe_json_loads(row["request_headers_json"], {}),
            "request_body": row["request_body"],
            "response_headers": _safe_json_loads(row["response_headers_json"], {}),
            "response_body": row["response_body"],
            "vulnerabilities": _safe_json_loads(row["vulnerabilities_json"], []),
        }
        req_meta = _safe_json_loads(row["request_body_meta_json"], {})
        if req_meta:
            entry["request_body_meta"] = req_meta
        resp_meta = _safe_json_loads(row["response_body_meta_json"], {})
        if resp_meta:
            entry["response_body_meta"] = resp_meta
        return entry

    def save_history_entry(self, entry: Dict[str, Any]) -> int:
        with self._lock:
            cursor = self.conn.cursor()
            row = self._entry_to_row(entry)
            cursor.execute(
                """
                INSERT OR REPLACE INTO history_entries (
                    id, timestamp, host, method, url, path, status, elapsed_ms,
                    request_headers_json, request_body, request_body_meta_json,
                    response_headers_json, response_body, response_body_meta_json,
                    vulnerabilities_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                row,
            )
            self._touch_updated_at(cursor)
            self.conn.commit()
            return int(cursor.lastrowid if row[0] is None else row[0])

    def save_history_bulk(self, entries: Iterable[Dict[str, Any]]) -> int:
        rows = [self._entry_to_row(entry) for entry in entries]
        if not rows:
            return 0
        with self._lock:
            cursor = self.conn.cursor()
            cursor.executemany(
                """
                INSERT OR REPLACE INTO history_entries (
                    id, timestamp, host, method, url, path, status, elapsed_ms,
                    request_headers_json, request_body, request_body_meta_json,
                    response_headers_json, response_body, response_body_meta_json,
                    vulnerabilities_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            self._touch_updated_at(cursor)
            self.conn.commit()
            return len(rows)

    def update_entry_vulnerabilities(self, entry_id: int, vulnerabilities: List[Any]) -> bool:
        with self._lock:
            cursor = self.conn.cursor()
            cursor.execute(
                "UPDATE history_entries SET vulnerabilities_json = ? WHERE id = ?",
                (_json_dumps(vulnerabilities or []), int(entry_id)),
            )
            changed = cursor.rowcount > 0
            if changed:
                self._touch_updated_at(cursor)
            self.conn.commit()
            return changed

    def list_history(
        self,
        limit: Optional[int] = None,
        offset: int = 0,
        host: Optional[str] = None,
        method: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if host:
            clauses.append("host = ?")
            params.append(host)
        if method:
            clauses.append("UPPER(method) = ?")
            params.append(method.upper())

        query = "SELECT * FROM history_entries"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY id ASC"

        if limit is not None:
            query += " LIMIT ? OFFSET ?"
            params.extend([int(limit), max(0, int(offset))])
        elif offset:
            query += " LIMIT -1 OFFSET ?"
            params.append(max(0, int(offset)))

        with self._lock:
            rows = self.conn.execute(query, params).fetchall()
            return [self._row_to_entry(row) for row in rows]

    def count_history(self) -> int:
        with self._lock:
            row = self.conn.execute("SELECT COUNT(*) AS cnt FROM history_entries").fetchone()
            return int(row["cnt"]) if row else 0

    def get_max_history_id(self) -> int:
        with self._lock:
            row = self.conn.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM history_entries").fetchone()
            return int(row["max_id"]) if row else 0

    def get_history_entry(self, entry_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM history_entries WHERE id = ?",
                (int(entry_id),),
            ).fetchone()
            return self._row_to_entry(row) if row else None

    def clear_history(self) -> None:
        with self._lock:
            cursor = self.conn.cursor()
            cursor.execute("DELETE FROM history_entries")
            self._touch_updated_at(cursor)
            self.conn.commit()

    def save_scope(self, scope: Iterable[str]) -> None:
        cleaned = []
        seen = set()
        for item in scope or []:
            pattern = str(item).strip()
            if pattern and pattern not in seen:
                seen.add(pattern)
                cleaned.append(pattern)

        with self._lock:
            cursor = self.conn.cursor()
            cursor.execute("DELETE FROM scope_rules")
            cursor.executemany(
                "INSERT OR IGNORE INTO scope_rules (pattern, include) VALUES (?, 1)",
                [(p,) for p in cleaned],
            )
            self._touch_updated_at(cursor)
            self.conn.commit()

    def load_scope(self) -> List[str]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT pattern FROM scope_rules WHERE include = 1 ORDER BY id ASC"
            ).fetchall()
            return [row["pattern"] for row in rows]

    def add_technology(self, host: str, technology: str) -> None:
        host = str(host or "").strip()
        technology = str(technology or "").strip()
        if not host or not technology:
            return
        with self._lock:
            cursor = self.conn.cursor()
            cursor.execute(
                "INSERT OR IGNORE INTO technologies (host, technology) VALUES (?, ?)",
                (host, technology),
            )
            self._touch_updated_at(cursor)
            self.conn.commit()

    def save_technologies(self, data: Dict[str, Iterable[str]]) -> None:
        rows = []
        for host, techs in (data or {}).items():
            host_str = str(host or "").strip()
            if not host_str:
                continue
            for tech in techs or []:
                tech_str = str(tech or "").strip()
                if tech_str:
                    rows.append((host_str, tech_str))

        with self._lock:
            cursor = self.conn.cursor()
            cursor.execute("DELETE FROM technologies")
            if rows:
                cursor.executemany(
                    "INSERT OR IGNORE INTO technologies (host, technology) VALUES (?, ?)",
                    rows,
                )
            self._touch_updated_at(cursor)
            self.conn.commit()

    def load_technologies(self) -> Dict[str, Set[str]]:
        result: Dict[str, Set[str]] = {}
        with self._lock:
            rows = self.conn.execute(
                "SELECT host, technology FROM technologies ORDER BY host ASC, technology ASC"
            ).fetchall()
            for row in rows:
                result.setdefault(row["host"], set()).add(row["technology"])
        return result

    def clear_technologies(self) -> None:
        with self._lock:
            cursor = self.conn.cursor()
            cursor.execute("DELETE FROM technologies")
            self._touch_updated_at(cursor)
            self.conn.commit()

    def set_note(self, target_type: str, target_key: str, content: str) -> None:
        target_type = str(target_type or "project").strip().lower()
        target_key = str(target_key or "").strip()
        now = _now_iso()
        with self._lock:
            cursor = self.conn.cursor()
            cursor.execute(
                """
                INSERT INTO notes (target_type, target_key, content, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(target_type, target_key)
                DO UPDATE SET content = excluded.content, updated_at = excluded.updated_at
                """,
                (target_type, target_key, str(content or ""), now),
            )
            self._touch_updated_at(cursor)
            self.conn.commit()

    def get_note(self, target_type: str, target_key: str) -> str:
        target_type = str(target_type or "project").strip().lower()
        target_key = str(target_key or "").strip()
        with self._lock:
            row = self.conn.execute(
                "SELECT content FROM notes WHERE target_type = ? AND target_key = ?",
                (target_type, target_key),
            ).fetchone()
            return row["content"] if row else ""

    def list_notes(self, target_type: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            if target_type:
                rows = self.conn.execute(
                    "SELECT target_type, target_key, content, updated_at FROM notes WHERE target_type = ? ORDER BY target_key ASC",
                    (str(target_type).strip().lower(),),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT target_type, target_key, content, updated_at FROM notes ORDER BY target_type ASC, target_key ASC"
                ).fetchall()
            return [dict(row) for row in rows]

    def delete_note(self, target_type: str, target_key: str) -> bool:
        target_type = str(target_type or "project").strip().lower()
        target_key = str(target_key or "").strip()
        with self._lock:
            cursor = self.conn.cursor()
            cursor.execute(
                "DELETE FROM notes WHERE target_type = ? AND target_key = ?",
                (target_type, target_key),
            )
            deleted = cursor.rowcount > 0
            if deleted:
                self._touch_updated_at(cursor)
            self.conn.commit()
            return deleted

    def get_summary(self) -> Dict[str, Any]:
        with self._lock:
            meta = self.get_metadata()
            history_count = self.count_history()
            hosts_row = self.conn.execute(
                "SELECT COUNT(DISTINCT host) AS cnt FROM history_entries WHERE host != ''"
            ).fetchone()
            tech_row = self.conn.execute("SELECT COUNT(*) AS cnt FROM technologies").fetchone()
            notes_row = self.conn.execute("SELECT COUNT(*) AS cnt FROM notes").fetchone()
            vuln_rows = self.conn.execute("SELECT vulnerabilities_json FROM history_entries").fetchall()

            vulnerabilities_count = 0
            for row in vuln_rows:
                vulns = _safe_json_loads(row["vulnerabilities_json"], [])
                if isinstance(vulns, list):
                    vulnerabilities_count += len(vulns)

            return {
                "name": meta.get("name", Path(self.db_path).stem),
                "db_path": self.db_path,
                "schema_version": meta.get("schema_version", SCHEMA_VERSION),
                "created_at": meta.get("created_at", ""),
                "updated_at": meta.get("updated_at", ""),
                "history_count": history_count,
                "hosts_count": int(hosts_row["cnt"]) if hosts_row else 0,
                "vulnerabilities_count": vulnerabilities_count,
                "technologies_count": int(tech_row["cnt"]) if tech_row else 0,
                "notes_count": int(notes_row["cnt"]) if notes_row else 0,
                "scope": self.load_scope(),
            }

    def close(self) -> None:
        with self._lock:
            if self.conn:
                self.conn.close()
                self.conn = None
