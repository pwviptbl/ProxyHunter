"""
Laboratório QA vulnerável local (somente loopback 127.0.0.1:5050) para validar
de ponta a ponta todos os módulos do ProxyHunter (DAST, OpenAPI, GraphQL,
RBAC Policy Check, Session Handler, Entropia de Tokens e Plugins Passivos).

ATENÇÃO: Aplicação intencionalmente vulnerável apenas para testes locais
defensivos. Nunca exponha em rede pública ou fora de 127.0.0.1.
"""
from __future__ import annotations

import atexit
import os
import secrets
import shutil
import sqlite3
import tempfile
from typing import Optional

from flask import (
    Flask,
    Response,
    g,
    jsonify,
    make_response,
    redirect,
    render_template_string,
    request,
)


def _init_temp_db(db_path: str) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("DROP TABLE IF EXISTS users")
        conn.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password TEXT, role TEXT)"
        )
        conn.execute(
            "INSERT INTO users (username, password, role) VALUES ('admin', 'admin123', 'admin')"
        )
        conn.execute(
            "INSERT INTO users (username, password, role) VALUES ('user', 'user123', 'user')"
        )
        conn.commit()
    finally:
        conn.close()


def _init_temp_files(files_dir: str) -> None:
    os.makedirs(files_dir, exist_ok=True)
    welcome_path = os.path.join(files_dir, "welcome.txt")
    secret_path = os.path.join(files_dir, "secret.txt")
    if not os.path.exists(welcome_path):
        with open(welcome_path, "w", encoding="utf-8") as f:
            f.write("Bem-vindo ao ProxyHunter QA Lab.\n")
    if not os.path.exists(secret_path):
        with open(secret_path, "w", encoding="utf-8") as f:
            f.write("CONTEUDO_SECRETO_SOMENTE_QA_LAB\n")


def _build_graphql_schema() -> dict:
    return {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": {"name": "Mutation"},
                "types": [
                    {
                        "kind": "OBJECT",
                        "name": "Query",
                        "fields": [
                            {
                                "name": "user",
                                "args": [
                                    {
                                        "name": "id",
                                        "type": {"kind": "SCALAR", "name": "ID", "ofType": None},
                                    }
                                ],
                                "type": {"kind": "OBJECT", "name": "User", "ofType": None},
                            },
                            {
                                "name": "health",
                                "args": [],
                                "type": {"kind": "SCALAR", "name": "String", "ofType": None},
                            },
                        ],
                    },
                    {
                        "kind": "OBJECT",
                        "name": "Mutation",
                        "fields": [
                            {
                                "name": "updateEmail",
                                "args": [
                                    {
                                        "name": "email",
                                        "type": {"kind": "SCALAR", "name": "String", "ofType": None},
                                    }
                                ],
                                "type": {"kind": "SCALAR", "name": "Boolean", "ofType": None},
                            }
                        ],
                    },
                    {
                        "kind": "OBJECT",
                        "name": "User",
                        "fields": [
                            {
                                "name": "id",
                                "args": [],
                                "type": {"kind": "SCALAR", "name": "ID", "ofType": None},
                            },
                            {
                                "name": "username",
                                "args": [],
                                "type": {"kind": "SCALAR", "name": "String", "ofType": None},
                            },
                        ],
                    },
                ],
            }
        }
    }


def _build_openapi_spec(base_url: str) -> dict:
    return {
        "openapi": "3.0.3",
        "info": {
            "title": "ProxyHunter QA Lab API",
            "version": "1.0.0",
            "description": "Especificação OpenAPI 3.0.3 de laboratório local para validação QA.",
        },
        "servers": [{"url": base_url}],
        "paths": {
            "/search": {
                "get": {
                    "summary": "Pesquisa simples (XSS/SSTI)",
                    "parameters": [
                        {
                            "name": "q",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string", "example": "teste"},
                        }
                    ],
                    "responses": {"200": {"description": "Resultados HTML"}},
                }
            },
            "/view-file": {
                "get": {
                    "summary": "Leitura de arquivo (Path Traversal/LFI)",
                    "parameters": [
                        {
                            "name": "name",
                            "in": "query",
                            "required": True,
                            "schema": {"type": "string", "example": "welcome.txt"},
                        }
                    ],
                    "responses": {"200": {"description": "Conteúdo do arquivo"}},
                }
            },
            "/redirect": {
                "get": {
                    "summary": "Redirecionamento (Open Redirect)",
                    "parameters": [
                        {
                            "name": "next",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string", "example": "/"},
                        }
                    ],
                    "responses": {"302": {"description": "Redirecionamento"}},
                }
            },
            "/api/config": {
                "get": {
                    "summary": "Configuração exposta (secrets fictícios de QA)",
                    "responses": {"200": {"description": "JSON de configuração"}},
                }
            },
            "/api/auth/token": {
                "post": {
                    "summary": "Emissão de token de sessão (Session Handler)",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "username": {"type": "string", "example": "admin"},
                                        "password": {"type": "string", "example": "admin123"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "Token emitido"}},
                }
            },
            "/api/admin/audit": {
                "get": {
                    "summary": "Auditoria administrativa (RBAC correto)",
                    "responses": {
                        "200": {"description": "Log de auditoria"},
                        "403": {"description": "Acesso negado"},
                    },
                }
            },
            "/api/internal/metrics": {
                "get": {
                    "summary": "Métricas internas (RBAC ausente intencional)",
                    "responses": {"200": {"description": "Métricas do sistema"}},
                }
            },
            "/api/tokens/weak": {
                "get": {
                    "summary": "Amostra de tokens sequenciais (WEAK)",
                    "responses": {"200": {"description": "Lista JSON de tokens fracos"}},
                }
            },
            "/api/tokens/strong": {
                "get": {
                    "summary": "Amostra de tokens CSPRNG (STRONG)",
                    "responses": {"200": {"description": "Lista JSON de tokens fortes"}},
                }
            },
        },
    }


def create_qa_lab_app(files_dir: Optional[str] = None) -> Flask:
    """Cria uma instância isolada do QA Lab com SQLite e arquivos temporários."""
    app = Flask(__name__)
    app.config["SECRET_KEY"] = "qa-lab-local-only-not-a-real-secret"
    app.config["TESTING"] = False

    tmpdir = tempfile.mkdtemp(prefix="pxh_qa_lab_")
    db_path = os.path.join(tmpdir, "qa_lab.db")
    _init_temp_db(db_path)

    owns_files_dir = files_dir is None
    active_files_dir = files_dir or os.path.join(tmpdir, "files")
    _init_temp_files(active_files_dir)

    app.config["QA_DB_PATH"] = db_path
    app.config["QA_FILES_DIR"] = active_files_dir
    app.config["QA_TMPDIR"] = tmpdir

    def _cleanup() -> None:
        if os.path.isdir(tmpdir):
            shutil.rmtree(tmpdir, ignore_errors=True)

    if owns_files_dir:
        atexit.register(_cleanup)
    else:
        atexit.register(lambda: os.path.exists(db_path) and os.remove(db_path))

    def get_db() -> sqlite3.Connection:
        db = getattr(g, "_qa_db", None)
        if db is None:
            db = g._qa_db = sqlite3.connect(app.config["QA_DB_PATH"], check_same_thread=False)
            db.row_factory = sqlite3.Row
        return db

    @app.teardown_appcontext
    def close_db(_exc) -> None:
        db = getattr(g, "_qa_db", None)
        if db is not None:
            db.close()

    @app.route("/")
    def index():
        return render_template_string(
            """
            <!doctype html>
            <html lang="pt-BR">
            <head><meta charset="utf-8"><title>ProxyHunter QA Lab</title></head>
            <body>
                <h1>ProxyHunter QA Lab (Loopback Only)</h1>
                <p>Ambiente local de testes para validar DAST, OpenAPI, GraphQL, RBAC, Sessão e Entropia.</p>
                <ul>
                    <li><a href="/login">Login (SQLi Auth Bypass + cookie de sessão)</a></li>
                    <li><a href="/search?q=ola">Search (XSS Refletido + SSTI)</a></li>
                    <li><a href="/view-file?name=welcome.txt">File Viewer (Path Traversal / LFI)</a></li>
                    <li><a href="/redirect?next=/">Redirect (Open Redirect)</a></li>
                    <li><a href="/api/config">API Config (segredos fictícios + X-Debug-Token)</a></li>
                    <li><a href="/api/cors-misconfig">CORS Permissivo (Origin refletido + Credentials)</a></li>
                    <li><a href="/openapi.json">OpenAPI 3.0.3 Spec</a></li>
                    <li><a href="/api/tokens/weak">Tokens Fracos (sequenciais)</a></li>
                    <li><a href="/api/tokens/strong">Tokens Fortes (CSPRNG)</a></li>
                </ul>
            </body>
            </html>
            """
        )

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            db = get_db()
            # VULNERABILIDADE INTENCIONAL (QA): SQL Injection em autenticação
            query = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password = '{password}'"
            try:
                user = db.execute(query).fetchone()
            except sqlite3.Error as exc:
                return f"SQLite error: {exc}", 500

            if user:
                resp = make_response(
                    f"Login efetuado como {user['username']} (role={user['role']}). <a href='/'>Voltar</a>"
                )
                resp.set_cookie("lab_session", f"{user['username']}-{user['id']}")
                return resp
            return "Login falhou. <a href='/login'>Tente novamente</a>", 401

        return render_template_string(
            """
            <h2>Login QA Lab</h2>
            <form method="post" action="/login">
                <input type="hidden" name="_csrf_token" value="lab-csrf-token-123">
                Username: <input type="text" name="username"><br>
                Password: <input type="password" name="password"><br>
                <input type="submit" value="Entrar">
            </form>
            """
        )

    @app.route("/search")
    def search():
        query = request.args.get("q", "")
        # VULNERABILIDADE INTENCIONAL (QA): XSS Refletido + SSTI
        return render_template_string(
            f"""
            <h2>Pesquisa QA Lab</h2>
            <form method="get" action="/search">
                <input type="text" name="q" value="{query}">
                <input type="submit" value="Buscar">
            </form>
            <p>Resultados para: {query}</p>
            """
        )

    @app.route("/view-file")
    def view_file():
        filename = request.args.get("name", "welcome.txt")
        # VULNERABILIDADE INTENCIONAL (QA): Path Traversal / LFI
        file_path = os.path.join(app.config["QA_FILES_DIR"], filename)
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
            return Response(content, mimetype="text/plain")
        except FileNotFoundError:
            return "Arquivo não encontrado.", 404
        except OSError as exc:
            return f"Erro ao ler arquivo: {exc}", 400

    @app.route("/redirect")
    def open_redirect():
        target = request.args.get("next", "/")
        # VULNERABILIDADE INTENCIONAL (QA): Open Redirect sem validação de host
        return redirect(target, code=302)

    @app.route("/api/config")
    def api_config():
        # Segredos estritamente fictícios para teste do scanner passivo e plugins
        fake_google_key = "QA_LAB_DUMMY_GOOGLE_KEY_0123456789abcde"  # 39 chars
        fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJxYS1sYWItZGVtbyJ9.not-a-real-signature"
        payload = {
            "env": "qa-lab",
            "google_api_key": fake_google_key,
            "api_key": "qa-lab-dummy-api-key-not-real",
            "jwt": fake_jwt,
        }
        resp = make_response(jsonify(payload), 200)
        resp.headers["X-Debug-Token"] = "lab-debug-123"
        return resp

    @app.route("/openapi.json")
    def openapi_spec():
        base_url = request.host_url.rstrip("/")
        return jsonify(_build_openapi_spec(base_url))

    @app.route("/graphql", methods=["POST"])
    def graphql_endpoint():
        body = request.get_json(silent=True)
        # Aceita batching (lista de operações) para validar check_graphql_posture
        if isinstance(body, list):
            return jsonify([{"data": {"__typename": "Query"}} for _ in body])
        body = body or {}
        query = str(body.get("query") or "")
        if "__schema" in query or "IntrospectionQuery" in query:
            return jsonify(_build_graphql_schema())
        if "health" in query:
            return jsonify({"data": {"health": "ok"}})
        if "updateEmail" in query:
            return jsonify({"data": {"updateEmail": True}})
        return jsonify({"data": {"user": {"id": "1", "username": "admin"}}})

    @app.route("/api/auth/token", methods=["POST"])
    def auth_token():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            data = request.form or {}
        username = str(data.get("username") or "")
        password = str(data.get("password") or "")

        if username == "admin" and password == "admin123":
            resp = make_response(
                jsonify({"access_token": "lab-admin-token", "token_type": "Bearer", "role": "admin"}),
                200,
            )
            resp.set_cookie("lab_session", "admin-session")
            return resp
        if username == "user" and password == "user123":
            resp = make_response(
                jsonify({"access_token": "lab-user-token", "token_type": "Bearer", "role": "user"}),
                200,
            )
            resp.set_cookie("lab_session", "user-session")
            return resp
        return jsonify({"error": "Credenciais inválidas"}), 401

    @app.route("/api/admin/audit")
    def admin_audit():
        auth = request.headers.get("Authorization", "")
        if auth != "Bearer lab-admin-token":
            return jsonify({"error": "Acesso negado"}), 403
        return jsonify(
            {
                "scope": "admin",
                "events": [
                    {"id": 1, "action": "policy_updated", "actor": "admin"},
                    {"id": 2, "action": "user_created", "actor": "admin"},
                ],
            }
        )

    @app.route("/api/internal/metrics")
    def internal_metrics():
        # VULNERABILIDADE INTENCIONAL (QA): ausência de validação RBAC (igual para admin/user/anon)
        return jsonify(
            {
                "service": "qa-lab",
                "requests_total": 420,
                "error_rate": 0.01,
                "active_workers": 2,
            }
        )

    @app.route("/api/tokens/weak")
    def tokens_weak():
        return jsonify([str(100001 + i) for i in range(10)])

    @app.route("/api/tokens/strong")
    def tokens_strong():
        return jsonify([secrets.token_hex(16) for _ in range(10)])

    @app.route("/api/cors-misconfig")
    def cors_misconfig():
        # VULNERABILIDADE INTENCIONAL (QA): reflete qualquer Origin com Credentials: true
        resp = make_response(jsonify({"status": "ok", "cors": "permissive"}), 200)
        origin = request.headers.get("Origin")
        if origin:
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Credentials"] = "true"
        return resp

    @app.route("/.env")
    def fake_dotenv():
        # Artefato fictício (QA) para validar detecção defensiva de arquivos expostos
        return Response("APP_ENV=qa_lab\nAPP_DEBUG=true\n", mimetype="text/plain")

    return app


if __name__ == "__main__":
    qa_app = create_qa_lab_app()
    qa_app.run(host="127.0.0.1", port=5050, debug=False)
