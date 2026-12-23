#!/bin/bash

# ProxyHunter CLI Launcher Script for Linux/Mac
# Este script cria um ambiente virtual quando necessario, sincroniza dependencias e inicia a CLI

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "Iniciando ProxyHunter CLI..."

# Verifica suporte a venv (ensurepip)
if ! python3 -c "import ensurepip" >/dev/null 2>&1; then
    echo "O modulo ensurepip nao esta disponivel."
    if command -v apt-get >/dev/null 2>&1; then
        PY_VER=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
        VENV_PKG="python${PY_VER}-venv"
        echo "Instalando dependencia do venv: ${VENV_PKG} (ou python3-venv)..."
        if command -v sudo >/dev/null 2>&1; then
            sudo apt-get install -y "${VENV_PKG}" python3-venv || true
        else
            apt-get install -y "${VENV_PKG}" python3-venv || true
        fi
    else
        echo "Instale o pacote de venv (ex.: python3-venv) e tente novamente."
        exit 1
    fi
fi

CREATED_VENV=0
# Cria o ambiente virtual se nao existir
if [ ! -d ".venv" ]; then
    echo "Criando ambiente virtual..."
    python3 -m venv .venv
    CREATED_VENV=1
fi

# Ativa o ambiente virtual
source .venv/bin/activate

DEPS_MARKER=".venv/.deps_installed"
if [ "$CREATED_VENV" = "1" ] || [ "${PROXYHUNTER_UPDATE_DEPS:-0}" = "1" ] || [ ! -f "$DEPS_MARKER" ] || [ "config/requirements.txt" -nt "$DEPS_MARKER" ]; then
    echo "Instalando/atualizando dependencias..."
    python -m pip install -r config/requirements.txt
    touch "$DEPS_MARKER"
fi

export PYTHONPATH="${SCRIPT_DIR}${PYTHONPATH:+:$PYTHONPATH}"
exec python scripts/cli.py "$@"
