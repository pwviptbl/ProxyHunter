#!/bin/bash

# ProxyHunter Launcher Script for Linux/Mac
# Este script cria um ambiente virtual quando necessario, sincroniza dependencias e inicia a aplicacao

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "🚀 Iniciando ProxyHunter ..."

# Verifica suporte a venv (ensurepip)
if ! python3 -c "import ensurepip" >/dev/null 2>&1; then
    echo "⚠️  O módulo ensurepip não está disponível."
    if command -v apt-get >/dev/null 2>&1; then
        PY_VER=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
        VENV_PKG="python${PY_VER}-venv"
        echo "📦 Instalando dependência do venv: ${VENV_PKG} (ou python3-venv)..."
        if command -v sudo >/dev/null 2>&1; then
            sudo apt-get install -y "${VENV_PKG}" python3-venv || true
        else
            apt-get install -y "${VENV_PKG}" python3-venv || true
        fi
    else
        echo "❌ Instale o pacote de venv (ex.: python3-venv) e tente novamente."
        exit 1
    fi
fi

# Modo seguro para contornar crashes de drivers/GL no Linux
if [ "$(uname)" = "Linux" ]; then
    if [ -z "${PROXYHUNTER_SAFE_MODE}" ] || [ "${PROXYHUNTER_SAFE_MODE}" = "1" ]; then
        echo "🛡️  Modo seguro ativo (Linux): forçando renderização por software para evitar crashes de GL..."
        export QT_OPENGL=software
        export LIBGL_ALWAYS_SOFTWARE=1
    fi
fi

CREATED_VENV=0
# Cria o ambiente virtual se não existir
if [ ! -d ".venv" ]; then
    echo "📦 Criando ambiente virtual..."
    python3 -m venv .venv
    CREATED_VENV=1
fi

source .venv/bin/activate

DEPS_MARKER=".venv/.deps_installed"
if [ "$CREATED_VENV" = "1" ] || [ "${PROXYHUNTER_UPDATE_DEPS:-0}" = "1" ] || [ ! -f "$DEPS_MARKER" ] || [ "config/requirements.txt" -nt "$DEPS_MARKER" ]; then
    echo "📥 Instalando/atualizando dependências..."
    python -m pip install -r config/requirements.txt
    touch "$DEPS_MARKER"
fi

# Verifica o arquivo de configuração da IA
AI_CONFIG="config/ai_config.json"
AI_CONFIG_EXAMPLE="config/ai_config.example.json"

if [ ! -f "$AI_CONFIG" ]; then
    echo "🔧 Arquivo de configuração da IA não encontrado. Copiando do exemplo..."
    cp "$AI_CONFIG_EXAMPLE" "$AI_CONFIG"
fi

export PYTHONPATH="${SCRIPT_DIR}${PYTHONPATH:+:$PYTHONPATH}"

# Inicia a aplicação
echo "🎯 Iniciando ProxyHunter..."
exec python scripts/pyside_proxy.py "$@"
