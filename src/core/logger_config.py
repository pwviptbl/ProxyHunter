import logging
from logging.handlers import RotatingFileHandler
import os
import sys
import tempfile
from pathlib import Path

from src.core.constants import BASE_DIR


def get_log_file_path() -> Path:
    """Retorna o caminho absoluto do arquivo de log principal."""
    log_file_env = os.getenv("PROXYHUNTER_LOG_FILE")
    if log_file_env:
        log_path = Path(log_file_env)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        return log_path

    log_dir_env = os.getenv("PROXYHUNTER_LOG_DIR")
    log_dir = Path(log_dir_env) if log_dir_env else (BASE_DIR / "logs")
    log_dir.mkdir(parents=True, exist_ok=True)
    return log_dir / "proxy.log"


def _build_file_handler(formatter: logging.Formatter):
    """Cria handler rotativo com fallback seguro para /tmp em containers sem escrita em /app."""
    candidates = []
    try:
        candidates.append(get_log_file_path())
    except OSError:
        pass

    uid_suffix = getattr(os, "getuid", lambda: "cli")()
    candidates.append(Path(tempfile.gettempdir()) / f"proxyhunter-{uid_suffix}.log")

    for candidate in candidates:
        try:
            candidate.parent.mkdir(parents=True, exist_ok=True)
            handler = RotatingFileHandler(
                candidate,
                maxBytes=5 * 1024 * 1024,
                backupCount=5,
                encoding='utf-8',
            )
            handler.setFormatter(formatter)
            return handler
        except OSError:
            continue
    return None


def setup_logger():
    """
    Configura e retorna um logger para a aplicação.
    """
    # Cria um logger
    logger = logging.getLogger('ProxyHunterLogger')

    # Evita adicionar múltiplos handlers se a função for chamada várias vezes
    if logger.hasHandlers():
        return logger

    logger.setLevel(logging.INFO)

    # Define o formato da mensagem
    formatter = logging.Formatter(
        '%(asctime)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )

    # Handler rotativo com fallback seguro para ambientes read-only / Docker non-root
    file_handler = _build_file_handler(formatter)
    if file_handler is not None:
        logger.addHandler(file_handler)

    # Handler para mostrar logs no console em stderr (mantém stdout limpo para saída --json)
    console_handler = logging.StreamHandler(sys.stderr)
    console_handler.setFormatter(formatter)
    console_handler.setLevel(logging.INFO)
    logger.addHandler(console_handler)

    return logger


# Instância única do logger para ser importada por outros módulos
log = setup_logger()
