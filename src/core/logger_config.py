import logging
from logging.handlers import RotatingFileHandler
import os
import sys
from pathlib import Path

from src.core.constants import BASE_DIR


def get_log_file_path() -> Path:
    """Retorna o caminho absoluto do arquivo de log principal."""
    log_dir_env = os.getenv("PROXYHUNTER_LOG_DIR")
    log_dir = Path(log_dir_env) if log_dir_env else (BASE_DIR / "logs")
    log_dir.mkdir(parents=True, exist_ok=True)
    return log_dir / "proxy.log"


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

    # Handler rotativo para salvar logs em logs/proxy.log (5 MB x 5 backups)
    log_file = get_log_file_path()
    file_handler = RotatingFileHandler(
        log_file,
        maxBytes=5 * 1024 * 1024,
        backupCount=5,
        encoding='utf-8',
    )
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    # Handler para mostrar logs no console (opcional, mas bom para debug)
    # Mostra apenas INFO e níveis superiores no console, para não poluir
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    console_handler.setLevel(logging.INFO)
    logger.addHandler(console_handler)

    return logger


# Instância única do logger para ser importada por outros módulos
log = setup_logger()
