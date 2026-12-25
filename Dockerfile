# syntax=docker/dockerfile:1
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    PROXYHUNTER_LOG_DIR=/tmp \
    PROXYHUNTER_LOG_FILE=/tmp/proxyhunter.log \
    PROXYHUNTER_DB_PATH=/tmp/proxyhunter-target.db

WORKDIR /app

# Instala apenas as dependências headless necessárias para a CLI/DAST
COPY config/requirements.txt config/requirements.txt
RUN pip install --no-cache-dir --upgrade pip \
    && grep -v -iE '^(PySide6|playwright)' config/requirements.txt > /tmp/requirements-headless.txt \
    && pip install --no-cache-dir -r /tmp/requirements-headless.txt \
    && rm -f /tmp/requirements-headless.txt

COPY . .

RUN useradd --create-home --shell /bin/bash proxyhunter \
    && mkdir -p /app/logs /app/data \
    && chown -R proxyhunter:proxyhunter /app

USER proxyhunter

ENTRYPOINT ["python", "/app/scripts/cli.py"]
CMD ["--help"]
