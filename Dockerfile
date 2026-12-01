# syntax=docker/dockerfile:1
# Python image shared by the `backend` (FastAPI + Fast-Path IDS + LangGraph agent) and `simulator`
# (baseline replay) services. Linux only: SocketCAN is reached through the host network namespace.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    CHROMA_PERSIST_DIR=/data/chroma \
    SIM_CONTROL_FILE=/run/can-sentinel/control.json

WORKDIR /app

# Dependency layer: rebuilt only when pyproject.toml changes.
COPY pyproject.toml ./
RUN python -c "import tomllib; print('\n'.join(tomllib.load(open('pyproject.toml', 'rb'))['project']['dependencies']))" \
        > /tmp/requirements.txt \
    && pip install -r /tmp/requirements.txt \
    && rm /tmp/requirements.txt

COPY data ./data
COPY api ./api
COPY ids_engine ./ids_engine
COPY ai_agent ./ai_agent
COPY simulator ./simulator

# Unprivileged user: CAN_RAW sockets on vcan need no extra capabilities.
RUN useradd --create-home --uid 10001 app \
    && mkdir -p /data/chroma /run/can-sentinel \
    && chown -R app:app /data /run/can-sentinel
USER app

EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4)"

CMD ["python", "-m", "api.main"]
