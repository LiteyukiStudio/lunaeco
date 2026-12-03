FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.6 /uv /uvx /bin/

RUN useradd --create-home --shell /usr/sbin/nologin appuser

WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src

RUN uv sync --frozen --no-dev && chown -R appuser:appuser /app

USER appuser

EXPOSE 8095

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8095/healthz', timeout=3)" || exit 1

CMD ["/app/.venv/bin/uvicorn", "cert_manager_goedge.main:app", "--host", "0.0.0.0", "--port", "8095"]
