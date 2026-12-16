FROM python:3.12-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.13 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project
COPY README.md ./
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.12-slim
RUN useradd --system --uid 10001 --home-dir /data wicket && mkdir -p /data && chown wicket /data
COPY --from=build /app/.venv /app/.venv
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    WICKET_DATA_DIR=/data \
    WICKET_DATABASE_URL=sqlite:////data/wicket.db
USER wicket
WORKDIR /data
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request,os; urllib.request.urlopen('http://127.0.0.1:8000' + os.environ.get('WICKET_HEALTH_PATH', '/healthz'))"
# --forwarded-allow-ips: the reverse proxy's address, so rate limits and the audit log see client IPs.
CMD ["wicket", "serve", "--host", "0.0.0.0", "--port", "8000", "--forwarded-allow-ips", "*"]
