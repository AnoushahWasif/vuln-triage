# The page and the API in one image: `docker compose up`, then http://127.0.0.1:8000.

FROM node:25-slim@sha256:81db02c4b671288a03915da9534dbd54f96d0e7c24d80ccc54f5b36b2e684370 AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/opt/venv UV_PYTHON_DOWNLOADS=never
WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --frozen --no-dev --extra api --no-install-project
COPY src/ ./src/
# Non-editable, so the venv holds the package itself and the source folder isn't needed at run time.
RUN uv sync --frozen --no-dev --extra api --no-editable

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin vt \
    && mkdir /cache && chown vt /cache
COPY --from=build /opt/venv /opt/venv
COPY --from=web /web/dist /srv/web
ENV PATH=/opt/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER vt
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"]
# 0.0.0.0 inside the container is needed for the published port to reach it; compose.yaml
# publishes it on the host's 127.0.0.1 only. serve prints a warning about the address anyway.
CMD ["vuln-triage", "serve", "--host", "0.0.0.0", "--port", "8000", "--web", "/srv/web", "--cache", "/cache/cache.sqlite3"]
