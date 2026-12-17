# syntax=docker/dockerfile:1

ARG PYTHON_VERSION=3.13

# --- Build stage: resolve dependencies from poetry.lock into /app/.venv -----
FROM python:${PYTHON_VERSION}-slim AS builder

# Space-separated Poetry extras, e.g. "cuda" for the GPU torch build.
# Empty (default) installs the CPU-only torch wheels.
ARG POETRY_EXTRAS=""

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    POETRY_NO_INTERACTION=1 \
    POETRY_VIRTUALENVS_IN_PROJECT=1 \
    POETRY_VIRTUALENVS_CREATE=1 \
    POETRY_CACHE_DIR=/tmp/poetry-cache

RUN pip install "poetry>=2,<3"

WORKDIR /app

# Dependencies first, so code changes don't invalidate the (large) torch layer.
COPY pyproject.toml poetry.lock ./
RUN --mount=type=cache,target=/tmp/poetry-cache \
    poetry install --only main --no-root ${POETRY_EXTRAS:+--extras "$POETRY_EXTRAS"}

COPY README.md LICENSE ./
COPY vulnmcp ./vulnmcp
RUN poetry install --only main ${POETRY_EXTRAS:+--extras "$POETRY_EXTRAS"}

# --- Runtime stage ----------------------------------------------------------
FROM python:${PYTHON_VERSION}-slim AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/app/.venv/bin:${PATH}" \
    PYTHONPATH=/app \
    HF_HOME=/data/huggingface \
    FASTMCP_HOST=0.0.0.0 \
    FASTMCP_PORT=8000

RUN useradd --create-home --uid 1000 --shell /usr/sbin/nologin vulnmcp \
    && mkdir -p /data/huggingface /app/.gcve \
    && chown -R vulnmcp:vulnmcp /data /app

WORKDIR /app
COPY --from=builder --chown=vulnmcp:vulnmcp /app /app

USER vulnmcp

EXPOSE 8000

# Any HTTP answer from the MCP endpoint (a bare GET yields 4xx) means the
# server is up; only a connection failure marks the container unhealthy.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["python", "-c", "import os,sys,urllib.request,urllib.error\ntry: urllib.request.urlopen(f\"http://127.0.0.1:{os.environ.get('FASTMCP_PORT','8000')}/mcp\", timeout=4)\nexcept urllib.error.HTTPError: pass\nexcept Exception: sys.exit(1)"]

CMD ["sh", "-c", "exec fastmcp run vulnmcp/server.py:mcp --transport http --host \"$FASTMCP_HOST\" --port \"$FASTMCP_PORT\" --no-banner"]
