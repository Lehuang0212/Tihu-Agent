# syntax=docker/dockerfile:1
# Tihu-Agent Unified Competition Runtime Image
# Meets linux/amd64, non-root user, and < 2.5GB size constraints (TSecBench & Aliyun).

FROM --platform=linux/amd64 python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TIHU_WORKSPACE_DIR=/app/workspace_data

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    wget \
    file \
    binutils \
    netcat-openbsd \
    iproute2 \
    dnsutils \
    procps \
    git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml README.md ./
COPY config/ ./config/
COPY tihu_agent/ ./tihu_agent/

RUN pip install --no-cache-dir . \
    && useradd -m -u 10001 -s /bin/bash tihu \
    && mkdir -p /app/workspace_data/checkpoints \
                /app/workspace_data/evolution_db/custom_scripts \
                /app/workspace_data/logs \
    && chown -R tihu:tihu /app

USER tihu

VOLUME ["/app/workspace_data"]

ENTRYPOINT ["python", "-m", "tihu_agent.main"]
CMD ["--mode", "daemon"]
