# Tihu-Agent Unified Competition Runtime Image
# Meets linux/amd64, non-root user, and < 2.5GB size constraints (TSecBench & Aliyun).

FROM --platform=linux/amd64 python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TIHU_WORKSPACE_DIR=/app/workspace_data

# Prefer Alibaba Cloud ECS internal VPC mirror (mirrors.cloud.aliyuncs.com) when reachable,
# otherwise fall back to public mirrors.aliyun.com; disable HTTP pipelining to avoid APT stalls.
RUN bash -c ' \
    set -euo pipefail; \
    MIRROR="mirrors.aliyun.com"; \
    if timeout 2 bash -c "</dev/tcp/mirrors.cloud.aliyuncs.com/80" 2>/dev/null; then \
        MIRROR="mirrors.cloud.aliyuncs.com"; \
    fi; \
    echo "Using APT/PyPI mirror: $MIRROR"; \
    for f in /etc/apt/sources.list /etc/apt/sources.list.d/debian.sources; do \
        if [ -f "$f" ]; then \
            sed -i "s|deb.debian.org|$MIRROR|g; s|security.debian.org|$MIRROR|g" "$f"; \
        fi; \
    done; \
    apt-get -o Acquire::http::Pipeline-Depth=0 -o Acquire::Retries=3 -o Acquire::http::Timeout=15 update \
    && apt-get -o Acquire::http::Pipeline-Depth=0 -o Acquire::Retries=3 -o Acquire::http::Timeout=15 install -y --no-install-recommends \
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
    && rm -rf /var/lib/apt/lists/*; \
    pip config set global.index-url "http://${MIRROR}/pypi/simple/"; \
    pip config set global.trusted-host "$MIRROR" \
'

WORKDIR /app

# Cache Python build, third-party dependencies, and compact security helper libraries
RUN pip install --no-cache-dir \
    "setuptools>=68.0" \
    "wheel" \
    "httpx>=0.27.0" \
    "openai>=1.50.0" \
    "pydantic>=2.7.0" \
    "pydantic-settings>=2.3.0" \
    "pyyaml>=6.0.1" \
    "python-dotenv>=1.0.1" \
    "tenacity>=8.2.3" \
    "pyjwt>=2.8.0" \
    "pycryptodome>=3.20.0" \
    "beautifulsoup4>=4.12.0"

COPY pyproject.toml README.md ./
COPY config/ ./config/
COPY tihu_agent/ ./tihu_agent/

RUN pip install --no-cache-dir --no-deps --no-build-isolation . \
    && useradd -m -u 10001 -s /bin/bash tihu \
    && mkdir -p /app/workspace_data/checkpoints \
                /app/workspace_data/evolution_db/custom_scripts \
                /app/workspace_data/logs \
    && chown -R root:root /app/config /app/tihu_agent /app/pyproject.toml /app/README.md \
    && chmod -R a-w /app/config /app/tihu_agent /app/pyproject.toml /app/README.md \
    && chown -R tihu:tihu /app/workspace_data

USER tihu

VOLUME ["/app/workspace_data"]

ENTRYPOINT ["python", "-m", "tihu_agent.main"]
CMD ["--mode", "daemon"]
