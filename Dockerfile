# Tihu-Agent Unified Competition Runtime Image
# Meets linux/amd64, non-root user, and < 2.5GB size constraints (TSecBench & Aliyun).

FROM --platform=linux/amd64 python:3.12-slim

ARG USE_CN_MIRROR=1
ARG GIT_COMMIT=unknown
ARG APP_VERSION=0.6.1

LABEL org.opencontainers.image.revision="${GIT_COMMIT}" \
      org.opencontainers.image.version="${APP_VERSION}"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PWNLIB_NOTERM=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    TIHU_WORKSPACE_DIR=/app/workspace_data \
    TIHU_GIT_COMMIT=${GIT_COMMIT} \
    TIHU_APP_VERSION=${APP_VERSION}

# Prefer Alibaba Cloud ECS internal VPC mirror (mirrors.cloud.aliyuncs.com) or public mirrors.aliyun.com
# when USE_CN_MIRROR=1; keep official Debian/PyPI sources when USE_CN_MIRROR=0 (e.g. GitHub Actions).
RUN bash -c ' \
    set -euo pipefail; \
    if [ "${USE_CN_MIRROR}" = "1" ]; then \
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
        pip config set global.index-url "https://${MIRROR}/pypi/simple/"; \
    else \
        echo "Using official Debian/PyPI sources (USE_CN_MIRROR=${USE_CN_MIRROR})"; \
    fi; \
    printf "Acquire::http::Pipeline-Depth \"0\";\nAcquire::Retries \"3\";\nAcquire::http::Timeout \"15\";\n" > /etc/apt/apt.conf.d/99tihu-retries; \
    apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        wget \
        file \
        binutils \
        gdb \
        strace \
        ltrace \
        sqlite3 \
        openssh-client \
        netcat-openbsd \
        iproute2 \
        dnsutils \
        procps \
        git \
        ffuf \
        php-cli \
        libcap2-bin \
        cron \
        tesseract-ocr \
        tesseract-ocr-chi-sim \
    && rm -rf /var/lib/apt/lists/* \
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
    "beautifulsoup4>=4.12.0" \
    "pwntools>=4.12.0" \
    "z3-solver>=4.13.0" \
    "sqlmap>=1.8.0" \
    "pillow>=10.0.0" \
    "pytesseract>=0.3.10" \
    "playwright>=1.48.0" \
    && (python -m playwright install chromium --only-shell || python -m playwright install chromium) \
    && python -m playwright install-deps chromium \
    && chmod -R a+rX /ms-playwright \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md CHALLENGES_API.md SDK_API.md Global-Plan.md ./
COPY config/ ./config/
COPY tihu_agent/ ./tihu_agent/
COPY wordlists/ ./wordlists/

RUN pip install --no-cache-dir --no-deps --no-build-isolation . \
    && useradd -m -u 10001 -s /bin/bash tihu \
    && mkdir -p /app/workspace_data/checkpoints \
                /app/workspace_data/evolution_db/custom_scripts \
                /app/workspace_data/logs \
    && chown -R root:root /app/config /app/tihu_agent /app/wordlists /app/pyproject.toml /app/README.md /app/CHALLENGES_API.md /app/SDK_API.md /app/Global-Plan.md \
    && chmod -R a-w /app/config /app/tihu_agent /app/wordlists /app/pyproject.toml /app/README.md /app/CHALLENGES_API.md /app/SDK_API.md /app/Global-Plan.md \
    && chown -R tihu:tihu /app/workspace_data

USER tihu

VOLUME ["/app/workspace_data"]

ENTRYPOINT ["python", "-m", "tihu_agent.main"]
CMD ["--mode", "daemon"]
