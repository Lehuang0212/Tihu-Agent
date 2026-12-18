# Tihu-Agent Unified Competition Runtime Image
# Meets linux/amd64, non-root user, and < 2.5GB size constraints (TSecBench & Aliyun).

FROM --platform=linux/amd64 python:3.12-slim AS r2_builder

ARG USE_CN_MIRROR=1

RUN bash -c ' \
    set -euo pipefail; \
    if [ "${USE_CN_MIRROR}" = "1" ]; then \
        MIRROR="mirrors.aliyun.com"; \
        if timeout 2 bash -c "</dev/tcp/mirrors.cloud.aliyuncs.com/80" 2>/dev/null; then \
            MIRROR="mirrors.cloud.aliyuncs.com"; \
        fi; \
        for f in /etc/apt/sources.list /etc/apt/sources.list.d/debian.sources; do \
            if [ -f "$f" ]; then \
                sed -i "s|deb.debian.org|$MIRROR|g; s|security.debian.org|$MIRROR|g" "$f"; \
            fi; \
        done; \
    fi; \
    printf "Acquire::http::Pipeline-Depth \"0\";\nAcquire::Retries \"3\";\nAcquire::http::Timeout \"15\";\n" > /etc/apt/apt.conf.d/99tihu-retries; \
    DEBIAN_FRONTEND=noninteractive apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        build-essential \
        cmake \
        meson \
        ninja-build \
        git \
        pkg-config \
        bison \
        flex \
        python3 \
        libzip-dev \
        libssl-dev \
        zlib1g-dev \
        ca-certificates \
        curl \
        patch \
        unzip \
        file \
    && rm -rf /var/lib/apt/lists/* \
'

# Step A: Build & install radare2 into /usr/local
RUN bash -c ' \
    set -euo pipefail; \
    find /usr/local -mindepth 1 | sort > /tmp/usr_local_before.txt; \
    clone_with_fallback() { \
        local repo_url="$1"; local dest="$2"; shift 2; \
        local urls=("$repo_url"); \
        if [ "${USE_CN_MIRROR}" = "1" ]; then \
            urls=("https://ghfast.top/$repo_url" "https://gh-proxy.org/$repo_url" "$repo_url"); \
        fi; \
        for u in "${urls[@]}"; do \
            rm -rf "$dest"; \
            echo "Cloning $u -> $dest"; \
            if git clone "$@" "$u" "$dest"; then return 0; fi; \
        done; \
        return 1; \
    }; \
    clone_with_fallback "https://github.com/radareorg/radare2.git" /tmp/radare2 --depth 1; \
    cd /tmp/radare2 && ./configure --prefix=/usr/local && make -j"$(nproc)" && make install && ldconfig; \
    cd / && rm -rf /tmp/radare2; \
    r2 -v \
'

# Step B: Install r2ghidra globally via r2pm (with source fallback) & sync into system /usr/local
RUN bash -c ' \
    set -euo pipefail; \
    R2PM_OK=0; \
    if r2pm init && r2pm -U && r2pm -g -ci r2ghidra; then \
        R2PM_OK=1; \
        echo "[ok] r2ghidra installed via r2pm -g -ci"; \
    else \
        echo "[warn] r2pm -g -ci r2ghidra failed; falling back to source build"; \
    fi; \
    if [ "$R2PM_OK" != "1" ]; then \
        urls=("https://github.com/radareorg/r2ghidra.git"); \
        if [ "${USE_CN_MIRROR}" = "1" ]; then \
            urls=("https://ghfast.top/https://github.com/radareorg/r2ghidra.git" "https://gh-proxy.org/https://github.com/radareorg/r2ghidra.git" "https://github.com/radareorg/r2ghidra.git"); \
        fi; \
        for u in "${urls[@]}"; do \
            rm -rf /tmp/r2ghidra; \
            if git clone --depth 1 --recursive --shallow-submodules "$u" /tmp/r2ghidra; then break; fi; \
        done; \
        cd /tmp/r2ghidra; \
        [ ! -x ./preconfigure ] || ./preconfigure; \
        if [ -f ./configure ]; then \
            ./configure --prefix=/usr/local && make -j"$(nproc)" && make install; \
        elif [ -f meson.build ]; then \
            meson setup build --prefix=/usr/local && ninja -C build -j"$(nproc)" && ninja -C build install; \
        else \
            cmake -B build -DCMAKE_INSTALL_PREFIX=/usr/local -DBUILD_CUTTER_PLUGIN=OFF . && cmake --build build -j"$(nproc)" && cmake --install build; \
        fi; \
        cd / && rm -rf /tmp/r2ghidra; \
    fi; \
    ldconfig; \
    SYS_PLUGDIR="$(r2 -H R2_LIBR_PLUGINS 2>/dev/null || echo /usr/local/lib/radare2/last)"; \
    echo "R2_LIBR_PLUGINS=${SYS_PLUGDIR}"; \
    mkdir -p "$SYS_PLUGDIR" /usr/local/share/radare2/plugins; \
    if [ -d /root/.local/share/radare2 ]; then \
        echo "Syncing /root/.local/share/radare2 -> system radare2 paths..."; \
        find /root/.local/share/radare2 -maxdepth 3; \
        if [ -d /root/.local/share/radare2/plugins ]; then \
            cp -af /root/.local/share/radare2/plugins/. "$SYS_PLUGDIR"/; \
            cp -af /root/.local/share/radare2/plugins/. /usr/local/share/radare2/plugins/; \
        fi; \
        if [ -d /root/.local/share/radare2/r2ghidra_sleigh ]; then \
            mkdir -p /usr/local/share/radare2/r2ghidra_sleigh; \
            cp -af /root/.local/share/radare2/r2ghidra_sleigh/. /usr/local/share/radare2/r2ghidra_sleigh/; \
        fi; \
    fi; \
    chmod -R a+rX /usr/local/lib/radare2 /usr/local/share/radare2; \
    rm -rf /root/.local/share/radare2; \
    find /usr/local -maxdepth 4 \( -name "*ghidra*" -o -name "*sleigh*" \) || true; \
    r2 -N -L | tee /tmp/r2_plugins.txt | grep -i ghidra || true; \
    r2 -N -q -c "pdg?" /bin/ls 2>&1 | tee /tmp/pdg_check.txt; \
    grep -qi "ghidra" /tmp/r2_plugins.txt; \
    grep -qi "pdg" /tmp/pdg_check.txt; \
    ! grep -qi "invalid command\|unknown command" /tmp/pdg_check.txt; \
    rm -f /tmp/r2_plugins.txt /tmp/pdg_check.txt \
'

# Step C: Strip debug symbols, remove static archives, and stage /opt/r2-stage cleanly
RUN bash -c ' \
    set -euo pipefail; \
    find /usr/local -type f -name "*.a" -delete; \
    find /usr/local/bin /usr/local/lib -type f \( -executable -o -name "*.so*" \) -exec strip --strip-unneeded {} + 2>/dev/null || true; \
    find /usr/local -mindepth 1 | sort > /tmp/usr_local_after.txt; \
    mkdir -p /opt/r2-stage; \
    comm -13 /tmp/usr_local_before.txt /tmp/usr_local_after.txt | while IFS= read -r p; do \
        if [ -L "$p" ] || { [ -e "$p" ] && [ ! -d "$p" ]; }; then \
            case "$p" in \
                /usr/local/include/*|/usr/local/share/man/*|/usr/local/share/doc/*) continue ;; \
            esac; \
            cp -a --parents "$p" /opt/r2-stage/; \
        fi; \
    done; \
    rm -f /tmp/usr_local_before.txt /tmp/usr_local_after.txt \
'

FROM --platform=linux/amd64 python:3.12-slim

ARG USE_CN_MIRROR=1
ARG GIT_COMMIT=unknown
ARG APP_VERSION=0.7.2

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
    DEBIAN_FRONTEND=noninteractive apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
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
        nmap \
        smbclient \
        ldap-utils \
        socat \
        proxychains4 \
        sshpass \
        krb5-user \
    && rm -rf /var/lib/apt/lists/* \
'

WORKDIR /app

# Install lightweight single-binary chisel pivot tool (~10MB) with resilient mirror fallback
RUN bash -c ' \
    set -o pipefail; \
    CHISEL_URL="https://github.com/jpillora/chisel/releases/download/v1.10.1/chisel_1.10.1_linux_amd64.gz"; \
    URLS=("$CHISEL_URL"); \
    if [ "${USE_CN_MIRROR}" = "1" ]; then \
        URLS=("https://ghfast.top/$CHISEL_URL" "https://gh-proxy.org/$CHISEL_URL" "$CHISEL_URL"); \
    fi; \
    CHISEL_OK=0; \
    for u in "${URLS[@]}"; do \
        echo "Trying chisel download: $u"; \
        if curl -fsSL --connect-timeout 15 --max-time 60 "$u" | gunzip -c > /usr/local/bin/chisel.tmp && [ -s /usr/local/bin/chisel.tmp ]; then \
            chmod +x /usr/local/bin/chisel.tmp && mv /usr/local/bin/chisel.tmp /usr/local/bin/chisel; \
            CHISEL_OK=1; \
            break; \
        fi; \
        rm -f /usr/local/bin/chisel.tmp; \
    done; \
    if [ "$CHISEL_OK" != "1" ]; then \
        echo "[warn] chisel download failed across mirrors; continuing build without chisel"; \
    fi \
'

# Stage stripped radare2 + r2ghidra decompiler artifacts from builder without build toolchain
COPY --from=r2_builder /opt/r2-stage/ /
RUN ldconfig && chmod -R a+rX /usr/local/lib /usr/local/share /usr/local/bin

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
    "r2pipe>=1.8.0" \
    "z3-solver>=4.13.0" \
    "sqlmap>=1.8.0" \
    "impacket>=0.12.0" \
    "ldap3>=2.9.1" \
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
COPY scripts/ ./scripts/

RUN if [ ! -s tihu_agent/kb/prebuilt_kb.sqlite ]; then \
        python scripts/build_offline_kb.py --kb-dir tihu_agent/kb --output tihu_agent/kb/prebuilt_kb.sqlite; \
    fi \
    && pip install --no-cache-dir --no-deps --no-build-isolation . \
    && useradd -m -u 10001 -s /bin/bash tihu \
    && mkdir -p /app/workspace_data/checkpoints \
                /app/workspace_data/evolution_db/custom_scripts \
                /app/workspace_data/logs \
    && chown -R root:root /app/config /app/tihu_agent /app/wordlists /app/scripts /app/pyproject.toml /app/README.md /app/CHALLENGES_API.md /app/SDK_API.md /app/Global-Plan.md \
    && chmod -R a-w /app/config /app/tihu_agent /app/wordlists /app/scripts /app/pyproject.toml /app/README.md /app/CHALLENGES_API.md /app/SDK_API.md /app/Global-Plan.md \
    && chown -R tihu:tihu /app/workspace_data

USER tihu

RUN r2 -v \
    && python -c "import r2pipe; print('r2pipe_ok')" \
    && r2 -N -L | grep -qi "ghidra" \
    && r2 -N -q -c "pdg?" /bin/ls 2>&1 | tee /tmp/pdg_tihu.txt \
    && grep -qi "pdg" /tmp/pdg_tihu.txt \
    && ! grep -qi "invalid command\|unknown command" /tmp/pdg_tihu.txt \
    && rm -f /tmp/pdg_tihu.txt

VOLUME ["/app/workspace_data"]

ENTRYPOINT ["python", "-m", "tihu_agent.main"]
CMD ["--mode", "daemon"]
