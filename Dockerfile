# Tihu-Agent Unified Competition Runtime Image
# Meets linux/amd64, non-root user, and < 8 GiB uncompressed / < 3.6 GiB compressed size constraints.

FROM --platform=linux/amd64 python:3.12-slim-bookworm AS r2_builder

ARG USE_CN_MIRROR=1
ARG R2_VERSION=6.0.8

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
    clone_with_fallback "https://github.com/radareorg/radare2.git" /tmp/radare2 --depth 1 --branch "${R2_VERSION}"; \
    cd /tmp/radare2 && ./configure --prefix=/usr/local && make -j"$(nproc)" && make install && ldconfig; \
    cd / && rm -rf /tmp/radare2; \
    r2 -v \
'

# Step B: Build & install pinned r2ghidra matching R2_VERSION directly into system /usr/local
RUN bash -c ' \
    set -euo pipefail; \
    export PKG_CONFIG_PATH="/usr/local/lib/pkgconfig:/usr/local/lib/x86_64-linux-gnu/pkgconfig:${PKG_CONFIG_PATH:-}"; \
    urls=("https://github.com/radareorg/r2ghidra.git"); \
    if [ "${USE_CN_MIRROR}" = "1" ]; then \
        urls=("https://ghfast.top/https://github.com/radareorg/r2ghidra.git" "https://gh-proxy.org/https://github.com/radareorg/r2ghidra.git" "https://github.com/radareorg/r2ghidra.git"); \
    fi; \
    CLONE_OK=0; \
    for u in "${urls[@]}"; do \
        rm -rf /tmp/r2ghidra; \
        echo "Cloning r2ghidra (${R2_VERSION}) from $u"; \
        if git clone --depth 1 --branch "${R2_VERSION}" --recursive --shallow-submodules "$u" /tmp/r2ghidra; then \
            CLONE_OK=1; break; \
        fi; \
    done; \
    test "${CLONE_OK}" = "1"; \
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
    ldconfig; \
    SYS_PLUGDIR="$(readlink -f "$(r2 -H R2_LIBR_PLUGINS 2>/dev/null || echo /usr/local/lib/radare2/last)")"; \
    echo "Resolved R2_LIBR_PLUGINS=${SYS_PLUGDIR}"; \
    mkdir -p "$SYS_PLUGDIR" /usr/local/share/radare2/r2ghidra_sleigh; \
    while IFS= read -r so; do \
        [ -n "$so" ] || continue; \
        if [ "$(dirname "$so")" != "$SYS_PLUGDIR" ]; then cp -af "$so" "$SYS_PLUGDIR"/; fi; \
    done < <(find /usr/local /root/.local -type f -name "*ghidra*.so" 2>/dev/null || true); \
    SLEIGH_SRC="$(find /usr/local /root/.local -type d -name "r2ghidra_sleigh" 2>/dev/null | grep -v "^/usr/local/share/radare2/r2ghidra_sleigh$" | head -n 1 || true)"; \
    if [ -n "$SLEIGH_SRC" ] && [ -d "$SLEIGH_SRC" ]; then \
        cp -af "$SLEIGH_SRC"/. /usr/local/share/radare2/r2ghidra_sleigh/; \
        if [ "$SLEIGH_SRC" != "/usr/local/share/radare2/r2ghidra_sleigh" ]; then rm -rf "$SLEIGH_SRC"; fi; \
    fi; \
    test -n "$(find /usr/local/share/radare2/r2ghidra_sleigh -name "*.sla" -o -name "*.ldefs" 2>/dev/null | head -n 1)"; \
    ln -sfn /usr/local/share/radare2/r2ghidra_sleigh "$SYS_PLUGDIR/r2ghidra_sleigh"; \
    chmod -R a+rX /usr/local/lib/radare2 /usr/local/share/radare2; \
    rm -rf /root/.local/share/radare2; \
    ldd "$SYS_PLUGDIR"/core_ghidra.so | tee /tmp/ghidra_ldd.txt; \
    ! grep -qi "not found" /tmp/ghidra_ldd.txt; \
    export SLEIGHHOME=/usr/local/share/radare2/r2ghidra_sleigh; \
    r2 -N -q -c "Lc" /bin/ls 2>&1 | tee /tmp/r2_core_plugins.txt | grep -qi "ghidra"; \
    r2 -N -q -c "pdg?" /bin/ls 2>&1 | tee /tmp/pdg_help.txt; \
    grep -qi "pdg" /tmp/pdg_help.txt; \
    ! grep -qi "invalid command\|unknown command" /tmp/pdg_help.txt; \
    r2 -N -q -c "s entry0; af; pdg" /bin/ls 2>&1 | tee /tmp/pdg_real.txt; \
    test -s /tmp/pdg_real.txt; \
    ! grep -qi "invalid command\|unknown command\|no languages available\|r2ghidra.sleighhome" /tmp/pdg_real.txt; \
    rm -f /tmp/ghidra_ldd.txt /tmp/r2_core_plugins.txt /tmp/pdg_help.txt /tmp/pdg_real.txt \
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

FROM --platform=linux/amd64 python:3.12-slim-bookworm

ARG USE_CN_MIRROR=1
ARG R2_VERSION=6.0.8
ARG GIT_COMMIT=unknown
ARG APP_VERSION=1.1.0

LABEL org.opencontainers.image.revision="${GIT_COMMIT}" \
      org.opencontainers.image.version="${APP_VERSION}"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PWNLIB_NOTERM=1 \
    SLEIGHHOME=/usr/local/share/radare2/r2ghidra_sleigh \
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
        libatomic1 \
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
    "sqlite-vec" \
    "fastembed" \
    "pymysql" \
    "psycopg2-binary" \
    "redis" \
    "paramiko" \
    "boto3" \
    "lxml" \
    "sympy" \
    && python -m playwright --version \
    && python -m playwright install-deps chromium \
    && (python -m playwright install chromium --only-shell || python -m playwright install chromium) \
    && chmod -R a+rX /ms-playwright \
    && rm -rf /var/lib/apt/lists/*

# Pre-bake CPU-only multilingual ONNX embedding model for 100% offline hybrid RAG
RUN bash -c ' \
    set -euo pipefail; \
    mkdir -p /opt/fastembed_cache; \
    if [ "${USE_CN_MIRROR}" = "1" ] || [ "${USE_CN_MIRROR}" = "true" ]; then \
        export HF_ENDPOINT="https://hf-mirror.com"; \
        echo "Using HuggingFace mirror: ${HF_ENDPOINT}"; \
    fi; \
    FASTEMBED_CACHE_PATH=/opt/fastembed_cache python -c "from fastembed import TextEmbedding; m = TextEmbedding(model_name=\"sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2\", cache_dir=\"/opt/fastembed_cache\"); v = list(m.embed([\"warmup\"])); print(\"fastembed_warmup_dim=\", len(v[0]))"; \
    chmod -R a+rX /opt/fastembed_cache \
'

ENV FASTEMBED_CACHE_PATH=/opt/fastembed_cache \
    HF_HUB_OFFLINE=1

COPY pyproject.toml README.md CHALLENGES_API.md SDK_API.md ./
COPY config/ ./config/
COPY tihu_agent/ ./tihu_agent/
COPY wordlists/ ./wordlists/
COPY scripts/ ./scripts/

RUN rm -f /app/scripts/gepa_lite_eval.py \
    && if [ ! -s /app/tihu_agent/kb/prebuilt_kb.sqlite ]; then \
        python /app/scripts/build_offline_kb.py --kb-dir /app/tihu_agent/kb --output /app/tihu_agent/kb/prebuilt_kb.sqlite --with-vectors; \
    fi \
    && pip install --no-cache-dir --no-deps --no-build-isolation . \
    && useradd -m -u 10001 -s /bin/bash tihu \
    && chmod 0755 /app/scripts/entrypoint_supervisor.sh \
    && mkdir -p /app/workspace_data/checkpoints \
                /app/workspace_data/evolution_db/custom_scripts \
                /app/workspace_data/logs \
    && chown -R root:root /app/config /app/tihu_agent /app/wordlists /app/scripts /app/pyproject.toml /app/README.md /app/CHALLENGES_API.md /app/SDK_API.md \
    && chmod -R a-w /app/config /app/tihu_agent /app/wordlists /app/scripts /app/pyproject.toml /app/README.md /app/CHALLENGES_API.md /app/SDK_API.md \
    && chown -R tihu:tihu /app/workspace_data

USER tihu

RUN bash -c ' \
    set -euo pipefail; \
    echo "[tihu-check 1/8] radare2 version & plugin/sleigh paths"; \
    r2 -v; \
    R2_BIN="$(command -v r2)"; \
    SYS_PLUGDIR="$(readlink -f "$(r2 -H R2_LIBR_PLUGINS 2>/dev/null || echo /usr/local/lib/radare2/last)")"; \
    echo "r2=${R2_BIN} R2_LIBR_PLUGINS=${SYS_PLUGDIR} SLEIGHHOME=${SLEIGHHOME:-}"; \
    echo "[tihu-check 2/8] runtime shared libraries (ldd) & SLEIGHHOME files"; \
    ldd "${R2_BIN}" | tee /tmp/tihu_r2_ldd.txt; \
    ! grep -qi "not found" /tmp/tihu_r2_ldd.txt; \
    test -r "${SYS_PLUGDIR}/core_ghidra.so"; \
    ldd "${SYS_PLUGDIR}/core_ghidra.so" | tee /tmp/tihu_ghidra_ldd.txt; \
    ! grep -qi "not found" /tmp/tihu_ghidra_ldd.txt; \
    test -d "${SLEIGHHOME}"; \
    test -n "$(find "${SLEIGHHOME}" -name "*.sla" -o -name "*.ldefs" 2>/dev/null | head -n 1)"; \
    echo "[tihu-check 3/8] core_ghidra plugin load under r2 -N (Lc)"; \
    r2 -N -q -c "Lc" /bin/ls 2>&1 | tee /tmp/tihu_lc.txt; \
    grep -qi "ghidra" /tmp/tihu_lc.txt; \
    echo "[tihu-check 4/8] pdg help command"; \
    r2 -N -q -c "pdg?" /bin/ls 2>&1 | tee /tmp/pdg_tihu_help.txt; \
    grep -qi "pdg" /tmp/pdg_tihu_help.txt; \
    ! grep -qi "invalid command\|unknown command" /tmp/pdg_tihu_help.txt; \
    echo "[tihu-check 5/8] real CLI decompilation (s entry0; af; pdg)"; \
    r2 -N -q -c "s entry0; af; pdg" /bin/ls 2>&1 | tee /tmp/pdg_tihu_real.txt; \
    test -s /tmp/pdg_tihu_real.txt; \
    ! grep -qi "invalid command\|unknown command\|no languages available\|r2ghidra.sleighhome" /tmp/pdg_tihu_real.txt; \
    echo "[tihu-check 6/8] real r2pipe decompilation (flags=[\"-N\"], without duplicate -q)"; \
    python -c "import r2pipe; r=r2pipe.open(\"/bin/ls\", flags=[\"-N\"]); r.cmd(\"s entry0\"); r.cmd(\"af\"); out=r.cmd(\"pdg\"); r.quit(); low=(out or \"\").lower(); print(\"r2pipe_pdg_len=\", len(out or \"\"), \"preview=\", repr((out or \"\")[:120])); assert out and \"invalid command\" not in low and \"no languages\" not in low and \"r2ghidra.sleighhome\" not in low"; \
    echo "[tihu-check 7/8] offline RAG cache & v1.0.0 pure-wheel imports"; \
    test -d /opt/fastembed_cache && test -r /opt/fastembed_cache; \
    test -n "$(find /opt/fastembed_cache -type f -readable 2>/dev/null | head -n 1)"; \
    python -c "import sqlite_vec, fastembed, pymysql, psycopg2, redis, paramiko, boto3, lxml, sympy; m = fastembed.TextEmbedding(model_name=\"sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2\", cache_dir=\"/opt/fastembed_cache\", local_files_only=True); v = list(m.embed([\"offline_check\"])); assert len(v[0]) == 384; print(\"v1_deps_and_offline_embed_ok dim=\", len(v[0]))"; \
    echo "[tihu-check 8/8] runtime exclusions & cleanup"; \
    test ! -e /app/scripts/gepa_lite_eval.py; \
    rm -f /tmp/tihu_r2_ldd.txt /tmp/tihu_ghidra_ldd.txt /tmp/tihu_lc.txt /tmp/pdg_tihu_help.txt /tmp/pdg_tihu_real.txt; \
    echo "[tihu-check] ALL PASSED" \
'

VOLUME ["/app/workspace_data"]

# Entrypoint supervisor dispatches to python -m tihu_agent.main (PID 1 pass-through by default).
ENTRYPOINT ["/app/scripts/entrypoint_supervisor.sh"]
CMD ["--mode", "daemon"]
