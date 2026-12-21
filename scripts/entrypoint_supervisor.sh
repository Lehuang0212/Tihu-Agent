#!/usr/bin/env bash
set -u

PYTHON_BIN="${TIHU_PYTHON_BIN:-python}"

# Default disabled: PID 1 pass-through (zero behavioral change for TSecBench / CI smoke)
if [ "${TIHU_ENABLE_SUPERVISOR:-false}" != "true" ]; then
    exec "${PYTHON_BIN}" -m tihu_agent.main "$@"
fi

STABLE_RESET_SEC="${TIHU_SUPERVISOR_STABLE_SEC:-300}"
MAX_RESTARTS="${TIHU_SUPERVISOR_MAX_RESTARTS:-0}"
BACKOFF_STR="${TIHU_SUPERVISOR_BACKOFFS:-2 4 8 16 30}"

get_backoff_delay() {
    target_idx="$1"
    # shellcheck disable=SC2086
    set -- ${BACKOFF_STR}
    last_val="30"
    cur_idx=0
    for val in "$@"; do
        last_val="${val}"
        if [ "${cur_idx}" -eq "${target_idx}" ]; then
            printf '%s\n' "${val}"
            return 0
        fi
        cur_idx=$((cur_idx + 1))
    done
    printf '%s\n' "${last_val}"
}

CHILD_PID=""
STOP_REQUESTED=0
STOP_SIGNAL_CODE=0

forward_term() {
    STOP_REQUESTED=1
    STOP_SIGNAL_CODE=143
    if [ -n "${CHILD_PID}" ] && kill -0 "${CHILD_PID}" 2>/dev/null; then
        kill -TERM "${CHILD_PID}" 2>/dev/null || true
    fi
}

forward_int() {
    STOP_REQUESTED=1
    STOP_SIGNAL_CODE=130
    if [ -n "${CHILD_PID}" ] && kill -0 "${CHILD_PID}" 2>/dev/null; then
        kill -INT "${CHILD_PID}" 2>/dev/null || true
    fi
}

trap forward_term TERM
trap forward_int INT

restarts=0
backoff_idx=0

while true; do
    start_ts="$(date +%s)"
    "${PYTHON_BIN}" -m tihu_agent.main "$@" &
    CHILD_PID=$!

    rc=0
    while true; do
        wait "${CHILD_PID}"
        rc=$?
        if kill -0 "${CHILD_PID}" 2>/dev/null; then
            continue
        fi
        break
    done
    CHILD_PID=""

    if [ "${STOP_REQUESTED}" -eq 1 ]; then
        if [ "${rc}" -ne 0 ]; then
            exit "${rc}"
        fi
        exit "${STOP_SIGNAL_CODE}"
    fi

    # Clean exit 0 must terminate immediately without restarting
    if [ "${rc}" -eq 0 ]; then
        exit 0
    fi

    end_ts="$(date +%s)"
    uptime_sec=$((end_ts - start_ts))
    if [ "${uptime_sec}" -ge "${STABLE_RESET_SEC}" ]; then
        backoff_idx=0
    fi

    restarts=$((restarts + 1))
    if [ "${MAX_RESTARTS}" -gt 0 ] && [ "${restarts}" -gt "${MAX_RESTARTS}" ]; then
        echo "[supervisor] max restarts (${MAX_RESTARTS}) exceeded (last_rc=${rc}); exiting." >&2
        exit "${rc}"
    fi

    delay="$(get_backoff_delay "${backoff_idx}")"
    backoff_idx=$((backoff_idx + 1))

    echo "[supervisor] child exited with code ${rc} after ${uptime_sec}s; restart #${restarts} in ${delay}s" >&2
    sleep "${delay}" &
    SLEEP_PID=$!
    wait "${SLEEP_PID}" || true
    if [ "${STOP_REQUESTED}" -eq 1 ]; then
        exit "${STOP_SIGNAL_CODE}"
    fi
done
