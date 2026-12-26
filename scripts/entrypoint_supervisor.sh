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
WATCHDOG_HEARTBEAT_FILE="${TIHU_WATCHDOG_HEARTBEAT_FILE:-}"
WATCHDOG_STALE_SEC="${TIHU_WATCHDOG_STALE_SEC:-0}"
API_KEY_POOL="${TIHU_API_KEY_POOL:-}"

rotate_api_key_if_configured() {
    idx="$1"
    if [ -z "${API_KEY_POOL}" ]; then
        return 0
    fi
    old_ifs="${IFS}"
    IFS=","
    # shellcheck disable=SC2086
    set -- ${API_KEY_POOL}
    IFS="${old_ifs}"
    count=$#
    if [ "${count}" -le 0 ]; then
        return 0
    fi
    target_idx=$((idx % count))
    cur_idx=0
    for key in "$@"; do
        trimmed="$(printf '%s' "${key}" | tr -d '[:space:]')"
        if [ "${cur_idx}" -eq "${target_idx}" ] && [ -n "${trimmed}" ]; then
            export TIHU_LLM__API_KEY="${trimmed}"
            echo "[supervisor] rotated TIHU_LLM__API_KEY to pool index ${target_idx}/${count}" >&2
            return 0
        fi
        cur_idx=$((cur_idx + 1))
    done
}

start_heartbeat_watchdog() {
    target_pid="$1"
    if [ -z "${WATCHDOG_HEARTBEAT_FILE}" ] || [ "${WATCHDOG_STALE_SEC}" -le 0 ] 2>/dev/null; then
        return 0
    fi
    (
        while kill -0 "${target_pid}" 2>/dev/null; do
            sleep 5
            if ! kill -0 "${target_pid}" 2>/dev/null; then
                break
            fi
            if [ -f "${WATCHDOG_HEARTBEAT_FILE}" ]; then
                now_ts="$(date +%s)"
                hb_ts="$(stat -c %Y "${WATCHDOG_HEARTBEAT_FILE}" 2>/dev/null || echo "${now_ts}")"
                age=$((now_ts - hb_ts))
                if [ "${age}" -ge "${WATCHDOG_STALE_SEC}" ]; then
                    echo "[supervisor] heartbeat stale (${age}s >= ${WATCHDOG_STALE_SEC}s); terminating child ${target_pid}" >&2
                    kill -TERM "${target_pid}" 2>/dev/null || true
                    break
                fi
            fi
        done
    ) &
    WATCHDOG_PID=$!
}

stop_heartbeat_watchdog() {
    if [ -n "${WATCHDOG_PID:-}" ] && kill -0 "${WATCHDOG_PID}" 2>/dev/null; then
        kill "${WATCHDOG_PID}" 2>/dev/null || true
        wait "${WATCHDOG_PID}" 2>/dev/null || true
    fi
    WATCHDOG_PID=""
}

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
WATCHDOG_PID=""
STOP_REQUESTED=0
STOP_SIGNAL_CODE=0

forward_term() {
    STOP_REQUESTED=1
    STOP_SIGNAL_CODE=143
    stop_heartbeat_watchdog
    if [ -n "${CHILD_PID}" ] && kill -0 "${CHILD_PID}" 2>/dev/null; then
        kill -TERM "${CHILD_PID}" 2>/dev/null || true
    fi
}

forward_int() {
    STOP_REQUESTED=1
    STOP_SIGNAL_CODE=130
    stop_heartbeat_watchdog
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
    start_heartbeat_watchdog "${CHILD_PID}"

    rc=0
    while true; do
        wait "${CHILD_PID}"
        rc=$?
        if kill -0 "${CHILD_PID}" 2>/dev/null; then
            continue
        fi
        break
    done
    stop_heartbeat_watchdog
    CHILD_PID=""

    if [ "${STOP_REQUESTED}" -eq 1 ]; then
        if [ "${rc}" -eq 0 ] && [ "${STOP_SIGNAL_CODE}" -ne 0 ]; then
            exit "${STOP_SIGNAL_CODE}"
        fi
        exit "${rc}"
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

    rotate_api_key_if_configured "${restarts}"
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
