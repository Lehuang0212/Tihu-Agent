---
name: tihu-invariants-guard
description: Use when modifying, refactoring, debugging, reviewing, or auditing Tihu-Agent core Python code, tools, adapters, config, Dockerfile, or GitHub Actions workflows before running tests or declaring work complete.
---

# Tihu-Agent Invariants Guard

## Overview

Protect Tihu-Agent's hard-won architectural, financial, async, container, and cross-platform CI invariants whenever editing or auditing engineering code.

**Violating the letter of these invariants is violating the spirit of reliability.** Do not waive any invariant for "tiny hotfixes" or tight deadlines.

## Scope Boundary (Strictly Enforced)

- **Owned surface:** `tihu_agent/core/`, `tihu_agent/workers/`, `tihu_agent/adapters/`, `tihu_agent/tools/`, `tihu_agent/evaluation/`, `config/`, `scripts/`, `tests/`, `Dockerfile`, `.github/workflows/`.
- **Forbidden surface (pure-engineering scope):** Do **NOT** read, quote, or edit `tihu_agent/kb/*.md` or `tihu_agent/prompts/skills/*.md`. Route any KB/prompt/tactic suggestions in your summary report to the `cmdc` team instead.

## Non-Negotiable Engineering Invariants

### 1. Monotonic Clock & Financial Ledger
- Elapsed session time MUST come exclusively from `RunClock.elapsed_sec()` (never accumulate per-slot durations across concurrent tasks).
- Global `max_total_cost_usd` check MUST execute **before** per-challenge `cost_limit_multiplier` / multi-flag scaling.
- `BudgetTracker` reserve/settle MUST remain atomic and receipt-idempotent; SQLite `usage_receipts` sum MUST equal `BudgetTracker.total_cost_usd` (within floating-point tolerance `1e-6`).
- Never mark `global_*` or `*_reservation_exceeded` pauses as per-challenge `stalled_ids`.

### 2. Async Loop, Subprocess & `r2pipe` Safety
- `LLMRouter` concurrency semaphores MUST be keyed via `weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore]` (never `dict[int, ...]` by `id(loop)`) and released in `finally:` on every exception/cancel.
- Subprocess runners (`tihu_agent/tools/base.py`) MUST pass `stdin=asyncio.subprocess.DEVNULL`, parse numeric timeouts inside `try:`, and call `_close_subprocess_transport(proc)` in `finally:`.
- `BinaryTool` MUST open radare2 with `r2pipe.open(..., flags=["-N"])` across `binary_tool.py`, `Dockerfile`, and `.github/workflows/build-image.yml`. **NEVER add `"-q"`** (`r2pipe` injects `-q0`; adding `-q` forms `-qq` and kills `r2` immediately).
- Keep `ENV SLEIGHHOME=/usr/local/share/radare2/r2ghidra_sleigh`, `except asyncio.CancelledError:` process kill + re-raise, `except Exception:` (never swallow `KeyboardInterrupt`/`SystemExit`), and `strings` filtering **before** truncation.

### 3. KV-Cache, Context Window & Blackboard Integrity
- Keep `messages[:2]` byte-identical across turns to preserve prompt KV-cache hits; place volatile snapshots/RAG/experiences append-only or in `messages[2]`.
- `_split_into_turns` MUST keep `assistant(tool_calls)` + all following `role="tool"` messages atomic; `ReadContextTool` scope checks MUST match `::` `scope_key` and owner `challenge_id`.
- Verify every `ChapHandoffManager.create_handoff(...)` call matches its exact signature (never pass unsupported kwargs like `settings=` or `challenge_id=`).
- `Blackboard.to_snapshot_markdown()` MUST preserve critical footers (`flags`, `rejected`, `hints`, `auth_sessions`) before trimming `attack_surface`; never blind-rewrite RFC1918 `/16` pivot IPs (rewrite `known_old_urls` only).

### 4. Dual-Mode Scheduling & Pre-Close Guards
- `multi_slot_coverage`: enforce wall-clock revisit cooldown even when `idle_comp_cnt == 0`, prevent `early_thaw` or transient backoff assignments from shortening an active longer cooldown, and grant a grace window (`>=5` steps) after Supervisor guidance before counting `consecutive_zero_progress_reviews`.
- `single_challenge_stream` (Aliyun): enforce `effective_concurrency=1`, zero coverage preemption, 0-LLM wave polling, and **NEVER** let a single task's `budget_paused` / `terminal_failed` terminate the stream before `is_stream_finished()`.
- `pre_close_flag_guard`: tighten verification (exclude LLM prose and `search_docs` outputs, cap `<=1` submit per close with `>=0.5s` gap) — do not blindly delete true-positive rescue logic without explicit approval.

### 5. Offline RAG, Resource Ownership & Container Compliance
- `prebuilt_kb.sqlite` MUST open read-only (`file:...?mode=ro`) via `asyncio.to_thread` with immutable tuple caches (`_LOCAL_ROWS_CACHE`), 10-column `bm25(...)` guard, and category-compatible Auto-RAG filtering (no Web cards in `binary_reverse`; `exclude_terms` from explicit `dead.item` only).
- `tsecbench_adapter`: require `owner_proof_ref` before `/close`; keep 4-layer zero-HTTP truncation when `HINT_MODE=disabled`.
- Container & CI: `linux/amd64`, non-root `tihu (uid=10001)`, `/bin/bash` intact, `/etc/passwd` & `/etc/group` writable, `/app/workspace_data` writable, image `<2.5 GiB` uncompressed / `<3.0 GiB` `.tar.gz`, `set -euo pipefail` in CI build steps, no nested single quotes in inline `bash -ec '...'`.

### 6. Cross-Platform Tests (Windows Dev + Linux CI)
- **NEVER** use OS-divergent shell commands (`cmd /c exit 3` vs. `false` which exits `1` on Linux!). Always spawn `[sys.executable, "-c", "..."]` for subprocess tests.
- Never commit generated `.sqlite` artifacts (`tihu_agent/kb/prebuilt_kb.sqlite` is CI-built and gitignored).

## Rationalizations to Reject

| Excuse | Reality |
|---|---|
| "Adding `-q` to `r2pipe` just silences banners" | `r2pipe` already passes `-q0`; extra `-q` triggers `-qq` instant exit and breaks Linux CI |
| "`cmd /c exit 3` on Windows / `false` on Linux is equivalent" | `false` returns `1`, not `3` — breaks Linux CI (`ebebcb9` regression). Use `sys.executable` |
| "I only touched 2 files, so one targeted pytest is enough" | Unclosed transports, warning regressions, and dual-mode wiring only surface in full `-W default` + CLI smoke |
| "It's a 1-line tweak in `kb/*.md`, I'll fix it while here" | Violates scope & policy boundary. Leave `kb/*.md` and `prompts/skills/*.md` untouched and hand off to `cmdc` |
| "I'll bypass the single-task pause check in stream mode later" | One stalled task kills the entire Aliyun multi-wave stream |

## Red Flags — STOP Before Committing

- Any `ResourceWarning`, `PytestUnraisableExceptionWarning`, or `Event loop is closed` in pytest output
- Any edit inside `tihu_agent/kb/*.md` or `tihu_agent/prompts/skills/*.md`
- Any `cmd /c`, `false`, or `flags=[..., "-q"]` introduced in code or tests
- Skipping either `cairn` or `continuous` offline smoke test

## Mandatory Verification Gate

Run **all** checks and observe passing output before claiming completion:

1. Full suite with warnings visible (0 failed, 0 async/resource warnings):
   ```bash
   python -m pytest -v -W default
   ```
2. Dual-mode offline CLI smoke (`cairn` AND `continuous`) + verify `usage_receipts` SQLite sum matches `BudgetTracker` total cost:
   ```bash
   python -m tihu_agent.main --mode cli --platform mock --offline-mock --solver-mode cairn --max-cycles 3
   python -m tihu_agent.main --mode cli --platform mock --offline-mock --solver-mode continuous --max-cycles 3
   ```
3. `git status --short` & `git diff --stat`: confirm zero forbidden-path edits and zero stray `.sqlite` files.
