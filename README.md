<div align="center">

# Tihu-Agent

**Autonomous Security Evaluation & Agent-vs-Agent Competition Framework**

[English](README.md) | [简体中文](README_zh.md)

![Version](https://img.shields.io/badge/version-v0.8.2-blue)
![Python](https://img.shields.io/badge/python-%3E%3D3.11-3776AB)
![Platform](https://img.shields.io/badge/container-linux%2Famd64%20non--root-2496ED)
![Modes](https://img.shields.io/badge/solver-Continuous%20%7C%20Cairn%20DAG-0ea5e9)
![Tests](https://img.shields.io/badge/tests-199%20passing-22c55e)

</div>

> **Authorized Evaluation Scope**: Tihu-Agent is engineered exclusively for authorized CTF benchmarks, controlled security evaluation sandboxes, and academic/competition environments (such as **TSecBench** and the **Aliyun Agent Attack & Defense Challenge**).

---

## Overview

**Tihu-Agent** is a lightweight, systems-engineered autonomous security agent framework built to run reliably across long-horizon (up to 8-hour), multi-challenge, and multi-flag security evaluations.

Instead of relying on unbounded prompt chains or fragile ad-hoc loops, Tihu-Agent treats autonomous security problem solving as a **deterministic distributed-systems problem**:

- **Bounded execution & predictable cost**: Monotonic wall-clock tracking (`RunClock`), atomic budget reservation, and idempotent SQLite `usage_receipts` reconciliation guarantee zero billing drift across crashes and concurrent slots.
- **High KV-Cache efficiency**: Byte-identical static prompt prefixes (`messages[:2]`) and frozen tool schemas preserve prompt cache hits across long trajectories, paired with atomic turn archiving and CHAP context handoffs.
- **Dual-mode solver & scheduler**: Supports both a high-throughput **`continuous` ReAct loop** (with read-only Supervisor intervention and tool-enabled Pro Takeover) and a structured **`cairn` macro DAG** (`Bootstrap -> Reasoner -> IntentWorker`), running under either **`multi_slot_coverage`** or **`single_challenge_stream`** scheduling.
- **Evidence-driven state & offline retrieval**: Separates verified facts, unverified candidates, ruled-out dead ends, and generation-scoped auth sessions on a structured `Blackboard`, backed by a read-only **SQLite FTS5 + BM25** offline knowledge engine and cross-challenge `EvolutionMemory`.
- **Hardened execution boundary**: 15 guardrailed tools enforce strict 3,000-character summaries, process-group timeout termination, `stdin=DEVNULL`, harness introspection blocking, and containerized non-root execution (`radare2` + `r2ghidra`).

---

## System Architecture

```mermaid
flowchart TB
    subgraph Entry["Entrypoint & Configuration"]
        CLI["main.py (cli / daemon)"]
        CFG["config/settings.py + models.yaml"]
        CLI --> CFG
    end

    subgraph Control["Orchestration & Scheduling Plane"]
        ORCH["Orchestrator (multi_slot_coverage / single_challenge_stream)"]
        CLOCK["RunClock (Monotonic Elapsed Time)"]
        RES["ResourceRegistry (owner_proof_ref Guard)"]
        ORCH --> CLOCK
        ORCH --> RES
    end

    subgraph Solver["Dual-Mode Solving Plane (SolverLoop)"]
        PRE["PreRecon (Deterministic Surface Probe)"]
        CONT["Continuous Mode (Flash Loop + Supervisor + Pro Takeover)"]
        CAIRN["Cairn DAG (Bootstrap -> Reasoner -> IntentWorker)"]
        FLAGG["Pre-Close Pending Flag Guard & Verification Gate"]
        PRE --> CONT
        PRE --> CAIRN
        CONT --> FLAGG
        CAIRN --> FLAGG
    end

    subgraph State["State, Context & Offline Knowledge Plane"]
        BB["Blackboard (Facts / Surface / Sessions / Flags / Dead-Ends)"]
        CTX["Context Archive (read_context) & CHAP Handoff"]
        RAG["Offline DocsIndex (SQLite FTS5 + BM25 mode=ro)"]
        EVO["EvolutionMemory (Isolated Runtime Experience DB)"]
        CONT <--> BB
        CAIRN <--> BB
        CONT <--> CTX
        CAIRN <--> CTX
        CONT --> RAG
        CAIRN --> RAG
        ORCH --> EVO
        RAG -.-> EVO
    end

    subgraph LLMPlane["LLM Routing & Financial Ledger Plane"]
        ROUTER["LLMRouter (Fast / Pro / Reasoner + WeakKeyDictionary Semaphore)"]
        BUDGET["BudgetTracker (Global Cap + Atomic Reserve/Settle)"]
        DB["SQLite EvidenceStore (usage_receipts) + Checkpoints + TraceLogger"]
        ROUTER <--> BUDGET
        ROUTER --> DB
        ORCH --> DB
    end

    subgraph Exec["Guardrailed Toolchain & Platform Adapters"]
        TOOLS["15 Guardrailed Tools + SubagentWorker (<=3000-char Contract)"]
        ADAPTER["PlatformAdapter (TSecBench / Aliyun / Mock)"]
        CONT --> TOOLS
        CAIRN --> TOOLS
        ORCH <--> ADAPTER
        FLAGG --> ADAPTER
    end

    CLI --> ORCH
    ORCH --> PRE
    CONT <--> ROUTER
    CAIRN <--> ROUTER
```

---

## Agent Execution Flowcharts

### 1. Macro Orchestrator & Dual-Mode Scheduling Lifecycle

Tihu-Agent decouples **platform scheduling** from **per-challenge solving** through two distinct scheduling topologies:

- **`multi_slot_coverage`** (TSecBench / multi-task suites): 3-stage pacing (`Coverage -> Revisit -> Closing`) with fair slice rotation, persistent cycle & wall-clock cooldowns (`revisit_cooldown_until_ts`), and anti-thrashing `early_thaw` protection.
- **`single_challenge_stream`** (Aliyun streaming waves): Enforces `effective_concurrency = 1`, zero coverage preemption, resilient transient catalog retries, and 0-LLM wave polling via `is_stream_finished()` so a single stalled task never aborts the stream.

```mermaid
flowchart TD
    START(["Start Run (cli / daemon)"]) --> LOAD["Load Checkpoints & Replay SQLite usage_receipts"]
    LOAD --> LIST["adapter.list_challenges() & V1 Prefix/Port Classification"]
    LIST --> MODE{"schedule_mode?"}

    MODE -- "single_challenge_stream" --> STREAM["effective_concurrency = 1, Zero Preemption"]
    MODE -- "multi_slot_coverage" --> STAGE["Select Macro Stage (Coverage / Revisit / Closing)"]

    STAGE --> FILTER["Filter Ready Pool (Transient + Cycle + Wall-Clock Cooldown)"]
    FILTER --> READY{"Ready Task Available?"}
    READY -- "No: Wall-Clock Active" --> WAIT["Sleep Until revisit_cooldown_until_ts Expires"]
    WAIT --> LIST
    READY -- "No: Cycle Blocked Only" --> THAW["Selective early_thaw (Wall-Clock Expired Only)"]
    THAW --> DISPATCH
    READY -- "Yes" --> DISPATCH["Dispatch Slot & Acquire ResourceRegistry Ownership"]

    STREAM --> SPOOL{"Active Wave Task?"}
    SPOOL -- "No" --> SFIN{"adapter.is_stream_finished()?"}
    SFIN -- "No" --> SPOLL["0-LLM Backoff Poll Next Wave"]
    SPOLL --> LIST
    SFIN -- "Yes" --> END(["Finalize run_manifest.json & Close"])
    SPOOL -- "Yes" --> DISPATCH

    DISPATCH --> SOLVE["SolverLoop.solve_challenge()"]
    SOLVE --> OUT{"Outcome / Exception"}

    OUT -- "solved" --> DISTILL["EvolutionMemory Post-Mortem Distillation"]
    OUT -- "global_* / *_reservation_exceeded" --> ISOLATE["Do NOT Mark stalled_ids (Short Cooldown or Global Stop)"]
    OUT -- "budget_paused (per-challenge)" --> PAUSE["Record budget_paused (Skip LLM Distillation)"]
    OUT -- "step_slice_done (rapid stop & no competitor)" --> COOL["Set 30s revisit_cooldown_until_ts"]
    OUT -- "step_slice_done (competitors exist)" --> ROTATE["Set Fair-Rotation Cycle Cooldown"]

    DISTILL --> RELEASE["Close Container (Requires owner_proof_ref)"]
    ISOLATE --> RELEASE
    PAUSE --> RELEASE
    COOL --> RELEASE
    ROTATE --> RELEASE
    RELEASE --> CHECK{"Global Cap or All Done?"}
    CHECK -- "No" --> LIST
    CHECK -- "Yes" --> END
```

---

### 2. Inner Solver Loop (`continuous` Mode)

`continuous` mode is the primary execution engine for complex, multi-stage evaluations. It preserves a single unbroken reasoning chain in Flash while layering deterministic anti-stagnation guards, read-only anti-hallucination supervision, and tool-enabled Pro escalation:

```mermaid
flowchart TD
    ENTER(["Enter _solve_continuous_in_scope"]) --> STARTC["Start Container & Invalidate Stale-Gen auth_sessions"]
    STARTC --> RECON["Deterministic PreRecon + Anchor-A Bootstrap Auto-RAG"]
    RECON --> LOOP{"TTL / Slice Cap / Budget OK?"}

    LOOP -- "Exhausted" --> PRECLOSE["Pre-Close Pending Flag Guard (_verify_flag_candidate, <=1 Submit)"]
    LOOP -- "OK" --> FORCEPRO{"initial_force_pro_takeover?"}

    FORCEPRO -- "Yes" --> PROWIN["Tool-Enabled Pro Takeover (_run_react_window tier=pro)"]
    FORCEPRO -- "No" --> ARCH["Archive Overflow Turns (Keep messages[:2] Immutable)"]

    ARCH --> CHAPCHK{"Post-Archive Tokens >= chap_token_threshold?"}
    CHAPCHK -- "Yes" --> CHAP["CHAP Handoff -> Fresh Epoch Messages"]
    CHAPCHK -- "No" --> FLASH["Flash ReAct Turn (Fast Tier + Tools)"]
    CHAP --> FLASH

    FLASH --> HASTOOL{"Tool Calls Emitted?"}
    HASTOOL -- "No" --> NUDGE{"no_tool_nudge_count < 3?"}
    NUDGE -- "Yes" --> APPENDN["Inject Anti-Early-Stop Nudge & Continue"]
    APPENDN --> LOOP
    NUDGE -- "No" --> INPLACE{"No Idle Competitor & TTL Allows?"}
    INPLACE -- "Yes (<=2x)" --> LOOP
    INPLACE -- "No" --> PRECLOSE

    HASTOOL -- "Yes" --> EXEC["Execute Tools (3000-char Cap, Guardrails, Diagnostic Lifts)"]
    EXEC --> SOLVED{"CHALLENGE COMPLETED?"}
    SOLVED -- "Yes" --> WIN(["Return Solved Outcome"])
    SOLVED -- "No" --> PROG{"New Verified Fact / Session / Flag?"}

    PROG -- "Yes" --> RESET["Reset Stagnation & Activate promising_bonus_granted"]
    RESET --> LOOP

    PROG -- "No" --> GRACE{"In Supervisor Grace Window (>=5 steps)?"}
    GRACE -- "Yes" --> LOOP
    GRACE -- "No" --> ZEROCHK{"consecutive_zero_progress_reviews >= 2?"}

    ZEROCHK -- "Yes & Supervisors Exhausted" --> PROWIN
    PROWIN --> PROOUT{"Solved or Progressed?"}
    PROOUT -- "Solved" --> WIN
    PROOUT -- "Progressed" --> RESET
    PROOUT -- "Still Stagnant" --> PRECLOSE

    ZEROCHK -- "No" --> SUPCHK{"Stagnant >= Threshold & Reviews < Max?"}
    SUPCHK -- "Yes" --> SUP["Anchor-B Auto-RAG + Read-Only Supervisor (supervisor.md)"]
    SUP --> SUPGUARD["Inject Guidance -> Start 5-Step Grace Window"]
    SUPGUARD --> LOOP
    SUPCHK -- "No" --> LOOP

    PRECLOSE --> CLOSE(["Save Atomic Checkpoint & Release Container"])
```

---

### 3. KV-Cache Prefix Layout, Context Handoff & Offline RAG Pipeline

```mermaid
flowchart LR
    subgraph Prompt["Prompt Memory Layout (KV-Cache Aligned)"]
        M0["messages[0]: Static system_core.md (Byte-Locked)"]
        M1["messages[1]: Static Challenge & Skill Brief (Byte-Locked)"]
        M2["messages[2..N]: Dynamic Turns, Snapshots & Tail Status"]
        SCH["Frozen OpenAI Tool Schemas (Deterministic Order)"]
        M0 --- M1 --- M2
    end

    subgraph Overflow["Two-Layer Context Management"]
        SPLIT["_split_into_turns (Atomic assistant+tool Grouping)"]
        JSONL["Scoped Archive JSONL (read_context :: Isolation)"]
        HANDOFF["ChapHandoffManager (Compacts to Blackboard + Summary)"]
        M2 --> SPLIT --> JSONL
        M2 --> HANDOFF
    end

    subgraph Retrieval["Dual-Anchor Offline RAG (Zero Runtime Write to KB)"]
        QEXT["Query Extractor (Description + Recent Outputs + Safe dead.item Excludes)"]
        FTS["prebuilt_kb.sqlite (mode=ro, asyncio.to_thread, 10-Col BM25)"]
        CACHE["Immutable Tuple & Serialized FTS5 Byte Cache (~1ms Load)"]
        CAT["Category Compatibility Filter & doc_id#span Dedup"]
        EXPFTS["Isolated Runtime EvolutionMemory FTS5 (exclude_challenge_id + expires_at)"]
        QEXT --> FTS
        QEXT --> CACHE
        QEXT --> EXPFTS
        FTS --> CAT
        CACHE --> CAT
        EXPFTS --> CAT
        CAT -->|"<=950-char Compact Hints"| M2
    end
```

---

## Core Architectural & Engineering Design

### 1. Dual Solver Modes & Decoupled Budgets

| Dimension | `continuous` Mode | `cairn` Mode |
|---|---|---|
| **Control Topology** | Single unbroken Flash ReAct stream with on-demand Supervisor & Pro Takeover | Macro DAG: `Bootstrap (<=6 steps)` -> `Reasoner (Pro)` -> `IntentWorker (parallel / deep_single)` |
| **Step Budget** | Decoupled micro-step cap: `continuous_challenge_max_steps = 240`, `80` steps/slice | Macro step cap: `challenge_max_steps = 80` |
| **Multi-Flag & Bonus Scaling** | `3.0x` step/cost scaling (`720` steps) + `+30` `promising_step_bonus` on verified/session breakthrough | `3.0x` scaling + dynamic `deep_single` / `parallel` fan-out |
| **Escalation Ladder** | `Flash` -> Read-Only `Supervisor` (`>=5` grace steps) -> Tool-Enabled `Pro Takeover` (`<=9` steps/window, max `2`/challenge) | `Flash Worker` -> `Reasoner` -> `Pro Takeover` (`force_wrapup_on_exhaust=True`) |
| **Anti-Early-Stop** | Bounded `no_tool_nudge_count < 3` across all `schedule_mode`s + sole-task TTL-safe in-place continuation | Verification Gate + Min-Effort Guard + Pre-Close Flag Guard |

### 2. Epistemic Blackboard & Container Lifecycle Integrity

- **Strict Epistemic Separation** (`tihu_agent/core/blackboard.py`): Tracks `verified` facts (requiring tool evidence refs), unverified `candidate` claims, `disputed` contradictions, `attack_surface` nodes (`untested`/`probing`/`exploited`/`dead`), `active_hypotheses`, and `ruled_out` dead ends.
- **Footer-Locked Snapshots**: `to_snapshot_markdown()` locks critical footers (`auth_sessions`, `discovered_flags`, `rejected_flags`, `unlocked_hints`) **before** allocating remaining character budget to `attack_surface` and facts—eliminating footer duplication and truncation loss.
- **Zero-Corruption Endpoint Retargeting & Generation Isolation**: `find_stale_container_hosts()` rewrites **only** exact historical entry addresses in `known_old_urls` (never blind-scanning RFC1918 `/16` lateral targets). Every container rebuild bumps `instance_generation` and calls `invalidate_stale_sessions()` even when an IP is reused.
- **Per-Challenge Script Persistence**: Verified multi-stage scripts saved via `python_exec(save_name=...)` are dynamically routed into per-challenge `solve_scripts/` directories (with SHA-256 collision suffixes and automatic `blackboard.discovered_artifacts` registration) for rapid replay after container restarts.

### 3. Offline SQLite FTS5 RAG & Cross-Challenge EvolutionMemory

- **Read-Only Prebuilt Corpus** (`tihu_agent/evaluation/docs_index.py`, `scripts/build_offline_kb.py`): Opens `prebuilt_kb.sqlite` strictly via `file:...?mode=ro` inside `asyncio.to_thread`, using a 10-column `bm25(...)` weighting guard, immutable tuple/bytes caches (`~1ms` local FTS5 deserialization), and priority token retention (`CVE > version > core short acronyms > general terms`).
- **Category Compatibility & Safe Exclusions**: `is_doc_compatible_with_category()` prevents cross-domain retrieval noise (e.g., blocking pure web docs on binary tasks). `exclude_terms` are extracted exclusively from explicit `dead.item` entries and never overlap active query tokens.
- **Isolated Runtime Experience Memory** (`tihu_agent/core/evolution.py`): Distills sanitized, IP/flag-free cross-challenge patterns into an isolated runtime database (`evolution_db/`), filters placeholder strings, indexes `solve_scripts/` (`.py`/`.sh`), skips wasteful LLM distillation on `budget_paused`, and excludes expired or self-referential cards at query time.

### 4. Financial Accounting, Concurrency & Resource Invariants

- **Monotonic Wall Clock (`RunClock`)**: Elapsed session time is computed from a single monotonic clock—never double-counting concurrent task slots.
- **Atomic Reservation & Idempotent SQLite Receipts**: Global `max_total_cost_usd` is enforced **before** per-challenge multipliers. Every LLM call atomically reserves budget and settles into SQLite `usage_receipts` (`INSERT OR IGNORE`), replayed on crash recovery with `0.0` reconciliation drift.
- **Per-Loop Concurrency Semaphore**: `LLMRouter` keys concurrency semaphores via `weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore]` and releases strictly in `finally:`.
- **Ownership & Hint Safeguards**: `TSecBenchAdapter` requires a matched `owner_proof_ref` in `ResourceRegistry` before calling `/close` (preventing accidental closure of external slots), performs V1 prefix + runtime port reclassification, and enforces 4-layer zero-HTTP truncation when `HINT_MODE=disabled`.

### 5. Guardrailed Execution Toolchain (15 Tools)

Every tool inherits `BaseTool` (`tihu_agent/tools/base.py`), enforcing a hard **3,000-character `ToolResult.summary` cap** with full output persisted to `full_log_path`, `stdin=asyncio.subprocess.DEVNULL`, cross-platform process-group cleanup, `_close_subprocess_transport(proc)` in `finally:`, and structured `invalid_timeout` handling.

| Category | Tools | Key Engineering Capabilities & Guardrails |
|---|---|---|
| **Shell & Scripting** | `bash_exec`, `python_exec` | Hard timeouts (`0.1–120s`), `stdin=DEVNULL`, process-group kill, **Harness Introspection Hard Guardrail** (blocks reading framework source, `trace_*.jsonl`, `tihu_state.db`, `site-packages/tihu_agent`), per-challenge `solve_scripts/` persistence preserving `[saved_script=...]` across truncation |
| **HTTP & Browser** | `http_client`, `batch_probe`, `browser_inspect`, `callback_listener` | Scoped persistent cookie jars (`session_name`), streaming body cap, concurrent `fuzz_payloads` / `race_burst` with soft-404 uniformity diagnostics, Playwright DOM inspection, scoped OOB callback capture |
| **Binary & Code** | `binary_inspect`, `code_inspect` | `radare2` + `r2ghidra` (`r2pipe.open(..., flags=["-N"])`, `SLEIGHHOME`), streaming `strings` pre-filtering before truncation, multi-level decompile/disasm fallback (`[status=resolved_via_fallback]`), root-contained repo tree/search/line reader |
| **Agent-vs-Agent** | `agent_prober` | Multi-turn target-agent session pooling (`create/send/branch/reset/inspect/get_profile`) across `simple_json`, `openai_chat`, and `form` protocols |
| **State, Context & RAG** | `search_docs`, `query_ledger`, `read_context`, `update_blackboard`, `submit_flag`, `run_subagent` | 5-mode FTS5 search (`all/technique/advisory/payload/experience`), `::`-scoped paginated archive reader, placeholder-blocking & rate-limited flag submission with `flag_sha256_prefix` auditing, context-isolated `SubagentWorker` with `step_limit_override` |

---

## Project Structure

```text
Tihu-Agent/
├── config/
│   ├── models.yaml                     # Fast / Pro / Reasoner tier mappings & token pricing
│   └── settings.py                     # Pydantic v2 settings (Budgets, Adapters, HINT_MODE, Auto-RAG)
├── tihu_agent/
│   ├── main.py                         # Unified cli / daemon entrypoint & tool wiring
│   ├── core/
│   │   ├── orchestrator.py             # Dual-mode scheduler, wall-clock cooldowns & RunManifest
│   │   ├── solver_loop.py              # Continuous & Cairn engines, Supervisor, Pro Takeover, Flag Guard
│   │   ├── blackboard.py               # Epistemic state, generation sessions & footer-locked snapshots
│   │   ├── handoff.py                  # CHAP epoch compaction manager
│   │   ├── budget.py                   # RunClock integration, global caps & HintChestPolicy
│   │   ├── llm_router.py               # Dual/triple-tier router, WeakKeyDictionary semaphore, KV-Cache checks
│   │   ├── evidence_store.py           # Durable SQLite usage_receipts & evidence ledger
│   │   ├── receipts.py                 # RunClock & immutable usage receipt accounting
│   │   ├── resource_state.py           # Container ResourceRegistry (owner_proof_ref) & TaskCoverage
│   │   ├── evolution.py                # Cross-challenge EvolutionMemory & post-mortem distillation
│   │   └── pre_recon.py                # Deterministic initial endpoint & surface probe
│   ├── adapters/
│   │   ├── base.py                     # PlatformAdapter contract & schemas
│   │   ├── tsecbench_adapter.py        # TSecBench V1 prefix/port routing, owner_proof_ref, HINT_MODE guard
│   │   ├── aliyun_adapter.py           # Aliyun streaming wave competition adapter
│   │   └── mock_adapter.py             # Deterministic offline mock arena
│   ├── evaluation/
│   │   ├── docs_index.py               # Read-only SQLite FTS5 + BM25 engine & category filter
│   │   └── review.py                   # Deterministic Advisor contradiction/staleness checker
│   ├── tools/                          # 15 guardrailed tools + BaseTool subprocess contract
│   ├── workers/                        # SubagentWorker & Cairn IntentWorker
│   ├── prompts/                        # Decoupled static system/reasoner/supervisor/CHAP templates & skill guides
│   ├── kb/                             # Offline knowledge sources (compiled to prebuilt_kb.sqlite in CI)
│   └── utils/                          # Atomic CheckpointManager & structured JSONL TraceLogger
├── scripts/
│   └── build_offline_kb.py             # Offline SQLite FTS5 corpus compiler
├── tests/                              # Cross-platform regression & invariant test suite (199 tests)
├── .github/workflows/build-image.yml   # Automated pytest, KB compile, linux/amd64 Docker build & dual-mode smoke
├── Dockerfile                          # Multi-stage linux/amd64 non-root image (radare2 + r2ghidra + Playwright)
└── pyproject.toml                      # Package metadata (v0.8.2)
```

---

## Quick Start

### 1. Install Dependencies

Requires **Python >= 3.11**.

```bash
pip install -e ".[dev]"
```

### 2. Configure Environment

Create `.env` from `.env.example` and configure your OpenAI-compatible model endpoint and platform adapter:

| Variable | Example / Default | Description |
|---|---|---|
| `PLATFORM_ADAPTER` | `mock` / `tsecbench` / `aliyun` | Target evaluation platform adapter |
| `HINT_MODE` | `disabled` / `extreme_fallback` / `roi_policy` | 4-layer hint chest policy (`disabled` guarantees 0 hint HTTP requests) |
| `TIHU_BUDGET__SOLVER_MODE` | `cairn` / `continuous` | Inner solver engine selection |
| `TIHU_BUDGET__SCHEDULE_MODE` | `multi_slot_coverage` / `single_challenge_stream` | Orchestrator scheduling topology |
| `TIHU_BUDGET__CONTINUOUS_CHALLENGE_MAX_STEPS` | `240` | Decoupled micro-step cap per single-flag challenge in `continuous` mode |
| `TIHU_BUDGET__CONTINUOUS_MAX_STEPS_PER_SLICE` | `80` | Max steps per slice in `continuous` mode |

### 3. Run the Full Test Suite

```bash
python -m pytest -v -W default
```

### 4. Dual-Mode Offline CLI Mock Smoke

```bash
# Cairn DAG mode
TIHU_BUDGET__SOLVER_MODE=cairn python -m tihu_agent.main --mode cli --platform mock --offline-mock --max-cycles 3

# Continuous mode
TIHU_BUDGET__SOLVER_MODE=continuous python -m tihu_agent.main --mode cli --platform mock --offline-mock --max-cycles 3
```

### 5. Build Offline FTS5 Knowledge Base

```bash
python scripts/build_offline_kb.py --kb-dir tihu_agent/kb --output tihu_agent/kb/prebuilt_kb.sqlite --corpus-version v0.8.2
```

### 6. Build & Run Container Image (`linux/amd64`, Non-Root `tihu`)

```bash
docker build --platform linux/amd64 -t tihu-agent:v0.8.2 .

# Run offline smoke inside the built container
docker run --rm -e TIHU_BUDGET__SOLVER_MODE=continuous tihu-agent:v0.8.2 --mode cli --platform mock --offline-mock --max-cycles 3

# Run daemon against TSecBench
python -m tihu_agent.main --mode daemon --platform tsecbench --hint-mode disabled
```

---

## Documentation

- [Global-Plan.md](Global-Plan.md) — Global architecture specification, interface contracts, and version roadmap.
- [CHALLENGES_API.md](CHALLENGES_API.md) — Platform challenge lifecycle API reference.
- [SDK_API.md](SDK_API.md) — Platform SDK integration notes.
- [TSecBench-Training-Plan.md](TSecBench-Training-Plan.md) — Benchmark progression and budget estimation guide.
