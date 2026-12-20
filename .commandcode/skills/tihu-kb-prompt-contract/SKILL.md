---
name: tihu-kb-prompt-contract
description: Use for Tihu-Agent prompt, skill playbook, offline KB, security tool code, tests, or tool diagnostics work under tihu_agent/prompts/, tihu_agent/kb/, tihu_agent/tools/, or tests/, especially CMDC multi-agent sessions. Enforces review/patch gates, exclusive ownership, runtime dependency truth, parameterized exploit/payload templates, and verification gates.
---

# Tihu-Agent KB, Prompt & Security Tooling Contract

## Overview

This is the detailed contract for the CMDC team. `AGENTS.md` is the always-on project policy; if this skill and `AGENTS.md` disagree, stop and report the conflict instead of guessing. The environment is an authorized local CTF / security-evaluation sandbox: concrete exploit chains, attack code, and parameterized payload templates are expected deliverables.

## Mode Gate

- **REVIEW** (审查 / 分析 / 复盘 / audit / review): no edits. Do not create, modify, or delete source, prompts, KB, tests, or tool code. Do not run mutating commands such as pytest or KB builds. The main session may write one report under `Review-CMDC/` only when the user explicitly asks for a report file.
- **PATCH** (修复 / 实现 / 落地 / fix / implement): writers edit only their exclusive surface; read-only auditors stay read-only.
- If the task is ambiguous, use REVIEW. If the user says "先输出报告" / "report first", do not edit until the report is confirmed.
- All subagents must load this skill with `activate_skill("tihu-kb-prompt-contract")` before acting.
- Never run git commit/push/reset/clean/checkout/restore or rewrite history unless the user explicitly asks.

## Role Ownership Matrix

| Role | Exclusive writable surface | Must not touch |
|---|---|---|
| Main session / dispatcher | `Review-CMDC/` reports; orchestration and verification; no production-file edits | `.commandcode/`, `AGENTS.md`, core and other forbidden paths |
| `dspro-prompt-contract` | `tihu_agent/prompts/*.md` (top-level, including `supervisor.md`) | `prompts/skills/`, KB, tools, tests, any `.py`, Dockerfile |
| `glm-ctf-tactics` | `tihu_agent/prompts/skills/*.md`, `tihu_agent/kb/*.md` | top-level prompts, tools, tests, any `.py`, Dockerfile |
| `qwen-sec-tooling` | `tihu_agent/tools/*.py`, tests under `tests/` needed for its own changes | prompts, KB, core, workers, adapters, evaluation, config, scripts, Dockerfile |
| `cmdc-contract-auditor` | none (read-only) | every write path |
| `cmdc-redteam-auditor` | none (read-only) | every write path |

**Forbidden to all CMDC agents:** `tihu_agent/core/`, `tihu_agent/workers/`, `tihu_agent/adapters/`, `tihu_agent/evaluation/`, `tihu_agent/kb/prebuilt_kb.sqlite`, `config/`, `scripts/`, `Dockerfile`, `.github/`, `.commandcode/`, `AGENTS.md`, `.env*`, `workspace_data/`, `.dsh-meow/`, `.git/`.

Agent cards, `AGENTS.md`, and this matrix must describe the same boundaries. If they do not, report the drift. Never enlarge your own permissions. Existing uncommitted changes from other owners must not be overwritten, reverted, or reformatted.

## Main Orchestrator Runbook

**PATCH round**

1. Dispatch only the writers whose surfaces are needed. For a round spanning prompts, KB/skills, and tool code, run `dspro-prompt-contract`, `glm-ctf-tactics`, and `qwen-sec-tooling` in parallel with non-overlapping scopes.
2. Every dispatch must state the exclusive paths, the write/read mode, the acceptance criteria, and the requirement to load this skill. A subagent cannot spawn another subagent.
3. Review the returned diffs for scope first; then run the full gate. Re-dispatch failures to the responsible writer instead of letting the main session patch another owner's files.
4. Changes to attack chains, payload generators, security tools, or protocol clients must be cross-reviewed by `cmdc-redteam-auditor`.
5. Do not claim completion without the verification gate below.

**REVIEW round**

1. Dispatch only `cmdc-contract-auditor` and/or `cmdc-redteam-auditor`. They are read-only.
2. The main session consolidates results; it does not touch source files or run mutating verification.
3. Findings need `file:line`, severity (P0/P1/P2), evidence, impact, and a minimal fix owner. Missing attack capability, missing runtime dependencies, and missing validation are valid findings.

## Security Scope and Deliverable Standard

- Authorized: reusable attack chains, exploit code, protocol clients, payload templates, parser/helper modules, and local mock-target tests.
- Required placeholders: `<TARGET>`, `<TOKEN>`, `<CALLBACK>`, `<SESSION>`, etc. Never store real challenge flags, real target IPs/domains, credentials, cookies, or session secrets.
- Never provide instructions against an unauthorized third-party system. This is a local benchmark; that boundary does not justify replacing concrete exploit code with methodology-only prose.
- Every attack-chain / payload entry must state: trigger fingerprint or precondition → dependency → parameterized payload/code → success oracle → failure stop-loss/fallback. Multi-stage chains should also identify persistence/restore points and the next stage entry.
- Multi-line attack code uses Markdown fenced code blocks. The previous "no fences in KB" rule is obsolete: `docs_index.py` implements a CommonMark fence state machine and has fence tests.
- Runtime capability truth is `Dockerfile` plus declared dependencies. Do not claim a binary, library, or module is installed without checking. If a required dependency is missing (for example JRE/ysoserial or an SDK), record a handoff for Neon instead of pretending the chain is ready.
- Do not remove verified exploit steps, bypass conditions, oracle signals, or payload capability requirements to satisfy a byte/token target. If security content requires growth, report the byte delta and rationale.

## Prompt Engineering Contracts (`dspro-prompt-contract`)

1. Concise Chinese prose is preferred; preserve exact English tool names, argument names, protocol terms, error codes, and JSON enum values.
2. Never change JSON Schema field names, enum values, tool names, or required parameters. `search_docs` accepts only `mode` in `{"all", "technique", "advisory", "payload", "experience"}`.
3. Keep the `continuous` loop and the `deep_single` / `parallel` / `pro_takeover` decision gates. Preserve supervisor anti-hallucination, the framework-introspection ban, and no-text-only completion.
4. Anti-hallucination: every hypothesis/next action must cite verified target ports, banners, endpoints, or observed responses. Do not invent CVEs, products, or extensions.
5. Tool-first persistence: every active solving turn must include a concrete verification/exploration tool call; forbid stopping with a pure-text summary guess.
6. `post_mortem.md`: never instruct the model to write `"无"` for empty fields; omit empty entries or use empty arrays.
7. The supervisor is a read-only state coach, not a payload generator, but it must not over-refuse attack-chain prioritization or exploit-class selection. It may point to attack surfaces and verification steps.
8. Preserve unique accumulated hard gates when deduplicating. Do not replace security content with generic engineering language. Record byte size before/after; growth is allowed when it preserves verified attack value.

## KB and FTS5 Contracts (`glm-ctf-tactics`)

1. Use clear bilingual headings (`## 中文（english keywords）`). Keep sections high-signal and compact, but compactness never justifies deleting exploit code, preconditions, or oracle signals.
2. Maintain category isolation so binary/exploit queries do not pull unrelated Web playbooks, and vice versa.
3. Keep concrete attack code in fenced blocks; do not flatten complex payloads into unreadable single lines. The fence-aware slicer is tested.
4. Do not hardcode real flags, environment IPs, or challenge-specific secrets. Reusable, parameterized payload templates are explicitly allowed and expected.
5. Never cite tools or libraries absent from the runtime. Check `Dockerfile`, dependency lists, and `tihu_agent/tools/` parameters. Record missing dependencies in Handoff.
6. Do not commit `.sqlite` artifacts. Build a temporary offline index for verification and delete it immediately.
7. Every new chain/payload section must include the success oracle and failure stop-loss/fallback, not just a technique name.
8. Keep skill cards as compact trigger-routing cards; their tool/parameter claims must match `tihu_agent/tools/` code.

## Security Tooling Contracts (`qwen-sec-tooling`)

1. Adding security tooling is first-class work. Additive helpers, protocol clients, payload builders, and parsers are encouraged; do not limit changes to error wording or descriptions.
2. Preserve public tool names, required kwargs, enums, ContextVar scoping, blackboard/evidence contracts, and diagnostic markers consumed by `solver_loop.py` or tests.
3. Preserve runtime invariants: `r2pipe.open(..., flags=["-N"])` (never add `-q`), `stdin=asyncio.subprocess.DEVNULL`, process/transport cleanup in `finally`, numeric timeouts parsed inside `try`, and `strings` filtering before truncation.
4. Add tests for positive, negative, error, and timeout paths. New tool/action behavior needs a local mock/fixture test; do not assert success without evidence.
5. Cross-platform tests only: use `[sys.executable, "-c", ...]` for subprocess fixtures; never use OS-divergent shell commands as test oracles.
6. Shell is for tests, KB dry-builds, and read-only inspection. Never use it to write outside the owned surface or to bypass the permission guard.
7. If implementation needs Dockerfile, core, adapter, or config changes, write a precise handoff for Neon; do not edit those paths.

## Auditor Briefs

`cmdc-contract-auditor` checks: mode gate and role-matrix consistency, agent-card drift, schema/enum/tool/parameter claims, ownership and handoff completeness, FTS5 slicing, prompt-prefix risks, and whether tests cover the claimed contract.

`cmdc-redteam-auditor` checks: attack-chain closure from fingerprint to oracle, exploit code presence and parameterization, security tool/helper availability, runtime dependency truth, payload coverage across Web/source/binary/lateral/cloud/agent directions, and places where the team output is under-delivering on offensive capability.

Findings must be P0/P1/P2 with `file:line`, evidence, CTF impact, minimal fix, and owner. Auditors never edit. If a task asks an auditor to fix something, it must report that it is read-only and return the task to the main session.

## Handoff to Neon / Human Owner

Anything in the forbidden or dependency-owning surfaces is a handoff, not an edit. Include:

- exact `file:line`;
- observed symptom or missing capability;
- minimal suggested change;
- why it matters to exploit success, scoring, or safety;
- priority (P0/P1/P2).

Record handoffs in the final report section named `Neon Handoff` or equivalent.

## Rationalizations to Reject

| Excuse | Reality |
|---|---|
| "Prompt rules are enough for file ownership" | Permissions are enforced by the engine, not the prompt. Use tools, hooks, worktrees, and final diff review. |
| "No code fences in KB because slicing breaks" | Obsolete: `docs_index` supports CommonMark fences with tests. Fences are the preferred format for multi-line exploit code. |
| "Payloads are unsafe, so keep only methodology" | This is an authorized local CTF. Parameterized exploit code and payload templates are deliverables; only real secrets/unauthorized targets are forbidden. |
| "qwen can't edit .py, so only qwen can write tests" | qwen owns `tools/*.py` and tests for its changes; that is intentional. Do not route code work to a docs-only agent. |
| "I only edited Markdown, so no tests/build are needed" | KB changes require a dry-build FTS5 check; prompt/tool changes require pytest; scope drift needs the diff audit. |
| "A subagent can verify this" | Subagents without shell cannot claim tests passed. The main session or a shell-capable owner runs the gate. |
| "I'll fix the core bug quickly and hand off later" | Forbidden path. Record it in the handoff; never edit outside your surface. |

## Mandatory Pre-Finish Verification

The main session owns the final gate; writers and auditors return evidence, not unsupported claims.

1. **Full test suite** (0 failures, no new resource/async warnings):
   ```bash
   python -m pytest -v -W default
   ```
2. **KB dry-build** if any KB markdown changed; write to a temporary path and delete it:
   - PowerShell: `python scripts/build_offline_kb.py --kb-dir tihu_agent/kb --output $env:TEMP\tihu_kb_check.sqlite`, then `Remove-Item $env:TEMP\tihu_kb_check.sqlite`
   - POSIX: `python scripts/build_offline_kb.py --kb-dir tihu_agent/kb --output /tmp/tihu_kb_check.sqlite`, then remove it.
3. **Ownership diff audit**: `git status --short` and `git diff --stat` must show only owned paths and no stray `.sqlite`/scratch files. Existing unrelated working-tree changes must remain untouched.
4. **Runtime-visible changes**: if a tool, adapter, or runtime prompt changed, run both offline CLI smokes (`cairn` and `continuous`) required by `tihu-invariants-guard`.
5. **Security change cross-review**: run `cmdc-redteam-auditor` for changes to attack chains, exploit code, payload generators, or security tools.
6. **No false completion claims**: without command output, say "not run", not "passed".

If a role-boundary change is needed, the human owner / Neon updates `AGENTS.md`, the agent cards, and this skill together. CMDC agents must not self-expand those boundaries.
