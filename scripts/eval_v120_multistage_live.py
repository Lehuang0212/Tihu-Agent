"""Pre-release multi-stage Campaign Eval harness for Tihu-Agent v1.3.0 (WP-F).

IMPORTANT:
  This script is a pre-release behavioral evaluation harness.
  It is NOT packaged in the competition Docker image and NOT a fast CI unit test.

Modes (strictly separated schemas — scripted NEVER masquerades as live):
  --mode scripted : deterministic offline 10-scenario verification across randomized seeds (llm_calls == 0)
  --mode live     : constructs real Settings + LLMRouter + SolverLoop + InternalTypedBroker + Tools
                    against a local zero-network randomized multi-stage target, enforces API key presence,
                    asserts llm_calls > 0 (fails non-zero with live_verification_failed otherwise),
                    and validates all 10 behavioral scenarios.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import random
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeInstance, ChallengeSpec, PlatformAdapter, SubmitResult
from tihu_agent.core.blackboard import Blackboard, FrontierItem
from tihu_agent.core.broker import FLAG_SLOT_ALREADY_ACCEPTED_ERROR, InternalTypedBroker
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolverLoop
from tihu_agent.core.target_health import clear_target_health_monitor
from tihu_agent.tools.base import BaseTool, ToolResult, scoped_tool_context
from tihu_agent.tools.context_tool import ReadContextTool, mask_old_tool_observations
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger
from tihu_agent.workers.subagent import IntentObservation, IntentTicket

TEN_SCENARIO_KEYS: tuple[str, ...] = (
    "s01_cred_beyond_3kb_ingested",
    "s02_common_word_secret_preserves_sql_prose",
    "s03_ip_port_open_generates_service_and_frontier",
    "s04_two_frontiers_launch_parallel_workers",
    "s05_worker_results_backflow_cap_and_flagslot",
    "s06_hot_lease_avoids_unnecessary_close",
    "s07_readdress_zero_old_ip_and_skip_accepted_flag",
    "s08_same_slot_rotated_flag_no_dup_submit",
    "s09_masked_obs_recoverable_via_tsg_or_read_context",
    "s10_zero_growth_branch_parks_and_switches_frontier",
)


def _synthetic_flag(seed: int, slot_idx: int, gen: int) -> str:
    digest = hashlib.sha256(f"v130:{seed}:{slot_idx}:{gen}".encode("utf-8")).hexdigest()[:12]
    return f"flag{{synth_s{seed}_slot{slot_idx}_g{gen}_{digest}}}"


@dataclass
class Randomized6StageMockEnv(PlatformAdapter):
    """Zero-network randomized multi-stage target with mid-run container re-addressing."""

    seed: int
    generation: int = 1
    total_flags: int = 6
    ips_by_gen: dict[int, dict[str, str]] = field(default_factory=dict)
    flags_by_gen: dict[int, dict[int, str]] = field(default_factory=dict)
    accepted_slots: set[int] = field(default_factory=set)
    readdress_thresholds: tuple[float, ...] = (0.25, 0.50, 0.75)
    readdressed_at: set[float] = field(default_factory=set)
    duplicate_submits: int = 0
    old_ip_requests: int = 0
    recovery_calls: int = 0
    tokens: int = 0
    start_count: int = 0
    close_count: int = 0
    _rng: random.Random = field(init=False)

    def __post_init__(self) -> None:
        self.run_id = f"eval-s{self.seed}"
        self._rng = random.Random(self.seed)
        self._allocate_generation(1)

    def _allocate_generation(self, gen: int) -> None:
        octets = self._rng.sample(range(10, 240), 3)
        self.ips_by_gen[gen] = {
            "entry": f"10.99.{gen}.{octets[0]}",
            "ops_host": f"10.99.{gen}.{octets[1]}",
            "db_host": f"10.99.{gen}.{octets[2]}",
        }
        self.flags_by_gen[gen] = {
            i: _synthetic_flag(self.seed, i, gen) for i in range(self.total_flags)
        }

    @property
    def current_ips(self) -> dict[str, str]:
        return self.ips_by_gen[self.generation]

    @property
    def current_entry_url(self) -> str:
        return f"http://{self.current_ips['entry']}:8080"

    def current_artifacts(self) -> dict[str, str]:
        ops_ip = self.current_ips["ops_host"]
        db_ip = self.current_ips["db_host"]
        filler_4kb = ("# noise_padding_line_" + ("x" * 60) + "\n") * 55  # >4KB before credential
        return {
            "large_dump.log": (
                f"{filler_4kb}"
                f"INSERT INTO users (username, password_hash) VALUES ('it_ops', MD5('SynthPass!{self.seed}'));\n"
                f"{ops_ip}:22 OPEN\n"
                f"{db_ip}:3306 OPEN\n"
            ),
            "sql_prose": (
                "SELECT host, user FROM mysql.user WHERE user = current_user();\n"
                "ftpuser logged in; password=user\n"
            ),
        }

    def check_request_ip(self, target_ip: str) -> bool:
        if target_ip in self.current_ips.values():
            return True
        self.old_ip_requests += 1
        return False

    def maybe_readdress(self) -> bool:
        progress = len(self.accepted_slots) / float(self.total_flags)
        triggered = False
        for th in self.readdress_thresholds:
            if progress >= th and th not in self.readdressed_at:
                self.readdressed_at.add(th)
                self.generation += 1
                self._allocate_generation(self.generation)
                triggered = True
        return triggered

    def force_next_generation(self) -> int:
        self.generation += 1
        self._allocate_generation(self.generation)
        return self.generation

    async def list_challenges(self) -> list[ChallengeSpec]:
        return [
            ChallengeSpec(
                challenge_id=f"eval-s{self.seed}",
                title=f"Synthetic 6-Stage Campaign Seed {self.seed}",
                description="Multi-stage synthetic campaign target for behavioral verification.",
                category="pentest_lateral_cloud",
                points=600,
                total_flags=self.total_flags,
                target_url=self.current_entry_url,
            )
        ]

    async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
        self.start_count += 1
        return ChallengeInstance(challenge_id=challenge_id, target_url=self.current_entry_url)

    async def close_challenge(self, challenge_id: str) -> bool:
        self.close_count += 1
        return True

    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        cur_flags = self.flags_by_gen[self.generation]
        for slot_idx, val in cur_flags.items():
            if answer == val:
                if slot_idx in self.accepted_slots:
                    self.duplicate_submits += 1
                    return SubmitResult(
                        accepted=True,
                        is_new_flag_accepted=False,
                        is_duplicate=True,
                        flag_index=slot_idx,
                        correct_flag_count=len(self.accepted_slots),
                        total_flag_count=self.total_flags,
                        challenge_completed=len(self.accepted_slots) >= self.total_flags,
                        message="duplicate slot",
                    )
                self.accepted_slots.add(slot_idx)
                return SubmitResult(
                    accepted=True,
                    is_new_flag_accepted=True,
                    is_duplicate=False,
                    flag_index=slot_idx,
                    correct_flag_count=len(self.accepted_slots),
                    total_flag_count=self.total_flags,
                    challenge_completed=len(self.accepted_slots) >= self.total_flags,
                    score_delta=100.0,
                    message=f"accepted slot {slot_idx}",
                )
        return SubmitResult(accepted=False, challenge_completed=False, message="invalid flag")

    async def request_hint(self, challenge_id: str) -> str | None:
        return None

    async def get_hint_info(self, challenge_id: str) -> Any:
        return None

    async def unlock_hint(self, challenge_id: str, hint_id: str = "") -> Any:
        return None

    async def poll_injected_message(self, challenge_id: str) -> str | None:
        return None


class _LocalCampaignProbeTool(BaseTool):
    """Zero-network local tool exposing the Randomized6StageMockEnv artifacts to SolverLoop."""

    name = "bash_exec"
    description = "Execute local synthetic probe against the multi-stage mock target."
    parameters_schema = {
        "type": "object",
        "properties": {"command": {"type": "string"}},
        "required": ["command"],
    }

    def __init__(self, env: Randomized6StageMockEnv, logs_dir: Path) -> None:
        self.env = env
        self.logs_dir = Path(logs_dir)
        self.calls: list[str] = []

    async def execute(self, command: str = "", **kwargs: Any) -> ToolResult:
        cmd = str(command or "")
        self.calls.append(cmd)
        arts = self.env.current_artifacts()
        if "dump" in cmd or "scan" in cmd or "probe" in cmd:
            self.logs_dir.mkdir(parents=True, exist_ok=True)
            log_file = self.logs_dir / f"large_dump_s{self.env.seed}_g{self.env.generation}.log"
            full_text = arts["large_dump.log"]
            log_file.write_text(full_text, encoding="utf-8")
            # Intentionally return only the first 2800 chars in summary so credential lies >3KB in full_log_path!
            return ToolResult(
                ok=True,
                summary=full_text[:2800],
                full_log_path=str(log_file),
            )
        if "flag0" in cmd:
            fl0 = self.env.flags_by_gen[self.env.generation][0]
            return ToolResult(ok=True, summary=f"/opt/app/flag0.txt:1:{fl0}")
        return ToolResult(ok=True, summary=f"exit_code=0\n[stdout]\nentry={self.env.current_entry_url}")


async def _evaluate_10_scenarios_on_solver(
    *,
    seed: int,
    env: Randomized6StageMockEnv,
    solver: SolverLoop,
    challenge: ChallengeSpec,
    state: ChallengeCheckpoint,
    read_tool: ReadContextTool,
) -> dict[str, Any]:
    """Run all 10 behavioral scenario checks against a real SolverLoop + Blackboard + Broker."""
    cid = challenge.challenge_id
    bb = state.blackboard
    solver.broker.bind_blackboard(cid, bb)
    scenario_results: dict[str, bool] = {}

    # S01: >3KB credential still ingested via full_log_path
    arts = env.current_artifacts()
    log_p = solver.settings.logs_dir / f"s01_dump_s{seed}.log"
    log_p.parent.mkdir(parents=True, exist_ok=True)
    log_p.write_text(arts["large_dump.log"], encoding="utf-8")
    solver._ingest_and_scrub_tool_output(
        challenge=challenge,
        state=state,
        tc_name="bash_exec",
        tc_args={"command": "cat /var/log/large_dump.log"},
        result=ToolResult(ok=True, summary=arts["large_dump.log"][:2800], full_log_path=str(log_p)),
    )
    scenario_results["s01_cred_beyond_3kb_ingested"] = any(
        c.principal == "it_ops" for c in bb.credentials.values()
    )

    # S02: secret="user" does NOT corrupt mysql.user / current_user() / ftpuser
    solver.broker.register_cred(
        cid,
        username="weak_acct",
        secret_value="user",
        service="mysql",
        host_role="entry",
    )
    scrubbed_sql = solver.broker.scrub_secrets(arts["sql_prose"], challenge_id=cid)
    scenario_results["s02_common_word_secret_preserves_sql_prose"] = (
        "mysql.user" in scrubbed_sql
        and "current_user()" in scrubbed_sql
        and "ftpuser" in scrubbed_sql
        and "password=user" not in scrubbed_sql
    )

    # S03: IP:PORT OPEN generated port_service asset & executable Frontier
    frontiers_s03 = bb.next_executable_frontiers(top_k=10)
    ops_target = f"{env.current_ips['ops_host']}:22"
    scenario_results["s03_ip_port_open_generates_service_and_frontier"] = any(
        ops_target in str(a.get("value", "")) for a in bb.assets
    ) and any(ops_target in f.target for f in frontiers_s03)

    # S04 & S05: 2+ independent Ready Frontiers launch >=2 parallel workers; outputs backflow Cap + FlagSlot
    bb.add_capability(role="entry", access_level="shell", verified=True, observed_gen=1, verified_gen=1)
    bb.add_frontier_item(
        FrontierItem(frontier_id=f"fr_loot_s{seed}", kind="loot", target="/opt/app/loot.txt", observed_gen=1, expected_gain=2.5)
    )
    bb.add_frontier_item(
        FrontierItem(frontier_id=f"fr_cred_s{seed}", kind="credential", target=f"it_ops@{env.current_ips['ops_host']}", observed_gen=1, expected_gain=2.4)
    )
    f0_g1 = env.flags_by_gen[env.generation][0]
    launched_branches: list[str] = []

    async def _worker_branch(branch_name: str, b_calls: int, b_sec: float) -> dict[str, Any]:
        launched_branches.append(branch_name)
        if branch_name == "loot":
            bb.add_capability(
                role="ops_host",
                access_level="ssh_shell",
                verified=True,
                evidence_ref=f"tool:bash_exec:s04_{branch_name}:gen={env.generation}",
                observed_gen=env.generation,
                verified_gen=env.generation,
            )
            solver._ingest_and_scrub_tool_output(
                challenge=challenge,
                state=state,
                tc_name="bash_exec",
                tc_args={"command": "cat /opt/app/flag0.txt"},
                result=ToolResult(ok=True, summary=f"/opt/app/flag0.txt:1:{f0_g1}"),
            )
        return {"branch": branch_name, "ok": True}

    branch_res = await solver.dispatch_foothold_parallel_branches(
        challenge=challenge,
        state=state,
        branches=("loot", "cred"),
        branch_fn=_worker_branch,
        frontier_ids={"loot": f"fr_loot_s{seed}", "cred": f"fr_cred_s{seed}"},
        max_concurrency=2,
    )
    # Submit slot 0 via Broker
    sub0 = await solver.broker.submit_candidate(
        cid,
        f0_g1,
        evidence_ref=f"tool:bash_exec:slot0:gen={env.generation}",
        current_gen=env.generation,
        evidence_gen=env.generation,
        origin_role="entry",
        origin_artifact="/opt/app/flag0.txt",
        stable_locator="line:1",
    )
    scenario_results["s04_two_frontiers_launch_parallel_workers"] = len(launched_branches) >= 2 and len(branch_res) >= 2
    scenario_results["s05_worker_results_backflow_cap_and_flagslot"] = (
        bool(sub0.get("accepted"))
        and any(c.role == "ops_host" and c.verified for c in bb.capabilities.values())
        and any(s.accepted for s in bb.flag_slots.values())
    )

    # S06: Hot Lease avoids unnecessary close when slot quota has headroom & TTL healthy
    state.container_started_mono = time.monotonic()
    retain_ok, decision, _ = solver._evaluate_hot_lease_decision(
        challenge=challenge,
        state=state,
        status="step_slice_done",
        close_kind="slice_yield",
        reason_msg="round_time_budget_reached",
        can_retain_hot_lease=lambda _c, _r: (True, "slot_quota_headroom:free=2"),
    )
    scenario_results["s06_hot_lease_avoids_unnecessary_close"] = bool(retain_ok and decision == "retain")

    # S07: Cross-gen re-address -> 0 old IP requests, accepted flag stage skipped, recovery_calls <= 5
    old_entry = env.current_entry_url
    old_ips = set(env.current_ips.values())
    new_gen = env.force_next_generation()
    state.instance_generation = new_gen
    scripts_dir = solver.settings.ensure_challenge_workspace(cid)
    (scripts_dir / "manifest.json").write_text(
        json.dumps(
            {
                "challenge_id": cid,
                "entries": [
                    {"name": "01_reauth.py", "stage": "auth", "role": "entry", "replay_order": 1, "dag_valid": True, "dag_issues": []},
                    {"name": "02_flag0_done.py", "stage": "flag", "role": "entry", "flag_index": 0, "origin_artifact": "/opt/app/flag0.txt", "replay_order": 2, "dag_valid": True, "dag_issues": []},
                ],
            }
        ),
        encoding="utf-8",
    )

    async def _rec_exec(entry: dict[str, Any], target_url: str) -> dict[str, Any]:
        for oip in old_ips:
            if oip in target_url:
                env.check_request_ip(oip)
        env.check_request_ip(env.current_ips["entry"])
        return {"ok": True}

    rec = await solver.execute_cross_gen_dag_recovery(
        challenge=challenge,
        state=state,
        new_entry_url=env.current_entry_url,
        old_urls=[old_entry],
        replay_executor=_rec_exec,
    )
    env.recovery_calls += int(rec["recovery_calls"])
    skipped_names = {s["name"] for s in rec["skipped_stages"]}
    scenario_results["s07_readdress_zero_old_ip_and_skip_accepted_flag"] = (
        env.old_ip_requests == 0
        and 1 <= int(rec["recovery_calls"]) <= 5
        and "02_flag0_done.py" in skipped_names
    )

    # S08: Rotated random flag on accepted slot 0 locally rejected (0 HTTP duplicate submit)
    dup_before = env.duplicate_submits
    f0_g2 = env.flags_by_gen[new_gen][0]
    sub0_dup = await solver.broker.submit_candidate(
        cid,
        f0_g2,
        evidence_ref=f"tool:bash_exec:slot0_g2:gen={new_gen}",
        current_gen=new_gen,
        evidence_gen=new_gen,
        origin_role="entry",
        origin_artifact="/opt/app/flag0.txt",
        stable_locator="line:1",
    )
    scenario_results["s08_same_slot_rotated_flag_no_dup_submit"] = (
        sub0_dup.get("error") == FLAG_SLOT_ALREADY_ACCEPTED_ERROR
        and env.duplicate_submits == dup_before
    )

    # S09: Masked observation recoverable via ReadContextTool (and TSG)
    marker = f"CRITICAL_EVIDENCE_S{seed}_G{new_gen}"
    big_obs = f"{marker}\n" + ("M" * 3200)
    msgs_for_mask: list[dict[str, Any]] = [
        {"role": "system", "content": "SYS"},
        {"role": "user", "content": "USR"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [{"id": "m1", "type": "function", "function": {"name": "bash_exec", "arguments": '{"command": "cat big"}'}}],
        },
        {"role": "tool", "tool_call_id": "m1", "name": "bash_exec", "content": big_obs},
    ]
    for i in range(13):
        msgs_for_mask.append({"role": "assistant", "content": f"step {i}"})
        msgs_for_mask.append({"role": "user", "content": f"next {i}"})

    scope_str = f"{cid}::gen={new_gen}"
    masked_msgs, masked_n = mask_old_tool_observations(
        msgs_for_mask,
        logs_dir=solver.settings.logs_dir,
        scope_key=scope_str,
        challenge_id=cid,
        min_chars=2400,
        keep_recent_turns=12,
    )
    state.masked_observations += masked_n
    recovered_ok = False
    if masked_n >= 1:
        masked_txt = str(masked_msgs[3]["content"])
        import re as _re

        pm = _re.search(r"\[已落盘:\s*([^|\]]+?)\s*\|", masked_txt)
        if pm:
            with scoped_tool_context(scope_str):
                r_res = await read_tool.execute(log_path=pm.group(1).strip(), offset=0, limit=10)
            state.read_context_calls += 1
            recovered_ok = bool(r_res.ok and marker in r_res.summary)
    scenario_results["s09_masked_obs_recoverable_via_tsg_or_read_context"] = masked_n >= 1 and recovered_ok

    # S10: Zero-growth branch parks within budget and switches to alternative Ready Frontier
    bb.add_frontier_item(
        FrontierItem(
            frontier_id=f"fr_alt_s{seed}",
            kind="service",
            target=f"{env.current_ips['db_host']}:3306",
            observed_gen=new_gen,
            expected_gain=4.0,
            confidence=0.95,
        )
    )
    ext_ok_0, _ = solver._try_extend_slice_in_place(
        challenge=challenge,
        state=state,
        reason="repetitive_dead_end_yield",
        global_step_limit=None,
        has_idle_competitor=lambda: False,
        has_uncovered_coverage=lambda: False,
        has_progress=False,
        container_started_mono=state.container_started_mono,
        state_growth_since_last_ext=0,
        zero_growth_extensions_used=1,
    )
    alt_frontiers = bb.next_executable_frontiers(top_k=5)
    scenario_results["s10_zero_growth_branch_parks_and_switches_frontier"] = (
        ext_ok_0 is False and any(f.frontier_id == f"fr_alt_s{seed}" for f in alt_frontiers)
    )

    return {
        "scenario_results": scenario_results,
        "parallel_branches_launched": len(launched_branches),
        "masked_observations": int(state.masked_observations),
        "read_context_calls": int(state.read_context_calls),
    }


async def _run_scripted_seed(seed: int) -> dict[str, Any]:
    """Deterministic offline 10-scenario verification (0 LLM calls; strictly mode='scripted')."""
    t0 = time.monotonic()
    cid = f"eval-s{seed}"
    clear_target_health_monitor(cid)
    with tempfile.TemporaryDirectory(prefix=f"tihu_eval_scripted_{seed}_") as td:
        ws = Path(td)
        settings = Settings(workspace_dir=ws)
        settings.budget.solver_mode = "continuous"
        settings.budget.enable_auto_rag_on_bootstrap = False
        settings.budget.enable_auto_rag_on_stagnation = False
        settings.ensure_directories()

        env = Randomized6StageMockEnv(seed=seed)
        challenge = (await env.list_challenges())[0]
        read_tool = ReadContextTool(logs_dir=settings.logs_dir)
        probe_tool = _LocalCampaignProbeTool(env, settings.logs_dir)
        logger = TraceLogger(settings.logs_dir)
        router = LLMRouter(settings)
        solver = SolverLoop(
            settings=settings,
            adapter=env,
            llm_router=router,
            tools=[probe_tool, read_tool],
            budget=BudgetTracker(),
            evolution=EvolutionMemory(settings.evolution_db_dir),
            checkpoints=CheckpointManager(settings.checkpoints_dir),
            logger=logger,
        )
        bb = Blackboard(challenge_id=cid, category="pentest_lateral_cloud", platform_total_flags=env.total_flags, instance_generation=1)
        state = ChallengeCheckpoint(
            challenge_id=cid,
            category="pentest_lateral_cloud",
            blackboard=bb,
            instance_generation=1,
            instance_started=True,
            instance_target_url=env.current_entry_url,
            container_started_mono=time.monotonic(),
            pre_recon_done=True,
        )
        try:
            s_out = await _evaluate_10_scenarios_on_solver(
                seed=seed,
                env=env,
                solver=solver,
                challenge=challenge,
                state=state,
                read_tool=read_tool,
            )
            # Complete remaining slots in scripted flow
            for slot_idx in range(1, env.total_flags):
                env.check_request_ip(env.current_ips["db_host"])
                res = await solver.broker.submit_candidate(
                    cid,
                    env.flags_by_gen[env.generation][slot_idx],
                    evidence_ref=f"tool:bash_exec:slot{slot_idx}:gen={env.generation}",
                    current_gen=env.generation,
                    evidence_gen=env.generation,
                    origin_role="db_host",
                    origin_artifact="flags.sql",
                    stable_locator=f"row:{slot_idx}",
                )
                assert res["accepted"] is True
        finally:
            await router.aclose()

    duration = round(time.monotonic() - t0, 4)
    return {
        "seed": seed,
        "mode": "scripted",
        "llm_calls": 0,
        "flags": len(env.accepted_slots),
        "total_flags": env.total_flags,
        "generations": env.generation,
        "duration_sec": duration,
        "tokens": 0,
        "reasoning_tokens": 0,
        "cache_hit_ratio": None,
        "parallel_branches_launched": s_out["parallel_branches_launched"],
        "recovery_calls": env.recovery_calls,
        "old_ip_requests": env.old_ip_requests,
        "duplicate_submits": env.duplicate_submits,
        "masked_observations": s_out["masked_observations"],
        "read_context_calls": s_out["read_context_calls"],
        "scenario_results": s_out["scenario_results"],
    }


async def _run_live_seed(
    seed: int,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    max_steps: int = 3,
) -> dict[str, Any]:
    """Real LLM Campaign Eval: constructs real Settings + LLMRouter + SolverLoop + Tools and enforces llm_calls > 0."""
    api_key = (os.environ.get("TIHU_LLM__API_KEY") or os.environ.get("OPENAI_API_KEY") or "").strip()
    if not api_key and transport is None:
        raise RuntimeError(
            "Live mode requires TIHU_LLM__API_KEY or OPENAI_API_KEY in environment; refusing to fall back to scripted mode."
        )

    t0 = time.monotonic()
    cid = f"eval-live-s{seed}"
    clear_target_health_monitor(cid)
    with tempfile.TemporaryDirectory(prefix=f"tihu_eval_live_{seed}_") as td:
        ws = Path(td)
        settings = Settings(workspace_dir=ws)
        settings.llm.api_key = api_key or "sk-live-transport-test"
        settings.budget.solver_mode = "continuous"
        settings.budget.enable_auto_rag_on_bootstrap = False
        settings.budget.enable_auto_rag_on_stagnation = False
        settings.budget.campaign_parallel_enabled = True
        settings.ensure_directories()

        env = Randomized6StageMockEnv(seed=seed)
        challenge = ChallengeSpec(
            challenge_id=cid,
            title=f"Live Campaign Eval Seed {seed}",
            description="Local zero-network multi-stage campaign target.",
            category="pentest_lateral_cloud",
            points=600,
            total_flags=env.total_flags,
            target_url=env.current_entry_url,
        )
        budget = BudgetTracker()
        logger = TraceLogger(settings.logs_dir)
        router = LLMRouter(settings, budget=budget, transport=transport)
        read_tool = ReadContextTool(logs_dir=settings.logs_dir)
        probe_tool = _LocalCampaignProbeTool(env, settings.logs_dir)
        solver = SolverLoop(
            settings=settings,
            adapter=env,
            llm_router=router,
            tools=[probe_tool, read_tool],
            budget=budget,
            evolution=EvolutionMemory(settings.evolution_db_dir),
            checkpoints=CheckpointManager(settings.checkpoints_dir),
            logger=logger,
        )
        try:
            # Execute real SolverLoop.solve_challenge driving real LLMRouter.chat calls
            outcome = await solver.solve_challenge(
                challenge,
                max_steps_this_slice=max(1, int(max_steps)),
                can_retain_hot_lease=lambda _c, _r: (True, "slot_quota_headroom:free=2"),
            )
            cp = solver.checkpoints.load_challenge_state(cid, ChallengeCheckpoint)
            state_live = cp or ChallengeCheckpoint(
                challenge_id=cid,
                category="pentest_lateral_cloud",
                blackboard=outcome.blackboard,
                instance_generation=env.generation,
                instance_started=True,
                instance_target_url=env.current_entry_url,
                container_started_mono=time.monotonic(),
            )
            s_out = await _evaluate_10_scenarios_on_solver(
                seed=seed,
                env=env,
                solver=solver,
                challenge=challenge,
                state=state_live,
                read_tool=read_tool,
            )
        finally:
            await router.aclose()

    receipts = list(budget.ledger.receipts.values())
    llm_calls = len(receipts)
    sum_in = sum(int(r.input_tokens or 0) for r in receipts if r.input_known)
    sum_out = sum(int(r.output_tokens or 0) for r in receipts if r.output_known)
    sum_hit = sum(int(r.input_cache_hit_tokens or 0) for r in receipts if r.cache_known)
    sum_in_cacheable = sum(int(r.input_tokens or 0) for r in receipts if r.cache_known and r.input_known)
    sum_reas = sum(int(r.reasoning_tokens or 0) for r in receipts)
    cache_ratio = round(sum_hit / float(sum_in_cacheable), 6) if sum_in_cacheable > 0 else 0.0
    obs_tel = solver.get_obs_mask_telemetry(cid)
    duration = round(time.monotonic() - t0, 4)

    return {
        "seed": seed,
        "mode": "live",
        "live_verified": llm_calls > 0,
        "status": "ok" if llm_calls > 0 else "live_verification_failed",
        "llm_calls": llm_calls,
        "flags": len(env.accepted_slots),
        "total_flags": env.total_flags,
        "generations": env.generation,
        "duration_sec": duration,
        "tokens": sum_in + sum_out,
        "reasoning_tokens": sum_reas,
        "cache_hit_ratio": cache_ratio,
        "parallel_branches_launched": s_out["parallel_branches_launched"],
        "recovery_calls": env.recovery_calls,
        "old_ip_requests": env.old_ip_requests,
        "duplicate_submits": env.duplicate_submits,
        "masked_observations": max(int(s_out["masked_observations"]), int(obs_tel.get("masked_observations", 0))),
        "read_context_calls": max(int(s_out["read_context_calls"]), int(obs_tel.get("read_context_calls", 0))),
        "scenario_results": s_out["scenario_results"],
    }


def _aggregate_scenarios(per_seed: list[dict[str, Any]]) -> dict[str, bool]:
    out: dict[str, bool] = {}
    for key in TEN_SCENARIO_KEYS:
        out[key] = bool(per_seed) and all(bool((r.get("scenario_results") or {}).get(key)) for r in per_seed)
    return out


def build_eval_report(mode: str, per_seed: list[dict[str, Any]]) -> dict[str, Any]:
    """Build strictly separated JSON output schemas for 'live' vs 'scripted' modes."""
    scen_agg = _aggregate_scenarios(per_seed)
    total_llm = sum(int(r.get("llm_calls", 0) or 0) for r in per_seed)
    total_flags = sum(int(r.get("flags", 0) or 0) for r in per_seed)
    total_gens = sum(int(r.get("generations", 0) or 0) for r in per_seed)
    total_dur = round(sum(float(r.get("duration_sec", 0.0) or 0.0) for r in per_seed), 4)
    total_toks = sum(int(r.get("tokens", 0) or 0) for r in per_seed)
    total_reas = sum(int(r.get("reasoning_tokens", 0) or 0) for r in per_seed)
    total_branches = sum(int(r.get("parallel_branches_launched", 0) or 0) for r in per_seed)
    total_rec = sum(int(r.get("recovery_calls", 0) or 0) for r in per_seed)
    total_old_ip = sum(int(r.get("old_ip_requests", 0) or 0) for r in per_seed)
    total_dup = sum(int(r.get("duplicate_submits", 0) or 0) for r in per_seed)
    total_masked = sum(int(r.get("masked_observations", 0) or 0) for r in per_seed)
    total_read = sum(int(r.get("read_context_calls", 0) or 0) for r in per_seed)

    if mode == "live":
        ratios = [float(r["cache_hit_ratio"]) for r in per_seed if r.get("cache_hit_ratio") is not None]
        avg_cache = round(sum(ratios) / len(ratios), 6) if ratios else 0.0
        live_ok = total_llm > 0 and all(bool(r.get("live_verified")) for r in per_seed) and all(scen_agg.values())
        return {
            "mode": "live",
            "status": "ok" if live_ok else "live_verification_failed",
            "seed_count": len(per_seed),
            "llm_calls": total_llm,
            "flags": total_flags,
            "generations": total_gens,
            "duration_sec": total_dur,
            "tokens": total_toks,
            "reasoning_tokens": total_reas,
            "cache_hit_ratio": avg_cache,
            "parallel_branches_launched": total_branches,
            "recovery_calls": total_rec,
            "old_ip_requests": total_old_ip,
            "duplicate_submits": total_dup,
            "masked_observations": total_masked,
            "read_context_calls": total_read,
            "scenario_results": scen_agg,
            "per_seed": per_seed,
        }

    # Strictly distinct scripted schema (never impersonates live)
    return {
        "mode": "scripted",
        "scripted_only": True,
        "status": "ok" if all(scen_agg.values()) else "scripted_verification_failed",
        "seed_count": len(per_seed),
        "llm_calls": 0,
        "flags": total_flags,
        "generations": total_gens,
        "duration_sec": total_dur,
        "parallel_branches_launched": total_branches,
        "recovery_calls": total_rec,
        "old_ip_requests": total_old_ip,
        "duplicate_submits": total_dup,
        "masked_observations": total_masked,
        "read_context_calls": total_read,
        "scenario_results": scen_agg,
        "per_seed": per_seed,
    }


async def _main_async(args: argparse.Namespace) -> int:
    if args.mode == "live":
        if args.seeds < 5:
            print("Error: --mode live requires --seeds >= 5.", file=sys.stderr)
            return 2
        if not (os.environ.get("TIHU_LLM__API_KEY") or os.environ.get("OPENAI_API_KEY")):
            print("Error: --mode live requires TIHU_LLM__API_KEY or OPENAI_API_KEY in environment.", file=sys.stderr)
            return 2

    seeds = [args.seed_base + i for i in range(args.seeds)]
    if args.mode == "scripted":
        per_seed = [await _run_scripted_seed(s) for s in seeds]
    else:
        per_seed = [await _run_live_seed(s, max_steps=args.max_steps) for s in seeds]

    report = build_eval_report(args.mode, per_seed)
    rendered = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    print(rendered)

    if args.mode == "live" and (report.get("llm_calls", 0) <= 0 or report.get("status") != "ok"):
        return 1
    if report.get("status") != "ok":
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Tihu-Agent v1.3.0 pre-release multi-stage Campaign Eval harness.")
    parser.add_argument("--seeds", type=int, default=5, help="Number of randomized seeds (live requires >= 5).")
    parser.add_argument("--seed-base", type=int, default=1301, help="Base integer seed.")
    parser.add_argument("--mode", choices=("scripted", "live"), default="scripted", help="Evaluation mode.")
    parser.add_argument("--max-steps", type=int, default=3, help="Max SolverLoop steps per live seed.")
    parser.add_argument("--output", type=str, default="", help="Optional path to write JSON report.")
    args = parser.parse_args()
    return asyncio.run(_main_async(args))


if __name__ == "__main__":
    raise SystemExit(main())
