"""v1.3.0-M2A deterministic integration tests:
  1. WP-C: Campaign Controller production auto-wiring in continuous & cairn loops,
     IntentLease mutex + active_lease_ids exclusion, worker isolation (no submit_flag,
     no shared tunnel mutation), centralized scrub/ingest/sync, degraded fallback.
  2. WP-D1: FlagSlot all 6 scenarios (same endpoint diff role, same file diff line,
     same table diff row, unknown origin, cross-gen rotated same slot 0-HTTP block,
     accepted flag_index zero repeat Frontier) + main-loop-only submit semantics.
  3. WP-D2: Hot Lease real slot-quota & value retention (no crude unvisited rejection),
     preemptive eviction, strong TTL rotation, exact start/close pairing & 5 telemetry fields.
  4. WP-D3: Cross-gen DAG fast recovery (role rebind, accepted flag stage skip,
     cross_gen_static cred re-verification, zero old-IP probes, recovery_calls <= 5).
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeInstance, ChallengeSpec, PlatformAdapter, SubmitResult
from tihu_agent.core.blackboard import Blackboard, FrontierItem
from tihu_agent.core.broker import FLAG_SLOT_ALREADY_ACCEPTED_ERROR, InternalTypedBroker
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMResponse, LLMUsage, ToolCallRequest
from tihu_agent.core.orchestrator import Orchestrator, OrchestratorState, TaskCoverage
from tihu_agent.core.solver_loop import (
    ChallengeCheckpoint,
    SolverLoop,
    SubmitFlagTool,
    _SolverRuntimeContext,
)
from tihu_agent.core.target_health import clear_target_health_monitor, get_target_health_monitor
from tihu_agent.tools.base import BaseTool, ToolResult
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.workers.subagent import IntentObservation, IntentTicket, IntentWorker


class _MemLogger:
    def __init__(self) -> None:
        self.run_id = "m2a-test-run"
        self.events: list[tuple[str, str | None, dict[str, Any]]] = []

    def log_event(self, event: str, challenge_id: str | None = None, **kwargs: Any) -> None:
        self.events.append((event, challenge_id, dict(kwargs.get("data") or {})))

    def events_of(self, name: str) -> list[dict[str, Any]]:
        return [d for ev, _, d in self.events if ev == name]


class _StubAdapter(PlatformAdapter):
    def __init__(self, urls: list[str] | None = None) -> None:
        self.run_id = "m2a-test-run"
        self._urls = list(urls or ["http://10.99.50.10:8080", "http://10.99.60.10:8080"])
        self.start_calls: list[str] = []
        self.close_calls: list[str] = []
        self.submit_calls: list[tuple[str, str]] = []
        self._submit_map: dict[str, SubmitResult] = {}

    def set_submit_result(self, answer: str, res: SubmitResult) -> None:
        self._submit_map[answer] = res

    async def list_challenges(self) -> list[ChallengeSpec]:
        return []

    async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
        idx = min(len(self.start_calls), len(self._urls) - 1)
        self.start_calls.append(challenge_id)
        return ChallengeInstance(challenge_id=challenge_id, target_url=self._urls[idx])

    async def close_challenge(self, challenge_id: str) -> bool:
        self.close_calls.append(challenge_id)
        return True

    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        self.submit_calls.append((challenge_id, answer))
        if answer in self._submit_map:
            return self._submit_map[answer]
        return SubmitResult(accepted=False, challenge_completed=False, message="wrong")

    async def request_hint(self, challenge_id: str) -> str | None:
        return None

    async def get_hint_info(self, challenge_id: str) -> Any:
        return None

    async def unlock_hint(self, challenge_id: str, hint_id: str = "") -> Any:
        return None

    async def poll_injected_message(self, challenge_id: str) -> str | None:
        return None


class _DummyTool(BaseTool):
    name = "bash_exec"
    description = "Dummy shell tool for M2A offline integration tests"
    parameters_schema = {
        "type": "object",
        "properties": {"command": {"type": "string"}},
        "required": ["command"],
    }

    def __init__(self, outputs: list[str] | None = None) -> None:
        self.calls: list[dict[str, Any]] = []
        self._outputs = list(outputs or ["exit_code=0\n[stdout]\nok"])

    async def execute(self, **kwargs: Any) -> ToolResult:
        idx = min(len(self.calls), len(self._outputs) - 1)
        self.calls.append(dict(kwargs))
        return ToolResult(ok=True, summary=self._outputs[idx])


class _ScriptedRouter:
    def __init__(self, responses: list[LLMResponse]) -> None:
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []
        self.budget: Any = None
        self.effective_max_inflight: int = 5
        self.on_receipt: Any = None

    async def chat(self, **kwargs: Any) -> LLMResponse:
        self.calls.append(dict(kwargs))
        if self._responses:
            return self._responses.pop(0)
        return LLMResponse(
            tier="fast",
            content="done",
            tool_calls=[],
            model="deepseek-flash",
            usage=LLMUsage(prompt_tokens=100, completion_tokens=20, total_tokens=120),
            raw_assistant_message={"role": "assistant", "content": "done"},
        )


def _make_settings(tmp_path: Path, *, solver_mode: str = "continuous") -> Settings:
    s = Settings(workspace_dir=tmp_path / "ws")
    s.budget.solver_mode = solver_mode  # type: ignore[assignment]
    s.budget.enable_auto_rag_on_bootstrap = False
    s.budget.enable_auto_rag_on_stagnation = False
    s.budget.campaign_parallel_enabled = True
    s.budget.campaign_max_branches = 3
    s.budget.campaign_wave_cooldown_steps = 4
    s.ensure_directories()
    return s


def _make_challenge(cid: str = "m2a-multi-1", *, total_flags: int = 3, url: str = "http://10.99.50.10:8080") -> ChallengeSpec:
    return ChallengeSpec(
        challenge_id=cid,
        title="Synthetic Multi-Stage Lab",
        description="Synthetic multi-flag integration test challenge.",
        category="pentest_lateral_cloud",
        points=600,
        total_flags=total_flags,
        target_url=url,
    )


def _make_solver(
    tmp_path: Path,
    adapter: PlatformAdapter,
    router: Any,
    logger: _MemLogger,
    *,
    solver_mode: str = "continuous",
    tools: list[BaseTool] | None = None,
) -> SolverLoop:
    settings = _make_settings(tmp_path, solver_mode=solver_mode)
    return SolverLoop(
        settings=settings,
        adapter=adapter,
        llm_router=router,
        tools=tools if tools is not None else [_DummyTool()],
        budget=BudgetTracker(),
        logger=logger,
        evolution=EvolutionMemory(settings.evolution_db_dir),
        checkpoints=CheckpointManager(settings.checkpoints_dir),
    )


# ---------------------------------------------------------------------------
# 1. WP-C: Campaign Controller Production Wiring (Continuous & Cairn)
# ---------------------------------------------------------------------------


def test_wp_c_campaign_controller_auto_dispatches_in_continuous_and_cairn_loops(tmp_path: Path) -> None:
    cid = "m2a-camp-cont"
    clear_target_health_monitor(cid)
    logger = _MemLogger()
    adapter = _StubAdapter(["http://10.99.50.10:8080"])
    flag_f2 = "flag{synth_m2a_campaign_f2_8821}"
    adapter.set_submit_result(
        flag_f2,
        SubmitResult(
            accepted=True,
            challenge_completed=False,
            is_new_flag_accepted=True,
            flag_index=2,
            correct_flag_count=2,
            total_flag_count=3,
            message="Flag 2 accepted (2/3)",
        ),
    )

    dummy_bash = _DummyTool(["exit_code=0\n[stdout]\nentry_ok"])
    router = _ScriptedRouter(
        [
            LLMResponse(
                tier="fast",
                content="probe entry",
                tool_calls=[ToolCallRequest(id="tc_1", name="bash_exec", arguments={"command": "echo probe"})],
                model="deepseek-flash",
                usage=LLMUsage(prompt_tokens=120, completion_tokens=30, total_tokens=150),
                raw_assistant_message={
                    "role": "assistant",
                    "content": "probe entry",
                    "tool_calls": [
                        {
                            "id": "tc_1",
                            "type": "function",
                            "function": {"name": "bash_exec", "arguments": '{"command": "echo probe"}'},
                        }
                    ],
                },
            )
        ]
    )
    solver = _make_solver(tmp_path, adapter, router, logger, solver_mode="continuous", tools=[dummy_bash])
    challenge = _make_challenge(cid=cid, total_flags=3)

    # Pre-seed checkpoint with initial foothold + 3 independent ready frontiers (loot, credential, pivot)
    bb = Blackboard(challenge_id=cid, category="pentest_lateral_cloud", total_flags=3, instance_generation=1)
    bb.add_capability(role="entry", access_level="shell", verified=True, observed_gen=1, verified_gen=1)
    bb.add_frontier_item(
        FrontierItem(
            frontier_id="fr_loot_1",
            kind="loot",
            target="/opt/app/backups.tar",
            from_role="entry",
            to_role="entry",
            observed_gen=1,
            expected_gain=2.2,
        )
    )
    bb.add_frontier_item(
        FrontierItem(
            frontier_id="fr_cred_1",
            kind="credential",
            target="ops_user@internal",
            from_role="entry",
            to_role="internal",
            observed_gen=1,
            expected_gain=2.1,
        )
    )
    bb.add_frontier_item(
        FrontierItem(
            frontier_id="fr_pivot_1",
            kind="pivot",
            target="entry->db:mysql",
            from_role="entry",
            to_role="db",
            observed_gen=1,
            expected_gain=4.0,
            confidence=0.95,
        )
    )
    cp = ChallengeCheckpoint(
        challenge_id=cid,
        category="pentest_lateral_cloud",
        blackboard=bb,
        instance_generation=1,
        instance_started=True,
        instance_target_url="http://10.99.50.10:8080",
        container_started_mono=time.monotonic(),
        pre_recon_done=True,
    )
    solver.checkpoints.save_challenge_state(cid, cp)

    # Verify worker tool isolation: submit_flag MUST NOT be registered in IntentWorker
    assert "submit_flag" not in solver.intent_worker.registry.list_names()

    dispatch_spy_calls: list[dict[str, Any]] = []
    seen_active_leases_during_wave: list[set[str]] = []
    orig_dispatch = solver.dispatch_foothold_parallel_branches

    async def _wrapped_dispatch(**kwargs: Any) -> list[dict[str, Any]]:
        dispatch_spy_calls.append(
            {
                "branches": list(kwargs.get("branches") or ()),
                "frontier_ids": dict(kwargs.get("frontier_ids") or {}),
                "max_concurrency": kwargs.get("max_concurrency"),
            }
        )
        return await orig_dispatch(**kwargs)

    async def _fake_run_intent(**kwargs: Any) -> IntentObservation:
        ticket: IntentTicket = kwargs["ticket"]
        assert kwargs.get("restrict_shared_tunnel_mutation") is True
        # While branch is running, its lease MUST be active and excluded by next_executable_frontiers()
        active_keys = solver._active_frontier_lease_ids(cid)
        seen_active_leases_during_wave.append(set(active_keys))
        remaining_while_leased = [
            f.frontier_id
            for f in bb.next_executable_frontiers(top_k=5, active_lease_ids=active_keys)
        ]
        # The leased frontier for this ticket must NOT be returned while active
        if "loot" in ticket.intent_id:
            assert "fr_loot_1" not in remaining_while_leased
            return IntentObservation(
                intent_id=ticket.intent_id,
                ok=True,
                status="completed",
                conclusion=f"Found loot secret SynthCampSecret!99 and flag {flag_f2}",
                observed_tool_snippets=[
                    f"exit_code=0\n[stdout]\nDB_PASSWORD=SynthCampSecret!99\n/opt/app/flag2.txt:1:{flag_f2}"
                ],
                evidence_refs=["tool:bash_exec:camp_loot:s1"],
                candidate_flags=[flag_f2],
            )
        if "cred" in ticket.intent_id:
            return IntentObservation(
                intent_id=ticket.intent_id,
                ok=True,
                status="completed",
                conclusion="Discovered 10.99.8.20:22 OPEN",
                observed_tool_snippets=["10.99.8.20:22 OPEN"],
                evidence_refs=["tool:bash_exec:camp_cred:s1"],
            )
        return IntentObservation(
            intent_id=ticket.intent_id,
            ok=True,
            status="completed",
            conclusion="Pivot branch complete with zero growth",
            observed_tool_snippets=["nothing new"],
            evidence_refs=["tool:bash_exec:camp_pivot:s1"],
        )

    with (
        patch.object(solver, "dispatch_foothold_parallel_branches", side_effect=_wrapped_dispatch),
        patch.object(solver.intent_worker, "run_intent", side_effect=_fake_run_intent),
    ):
        outcome = asyncio.run(solver.solve_challenge(challenge, max_steps_this_slice=1))

    # 1) Main continuous loop automatically triggered dispatch_foothold_parallel_branches!
    assert len(dispatch_spy_calls) == 1
    assert set(dispatch_spy_calls[0]["branches"]) == {"loot", "cred", "pivot_logic"}
    assert set(dispatch_spy_calls[0]["frontier_ids"].values()) == {"fr_loot_1", "fr_cred_1", "fr_pivot_1"}
    assert len(seen_active_leases_during_wave) == 3
    # All leases cleanly released after wave
    assert solver.lease_manager.active_leases(cid) == []

    # 2) Centralized main-loop ingestion, secret scrubbing & main-loop-only flag submit
    assert any(ans == flag_f2 for _, ans in adapter.submit_calls)
    # Not marked solved because platform returned challenge_completed=False (2/3 flags)
    assert outcome.solved is False
    assert any("10.99.8.20:22" in str(a.get("value", "")) for a in outcome.blackboard.assets)
    # Secret must NOT leak in plaintext into state.messages
    cp_after = solver.checkpoints.load_challenge_state(cid, ChallengeCheckpoint)
    assert cp_after is not None
    joined_msgs = json.dumps(cp_after.messages, ensure_ascii=False)
    assert "SynthCampSecret!99" not in joined_msgs
    wave_events = logger.events_of("campaign_parallel_wave")
    assert len(wave_events) == 1
    assert wave_events[0]["state_growth"] >= 1

    # 3) Worker isolation enforcement: submit_flag & shared tunnel mutation blocked in IntentWorker
    tunnel_router = _ScriptedRouter(
        [
            LLMResponse(
                tier="fast",
                content="try forbidden",
                tool_calls=[
                    ToolCallRequest(id="tw1", name="submit_flag", arguments={"answer": "flag{x}"}),
                    ToolCallRequest(
                        id="tw2",
                        name="bash_exec",
                        arguments={"command": "ssh -D 1080 -N ops@10.99.50.10"},
                    ),
                ],
                model="deepseek-flash",
                usage=LLMUsage(prompt_tokens=80, completion_tokens=20, total_tokens=100),
                raw_assistant_message={
                    "role": "assistant",
                    "content": "try forbidden",
                    "tool_calls": [
                        {"id": "tw1", "type": "function", "function": {"name": "submit_flag", "arguments": '{"answer": "flag{x}"}'}},
                        {"id": "tw2", "type": "function", "function": {"name": "bash_exec", "arguments": '{"command": "ssh -D 1080 -N ops@10.99.50.10"}'}},
                    ],
                },
            ),
            LLMResponse(
                tier="fast",
                content='{"summary": "blocked"}',
                tool_calls=[],
                model="deepseek-flash",
                usage=LLMUsage(prompt_tokens=80, completion_tokens=10, total_tokens=90),
                raw_assistant_message={"role": "assistant", "content": '{"summary": "blocked"}'},
            ),
        ]
    )
    probe_bash = _DummyTool(["SHOULD_NOT_RUN"])
    worker_iso = IntentWorker(
        settings=_make_settings(tmp_path),
        llm_router=tunnel_router,
        tools=[probe_bash],
        budget=BudgetTracker(),
    )
    asyncio.run(
        worker_iso.run_intent(
            challenge=challenge,
            skill_content="",
            ticket=IntentTicket(intent_id="iso_1", goal="test isolation", max_steps=2),
            restrict_shared_tunnel_mutation=True,
        )
    )
    assert len(probe_bash.calls) == 0  # Tunnel mutation NEVER reached bash_exec!

    # 4) TargetHealth degraded -> Campaign Controller automatically falls back (no parallel wave)
    th = get_target_health_monitor(cid)
    for _ in range(5):
        th.record_outcome(status_code=503, error="timeout", ok=False)
    assert th.is_degraded() is True
    cp_after.last_campaign_wave_step = -100
    cp_after.blackboard.add_frontier_item(
        FrontierItem(frontier_id="fr_deg_1", kind="loot", target="/tmp/a", observed_gen=1)
    )
    cp_after.blackboard.add_frontier_item(
        FrontierItem(frontier_id="fr_deg_2", kind="credential", target="u2@db", observed_gen=1)
    )
    ran_deg, _, _, _ = asyncio.run(
        solver._maybe_run_campaign_parallel_wave(
            challenge=challenge,
            state=cp_after,
            skill_content="",
            experiences_md="",
            round_deadline=None,
            global_step_limit=None,
            ctx=_SolverRuntimeContext(adapter, challenge_id=cid, blackboard=cp_after.blackboard),
            solver_mode_tag="continuous",
        )
    )
    assert ran_deg is False
    assert len(logger.events_of("campaign_wave_degraded_fallback")) >= 1

    # 5) Cairn mode also automatically triggers dispatch_foothold_parallel_branches
    cid_cairn = "m2a-camp-cairn"
    clear_target_health_monitor(cid_cairn)
    logger_c = _MemLogger()
    adapter_c = _StubAdapter(["http://10.99.51.10:8080"])
    router_c = _ScriptedRouter(
        [
            LLMResponse(
                tier="fast",
                content=json.dumps(
                    {
                        "execution_mode": "parallel",
                        "intents": [
                            {
                                "intent_id": "r1_i1",
                                "goal": "check entry",
                                "target_surface": "/",
                                "max_steps": 2,
                            }
                        ],
                        "reason_note": "explore",
                    }
                ),
                tool_calls=[],
                model="deepseek-flash",
                usage=LLMUsage(prompt_tokens=100, completion_tokens=40, total_tokens=140),
                raw_assistant_message={"role": "assistant", "content": "{}"},
            )
        ]
    )
    solver_c = _make_solver(tmp_path, adapter_c, router_c, logger_c, solver_mode="cairn")
    chal_c = _make_challenge(cid=cid_cairn, total_flags=3, url="http://10.99.51.10:8080")
    bb_c = Blackboard(challenge_id=cid_cairn, category="pentest_lateral_cloud", total_flags=3, instance_generation=1)
    bb_c.add_capability(role="entry", access_level="shell", verified=True, observed_gen=1, verified_gen=1)
    bb_c.add_frontier_item(FrontierItem(frontier_id="c_loot", kind="loot", target="/etc/app.conf", observed_gen=1))
    bb_c.add_frontier_item(FrontierItem(frontier_id="c_cred", kind="credential", target="svc@app", observed_gen=1))
    cp_c = ChallengeCheckpoint(
        challenge_id=cid_cairn,
        category="pentest_lateral_cloud",
        blackboard=bb_c,
        instance_generation=1,
        instance_started=True,
        instance_target_url="http://10.99.51.10:8080",
        container_started_mono=time.monotonic(),
        pre_recon_done=True,
        bootstrapped=True,
    )
    solver_c.checkpoints.save_challenge_state(cid_cairn, cp_c)

    cairn_dispatch_calls: list[list[str]] = []
    orig_c_dispatch = solver_c.dispatch_foothold_parallel_branches

    async def _wrapped_c_dispatch(**kwargs: Any) -> list[dict[str, Any]]:
        cairn_dispatch_calls.append(list(kwargs.get("branches") or ()))
        return await orig_c_dispatch(**kwargs)

    async def _fake_cairn_intent(**kwargs: Any) -> IntentObservation:
        tk: IntentTicket = kwargs["ticket"]
        return IntentObservation(
            intent_id=tk.intent_id,
            ok=True,
            status="completed",
            conclusion="ok",
            observed_tool_snippets=["ok"],
            evidence_refs=[f"tool:bash_exec:{tk.intent_id}:s1"],
        )

    with (
        patch.object(solver_c, "dispatch_foothold_parallel_branches", side_effect=_wrapped_c_dispatch),
        patch.object(solver_c.intent_worker, "run_intent", side_effect=_fake_cairn_intent),
    ):
        asyncio.run(solver_c.solve_challenge(chal_c, max_cairn_rounds=1))

    assert len(cairn_dispatch_calls) == 1
    assert {"loot", "cred"}.issubset(set(cairn_dispatch_calls[0]))
    assert 2 <= len(cairn_dispatch_calls[0]) <= 3


# ---------------------------------------------------------------------------
# 2. WP-D1: FlagSlot All 6 Scenarios Closure
# ---------------------------------------------------------------------------


def test_wp_d1_flag_slot_all_six_scenarios(tmp_path: Path) -> None:
    cid = "m2a-flagslot-6"
    logger = _MemLogger()
    adapter = _StubAdapter(["http://10.99.70.10:8080"])
    solver = _make_solver(tmp_path, adapter, _ScriptedRouter([]), logger)
    challenge = _make_challenge(cid=cid, total_flags=10, url="http://10.99.70.10:8080")
    bb = Blackboard(challenge_id=cid, category="web", platform_total_flags=10, instance_generation=1)
    solver.broker.bind_blackboard(cid, bb)
    state = ChallengeCheckpoint(challenge_id=cid, category="web", blackboard=bb, instance_generation=1)

    flags = {
        "s1_user": "flag{synth_s1_role_user_1111}",
        "s1_admin": "flag{synth_s1_role_admin_2222}",
        "s2_l1": "flag{synth_s2_file_line1_3333}",
        "s2_l2": "flag{synth_s2_file_line2_4444}",
        "s3_r1": "flag{synth_s3_tbl_row1_5555}",
        "s3_r2": "flag{synth_s3_tbl_row2_6666}",
        "s4_unk1": "flag{synth_s4_unknown_src_7777}",
        "s4_unk2": "flag{synth_s4_unknown_src_8888}",
        "s5_gen2_rot": "flag{synth_s5_gen2_rotated_9999}",
    }
    for idx_f, (k, fl) in enumerate(flags.items(), start=1):
        if k == "s5_gen2_rot":
            continue
        adapter.set_submit_result(
            fl,
            SubmitResult(
                accepted=True,
                challenge_completed=False,
                is_new_flag_accepted=True,
                flag_index=idx_f,
                correct_flag_count=idx_f,
                total_flag_count=10,
                message=f"accepted {k}",
            ),
        )

    async def _run_six() -> None:
        ctx = _SolverRuntimeContext(
            adapter=adapter,
            challenge_id=cid,
            blackboard=bb,
            evidence_store=solver.evidence_store,
        )
        sub_tool = SubmitFlagTool(ctx)

        # Scenario 1: Same endpoint (/api/flag), DIFFERENT caller roles (session user vs admin) -> NOT blocked!
        solver._ingest_and_scrub_tool_output(
            challenge=challenge,
            state=state,
            tc_name="http_client",
            tc_args={"url": "http://10.99.70.10:8080/api/flag", "session_name": "user"},
            result=ToolResult(ok=True, summary=json.dumps({"flag": flags["s1_user"]})),
        )
        solver._ingest_and_scrub_tool_output(
            challenge=challenge,
            state=state,
            tc_name="http_client",
            tc_args={"url": "http://10.99.70.10:8080/api/flag", "session_name": "admin"},
            result=ToolResult(ok=True, summary=json.dumps({"flag": flags["s1_admin"]})),
        )
        assert bb.candidate_provenance[flags["s1_user"]]["origin_role"] == "entry@user"
        assert bb.candidate_provenance[flags["s1_admin"]]["origin_role"] == "entry@admin"
        r1a = await sub_tool.execute(answer=flags["s1_user"])
        r1b = await sub_tool.execute(answer=flags["s1_admin"])
        assert r1a.ok and r1a.error is None
        assert r1b.ok and r1b.error is None

        # Scenario 2: Same role, SAME file (/app/secrets.env), DIFFERENT lines (even same KV key!) -> NOT blocked!
        solver._ingest_and_scrub_tool_output(
            challenge=challenge,
            state=state,
            tc_name="bash_exec",
            tc_args={"command": "cat /app/secrets.env"},
            result=ToolResult(
                ok=True,
                summary=f"exit_code=0\n[stdout]\nFLAG={flags['s2_l1']}\nFLAG={flags['s2_l2']}\n",
            ),
        )
        assert bb.candidate_provenance[flags["s2_l1"]]["stable_locator"] != bb.candidate_provenance[flags["s2_l2"]]["stable_locator"]
        r2a = await sub_tool.execute(answer=flags["s2_l1"])
        r2b = await sub_tool.execute(answer=flags["s2_l2"])
        assert r2a.ok and r2a.error is None
        assert r2b.ok and r2b.error is None

        # Scenario 3: Same role, SAME table (sql:vault), DIFFERENT records -> NOT blocked!
        solver._ingest_and_scrub_tool_output(
            challenge=challenge,
            state=state,
            tc_name="bash_exec",
            tc_args={"command": "mysql -e 'SELECT id, val FROM vault'"},
            result=ToolResult(
                ok=True,
                summary=f"exit_code=0\n[stdout]\n1 | {flags['s3_r1']}\n2 | {flags['s3_r2']}\n",
            ),
        )
        assert bb.candidate_provenance[flags["s3_r1"]]["stable_locator"] == "row:1"
        assert bb.candidate_provenance[flags["s3_r2"]]["stable_locator"] == "row:2"
        r3a = await sub_tool.execute(answer=flags["s3_r1"])
        r3b = await sub_tool.execute(answer=flags["s3_r2"])
        assert r3a.ok and r3a.error is None
        assert r3b.ok and r3b.error is None

        # Scenario 4: Unknown origin (empty stable_locator) -> NOT blocked!
        solver._ingest_and_scrub_tool_output(
            challenge=challenge,
            state=state,
            tc_name="bash_exec",
            tc_args={"command": "run_helper"},
            result=ToolResult(ok=True, summary=f"exit_code=0\n[stdout]\n{flags['s4_unk1']}\n{flags['s4_unk2']}\n"),
        )
        assert bb.candidate_provenance[flags["s4_unk1"]]["stable_locator"] == ""
        assert bb.candidate_provenance[flags["s4_unk2"]]["stable_locator"] == ""
        r4a = await sub_tool.execute(answer=flags["s4_unk1"])
        r4b = await sub_tool.execute(answer=flags["s4_unk2"])
        assert r4a.ok and r4a.error is None
        assert r4b.ok and r4b.error is None

        # Scenario 5: Cross-gen (gen=2) same slot (/api/flag as user) with NEW random flag -> 0 HTTP local block!
        bb.instance_generation = 2
        state.instance_generation = 2
        solver._ingest_and_scrub_tool_output(
            challenge=challenge,
            state=state,
            tc_name="http_client",
            tc_args={"url": "http://10.99.70.10:8080/api/flag", "session_name": "user"},
            result=ToolResult(ok=True, summary=json.dumps({"flag": flags["s5_gen2_rot"]})),
        )
        calls_before = len(adapter.submit_calls)
        r5 = await sub_tool.execute(answer=flags["s5_gen2_rot"])
        assert r5.ok is True and r5.error == FLAG_SLOT_ALREADY_ACCEPTED_ERROR
        assert len(adapter.submit_calls) == calls_before  # 0 HTTP!

        # Scenario 6: Accepted flag_index slot MUST NOT generate repeat Frontiers
        bb.add_frontier_item(
            FrontierItem(
                frontier_id="explicit_accepted_f1",
                kind="flag",
                target="flag_index:1",
                flag_index=1,
                observed_gen=2,
            )
        )
        bb.add_frontier_item(
            FrontierItem(
                frontier_id="explicit_pending_f9",
                kind="flag",
                target="flag_index:9",
                flag_index=9,
                observed_gen=2,
            )
        )
        frontiers = bb.next_executable_frontiers(top_k=10)
        fids = {f.frontier_id for f in frontiers}
        assert "explicit_accepted_f1" not in fids
        assert not any(f.kind == "flag" and f.flag_index == 1 for f in frontiers)
        assert "explicit_pending_f9" in fids

    asyncio.run(_run_six())


# ---------------------------------------------------------------------------
# 3. WP-D2: Hot Lease Quota/Value Retention, Eviction, Strong TTL & Telemetry
# ---------------------------------------------------------------------------


def test_wp_d2_hot_lease_quota_value_eviction_and_telemetry(tmp_path: Path) -> None:
    clear_target_health_monitor("ch-multi")
    clear_target_health_monitor("ch-lease-life")
    logger = _MemLogger()
    adapter = _StubAdapter(["http://10.99.80.10:8080", "http://10.99.81.10:8080"])
    settings = _make_settings(tmp_path, solver_mode="continuous")
    settings.budget.max_concurrent_challenges = 3
    settings.budget.hot_instance_lease_enabled = True
    settings.budget.hot_instance_lease_min_ttl_sec = 300.0
    settings.budget.container_ttl_guard_sec = 1560.0

    orch = Orchestrator(
        settings=settings,
        adapter=adapter,
        llm_router=_ScriptedRouter([]),
        tools=[_DummyTool()],
        logger=logger,
    )
    orch.state.manifest.task_coverage["ch-multi"] = TaskCoverage(
        run_id=logger.run_id, task_id="ch-multi", result_state="running"
    )
    orch.state.manifest.task_coverage["ch-unvisited-1"] = TaskCoverage(
        run_id=logger.run_id, task_id="ch-unvisited-1", result_state="not_started"
    )
    orch.state.manifest.task_coverage["ch-unvisited-2"] = TaskCoverage(
        run_id=logger.run_id, task_id="ch-unvisited-2", result_state="pending_reconcile"
    )

    # 1) Unvisited competitors exist, but max_slots=3 leaves 2 free slots -> MUST RETAIN (crude rule removed!)
    ok_retain, why_retain = orch.can_retain_hot_lease("ch-multi", "round_time_budget_reached")
    assert ok_retain is True
    assert "headroom" in why_retain

    # 2) When slot quota is full (running_other + active_other_leases + 1 > max_slots) -> MUST RELEASE!
    orch._hot_leased_challenges["ch-other-1"] = {"expires_mono": time.monotonic() + 600.0, "remaining_flags": 1}
    orch._hot_leased_challenges["ch-other-2"] = {"expires_mono": time.monotonic() + 600.0, "remaining_flags": 3}
    orch.state.manifest.task_coverage["ch-running-other"] = TaskCoverage(
        run_id=logger.run_id, task_id="ch-running-other", result_state="running"
    )
    ok_full, why_full = orch.can_retain_hot_lease("ch-multi", "round_time_budget_reached")
    assert ok_full is False
    assert "slot_quota_full" in why_full

    # 3) Preemptive eviction evicts lowest-value lease (ch-other-1, remaining_flags=1) when quota needed
    evicted = asyncio.run(
        orch._ensure_slot_capacity_for_dispatch(
            "ch-unvisited-1",
            active_cids={"ch-running-other"},
            max_slots=3,
        )
    )
    assert evicted == ["ch-other-1"]
    assert "ch-other-1" not in orch._hot_leased_challenges
    assert "ch-other-2" in orch._hot_leased_challenges
    assert "ch-other-1" in adapter.close_calls

    # 4) Last-slot (max_concurrent_challenges=1) with waiting competitor -> yields cleanly
    orch._hot_leased_challenges.clear()
    orch.state.manifest.task_coverage.pop("ch-running-other", None)
    settings.budget.max_concurrent_challenges = 1
    ok_last, why_last = orch.can_retain_hot_lease("ch-multi", "round_time_budget_reached")
    assert ok_last is False
    assert "last_slot_needed_by_competitor" in why_last

    # 5) End-to-end 3-slice Hot Lease lifecycle: retain -> reuse (0 restart) -> forced TTL rotate -> cleanup
    settings.budget.max_concurrent_challenges = 3
    adapter2 = _StubAdapter(["http://10.99.82.10:8080", "http://10.99.83.10:8080"])
    logger2 = _MemLogger()

    def _one_tool_resp(cmd: str) -> LLMResponse:
        return LLMResponse(
            tier="fast",
            content=cmd,
            tool_calls=[ToolCallRequest(id=f"tc_{cmd}", name="bash_exec", arguments={"command": cmd})],
            model="deepseek-flash",
            usage=LLMUsage(prompt_tokens=100, completion_tokens=20, total_tokens=120),
            raw_assistant_message={
                "role": "assistant",
                "content": cmd,
                "tool_calls": [
                    {"id": f"tc_{cmd}", "type": "function", "function": {"name": "bash_exec", "arguments": json.dumps({"command": cmd})}}
                ],
            },
        )

    router2 = _ScriptedRouter([_one_tool_resp("step1"), _one_tool_resp("step2"), _one_tool_resp("step3")])
    solver2 = _make_solver(tmp_path / "s2", adapter2, router2, logger2, solver_mode="continuous")
    solver2.settings.budget.max_concurrent_challenges = 3
    chal2 = _make_challenge(cid="ch-lease-life", total_flags=4, url="http://10.99.82.10:8080")

    # Slice 1: starts container, yields after 1 step -> retains hot lease (close_avoided=True, adapter_close_called=False)
    out1 = asyncio.run(
        solver2.solve_challenge(
            chal2,
            max_steps_this_slice=1,
            can_retain_hot_lease=lambda _cid, _r: (True, "slot_quota_headroom:free=2"),
        )
    )
    assert out1.hot_lease_active is True
    assert out1.close_avoided is True
    assert out1.adapter_close_called is False
    assert out1.lease_reused is False
    assert out1.forced_ttl is False
    assert len(adapter2.start_calls) == 1
    assert len(adapter2.close_calls) == 0

    # Slice 2: reuses warm container without calling start_challenge again!
    out2 = asyncio.run(
        solver2.solve_challenge(
            chal2,
            max_steps_this_slice=1,
            can_retain_hot_lease=lambda _cid, _r: (True, "slot_quota_headroom:free=2"),
        )
    )
    assert out2.lease_reused is True
    assert out2.close_avoided is True
    assert out2.adapter_close_called is False
    assert len(adapter2.start_calls) == 1
    assert len(adapter2.close_calls) == 0
    assert len(logger2.events_of("hot_lease_reused")) == 1

    # Slice 3: expire hot lease TTL -> forces TTL close + fresh start (gen=2), then releases on quota full
    cp_exp = solver2.checkpoints.load_challenge_state("ch-lease-life", ChallengeCheckpoint)
    assert cp_exp is not None
    cp_exp.hot_lease_expires_mono = time.monotonic() - 10.0
    solver2.checkpoints.save_challenge_state("ch-lease-life", cp_exp)

    out3 = asyncio.run(
        solver2.solve_challenge(
            chal2,
            max_steps_this_slice=1,
            can_retain_hot_lease=lambda _cid, _r: (False, "slot_quota_full:3>=3"),
        )
    )
    assert out3.forced_ttl is True
    assert out3.lease_reused is False
    assert out3.adapter_close_called is True
    # Strict start/close pairing: 2 starts (gen1 + gen2), 2 closes (TTL rotate + final release)!
    assert len(adapter2.start_calls) == 2
    assert len(adapter2.close_calls) == 2

    # All 5 required telemetry fields present in slice_exit_lifecycle
    exit_events = logger2.events_of("slice_exit_lifecycle")
    assert len(exit_events) == 3
    for ev in exit_events:
        for field in ("lease_reused", "close_avoided", "forced_ttl", "adapter_close_called", "recovery_calls"):
            assert field in ev


# ---------------------------------------------------------------------------
# 4. WP-D3: Cross-Gen DAG Fast Recovery (<=5 calls, zero old IP, skip accepted)
# ---------------------------------------------------------------------------


def test_wp_d3_cross_gen_dag_fast_recovery_rebind_skip_and_zero_old_ip(tmp_path: Path) -> None:
    cid = "m2a-dag-rec"
    logger = _MemLogger()
    adapter = _StubAdapter(["http://10.99.90.10:8080", "http://10.99.91.10:8080"])
    solver = _make_solver(tmp_path, adapter, _ScriptedRouter([]), logger)
    challenge = _make_challenge(cid=cid, total_flags=3, url="http://10.99.90.10:8080")

    # Gen=1 state: entry=10.99.90.10, internal db=10.99.90.50, static cred, accepted Flag #1
    bb = Blackboard(challenge_id=cid, category="pentest_lateral_cloud", total_flags=3, instance_generation=1)
    solver.broker.bind_blackboard(cid, bb)
    bb.host_roles["entry"] = {"role": "entry", "endpoint": "http://10.99.90.10:8080", "gen": 1, "stale": False}
    bb.host_roles["db"] = {"role": "db", "endpoint": "10.99.90.50:3306", "gen": 1, "stale": False}
    cred_ref = solver.broker.register_cred(
        cid,
        username="ops_admin",
        secret_value="SynthStaticPass!774",
        service="web_login",
        host_role="entry",
        validity_scope="cross_gen_static",
        observed_gen=1,
    )
    assert cred_ref.startswith("cred://")
    bb.bind_accepted_flag_slot(
        "flag{synth_dag_f1_gen1}",
        flag_index=1,
        origin_role="entry",
        origin_artifact="/app/flag1.txt",
        stable_locator="line:1",
        accepted_gen=1,
    )
    bb.accepted_flag_indices.append(1)

    # Write 4-node DAG manifest: 1 valid re-auth, 1 accepted flag stage (MUST skip), 1 valid pivot, 1 hardcoded old IP (MUST block)
    scripts_dir = solver.settings.ensure_challenge_workspace(cid)
    manifest_entries = [
        {
            "name": "01_reauth.py",
            "stage": "auth",
            "role": "entry",
            "requires": [],
            "produces": ["session"],
            "replay_order": 1,
            "dag_valid": True,
            "dag_issues": [],
        },
        {
            "name": "02_flag1_accepted.py",
            "stage": "flag",
            "role": "entry",
            "flag_index": 1,
            "origin_artifact": "/app/flag1.txt",
            "requires": ["session"],
            "produces": ["flag_1"],
            "replay_order": 2,
            "dag_valid": True,
            "dag_issues": [],
        },
        {
            "name": "03_discover_db.py",
            "stage": "pivot",
            "role": "db",
            "requires": ["session"],
            "produces": ["db_endpoint"],
            "replay_order": 3,
            "dag_valid": True,
            "dag_issues": [],
        },
        {
            "name": "04_legacy_old_ip.py",
            "stage": "pivot",
            "role": "db",
            "notes": "hardcoded 10.99.90.50",
            "requires": [],
            "produces": [],
            "replay_order": 4,
            "dag_valid": True,
            "dag_issues": [],
        },
    ]
    (scripts_dir / "manifest.json").write_text(
        json.dumps({"challenge_id": cid, "entries": manifest_entries}, ensure_ascii=False),
        encoding="utf-8",
    )

    state = ChallengeCheckpoint(
        challenge_id=cid,
        category="pentest_lateral_cloud",
        blackboard=bb,
        instance_generation=2,
        known_target_urls=["http://10.99.90.10:8080"],
    )

    probed_targets: list[tuple[str, str]] = []

    async def _replay_exec(entry: dict[str, Any], target_url: str) -> dict[str, Any]:
        probed_targets.append((str(entry.get("name")), target_url))
        # Strict invariant: NEVER send any recovery request to old-gen IPs!
        assert "10.99.90.10" not in target_url
        assert "10.99.90.50" not in target_url
        if entry.get("name") == "03_discover_db.py":
            return {"ok": True, "rebind_role": "db", "rebind_endpoint": "10.99.91.50:3306"}
        if entry.get("stage") == "reverify_static_cred":
            return {"ok": True, "role": "entry", "access_level": "web_admin"}
        return {"ok": True}

    rec = asyncio.run(
        solver.execute_cross_gen_dag_recovery(
            challenge=challenge,
            state=state,
            new_entry_url="http://10.99.91.10:8080",
            old_urls=["http://10.99.90.10:8080"],
            replay_executor=_replay_exec,
        )
    )

    # 1) Recovery calls strictly <= 5 and zero requests to old IPs
    assert 1 <= rec["recovery_calls"] <= 5
    assert state.last_recovery_calls == rec["recovery_calls"]
    assert all("10.99.91.10" in u for _, u in probed_targets)

    # 2) Logical roles rebound to current generation (entry & db)
    assert rec["rebound_roles"]["entry"] == "http://10.99.91.10:8080"
    assert rec["rebound_roles"]["db"] == "10.99.91.50:3306"
    assert solver.broker.resolve_role_endpoint(cid, "entry") == "http://10.99.91.10:8080"
    assert solver.broker.resolve_role_endpoint(cid, "db") == "10.99.91.50:3306"
    assert "10.99.90.10" in rec["stale_ips"]
    assert "10.99.90.50" in rec["stale_ips"]

    # 3) Accepted Flag #1 stage skipped, stale-IP stage blocked
    executed_names = {s["name"] for s in rec["executed_steps"]}
    assert "01_reauth.py" in executed_names
    assert "03_discover_db.py" in executed_names
    assert "02_flag1_accepted.py" not in executed_names
    assert "04_legacy_old_ip.py" not in executed_names
    skip_reasons = {s["name"]: s["reason"] for s in rec["skipped_stages"]}
    assert skip_reasons["02_flag1_accepted.py"] == "flag_slot_already_accepted"
    assert skip_reasons["04_legacy_old_ip.py"] == "stale_gen_ip_blocked"

    # 4) cross_gen_static credential re-verified into gen=2 Capability
    assert any(c.verified and c.verified_gen == 2 and c.access_level == "web_admin" for c in bb.capabilities.values())
    assert len(logger.events_of("cross_gen_dag_recovery_completed")) == 1
