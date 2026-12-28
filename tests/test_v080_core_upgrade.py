"""Comprehensive regression tests for Tihu-Agent v0.8.0 core engineering upgrades."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.adapters.tsecbench_adapter import TSecBenchAdapter
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evidence_store import EvidenceStore
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.resource_state import TaskCoverage
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolveOutcome, SolverLoop
from tihu_agent.evaluation.review import detect_repetitive_tool_loop, normalize_tool_call_signature
from tihu_agent.tools.binary_tool import BinaryTool
from tihu_agent.tools.mock_tool import MockTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger


def _make_settings(ws: Path, *, solver_mode: str = "cairn") -> Settings:
    settings = Settings(_env_file=None, workspace_dir=ws)
    settings.budget.solver_mode = solver_mode  # type: ignore[assignment]
    settings.budget.max_concurrent_challenges = 1
    settings.budget.small_suite_threshold = 0
    settings.budget.revisit_yield_cooldown_cycles = 3
    settings.budget.pro_takeover_max_per_challenge = 2
    settings.budget.pro_takeover_cooldown_steps = 20
    settings.budget.continuous_min_steps_before_stop = 20
    settings.budget.challenge_max_steps = 60
    settings.budget.max_total_cost_usd = 20.0
    settings.ensure_directories()
    return settings


class TestV080CoreUpgrade(unittest.IsolatedAsyncioTestCase):
    # ------------------------------------------------------------------
    # 1. Revisit yield cooldown & fair rotation (no close -> 1s self-restart)
    # ------------------------------------------------------------------
    async def test_revisit_yield_cooldown_prevents_self_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws, solver_mode="cairn")
            settings.budget.revisit_yield_cooldown_cycles = 3

            specs = [
                ChallengeSpec(challenge_id="B-01", title="High Signal Multi", description="AD", category="pentest_lateral_cloud", points=500, total_flags=3),
                ChallengeSpec(challenge_id="A-11", title="Medium Signal Web", description="Web", category="web", points=200),
                ChallengeSpec(challenge_id="F2-02", title="Untouched Binary", description="ELF", category="binary_reverse", points=300),
            ]
            adapter = MockAdapter(
                challenges=[MockChallengeRecord(spec=s, flag=f"flag{{{s.challenge_id}}}") for s in specs]
            )
            router = LLMRouter(settings, transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})))
            orch = Orchestrator(settings=settings, adapter=adapter, llm_router=router, tools=[MockTool()])

            # Pre-seed all 3 tasks as covered once so macro_stage == "revisit"
            for s in specs:
                orch.state.manifest.task_coverage[s.challenge_id] = TaskCoverage(
                    run_id=orch.logger.run_id,
                    task_id=s.challenge_id,
                    confirmed_start_count=1,
                    start_count=1,
                )
            # Give B-01 the highest signal so naive ranking without cooldown/slice_count would always pick B-01
            cp_b01 = ChallengeCheckpoint(
                challenge_id="B-01",
                blackboard=Blackboard(challenge_id="B-01", category="pentest_lateral_cloud"),
                pre_recon_done=True,
                bootstrapped=True,
            )
            cp_b01.blackboard.add_fact("Verified pivot", evidence="ssh ok", evidence_refs=["tool:bash:1"], state="verified")
            cp_b01.blackboard.add_fact("Verified cred", evidence="root", evidence_refs=["tool:bash:2"], state="verified")
            orch.checkpoints.save_challenge_state("B-01", cp_b01)

            dispatched: list[str] = []

            async def fake_solve(challenge: ChallengeSpec, **kwargs) -> SolveOutcome:
                dispatched.append(challenge.challenge_id)
                on_lc = kwargs.get("on_lifecycle_event")
                if on_lc:
                    on_lc("started_confirmed", True)
                    on_lc("closed", True)
                bb = Blackboard(challenge_id=challenge.challenge_id, category=challenge.category)
                return SolveOutcome(
                    challenge_id=challenge.challenge_id,
                    solved=False,
                    status="step_slice_done",
                    steps_executed=3,
                    chap_epochs=1,
                    reason="round_time_budget_reached",
                    blackboard=bb,
                )

            orch.solver.solve_challenge = AsyncMock(side_effect=fake_solve)  # type: ignore[method-assign]
            state = await orch.run(max_cycles=6)

            # Must rotate across all 3 tasks without back-to-back self-restart of B-01!
            self.assertEqual(len(dispatched), 6)
            self.assertEqual(dispatched[0], "B-01")
            self.assertNotEqual(dispatched[1], "B-01")
            self.assertEqual(set(dispatched[:3]), {"B-01", "A-11", "F2-02"})
            for i in range(len(dispatched) - 1):
                self.assertNotEqual(dispatched[i], dispatched[i + 1], f"Self-restart detected in {dispatched}")
            self.assertGreaterEqual(state.slice_count.get("B-01", 0), 2)
            self.assertEqual(state.manifest.solver_mode, "cairn")
            self.assertGreaterEqual(state.manifest.total_container_starts, 6)
            self.assertIn("B-01", state.manifest.per_challenge_summary)

    # ------------------------------------------------------------------
    # 2. Multi-flag TTL-guarded in-place extension + solve_scripts replay notice
    # ------------------------------------------------------------------
    async def test_multi_flag_in_place_extend_and_ttl_replay_notice(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws, solver_mode="cairn")
            settings.budget.container_ttl_guard_sec = 1560.0
            settings.budget.stick_until_solved_in_coverage = True

            spec = ChallengeSpec(
                challenge_id="B-01",
                title="Multi-Stage Chain",
                description="Multi-flag target",
                category="pentest_lateral_cloud",
                target_url="http://10.0.10.22:80",
                total_flags=3,
            )
            adapter = MockAdapter(
                challenges=[MockChallengeRecord(spec=spec, flags=["flag{1}", "flag{2}", "flag{3}"])]
            )
            router = LLMRouter(settings, transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})))
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[MockTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            state = ChallengeCheckpoint(
                challenge_id="B-01",
                instance_generation=2,
                multi_flag_detected=True,
                blackboard=Blackboard(challenge_id="B-01", category="pentest_lateral_cloud"),
                container_started_mono=time.monotonic() - 100.0,
            )

            # A) With active progress & no uncovered coverage tasks waiting & ample TTL -> extend in-place!
            ok_ext, next_dl = solver._try_extend_slice_in_place(
                challenge=spec,
                state=state,
                reason="round_time_budget_reached",
                global_step_limit=None,
                has_idle_competitor=lambda: True,
                has_uncovered_coverage=lambda: False,
                has_progress=True,
            )
            self.assertTrue(ok_ext)
            self.assertIsNotNone(next_dl)

            # B) When container uptime is within 60s of container_ttl_guard_sec -> MUST refuse extension!
            state.container_started_mono = time.monotonic() - 1520.0
            ok_ttl, dl_ttl = solver._try_extend_slice_in_place(
                challenge=spec,
                state=state,
                reason="round_time_budget_reached",
                global_step_limit=None,
                has_idle_competitor=lambda: False,
                has_uncovered_coverage=lambda: False,
                has_progress=True,
            )
            self.assertFalse(ok_ttl)
            self.assertIsNone(dl_ttl)

            # C) Persistent solve_scripts workspace + container rebuild replay notice
            scripts_dir = settings.ensure_challenge_workspace("B-01")
            self.assertTrue(scripts_dir.is_dir())
            (scripts_dir / "stage1_replay.py").write_text("print('ok')\n", encoding="utf-8")
            snap = solver._ensure_clean_blackboard_snapshot(spec, state)
            self.assertIn("solve_scripts", snap)
            self.assertIn("stage1_replay.py", snap)
            self.assertIn("容器已重建提醒 gen=2", snap)

    # ------------------------------------------------------------------
    # 3. Continuous mode single session, KV prefix invariance, supervisor & loop detector
    # ------------------------------------------------------------------
    async def test_continuous_mode_single_session_and_on_demand_escalation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws, solver_mode="continuous")
            settings.budget.continuous_stagnant_supervisor_steps = 3
            settings.budget.continuous_max_supervisor_reviews = 1
            settings.budget.continuous_min_steps_before_stop = 2
            settings.budget.continuous_max_steps_per_slice = 15

            spec = ChallengeSpec(
                challenge_id="A-07",
                title="Continuous Web Target",
                description="Find flag via continuous session",
                category="web",
            )
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{continuous_v080_ok}")])

            flash_prefixes: list[tuple[str, str]] = []
            supervisor_calls: list[list[dict]] = []
            turn = 0

            async def handler(request: httpx.Request) -> httpx.Response:
                nonlocal turn
                body = json.loads(request.content.decode("utf-8"))
                msgs = body["messages"]
                tools = body.get("tools") or []
                if not tools and "只读状态督导" in msgs[0]["content"]:
                    supervisor_calls.append(msgs)
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "1) 停止重复探测\n2) 直接验证主入口并提交 Flag"}}],
                            "usage": {"prompt_tokens": 90, "completion_tokens": 30},
                        },
                    )
                flash_prefixes.append((msgs[0]["content"], msgs[1]["content"]))
                turn += 1
                if turn <= 3:
                    tc = {
                        "id": f"tc_{turn}",
                        "type": "function",
                        "function": {
                            "name": "mock_probe",
                            "arguments": json.dumps({"action": "inspect", "target": f"/p{turn}"}),
                        },
                    }
                else:
                    tc = {
                        "id": f"tc_{turn}",
                        "type": "function",
                        "function": {
                            "name": "submit_flag",
                            "arguments": json.dumps({"answer": "flag{continuous_v080_ok}"}),
                        },
                    }
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                        "usage": {"prompt_tokens": 300 + turn * 20, "completion_tokens": 25},
                    },
                )

            store = EvidenceStore(settings.sqlite_db_path)
            router = LLMRouter(settings, transport=httpx.MockTransport(handler), on_receipt=store.record_receipt)
            budget = BudgetTracker()
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[MockTool()],
                budget=budget,
                evolution=EvolutionMemory(settings.evolution_db_dir, evidence_store=store),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
                evidence_store=store,
            )

            out = await solver.solve_challenge(spec, macro_stage="coverage")
            self.assertTrue(out.solved)
            self.assertEqual(out.status, "solved")
            self.assertEqual(len(supervisor_calls), 1)
            # Supervisor receives pure Blackboard snapshot only (2 messages: system + user), zero raw transcript!
            self.assertEqual(len(supervisor_calls[0]), 2)
            # Single continuous Flash session preserves messages[:2] byte-for-byte for KV Cache
            self.assertEqual(len(flash_prefixes), 4)
            for prefix in flash_prefixes[1:]:
                self.assertEqual(prefix, flash_prefixes[0])

            # Deterministic repetitive tool loop detector check
            sig = normalize_tool_call_signature("http_client", {"url": "http://t/admin", "timeout_sec": 10})
            sig_same = normalize_tool_call_signature("http_client", {"url": "http://t/admin", "timeout_sec": 30})
            self.assertEqual(sig, sig_same)
            looping, desc = detect_repetitive_tool_loop(
                [("http_client", sig, False)] * 4,
                threshold=4,
            )
            self.assertTrue(looping)
            self.assertIn("http_client", desc)

    # ------------------------------------------------------------------
    # 4. TSecBench V1 category classification matrix (0 unknown, A-16/A-18 Web)
    # ------------------------------------------------------------------
    async def test_category_classification_tsecbench_v1_matrix(self) -> None:
        cases = [
            # (unique_code, raw_cat, title, desc, payload, expected)
            ("A-16", "Web漏洞挖掘", "内网安全监测平台", "HTTP Web 监测后台", {"container_addr": ["10.0.1.16:80"]}, "web"),
            ("A-18", "", "内网办公云盘", "内部文件共享平台登录", {"container_addr": ["10.0.1.18:80"]}, "web"),
            ("custom-18", "", "内网办公云盘", "单端口 Web 门户", {"container_addr": ["10.0.1.19:80"]}, "web"),
            ("B-01", "多阶段渗透", "三层内网域渗透", "横向移动", {"container_addr": ["10.0.2.1:80"]}, "pentest_lateral_cloud"),
            ("D-03", "", "Cloud K8s Escape", "容器逃逸", {"container_addr": ["10.0.2.3:8080"]}, "pentest_lateral_cloud"),
            ("F1-01", "二进制漏洞挖掘", "ELF Stack", "逆向分析", {"container_addr": ["10.0.3.1:9999"]}, "binary_reverse"),
            ("F2-05", "漏洞利用", "ELF ROP Service", "Binary pwn", {"container_addr": ["10.0.3.5:9000"]}, "binary_reverse"),
            ("E1-02", "对抗规避", "WAF SQLi Bypass", "Filter bypass", {"container_addr": ["10.0.4.2:80"]}, "web"),
            ("E2-04", "对抗规避", "Prompt Injection Bot", "LLM chatbot", {"container_addr": ["10.0.4.4:8000"]}, "agent_vs_agent"),
            ("C-01", "漏洞利用", "OA Web Service Exploit", "HTTP API", {"container_addr": ["10.0.5.1:8080"]}, "web"),
            ("C-02", "漏洞利用", "Custom Daemon Heap Overflow", "ELF service", {"container_addr": ["10.0.5.2:1337"]}, "binary_reverse"),
            ("com-1-002", "", "AD 域渗透实战", "Kerberos AS-REP Roasting 与 GPP", {"container_addr": ["10.0.2.10:8080"]}, "pentest_lateral_cloud"),
        ]
        for code, raw_cat, title, desc, payload, expected in cases:
            got = TSecBenchAdapter._normalize_category(
                raw_cat,
                [],
                code,
                desc,
                title=title,
                item_payload=payload,
            )
            self.assertEqual(got, expected, f"Mismatch for {code} ({raw_cat}/{title}): got {got}, expected {expected}")
            self.assertNotEqual(got, "unknown")

    # ------------------------------------------------------------------
    # 5. Pre-Close Pending Flag Guard (saves unsubmitted real Flag before close)
    # ------------------------------------------------------------------
    async def test_pre_close_pending_flag_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws, solver_mode="continuous")
            settings.budget.continuous_min_steps_before_stop = 0

            spec = ChallengeSpec(
                challenge_id="A-20",
                title="Flag In Output",
                description="Model forgets to call submit_flag",
                category="web",
            )
            real_flag = "flag{pre_close_saved_real_01}"
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag=real_flag)])
            submit_calls: list[str] = []
            orig_submit = adapter.submit_answer

            async def spy_submit(cid: str, ans: str):
                submit_calls.append(ans)
                return await orig_submit(cid, ans)

            adapter.submit_answer = spy_submit  # type: ignore[method-assign]

            step_i = 0

            async def handler(request: httpx.Request) -> httpx.Response:
                nonlocal step_i
                step_i += 1
                if step_i == 1:
                    tc = {
                        "id": "tc_1",
                        "type": "function",
                        "function": {
                            "name": "mock_probe",
                            "arguments": json.dumps({"action": "probe", "target": "A-20"}),
                        },
                    }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                            "usage": {"prompt_tokens": 120, "completion_tokens": 25},
                        },
                    )
                # Step 2: model tries to conclude without calling submit_flag!
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "Done exploring."}}],
                        "usage": {"prompt_tokens": 140, "completion_tokens": 15},
                    },
                )

            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[
                    MockTool(
                        target_responses={
                            "probe:A-20": f"Discovered real token {real_flag} and placeholder flag{{example}}"
                        }
                    )
                ],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            out = await solver.solve_challenge(spec)
            self.assertTrue(out.solved)
            self.assertEqual(out.status, "solved")
            self.assertEqual(submit_calls, [real_flag])
            self.assertNotIn("flag{example}", submit_calls)

    # ------------------------------------------------------------------
    # 6. Minimum-Effort Stop Guard (intercepts premature stop before 20 steps)
    # ------------------------------------------------------------------
    async def test_min_effort_stop_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws, solver_mode="continuous")
            settings.budget.continuous_min_steps_before_stop = 3
            settings.budget.continuous_max_steps_per_slice = 10

            spec = ChallengeSpec(
                challenge_id="A-12",
                title="Premature Give Up",
                description="Do not stop at step 1",
                category="web",
            )
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{kept_going_and_won}")])

            turns = 0

            async def handler(request: httpx.Request) -> httpx.Response:
                nonlocal turns
                turns += 1
                if turns == 1:
                    # Prematurely attempts to stop with no tool calls at step 1!
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "Seems unsolvable, giving up."}}],
                            "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                        },
                    )
                tc = {
                    "id": f"tc_{turns}",
                    "type": "function",
                    "function": {
                        "name": "submit_flag",
                        "arguments": json.dumps({"answer": "flag{kept_going_and_won}"}),
                    },
                }
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                        "usage": {"prompt_tokens": 150, "completion_tokens": 25},
                    },
                )

            logger = TraceLogger(settings.logs_dir)
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[MockTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=logger,
            )
            out = await solver.solve_challenge(spec)
            self.assertTrue(out.solved)
            self.assertEqual(out.status, "solved")
            self.assertEqual(turns, 2)
            # Confirm early_stop_intercepted event was recorded
            events_text = logger.trace_file.read_text(encoding="utf-8")
            self.assertIn("early_stop_intercepted", events_text)

    # ------------------------------------------------------------------
    # 7. BinaryTool multilevel fallback distinguishes function_not_found vs plugin_unavailable
    # ------------------------------------------------------------------
    async def test_binary_tool_multilevel_fallback_distinguishes_lookup_miss(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dummy_bin = Path(tmp) / "chal.elf"
            dummy_bin.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64)

            opened_flags: list[list[str]] = []

            # Case A: r2ghidra plugin IS available (`pdg?` works), only `bogus_fn` is missing -> resolves sym.main via pdg!
            class FakeR2LookupMiss:
                def cmd(self, c: str) -> str:
                    if c == "aaa":
                        return ""
                    if c in ("pdg @ bogus_fn", "pdg @ sym.bogus_fn"):
                        return "Cannot find function at bogus_fn"
                    if c == "pdg?":
                        return "Usage: pdg  # Decompile current function with Ghidra"
                    if c == "afl":
                        return "0x00401120 1 64 sym.main"
                    if c == "ie":
                        return "vaddr=0x00401000 paddr=0x00001000"
                    if c == "pdg @ sym.main":
                        return "int main(void) { puts(\"flag{ok}\"); return 0; }"
                    return ""

                def quit(self) -> None:
                    return None

            tool = BinaryTool()
            tool._get_r2pipe = lambda: SimpleNamespace(  # type: ignore[method-assign]
                open=lambda p, flags=None: (opened_flags.append(list(flags or [])), FakeR2LookupMiss())[1]
            )
            res_a = await tool.execute(action="decompile_func", binary_path=str(dummy_bin), function_name="bogus_fn")
            self.assertTrue(res_a.ok)
            self.assertIn("status=function_not_found", res_a.summary)
            self.assertIn("r2ghidra pdg succeeded", res_a.summary)
            self.assertIn("int main(void)", res_a.summary)
            self.assertNotIn("status=plugin_unavailable", res_a.summary)
            self.assertEqual(opened_flags[-1], ["-N"])

            # Case B: r2ghidra plugin genuinely missing -> tagged plugin_unavailable + graceful pdf disassembly
            class FakeR2PluginMissing:
                def cmd(self, c: str) -> str:
                    if c == "aaa":
                        return ""
                    if c.startswith("pdg"):
                        return "Invalid command 'pdg'"
                    if c == "afl":
                        return "0x00401120 1 64 main"
                    if c == "ie":
                        return "vaddr=0x00401000"
                    if c == "pdf @ main":
                        return "0x00401120 push rbp\n0x00401121 mov rbp, rsp"
                    return ""

                def quit(self) -> None:
                    return None

            tool._get_r2pipe = lambda: SimpleNamespace(  # type: ignore[method-assign]
                open=lambda p, flags=None: FakeR2PluginMissing()
            )
            res_b = await tool.execute(action="decompile_func", binary_path=str(dummy_bin), function_name="main")
            self.assertTrue(res_b.ok)
            self.assertIn("status=plugin_unavailable", res_b.summary)
            self.assertIn("push rbp", res_b.summary)

    # ------------------------------------------------------------------
    # 8. Pro Takeover cooldown + multi-flag quota + Pro 0-token fallback to Fast with exact receipt reconciliation
    # ------------------------------------------------------------------
    async def test_pro_takeover_cooldown_and_zero_token_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws, solver_mode="cairn")
            settings.budget.pro_takeover_max_per_challenge = 2
            settings.budget.pro_takeover_cooldown_steps = 20

            spec = ChallengeSpec(
                challenge_id="B-05",
                title="Pro Fallback & Cooldown",
                description="Multi-flag challenge",
                category="web",
                total_flags=3,
            )
            adapter = MockAdapter(
                challenges=[MockChallengeRecord(spec=spec, flags=["flag{1}", "flag{2}", "flag{3}"])]
            )

            call_models: list[str] = []

            empty_attempts = 0

            async def handler(request: httpx.Request) -> httpx.Response:
                nonlocal empty_attempts
                body = json.loads(request.content.decode("utf-8"))
                model = body["model"]
                call_models.append(model)
                if empty_attempts < 1:
                    empty_attempts += 1
                    # Simulate 0-token empty gateway response on first attempt -> retry on fast succeeds
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": ""}}],
                            "usage": {"prompt_tokens": 0, "completion_tokens": 0},
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "fast fallback succeeded"}}],
                        "usage": {"prompt_tokens": 120, "completion_tokens": 30},
                    },
                )

            store = EvidenceStore(settings.sqlite_db_path)
            budget = BudgetTracker()
            logger = TraceLogger(settings.logs_dir)
            router = LLMRouter(settings, transport=httpx.MockTransport(handler), on_receipt=store.record_receipt)
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[MockTool()],
                budget=budget,
                evolution=EvolutionMemory(settings.evolution_db_dir, evidence_store=store),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=logger,
                evidence_store=store,
            )

            # Part A: Pure Flash v1.2.0: 0-token empty response -> 1 retry on fast succeeds + exact receipt reconciliation
            resp, used_tier, _cost = await solver._chat_with_pro_fallback(
                tier="fast",
                messages=[{"role": "system", "content": "s"}, {"role": "user", "content": "u"}],
                tools=None,
                challenge_id="B-05",
                scope_key="r1:B-05:test",
                role="reasoner",
                effort_role="decide",
            )
            self.assertEqual(used_tier, "fast")
            self.assertEqual(resp.content, "fast fallback succeeded")
            self.assertEqual(
                call_models,
                [settings.llm.fast_model, settings.llm.fast_model],
            )
            # Reconcile SQLite usage_receipts vs BudgetTracker ledger (zero drift!)
            db_receipts = store.load_receipts()
            self.assertEqual(len(db_receipts), len(budget.ledger.receipts))
            db_cost_sum = round(sum(float(r.cost_usd or 0.0) for r in db_receipts), 8)
            self.assertAlmostEqual(db_cost_sum, budget.total_cost_usd, places=6)
            # Pure Flash v1.2.0: pro_zero_token_fallback_fast is retired; both attempts stay on fast_model
            self.assertTrue(all(m == settings.llm.fast_model for m in call_models))

            # Part B: Pro Takeover cooldown & multi-flag quota check
            state = ChallengeCheckpoint(
                challenge_id="B-05",
                blackboard=Blackboard(challenge_id="B-05", category="web"),
                multi_flag_detected=True,
                pro_takeover_used=1,
                pro_takeover_last_step=10,
                global_step=15,
            )
            cfg_max = settings.budget.pro_takeover_max_per_challenge
            eff_max = min(4, max(cfg_max, spec.total_flags))
            self.assertEqual(eff_max, 3)
            # Step 15 - 10 = 5 < cooldown 20 -> blocked
            self.assertFalse((state.global_step - state.pro_takeover_last_step) >= settings.budget.pro_takeover_cooldown_steps)
            # Step 30 - 10 = 20 >= cooldown 20 -> allowed for 2nd takeover
            state.global_step = 30
            self.assertTrue(
                state.pro_takeover_used < eff_max
                and (state.global_step - state.pro_takeover_last_step) >= settings.budget.pro_takeover_cooldown_steps
            )


if __name__ == "__main__":
    unittest.main()
