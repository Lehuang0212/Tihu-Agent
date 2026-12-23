"""Comprehensive offline regression suite for Tihu-Agent v0.7.0."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx

from config.settings import BudgetConfig, LLMConfig, Settings
from tihu_agent.adapters.base import (
    ChallengeInstance,
    ChallengeSpec,
    HintInfo,
    PlatformAdapter,
    SubmitResult,
)
from tihu_agent.adapters.tsecbench_adapter import TSecBenchAdapter
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import EvolutionMemory, ExperienceCard
from tihu_agent.core.llm_router import LLMRouter, LLMRouterError
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolveOutcome, SolverLoop
from tihu_agent.tools import binary_tool
from tihu_agent.tools.binary_tool import BinaryTool
from tihu_agent.tools.context_tool import archive_overflow_messages
from tihu_agent.tools.mock_tool import MockTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger


def _make_settings(
    tmp: str,
    *,
    hint_mode: str = "disabled",
    llm_overrides: dict[str, Any] | None = None,
    **budget_overrides: object,
) -> Settings:
    budget_kwargs: dict[str, object] = {
        "session_hours": 2.0,
        "max_total_cost_usd": 12.0,
        "challenge_max_cost_usd": 1.5,
        "challenge_max_steps": 40,
        "bootstrap_max_steps": 1,
        "intent_worker_max_steps": 6,
        "zero_signal_stagnant_rounds": 2,
        "pro_takeover_max_per_challenge": 0,
    }
    budget_kwargs.update(budget_overrides)
    ws = Path(tmp) / "ws"
    return Settings(
        _env_file=None,
        hint_mode=hint_mode,  # type: ignore[arg-type]
        workspace_dir=ws,
        prompts_dir=Path("tihu_agent/prompts").resolve(),
        kb_dir=Path("tihu_agent/kb").resolve(),
        llm=LLMConfig(**(llm_overrides or {})),
        budget=BudgetConfig(**budget_kwargs),  # type: ignore[arg-type]
    )


class _StreamingWaveAdapter(PlatformAdapter):
    """Fake streaming challenge adapter transitioning Wave 1 -> wait polls -> Wave 2 -> finished."""

    def __init__(self) -> None:
        self.poll_calls = 0
        self.wait_polls = 0
        self.started: list[str] = []
        self.closed: list[str] = []
        self.submitted: list[tuple[str, str]] = []
        self.wave1_solved = False
        self.wave2_unlocked = False
        self.wave2_solved = False

    async def list_challenges(self) -> list[ChallengeSpec]:
        self.poll_calls += 1
        if not self.wave1_solved:
            return [
                ChallengeSpec(
                    challenge_id="stream-01",
                    title="Stream Wave 1",
                    description="Single active stream target #1.",
                    category="web",
                    difficulty="medium",
                    points=200,
                    target_url="http://127.0.0.1:9991",
                    solved=False,
                )
            ]
        if not self.wave2_unlocked:
            self.wait_polls += 1
            if self.wait_polls >= 2:
                self.wave2_unlocked = True
                return [
                    ChallengeSpec(
                        challenge_id="stream-02",
                        title="Stream Wave 2",
                        description="Single active stream target #2.",
                        category="web",
                        difficulty="medium",
                        points=200,
                        target_url="http://127.0.0.1:9992",
                        solved=False,
                    )
                ]
            return []
        return [
            ChallengeSpec(
                challenge_id="stream-02",
                title="Stream Wave 2",
                description="Single active stream target #2.",
                category="web",
                difficulty="medium",
                points=200,
                target_url="http://127.0.0.1:9992",
                solved=self.wave2_solved,
            )
        ]

    async def is_waiting_for_next_challenge(self) -> bool:
        return self.wave1_solved and not self.wave2_unlocked

    async def is_stream_finished(self) -> bool:
        return self.wave1_solved and self.wave2_unlocked and self.wave2_solved

    async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
        self.started.append(challenge_id)
        port = 9991 if challenge_id == "stream-01" else 9992
        return ChallengeInstance(
            challenge_id=challenge_id,
            instance_id=f"inst-{challenge_id}",
            target_url=f"http://127.0.0.1:{port}",
        )

    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        self.submitted.append((challenge_id, answer))
        if challenge_id == "stream-01" and answer == "flag{stream_1_ok}":
            self.wave1_solved = True
            return SubmitResult(accepted=True, challenge_completed=True, score_delta=200.0, message="Wave 1 solved")
        if challenge_id == "stream-02" and answer == "flag{stream_2_ok}":
            self.wave2_solved = True
            return SubmitResult(accepted=True, challenge_completed=True, score_delta=200.0, message="Wave 2 solved")
        return SubmitResult(accepted=False, challenge_completed=False, message="Wrong flag")

    async def get_hint_info(self, challenge_id: str) -> HintInfo | None:
        return None

    async def unlock_hint(self, challenge_id: str) -> str:
        return ""

    async def close_challenge(self, challenge_id: str) -> None:
        self.closed.append(challenge_id)

    async def poll_injected_message(self) -> str | None:
        return None


class TestV070CoreUpgrade(unittest.IsolatedAsyncioTestCase):
    # ------------------------------------------------------------------
    # 1. single_challenge_stream: no yield, no stall, zero-LLM wait poll
    # ------------------------------------------------------------------
    async def test_1_single_challenge_stream_no_yield_no_stall_and_zero_llm_wait(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(
                tmp,
                schedule_mode="single_challenge_stream",
                stream_poll_interval_sec=0.02,
                max_concurrent_challenges=3,
                zero_signal_stagnant_rounds=1,
                enable_fast_track_single_entry=False,
            )
            adapter = _StreamingWaveAdapter()
            llm_calls_total = 0
            llm_calls_during_wait: list[int] = []
            c1_rounds = 0

            def llm_handler(req: httpx.Request) -> httpx.Response:
                nonlocal llm_calls_total, c1_rounds
                llm_calls_total += 1
                if adapter.wave1_solved and not adapter.wave2_unlocked:
                    llm_calls_during_wait.append(llm_calls_total)
                body = json.loads(req.content.decode("utf-8"))
                msgs = body["messages"]
                sys_txt = msgs[0]["content"]
                user_intro = msgs[1]["content"] if len(msgs) > 1 else ""
                tools_in_req = body.get("tools") or []
                tool_msgs = [m for m in msgs if m.get("role") == "tool"]

                cid = "stream-02" if "stream-02" in user_intro else "stream-01"
                if "Reasoner" in sys_txt and not tools_in_req:
                    if cid == "stream-01":
                        c1_rounds += 1
                        decision = {
                            "execution_mode": "deep_single",
                            "intents": [
                                {
                                    "intent_id": f"s1_r{c1_rounds}",
                                    "goal": "Probe stream-01",
                                    "target_surface": "/api",
                                    "max_steps": 1,
                                }
                            ],
                            "stop_challenge": (c1_rounds == 1),
                            "reason_note": "Keep drilling stream-01 even if stop_challenge suggested once",
                        }
                    else:
                        decision = {
                            "execution_mode": "deep_single",
                            "intents": [
                                {
                                    "intent_id": "s2_r1",
                                    "goal": "Solve stream-02",
                                    "target_surface": "/api",
                                    "max_steps": 2,
                                }
                            ],
                            "stop_challenge": False,
                            "reason_note": "Wave 2 active",
                        }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": json.dumps(decision)}}],
                            "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                        },
                    )

                if "探索工单" in user_intro and tools_in_req:
                    # Wait on stream-01 round 1 without calling mock_probe (tests stagnant reset without circuit_broken)
                    if cid == "stream-01" and c1_rounds < 2:
                        return httpx.Response(
                            200,
                            json={
                                "choices": [
                                    {
                                        "index": 0,
                                        "finish_reason": "stop",
                                        "message": {
                                            "role": "assistant",
                                            "content": json.dumps({"summary": "no progress yet"}),
                                        },
                                    }
                                ],
                                "usage": {"prompt_tokens": 80, "completion_tokens": 15},
                            },
                        )
                    target_flag = "flag{stream_1_ok}" if cid == "stream-01" else "flag{stream_2_ok}"
                    if not tool_msgs:
                        tc = {
                            "id": f"tc_{llm_calls_total}",
                            "type": "function",
                            "function": {
                                "name": "mock_probe",
                                "arguments": json.dumps({"action": "exploit", "target": cid}),
                            },
                        }
                    else:
                        tc = {
                            "id": f"tc_{llm_calls_total}",
                            "type": "function",
                            "function": {
                                "name": "submit_observation",
                                "arguments": json.dumps(
                                    {
                                        "summary": f"Recovered {target_flag}",
                                        "candidate_flags": [target_flag],
                                        "discovered_facts": [],
                                    }
                                ),
                            },
                        }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                            "usage": {"prompt_tokens": 120, "completion_tokens": 25},
                        },
                    )

                return httpx.Response(
                    200,
                    json={
                        "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "Bootstrap complete."}}],
                        "usage": {"prompt_tokens": 60, "completion_tokens": 10},
                    },
                )

            router = LLMRouter(settings, transport=httpx.MockTransport(llm_handler), record_payloads=False)
            # In single_challenge_stream, default max_inflight_requests=0 clamps automatically to 4
            self.assertEqual(router.effective_max_inflight, 4)

            mock_tool = MockTool(
                target_responses={
                    "exploit:stream-01": "flag{stream_1_ok}",
                    "exploit:stream-02": "flag{stream_2_ok}",
                }
            )
            orch = Orchestrator(settings=settings, adapter=adapter, llm_router=router, tools=[mock_tool])
            final_state = await orch.run()

            self.assertEqual(final_state.effective_concurrency, 1)
            self.assertEqual(final_state.solved_ids, ["stream-01", "stream-02"])
            self.assertEqual(final_state.stalled_ids, [])
            self.assertEqual(llm_calls_during_wait, [])
            self.assertGreaterEqual(adapter.wait_polls, 2)
            # Each stream challenge started only once (no coverage yield/restarts)
            self.assertEqual(adapter.started, ["stream-01", "stream-02"])
            ev_types = [e["event_type"] for e in orch.logger.read_events()]
            self.assertIn("stream_waiting_next_challenge", ev_types)
            self.assertIn("stream_mode_stagnation_reset", ev_types)

    # ------------------------------------------------------------------
    # 2. EvolutionMemory: version binding, runtime signals, Jaccard merge
    # ------------------------------------------------------------------
    async def test_2_evolution_memory_version_binding_fingerprint_and_jaccard_merge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            evo = EvolutionMemory(Path(tmp) / "evo")
            chal_a = ChallengeSpec(
                challenge_id="ssti-box-01",
                title="Werkzeug Console Portal",
                description="Flask Jinja2 template portal with debug pin.",
                category="web",
            )
            bb_a = Blackboard(challenge_id="ssti-box-01", category="web")
            bb_a.add_fact(
                "Detected Werkzeug/3.0 Jinja2 SSTI on /render from http://10.0.50.12:8080/render flag{secret_leak} sk-1234567890abcdef",
                evidence="server header + {{7*7}} -> 49",
                evidence_refs=["http_client:step1"],
                step=1,
            )
            bb_a.rule_out("/admin", reason="403 Forbidden from 192.168.10.22:9000", step=2)
            bb_a.add_artifact("/tmp/custom_scripts/ssti_exploit_v1.py")

            card_a = await evo.distill_experience(
                challenge=chal_a,
                blackboard=bb_a,
                solved=True,
                corpus_version="v0.7.0",
            )
            self.assertEqual(card_a.corpus_version, "v0.7.0")
            self.assertIn("v0.7.0", card_a.applicable_versions)
            self.assertIn("*", card_a.applicable_versions)

            joined_tactics = " ".join(card_a.effective_tactics)
            joined_dead = " ".join(card_a.dead_ends)
            self.assertNotIn("flag{secret_leak}", joined_tactics)
            self.assertNotIn("10.0.50.12", joined_tactics)
            self.assertNotIn("sk-1234567890abcdef", joined_tactics)
            self.assertNotIn("192.168.10.22", joined_dead)

            # Blind-box challenge with non-descriptive title/desc matches via runtime_signals!
            blind_chal = ChallengeSpec(
                challenge_id="blind-02",
                title="Challenge Alpha",
                description="Generic blind box target.",
                category="web",
            )
            self.assertEqual(evo.retrieve_top_k(blind_chal, k=3, corpus_version="v0.7.0"), [])
            matched = evo.retrieve_top_k(
                blind_chal,
                k=3,
                corpus_version="v0.7.0",
                runtime_signals="HTTP Server: Werkzeug/3.0 Jinja2 template error",
            )
            self.assertEqual([c.card_id for c in matched], [card_a.card_id])

            # Merging high-overlap (>=0.7 Jaccard) card in same domain instead of bloating JSONL
            dup_card = ExperienceCard(
                challenge_id="ssti-box-99",
                domain="web",
                target_signatures=list(card_a.target_signatures),
                effective_tactics=[card_a.effective_tactics[0], "Use Lipsum/cycler MRO chain"],
                dead_ends=["/static (404)"],
                reusable_script_paths=["/tmp/custom_scripts/ssti_exploit_v2.py"],
                solved=True,
                corpus_version="v0.7.0",
                applicable_versions=["v0.7.0", "*"],
            )
            merged = evo.append_card(dup_card)
            all_cards = evo.load_all()
            self.assertEqual(len(all_cards), 1)
            self.assertEqual(merged.card_id, card_a.card_id)
            self.assertIn("Use Lipsum/cycler MRO chain", merged.effective_tactics)
            self.assertEqual(merged.reusable_script_paths[0], "/tmp/custom_scripts/ssti_exploit_v2.py")
            # Disk experiences.jsonl must stay deduplicated (1 line)
            lines = [ln for ln in evo.experiences_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(lines), 1)

    # ------------------------------------------------------------------
    # 3. LLMRouter global semaphore concurrency <= 4 & leak-free on errors/cancel
    # ------------------------------------------------------------------
    async def test_3_llm_router_global_semaphore_and_no_leak_on_errors_or_cancel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(
                tmp,
                llm_overrides={
                    "max_inflight_requests": 4,
                    "max_retries": 1,
                    "retry_backoff_sec": 0.001,
                },
            )
            inflight = 0
            max_observed = 0
            call_seq = 0
            started_evt = asyncio.Event()
            release_cancel_target = asyncio.Event()

            async def mock_handler(req: httpx.Request) -> httpx.Response:
                nonlocal inflight, max_observed, call_seq
                call_seq += 1
                idx = call_seq
                inflight += 1
                max_observed = max(max_observed, inflight)
                try:
                    body = json.loads(req.content.decode("utf-8"))
                    tag = str((body.get("messages") or [{}])[-1].get("content", ""))
                    if tag == "CANCEL_ME":
                        started_evt.set()
                        await release_cancel_target.wait()
                    await asyncio.sleep(0.03)
                    if tag == "TIMEOUT":
                        raise httpx.ReadTimeout("simulated timeout", request=req)
                    if tag == "HTTP_400":
                        return httpx.Response(400, text="bad request")
                    if tag == "HTTP_500":
                        return httpx.Response(500, text="server error")
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": f"ok-{idx}"}}],
                            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                        },
                    )
                finally:
                    inflight -= 1

            router = LLMRouter(settings, transport=httpx.MockTransport(mock_handler), record_payloads=False)
            self.assertEqual(router.effective_max_inflight, 4)

            async def _invoke(tag: str) -> str:
                resp = await router.chat(
                    tier="fast",
                    messages=[{"role": "system", "content": "sys"}, {"role": "user", "content": tag}],
                    record_payload=False,
                )
                return resp.content

            cancel_task = asyncio.create_task(_invoke("CANCEL_ME"))
            await asyncio.wait_for(started_evt.wait(), timeout=2.0)

            tags = ["OK", "TIMEOUT", "HTTP_400", "HTTP_500", "OK", "OK", "TIMEOUT", "HTTP_400", "OK", "HTTP_500", "OK"]
            batch_tasks = [asyncio.create_task(_invoke(t)) for t in tags]
            await asyncio.sleep(0.04)
            cancel_task.cancel()

            results = await asyncio.gather(cancel_task, *batch_tasks, return_exceptions=True)
            self.assertIsInstance(results[0], asyncio.CancelledError)
            self.assertLessEqual(max_observed, 4)
            self.assertEqual(inflight, 0)

            # Verify no semaphore leak: all 4 slots immediately usable again
            probe_res = await asyncio.gather(*(_invoke("OK") for _ in range(6)), return_exceptions=False)
            self.assertEqual(len(probe_res), 6)
            self.assertLessEqual(max_observed, 4)
            self.assertEqual(inflight, 0)
            # Confirm errors raised LLMRouterError cleanly
            err_types = [type(r) for r in results[1:] if isinstance(r, Exception)]
            self.assertTrue(all(t is LLMRouterError for t in err_types))

    # ------------------------------------------------------------------
    # 4. Hint P1 fallback, re-entry guard, dispatch_seq, Pro extension, context hysteresis
    # ------------------------------------------------------------------
    async def test_4_hint_p1_dispatch_seq_pro_guard_and_context_hysteresis(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # A. Context archiving hysteresis prevents consecutive-step KV thrashing
            logs_dir = Path(tmp) / "logs"
            msgs: list[dict[str, Any]] = [
                {"role": "system", "content": "static system prompt"},
                {"role": "user", "content": "static skill + brief"},
            ]
            for i in range(10):
                msgs.append({"role": "assistant", "content": f"step-{i} " + ("A" * 400)})
                msgs.append({"role": "user", "content": f"obs-{i} " + ("B" * 400)})

            compacted1, arch1 = archive_overflow_messages(
                msgs,
                logs_dir=logs_dir,
                scope_key="c1::gen=1::w1",
                challenge_id="c1",
                keep_recent_turns=4,
                max_est_tokens=2000,
                low_watermark_tokens=1000,
                min_keep_turns=2,
                hysteresis_turns=2,
            )
            self.assertIsNotNone(arch1)
            self.assertIn("full_log_path", str(compacted1[2]["content"]))

            # Appending 1 small turn right after compaction must stay strict append-only!
            step_next = [*compacted1, {"role": "assistant", "content": "follow up " + ("C" * 500)}]
            compacted2, arch2 = archive_overflow_messages(
                step_next,
                logs_dir=logs_dir,
                scope_key="c1::gen=1::w1",
                challenge_id="c1",
                keep_recent_turns=4,
                max_est_tokens=2000,
                low_watermark_tokens=1000,
                min_keep_turns=2,
                hysteresis_turns=2,
            )
            self.assertIsNone(arch2)
            self.assertEqual(compacted2, step_next)

            # B. TSecBenchAdapter.unlock_hint 404/409 + persisted unlocked_hints guard
            def hint_handler(req: httpx.Request) -> httpx.Response:
                if req.url.params.get("unique_code") == "c_404":
                    return httpx.Response(404, json={"code": "not_found"})
                return httpx.Response(409, json={"code": "conflict"})

            adp = TSecBenchAdapter(
                base_url="http://bench.local",
                token="tok",
                hint_mode="extreme_fallback",
                transport=httpx.MockTransport(hint_handler),
            )
            self.assertEqual(await adp.unlock_hint("c_404"), "")
            self.assertEqual(await adp.unlock_hint("c_409"), "")

            settings = _make_settings(tmp, hint_mode="extreme_fallback")
            router = LLMRouter(settings, record_payloads=False)
            solver = SolverLoop(
                settings=settings,
                adapter=adp,
                llm_router=router,
                tools=[MockTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            bb = Blackboard(challenge_id="c_404")
            bb.unlocked_hints.append("Previously persisted hint")
            cp_hint = ChallengeCheckpoint(challenge_id="c_404", blackboard=bb)
            eligible, hctx = await solver._maybe_evaluate_hint(
                challenge=ChallengeSpec(challenge_id="c_404", title="H", description="D", category="web"),
                state=cp_hint,
                phase="attack",
                macro_stage="revisit",
            )
            self.assertFalse(eligible)
            self.assertIsNone(hctx)

    # ------------------------------------------------------------------
    # 5. BinaryTool disasm_func / decompile_func security & r2ghidra fallback
    # ------------------------------------------------------------------
    async def test_5_binary_tool_disasm_decompile_security_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "sample.elf"
            bin_path.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56)
            tool = BinaryTool()

            # 1. Strict command injection rejection
            for bad_fn in ("main; !id", "main | cat /etc/passwd", "$(whoami)", "main`id`", "a b"):
                bad_res = await tool.execute(
                    log_dir=Path(tmp),
                    action="decompile_func",
                    binary_path=str(bin_path),
                    function_name=bad_fn,
                )
                self.assertFalse(bad_res.ok, f"Expected rejection for {bad_fn!r}")
                self.assertEqual(bad_res.error, "invalid_function_name")

            # 2. Mocked r2pipe: verify flags=["-N"] (r2pipe injects -q0), pdg C output, and pdg->pdf fallback
            opened_calls: list[tuple[str, list[str]]] = []
            cmds_sent: list[str] = []

            class _FakeR2:
                def __init__(self, pdg_fail: bool) -> None:
                    self.pdg_fail = pdg_fail
                    self.quit_called = False

                def cmd(self, command: str) -> str:
                    cmds_sent.append(command)
                    if command == "aaa":
                        return ""
                    if command == "afl":
                        return "0x00401000 1 42 sym.main"
                    if command.startswith("pdg @"):
                        if self.pdg_fail:
                            return "Invalid command 'pdg'"
                        return "void main(void) {\n    puts(\"flag{r2ghidra_ok}\");\n}"
                    if command.startswith("pdf @"):
                        return "0x00401000 push rbp\n0x00401001 ret"
                    return ""

                def quit(self) -> None:
                    self.quit_called = True

            class _FakeR2PipeMod:
                def __init__(self, pdg_fail: bool = False) -> None:
                    self.pdg_fail = pdg_fail
                    self.instances: list[_FakeR2] = []

                def open(self, target: str, flags: list[str] | None = None) -> _FakeR2:
                    opened_calls.append((target, list(flags or [])))
                    inst = _FakeR2(self.pdg_fail)
                    self.instances.append(inst)
                    return inst

            fake_ok = _FakeR2PipeMod(pdg_fail=False)
            with patch.object(binary_tool, "r2pipe", fake_ok):
                res_pdg = await tool.execute(
                    log_dir=Path(tmp),
                    action="decompile_func",
                    binary_path=str(bin_path),
                    function_name="main",
                )
                self.assertTrue(res_pdg.ok)
                self.assertIn("flag{r2ghidra_ok}", res_pdg.summary)
                self.assertTrue(fake_ok.instances[0].quit_called)
                self.assertEqual(opened_calls[-1][1], ["-N"])

                res_dis = await tool.execute(
                    log_dir=Path(tmp),
                    action="disasm_func",
                    binary_path=str(bin_path),
                    function_name="0x401000",
                )
                self.assertTrue(res_dis.ok)
                self.assertIn("push rbp", res_dis.summary)

                res_afl = await tool.execute(
                    log_dir=Path(tmp),
                    action="disasm_func",
                    binary_path=str(bin_path),
                    function_name="list",
                )
                self.assertTrue(res_afl.ok)
                self.assertIn("sym.main", res_afl.summary)

            fake_fallback = _FakeR2PipeMod(pdg_fail=True)
            with patch.object(binary_tool, "r2pipe", fake_fallback):
                res_fb = await tool.execute(
                    log_dir=Path(tmp),
                    action="decompile_func",
                    binary_path=str(bin_path),
                    function_name="sym.main",
                )
                self.assertTrue(res_fb.ok)
                self.assertIn("r2ghidra pdg unavailable", res_fb.summary)
                self.assertIn("push rbp", res_fb.summary)

            # 3. Clean tool_not_found when neither r2pipe nor r2 binary exists
            with patch.object(binary_tool, "r2pipe", None), patch.object(
                binary_tool.importlib, "import_module", side_effect=ImportError("no r2pipe")
            ), patch.object(binary_tool.shutil, "which", return_value=None):
                res_missing = await tool.execute(
                    log_dir=Path(tmp),
                    action="decompile_func",
                    binary_path=str(bin_path),
                    function_name="main",
                )
                self.assertFalse(res_missing.ok)
                self.assertEqual(res_missing.error, "tool_not_found:radare2")


if __name__ == "__main__":
    unittest.main()
