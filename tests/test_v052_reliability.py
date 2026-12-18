"""Fast-Track v0.5.2 regression tests covering P0 clock, billing, ownership, scope & docs fixes."""

from __future__ import annotations

import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.adapters.tsecbench_adapter import TSecBenchAPIError, TSecBenchAdapter
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evidence_store import EvidenceStore
from tihu_agent.core.llm_router import LLMRouter, LLMRouterError, LLMRouterParseError
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.receipts import UsageReceipt
from tihu_agent.core.resource_state import ResourceRegistry, Scope
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolveOutcome
from tihu_agent.evaluation.docs_index import search_docs
from tihu_agent.tools.base import scoped_tool_context
from tihu_agent.tools.browser_tool import BrowserTool
from tihu_agent.tools.http_tool import HttpTool


def _make_settings(workspace: Path) -> Settings:
    cfg = Settings(_env_file=None, workspace_dir=workspace, offpeak_mode=False)
    cfg.llm.base_url = "https://example.invalid/v1"
    cfg.llm.fast_base_url = "https://example.invalid/v1"
    cfg.llm.api_key = "test-key"
    cfg.llm.fast_api_key = "test-key"
    cfg.budget.max_concurrent_challenges = 3
    cfg.budget.max_total_cost_usd = 12.0
    return cfg


class TestV052ClockAndBilling(unittest.IsolatedAsyncioTestCase):
    async def test_clock_no_double_counting_and_restart_preserves_deadline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            now = [100.0]
            fake_time = SimpleNamespace(monotonic=lambda: now[0])
            spec = ChallengeSpec(
                challenge_id="c_clock",
                title="Clock",
                description="clock test",
                category="web",
                points=10,
            )
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{ok}")])
            adapter.resource_registry = ResourceRegistry()
            adapter.run_id = "run_clock"
            cfg = _make_settings(ws)

            with (
                patch("tihu_agent.core.orchestrator.time", fake_time),
                patch("tihu_agent.core.receipts.time", fake_time),
            ):
                router = LLMRouter(cfg, transport=httpx.MockTransport(lambda req: httpx.Response(500)))
                orch = Orchestrator(settings=cfg, adapter=adapter, llm_router=router, tools=[])

                async def fake_solve(target, **kwargs):
                    now[0] += 10.0
                    orch.state.budget.record_step(target.challenge_id, made_progress=False)
                    return SolveOutcome(status="step_slice_done", steps_taken=1)

                orch.solver.solve_challenge = AsyncMock(side_effect=fake_solve)
                await orch.run(max_cycles=1)

                self.assertAlmostEqual(orch.state.budget.effective_elapsed_sec(), 10.0, places=3)
                self.assertAlmostEqual(orch.state.budget.session_elapsed_sec, 10.0, places=3)
                deadline_before = orch.state.budget.run_clock.deadline_utc
                elapsed_ms_before = orch.state.budget.run_clock.elapsed_at_checkpoint_ms
                self.assertGreaterEqual(elapsed_ms_before, 10000)

                # Simulate process restart / resume from persisted checkpoint
                cfg2 = _make_settings(ws)
                adapter2 = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{ok}")])
                adapter2.resource_registry = ResourceRegistry()
                adapter2.run_id = "run_clock"
                router2 = LLMRouter(cfg2, transport=httpx.MockTransport(lambda req: httpx.Response(500)))
                orch2 = Orchestrator(settings=cfg2, adapter=adapter2, llm_router=router2, tools=[])

                self.assertEqual(orch2.state.budget.run_clock.deadline_utc, deadline_before)
                self.assertEqual(orch2.state.budget.run_clock.elapsed_at_checkpoint_ms, elapsed_ms_before)
                self.assertAlmostEqual(orch2.state.budget.effective_elapsed_sec(), 10.0, places=3)

    def test_checkpoint_preserves_budget_steps_snapshot_vs_global_step(self) -> None:
        cp = ChallengeCheckpoint(
            challenge_id="c1",
            blackboard=Blackboard(challenge_id="c1", title="Check"),
            global_step=25,
            budget_steps_snapshot=6,
        )
        self.assertEqual(cp.global_step, 25)
        self.assertEqual(cp.budget_steps_snapshot, 6)

    async def test_concurrent_budget_admission_blocks_overshoot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cfg = _make_settings(ws)
            cfg.budget.max_total_cost_usd = 12.0
            budget = BudgetTracker(total_cost_usd=11.99)

            async def handler(request: httpx.Request) -> httpx.Response:
                await asyncio.sleep(0.01)
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "ok"}}],
                        "usage": {
                            "prompt_tokens": 1000,
                            "completion_tokens": 500,
                            "prompt_tokens_details": {"cached_tokens": 0},
                        },
                    },
                )

            router = LLMRouter(cfg, budget=budget, transport=httpx.MockTransport(handler))
            results = await asyncio.gather(
                *[
                    router.chat(
                        messages=[{"role": "user", "content": f"probe {i}"}],
                        tier="fast",
                        budget=budget,
                        challenge_id=f"c_{i}",
                        estimated_cost_usd=0.008,
                    )
                    for i in range(4)
                ],
                return_exceptions=True,
            )

            successes = [r for r in results if not isinstance(r, BaseException)]
            errors = [r for r in results if isinstance(r, LLMRouterError)]
            self.assertEqual(len(successes), 1)
            self.assertEqual(len(errors), 3)
            self.assertEqual(budget.reserved_usd, 0.0)
            self.assertLessEqual(budget.total_cost_usd, 12.0)

    async def test_cancelled_http_error_and_parse_error_each_emit_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cfg = _make_settings(ws)
            store = EvidenceStore(ws / "evidence.db")
            budget = BudgetTracker()

            mode = {"cur": "http_500"}

            async def handler(request: httpx.Request) -> httpx.Response:
                if mode["cur"] == "http_500":
                    return httpx.Response(500, text="server error")
                if mode["cur"] == "bad_usage":
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
                            "usage": {"prompt_tokens": "n/a", "completion_tokens": 10},
                        },
                    )
                raise asyncio.CancelledError()

            router = LLMRouter(
                cfg,
                budget=budget,
                on_receipt=store.record_receipt,
                transport=httpx.MockTransport(handler),
            )

            with self.assertRaises(LLMRouterError):
                await router.chat(
                    messages=[{"role": "user", "content": "1"}],
                    tier="fast",
                    budget=budget,
                    challenge_id="c1",
                )

            mode["cur"] = "bad_usage"
            with self.assertRaises(ValueError) as parse_ctx:
                await router.chat(
                    messages=[{"role": "user", "content": "2"}],
                    tier="fast",
                    budget=budget,
                    challenge_id="c1",
                )
            self.assertIsInstance(parse_ctx.exception, LLMRouterParseError)

            mode["cur"] = "cancel"
            with self.assertRaises(asyncio.CancelledError):
                await router.chat(
                    messages=[{"role": "user", "content": "3"}],
                    tier="fast",
                    budget=budget,
                    challenge_id="c1",
                )

            db_receipts = store.load_receipts()
            # HTTP 500 retries 3 physical attempts (http_5xx) + 1 parse_error + 1 cancelled = 5 receipts
            self.assertEqual(len(db_receipts), 5)
            statuses = [r.status for r in db_receipts]
            self.assertEqual(statuses.count("http_5xx"), 3)
            self.assertEqual(statuses.count("parse_error"), 1)
            self.assertEqual(statuses.count("cancelled"), 1)
            self.assertEqual(budget.reserved_usd, 0.0)

    def test_late_complete_receipt_upgrades_sqlite_and_budget_idempotently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cfg = _make_settings(ws)
            store = EvidenceStore(ws / "upgrade.db")
            budget = BudgetTracker()

            partial = UsageReceipt(
                scope_key="c1",
                logical_call_id="call_1",
                attempt_id="att_1",
                role="intent_worker",
                model="deepseek-chat",
                rate_version="2026-12",
                input_known=True,
                output_known=False,
                usage_known=False,
                cache_known=False,
                cost_estimate_basis="partial",
                input_tokens=100,
                cost_usd=None,
                status="ok",
            )
            acc1, _ = budget.record_receipt(cfg, partial, challenge_id="c1", tier="fast")
            store.record_receipt(partial)
            self.assertTrue(acc1)
            self.assertEqual(budget.total_cost_usd, 0.0)

            acc_dup, _ = budget.record_receipt(cfg, partial, challenge_id="c1", tier="fast")
            self.assertFalse(acc_dup)

            complete = partial.model_copy(
                update={
                    "output_known": True,
                    "usage_known": True,
                    "cache_known": True,
                    "cost_estimate_basis": "observed",
                    "output_tokens": 50,
                    "cached_tokens": 20,
                    "cost_usd": 0.0042,
                }
            )
            acc2, _ = budget.record_receipt(cfg, complete, challenge_id="c1", tier="fast")
            store.record_receipt(complete)
            self.assertTrue(acc2)
            self.assertAlmostEqual(budget.total_cost_usd, 0.0042, places=6)

            loaded = store.load_receipts()
            self.assertEqual(len(loaded), 1)
            self.assertTrue(loaded[0].usage_known)
            self.assertEqual(loaded[0].cost_estimate_basis, "observed")
            self.assertAlmostEqual(loaded[0].cost_usd or 0.0, 0.0042, places=6)

            acc3, _ = budget.record_receipt(cfg, complete, challenge_id="c1", tier="fast")
            self.assertFalse(acc3)
            self.assertAlmostEqual(budget.total_cost_usd, 0.0042, places=6)


class TestV052OwnershipLifecycleAndScopes(unittest.IsolatedAsyncioTestCase):
    async def test_close_challenge_requires_owned_record_and_gen_binding(self) -> None:
        calls: list[str] = []

        async def mock_request(method: str, path: str, **kwargs):
            calls.append(f"{method} {path}")
            return (200, {})

        adapter = TSecBenchAdapter(base_url="https://example.invalid", run_id="r1")
        adapter._request = AsyncMock(side_effect=mock_request)  # type: ignore[method-assign]

        await adapter.close_challenge("unregistered")
        self.assertEqual(calls, [])

        reg = ResourceRegistry()
        old = reg.register_owned(Scope(run_id="r1", task_id="taskA", generation=1), "ext1", "p1")
        req_old = reg.request_release("r1", "taskA", scope_key=old.scope.key)
        self.assertIsNotNone(req_old)
        new = reg.register_owned(Scope(run_id="r1", task_id="taskA", generation=2), "ext2", "p2")

        # Confirming release without explicit scope_key only releases 'release_requested' old gen
        confirmed = reg.confirm_released("r1", "taskA", scope_key=None)
        self.assertIsNotNone(confirmed)
        self.assertEqual(confirmed.scope.key, old.scope.key)
        self.assertEqual(reg.records[old.scope.key].state, "released")
        self.assertEqual(reg.records[new.scope.key].state, "active_owned")

    async def test_continuous_409_performs_sleep_backoff_and_exits_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cfg = _make_settings(ws)
            cfg.budget.max_concurrent_challenges = 2
            spec = ChallengeSpec(
                challenge_id="c409",
                title="SlotConflict",
                description="conflict",
                category="web",
                points=10,
            )
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{x}")])
            adapter.resource_registry = ResourceRegistry()
            adapter.run_id = "r409"
            router = LLMRouter(cfg, transport=httpx.MockTransport(lambda req: httpx.Response(500)))
            orch = Orchestrator(settings=cfg, adapter=adapter, llm_router=router, tools=[])
            orch.solver.solve_challenge = AsyncMock(
                side_effect=TSecBenchAPIError(409, "invalid_state", "slot busy", "mock", "")
            )

            sleep_calls: list[float] = []
            orig_sleep = asyncio.sleep

            async def fake_sleep(sec: float) -> None:
                sleep_calls.append(sec)
                await orig_sleep(0)

            with patch("tihu_agent.core.orchestrator.asyncio.sleep", side_effect=fake_sleep):
                await orch.run()

            self.assertGreaterEqual(len(sleep_calls), 1)
            self.assertEqual(orch.state.manifest.stop_reason, "all_remaining_challenges_stalled")
            cov = orch.state.manifest.task_coverage["c409"]
            self.assertEqual(cov.start_count, 3)
            self.assertEqual(cov.result_state, "pending_reconcile")

    async def test_stop_event_graceful_shutdown_finalizes_manifest_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cfg = _make_settings(ws)
            spec = ChallengeSpec(
                challenge_id="c_stop",
                title="StopTest",
                description="stop",
                category="web",
                points=10,
            )
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{s}")])
            reg = ResourceRegistry()
            adapter.resource_registry = reg
            adapter.run_id = "r_stop"
            closed_cids: list[str] = []
            orig_close = adapter.close_challenge

            async def wrapped_close(cid: str) -> None:
                closed_cids.append(cid)
                rec = reg.request_release("r_stop", cid)
                if rec is not None:
                    reg.confirm_released("r_stop", cid, scope_key=rec.scope.key)
                await orig_close(cid)

            adapter.close_challenge = wrapped_close  # type: ignore[method-assign]
            router = LLMRouter(cfg, transport=httpx.MockTransport(lambda req: httpx.Response(500)))
            orch = Orchestrator(settings=cfg, adapter=adapter, llm_router=router, tools=[])

            stop_event = asyncio.Event()

            async def trigger_stop(target, **kwargs):
                reg.register_owned(
                    Scope(run_id="r_stop", task_id=target.challenge_id, generation=1),
                    "ext_stop",
                    "proof_stop",
                )
                stop_event.set()
                await asyncio.sleep(0.05)
                return SolveOutcome(status="step_slice_done", steps_taken=1)

            orch.solver.solve_challenge = AsyncMock(side_effect=trigger_stop)
            await orch.run(stop_event=stop_event)

            self.assertTrue(orch.state.manifest.record_complete)
            self.assertIn("stop", orch.state.manifest.stop_reason)
            self.assertIn("c_stop", closed_cids)
            self.assertEqual(reg.find_reclaimable_owned("r_stop"), [])
            trace_text = orch.logger.trace_file.read_text(encoding="utf-8")
            self.assertIn("run_finalized", trace_text)

    def test_http_and_browser_tools_never_evict_pinned_scopes(self) -> None:
        http_tool = HttpTool()
        http_tool.pin_scope("pinned_scope")
        with scoped_tool_context("pinned_scope"):
            jar_pinned = http_tool._session_jars.setdefault("admin", httpx.Cookies())
            jar_pinned.set("session", "keep_me")

        for i in range(80):
            with scoped_tool_context(f"idle_{i}"):
                http_tool._session_jars.setdefault("default", httpx.Cookies()).set("tmp", str(i))
                http_tool._evict_idle_scopes(keep_scope=f"idle_{i}")

        self.assertIn("pinned_scope", http_tool._scoped_jars)
        self.assertEqual(http_tool._scoped_jars["pinned_scope"]["admin"].get("session"), "keep_me")
        self.assertLessEqual(len(http_tool._scoped_jars), http_tool._MAX_SCOPES)
        http_tool.unpin_scope("pinned_scope")

        browser_tool = BrowserTool()
        browser_tool.pin_scope("b_pinned")
        browser_tool._scoped_cookies["b_pinned"] = {"default": [{"name": "sid", "value": "stay"}]}
        for i in range(80):
            s = f"b_idle_{i}"
            browser_tool._scoped_cookies[s] = {"default": [{"name": "k", "value": str(i)}]}
            browser_tool._touch_scope(s)
        browser_tool._evict_idle_scopes()

        self.assertIn("b_pinned", browser_tool._scoped_cookies)
        self.assertLessEqual(len(browser_tool._scoped_cookies), browser_tool._MAX_SCOPES)
        browser_tool.unpin_scope("b_pinned")


class TestV052DocsIndexSecurityAndFencing(unittest.TestCase):
    def test_docs_index_fenced_h2_whitelist_version_and_tail_snippet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            kb = root / "tihu_agent" / "kb"
            kb.mkdir(parents=True)
            outside = Path(tmp) / "secret_outside.md"
            outside.write_text("# Secret\nsecret_leak_token_999\n", encoding="utf-8")

            # Attempt symlink escape inside kb_dir if platform allows creating symlinks
            escape_link = kb / "escape.md"
            try:
                os.symlink(outside, escape_link)
            except (OSError, NotImplementedError):
                pass

            long_filler = "padding text line for long section test.\n" * 40
            (kb / "guide.md").write_text(
                "# KB Guide\n\n"
                "## Real Guide\n"
                "```markdown\n"
                "## Fake Heading Inside Fence\n"
                "```\n"
                + long_filler
                + "Reachable exploit note ends with unique_tail_marker_xyz.\n",
                encoding="utf-8",
            )

            hits = search_docs("unique_tail_marker_xyz", project_root=root, kb_dir=kb)
            self.assertEqual(len(hits), 1)
            hit = hits[0]
            self.assertTrue(hit.revision.startswith("v0.7.2:"))
            self.assertIn("unique_tail_marker_xyz", hit.snippet)
            self.assertLessEqual(len(hit.snippet), 1200)
            self.assertFalse(hit.span.startswith("L4-"))

            leak_hits = search_docs("secret_leak_token_999", project_root=root, kb_dir=kb)
            self.assertEqual(leak_hits, [])


if __name__ == "__main__":
    unittest.main()
