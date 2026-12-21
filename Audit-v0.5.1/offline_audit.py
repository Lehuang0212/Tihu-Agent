"""Offline accounting and release checks. Run with python -B from the repository root.
No model, platform, browser or live tool calls. Stores only aggregates in stdout.
"""
import asyncio
import json
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def deny_network(event, args):
    if event in ("socket.connect", "socket.bind", "socket.getaddrinfo"):
        raise RuntimeError("This audit is offline")


import httpx
from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.adapters.tsecbench_adapter import TSecBenchAdapter, TSecBenchAPIError
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.evidence_store import EvidenceStore
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.resource_state import ResourceRegistry, Scope
from tihu_agent.core.solver_loop import SolveOutcome
from tihu_agent.evaluation.docs_index import search_docs


def config(path):
    cfg = Settings(_env_file=None, workspace_dir=path, offpeak_mode=False)
    cfg.llm.base_url = cfg.llm.fast_base_url = "https://example.invalid/v1"
    cfg.llm.api_key = cfg.llm.fast_api_key = "offline"
    cfg.budget.max_concurrent_challenges = 3
    cfg.budget.max_total_cost_usd = 12
    return cfg


async def scheduler(path, case, limit):
    now = [0.0]
    fake = SimpleNamespace(monotonic=lambda: now[0])
    spec = ChallengeSpec(challenge_id="unit", title="Unit", description="unit",
                         category="unknown", points=1)
    adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="offline")])
    adapter.resource_registry = ResourceRegistry()
    adapter.run_id = "unit"
    cfg = config(path)
    with patch("tihu_agent.core.orchestrator.time", fake), patch("tihu_agent.core.receipts.time", fake):
        router = LLMRouter(cfg, transport=httpx.MockTransport(lambda req: httpx.Response(500)))
        orch = Orchestrator(settings=cfg, adapter=adapter, llm_router=router, tools=[])

        async def stub(target, **kw):
            if case == "clock":
                now[0] += 10
                orch.state.budget.record_step("unit", made_progress=False)
            elif case == "conflict":
                raise TSecBenchAPIError(409, "invalid_state", "slot", "mock", "")
            elif case == "external_cancel":
                raise asyncio.CancelledError()
            else:
                kw["on_lifecycle_event"]("started_confirmed", True)
                if orch.state.manifest.task_coverage["unit"].dispatch_count == 1:
                    kw["on_lifecycle_event"]("closed", True)
            return SolveOutcome(challenge_id="unit", solved=False, status="step_slice_done",
                                steps_executed=1, chap_epochs=0, reason="fixture",
                                blackboard=Blackboard(challenge_id="unit"))

        orch.solver.solve_challenge = stub
        orch._maybe_distill = AsyncMock()
        if case == "external_cancel":
            started = asyncio.Event()

            async def block(*args, **kwargs):
                started.set()
                await asyncio.Event().wait()

            orch.solver.solve_challenge = block
            task = asyncio.create_task(orch.run(max_cycles=limit))
            await asyncio.wait_for(started.wait(), 2)
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            state = orch.state
        else:
            state = await orch.run(max_cycles=limit)
        cov = state.manifest.task_coverage["unit"]
        return dict(clock=now[0], elapsed=state.budget.effective_elapsed_sec(),
                    cap=state.effective_concurrency, stop=state.manifest.stop_reason,
                    finalized=state.manifest.record_complete,
                    coverage=cov.model_dump(include={"result_state", "start_count", "dispatch_count",
                        "confirmed_start_count", "close_confirmed_count", "close_confirmed"}))


async def billing(path):
    cfg = config(path)
    store = EvidenceStore(path / "billing.db")
    tracker = BudgetTracker()
    full = dict(prompt_tokens=1000, completion_tokens=100, prompt_cache_hit_tokens=800)
    cases = [full, dict(prompt_tokens=1000), dict(prompt_tokens=1000, completion_tokens=100),
             {}, dict(completion_tokens=100), dict(prompt_tokens=0, completion_tokens=0,
             prompt_cache_hit_tokens=0), dict(prompt_tokens="n/a", completion_tokens=1), "cancel"]
    seen, records = [], []
    db = sqlite3.connect(path / "billing.db")

    async def handler(req):
        seen.append(datetime.now(timezone.utc))
        started.set()
        if usage == "cancel":
            await asyncio.Event().wait()
        await asyncio.sleep(0.025)
        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant",
                              "content": "ok"}}], "usage": usage})

    router = LLMRouter(cfg, transport=httpx.MockTransport(handler), on_receipt=store.record_receipt)
    results = []
    for usage in cases:
        started = asyncio.Event()
        count = len(store.load_receipts())
        task = asyncio.create_task(router.chat(messages=[{"role": "user", "content": "unit"}], tier="fast"))
        if usage == "cancel":
            await asyncio.wait_for(started.wait(), 2)
            task.cancel()
        try:
            rec = (await task).receipts[0]
        except (ValueError, asyncio.CancelledError) as exc:
            results.append(dict(error=type(exc).__name__, rows_added=len(store.load_receipts()) - count))
            continue
        records.append(rec)
        initial = db.execute("SELECT cost_usd FROM usage_receipts WHERE attempt_id=?",
                             (rec.attempt_id,)).fetchone()[0]
        tracker.record_receipt(cfg, rec, challenge_id="unit", tier="fast")
        cost = tracker.total_cost_usd
        store.record_receipt(rec)
        accepted, _ = tracker.record_receipt(cfg, rec, challenge_id="unit", tier="fast")
        results.append(dict(known=[rec.input_known, rec.output_known, rec.cache_known],
                            basis=rec.cost_estimate_basis, first_db_cost=initial,
                            utc_brackets_transport=rec.started_at <= seen[-1] <= rec.finished_at,
                            duplicate_accepted=accepted, unchanged=cost == tracker.total_cost_usd,
                            rows_added=len(store.load_receipts()) - count))
    extra = records[0].model_copy(update={"attempt_id": records[1].attempt_id,
                                        "logical_call_id": records[1].logical_call_id})
    store.record_receipt(extra)
    accepted, _ = tracker.record_receipt(cfg, extra, challenge_id="unit", tier="fast")
    row = db.execute("SELECT usage_known,output_known,cost_usd,cost_estimate_basis FROM usage_receipts "
                     "WHERE attempt_id=?", (extra.attempt_id,)).fetchone()
    db.close()
    saved = next(z for z in store.load_receipts() if z.attempt_id == extra.attempt_id)
    late = dict(budget_accepted=accepted, sql_usage_output_cost_basis=row, payload_known=saved.usage_known)
    guard = BudgetTracker(total_cost_usd=11.99)
    checks = [guard.can_continue_global(cfg.budget)[0] for _ in range(3)]
    for i, ok in enumerate(checks):
        if ok:
            item = records[0].model_copy(update={"attempt_id": str(i), "cost_usd": 0.01})
            guard.record_receipt(cfg, item, challenge_id="unit", tier="fast")
    return dict(attempts=results, correction=late, admissions=checks, final_cost=guard.total_cost_usd)


async def ownership():
    adapter = TSecBenchAdapter(base_url="https://example.invalid", run_id="test")
    adapter._request = AsyncMock(return_value=(200, {}))
    await adapter.close_challenge("unregistered")
    reg = ResourceRegistry()
    def own(gen):
        return reg.register_owned(Scope(run_id="r", task_id="a", generation=gen), "unit", "unit")
    old = own(1)
    reg.request_release("r", "a")
    new = own(2)
    reg.confirm_released("r", "a")
    return dict(mock_requests_without_record=adapter._request.await_count,
                old_state=old.state, new_state=new.state)


async def audit(path):
    # Windows builds a local socket pair when initializing the asyncio event loop.
    sys.addaudithook(deny_network)
    result = {"python": sys.version.split()[0], "httpx": httpx.__version__}
    for case, n in [("clock", 1), ("conflict", 6), ("stale_close", 2), ("external_cancel", 1)]:
        result[case] = await scheduler(path / case, case, n)
    result["billing"] = await billing(path)
    result["ownership"] = await ownership()
    folder = path / "tihu_agent" / "kb"
    folder.mkdir(parents=True)
    (folder / "unit.md").write_text("## Unit\n" + "neutral " * 200 + "needle", encoding="utf8")
    hits = search_docs("needle", project_root=path)
    result["synthetic_docs"] = dict(hits=len(hits), term_visible=any("needle" in h.snippet for h in hits))
    return result


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        print(json.dumps(asyncio.run(audit(Path(temp))), indent=2, ensure_ascii=False))
