"""Offline tests for P1-4 usage logging fidelity (no fabricated tokens(in=0,cache=0,out=0))."""

from __future__ import annotations

import asyncio
import io
import json
from pathlib import Path
from typing import Any

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeInstance, ChallengeSpec, PlatformAdapter, SubmitResult
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMResponse, LLMRouter, LLMUsage, build_usage_log_payload
from tihu_agent.core.solver_loop import SolverLoop
from tihu_agent.tools.base import BaseTool, ToolResult
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger


def test_build_usage_log_payload_preserves_real_tokens_and_unknown_none() -> None:
    known_resp = LLMResponse(
        content="ok",
        model="deepseek-flash",
        tier="fast",
        usage=LLMUsage(prompt_tokens=4321, cached_tokens=2000, completion_tokens=180, total_tokens=4501),
        input_known=True,
        output_known=True,
        usage_known=True,
        cache_known=True,
    )
    payload = build_usage_log_payload(known_resp, 0.0123)
    assert payload == {
        "prompt_tokens": 4321,
        "cached_tokens": 2000,
        "completion_tokens": 180,
        "input_cache_hit_tokens": 2000,
        "input_cache_miss_tokens": 2321,
        "output_tokens": 180,
        "reasoning_tokens": 0,
        "usage_known": True,
        "cache_known": True,
        "cost_usd": 0.0123,
    }

    unknown_resp = LLMResponse(
        content="ok",
        model="deepseek-flash",
        tier="fast",
        usage=LLMUsage(prompt_tokens=0, cached_tokens=0, completion_tokens=0, total_tokens=0),
        input_known=False,
        output_known=False,
        usage_known=False,
        cache_known=False,
    )
    u_payload = build_usage_log_payload(unknown_resp, 0.0)
    assert u_payload["prompt_tokens"] is None
    assert u_payload["cached_tokens"] is None
    assert u_payload["completion_tokens"] is None
    assert u_payload["cost_usd"] is None


def test_trace_logger_does_not_fabricate_zero_tokens_and_prints_question_mark(
    tmp_path: Path, capsys: Any
) -> None:
    logger = TraceLogger(tmp_path / "logs", run_id="usage-fmt", echo_stdout=True)

    # Missing token keys (e.g. cost-only usage dict): MUST NOT print fake tokens(in=0,cache=0,out=0)
    logger.log_event(
        "cost_only_event",
        challenge_id="a-17",
        model="gemini-pro",
        tier="pro",
        usage={"cost_usd": 0.025},
    )
    # Explicit None cache tokens: MUST render '?' instead of '0'
    logger.log_event(
        "partial_usage_event",
        challenge_id="a-17",
        model="gemini-pro",
        tier="pro",
        usage={"prompt_tokens": 512, "cached_tokens": None, "completion_tokens": 64, "cost_usd": 0.01},
    )
    rendered = capsys.readouterr().out
    lines = rendered.strip().splitlines()
    assert len(lines) == 2
    assert "tokens(" not in lines[0]
    assert "[cost_only_event]" in lines[0]
    assert "tokens(in=512,cache=?,out=64)" in lines[1]


class _LogTestAdapter(PlatformAdapter):
    async def list_challenges(self) -> list[ChallengeSpec]:
        return []

    async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
        return ChallengeInstance(challenge_id=challenge_id, target_url=None)

    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        ok = answer == "flag{usage_log_verified_001}"
        return SubmitResult(accepted=ok, challenge_completed=ok, score_delta=100.0 if ok else 0.0, message="ok")

    async def close_challenge(self, challenge_id: str) -> None:
        return None

    async def get_hint_info(self, challenge_id: str) -> Any:
        return None

    async def unlock_hint(self, challenge_id: str) -> str:
        return ""

    async def poll_injected_message(self, challenge_id: str | None = None) -> str | None:
        return None


class _DummyTool(BaseTool):
    name = "dummy_probe"
    description = "Dummy probe."
    parameters_schema = {
        "type": "object",
        "properties": {"n": {"type": "integer"}},
        "required": ["n"],
        "additionalProperties": False,
    }

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        return ToolResult(ok=True, summary=f"dummy:{kwargs.get('n')}")


def test_continuous_supervisor_emits_real_usage_tokens(tmp_path: Path, capsys: Any) -> None:
    async def _run() -> None:
        turn = 0

        def _handler(request: httpx.Request) -> httpx.Response:
            nonlocal turn
            body = json.loads(request.content.decode("utf-8"))
            model = str(body.get("model", ""))
            if not body.get("tools"):
                # Supervisor review call with distinct non-zero token usage
                return httpx.Response(
                    200,
                    json={
                        "id": "sup-1",
                        "model": model,
                        "choices": [
                            {
                                "index": 0,
                                "message": {"role": "assistant", "content": "Try submitting verified flag directly."},
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {
                            "prompt_tokens": 2345,
                            "completion_tokens": 89,
                            "total_tokens": 2434,
                            "prompt_tokens_details": {"cached_tokens": 1111},
                        },
                    },
                )
            turn += 1
            if turn <= 3:
                tc = {"id": f"c{turn}", "type": "function", "function": {"name": "dummy_probe", "arguments": json.dumps({"n": turn})}}
            else:
                tc = {
                    "id": "c_sub",
                    "type": "function",
                    "function": {"name": "submit_flag", "arguments": json.dumps({"answer": "flag{usage_log_verified_001}"})},
                }
            return httpx.Response(
                200,
                json={
                    "id": f"fast-{turn}",
                    "model": model,
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "", "tool_calls": [tc]}, "finish_reason": "tool_calls"}],
                    "usage": {
                        "prompt_tokens": 300,
                        "completion_tokens": 20,
                        "total_tokens": 320,
                        "prompt_tokens_details": {"cached_tokens": 100},
                    },
                },
            )

        settings = Settings(workspace_dir=tmp_path / "ws")
        settings.budget.solver_mode = "continuous"
        settings.budget.continuous_stagnant_supervisor_steps = 3
        settings.budget.enable_auto_rag_on_bootstrap = False
        settings.budget.enable_auto_rag_on_stagnation = False
        settings.enable_docs_search = False

        logger = TraceLogger(settings.logs_dir, run_id="test-sup-usage", echo_stdout=True)
        solver = SolverLoop(
            settings=settings,
            adapter=_LogTestAdapter(),
            llm_router=LLMRouter(settings, transport=httpx.MockTransport(_handler)),
            tools=[_DummyTool()],
            budget=BudgetTracker(),
            evolution=EvolutionMemory(settings.evolution_db_dir),
            checkpoints=CheckpointManager(settings.checkpoints_dir),
            logger=logger,
        )
        out = await solver.solve_challenge(
            ChallengeSpec(challenge_id="a-17", title="Usage Check", category="web", description="Check usage"),
            max_steps_this_slice=8,
        )
        assert out.solved is True

        trace_records = [
            json.loads(line)
            for line in logger.trace_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        sup_events = [r for r in trace_records if r.get("event_type") == "continuous_supervisor_review"]
        assert len(sup_events) == 1
        sup_usage = sup_events[0]["usage"]
        assert sup_usage["prompt_tokens"] == 2345
        assert sup_usage["cached_tokens"] == 1111
        assert sup_usage["completion_tokens"] == 89
        assert "tokens(in=2345,cache=1111,out=89)" in capsys.readouterr().out

    asyncio.run(_run())
