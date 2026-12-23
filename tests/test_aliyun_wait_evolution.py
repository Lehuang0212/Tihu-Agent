"""Sprint 2 A5 tests: Dual-gate wait-window self-evolution, manifest.json exclusion, at-most-once 0-LLM, preemption, and ledger conservation."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeInstance, ChallengeSpec, HintInfo, PlatformAdapter, SubmitResult
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.evolution import EvolutionMemory, ExperienceCard, validate_generalizable_card
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.tools.mock_tool import MockTool


class TestAliyunWaitWindowEvolution(unittest.IsolatedAsyncioTestCase):
    async def test_gate1_card_validation_and_manifest_json_exclusion(self) -> None:
        # Gate 1 rejections
        bad_cases = [
            (
                "contains_challenge_id",
                ExperienceCard(
                    challenge_id="chal-9901",
                    domain="web",
                    effective_tactics=["Exploit chal-9901 admin endpoint via parameter override"],
                    solved=True,
                ),
            ),
            (
                "contains_ipv4_address",
                ExperienceCard(
                    challenge_id="c-ip",
                    domain="web",
                    effective_tactics=["Send payload directly to 10.20.30.40 internal listener"],
                    solved=True,
                ),
            ),
            (
                "contains_ephemeral_port",
                ExperienceCard(
                    challenge_id="c-port",
                    domain="web",
                    effective_tactics=["Connect to backend service on :18443 for status"],
                    solved=True,
                ),
            ),
            (
                "contains_flag_literal",
                ExperienceCard(
                    challenge_id="c-flag",
                    domain="web",
                    effective_tactics=["Recovered literal flag{should_never_leak_into_kb}"],
                    solved=True,
                ),
            ),
            (
                "placeholder_in_effective_tactics",
                ExperienceCard(
                    challenge_id="c-ph",
                    domain="web",
                    effective_tactics=["无"],
                    solved=True,
                ),
            ),
            (
                "unsolved_card_must_not_contain_effective_tactics",
                ExperienceCard(
                    challenge_id="c-unsolved",
                    domain="web",
                    effective_tactics=["Unverified tactic on unsolved challenge"],
                    dead_ends=["Health route static 200"],
                    solved=False,
                ),
            ),
            (
                "low_information_density",
                ExperienceCard(
                    challenge_id="c-low",
                    domain="web",
                    effective_tactics=["ok"],
                    solved=True,
                ),
            ),
        ]
        for expected_reason, card in bad_cases:
            ok, reason = validate_generalizable_card(card)
            self.assertFalse(ok, f"Expected Gate 1 to reject {expected_reason}")
            self.assertEqual(reason, expected_reason)

        # Gate 1 accepts clean generalizable card
        good_card = ExperienceCard(
            challenge_id="c-good",
            domain="web",
            target_signatures=["jinja2", "flask", "template"],
            effective_tactics=["Verify template expression evaluation on user profile preview field"],
            dead_ends=["Static assets route ignores query parameters"],
            signal_pattern="template engine error trace",
            verification_method="Confirm deterministic arithmetic evaluation",
            boundary_pattern="Static route returns cached 200",
            solved=True,
        )
        ok_good, reason_good = validate_generalizable_card(good_card)
        self.assertTrue(ok_good, f"Expected good card to pass Gate 1, got {reason_good}")

        # manifest.json MUST be excluded from distill_experience reusable_script_paths
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            evo = EvolutionMemory(tmp_dir / "evo")
            sdir = tmp_dir / "solve_scripts"
            sdir.mkdir(parents=True, exist_ok=True)
            (sdir / "manifest.json").write_text('{"scripts": []}', encoding="utf-8")
            (sdir / "valid_solver.py").write_text("print('hi')\n", encoding="utf-8")

            bb = Blackboard(challenge_id="c-manifest", category="web")
            bb.add_artifact(str(sdir / "manifest.json"))
            bb.add_fact(
                "Confirmed parameter reflection in report export endpoint",
                evidence="HTTP 200 deterministic reflection",
                evidence_refs=["http_client:step1"],
                step=1,
            )
            spec = ChallengeSpec(
                challenge_id="c-manifest",
                title="Report Export Service",
                description="Export service with template rendering",
                category="web",
            )
            card = await evo.distill_experience(
                challenge=spec,
                blackboard=bb,
                solved=True,
                solve_scripts_dir=sdir,
            )
            self.assertIsNotNone(card)
            assert card is not None
            self.assertFalse(
                any(p.endswith("manifest.json") for p in card.reusable_script_paths),
                f"manifest.json must be excluded from reusable_script_paths: {card.reusable_script_paths}",
            )
            self.assertTrue(any(p.endswith("valid_solver.py") for p in card.reusable_script_paths))

    def test_gate2_promote_verified_scripts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            evo = EvolutionMemory(tmp_dir / "evo")
            sdir = tmp_dir / "solve_scripts"
            sdir.mkdir(parents=True, exist_ok=True)

            # 1) manifest.json -> ignored
            (sdir / "manifest.json").write_text('{"ignored": true}', encoding="utf-8")
            # 2) Valid argparse script -> promoted
            (sdir / "good_argparse.py").write_text(
                "import argparse\n"
                "parser = argparse.ArgumentParser(description='Reusable helper')\n"
                "parser.add_argument('--target', required=True)\n"
                "if __name__ == '__main__':\n"
                "    parser.parse_args()\n",
                encoding="utf-8",
            )
            # 3) Valid sys.argv script supporting --help -> promoted
            (sdir / "good_argv.py").write_text(
                "import sys\n"
                "if '--help' in sys.argv:\n"
                "    print('usage: good_argv.py <url>')\n"
                "    sys.exit(0)\n",
                encoding="utf-8",
            )
            # 4) Syntax error -> rejected
            (sdir / "bad_syntax.py").write_text("import argparse\ndef broken(:\n", encoding="utf-8")
            # 5) Harness introspection -> rejected
            (sdir / "bad_introspect.py").write_text(
                "import argparse\n"
                "p = argparse.ArgumentParser()\n"
                "open('workspace_data/logs/trace_1.jsonl')\n"
                "if __name__ == '__main__': p.parse_args()\n",
                encoding="utf-8",
            )
            # 6) Not parameterized -> rejected
            (sdir / "bad_static.py").write_text("print('hardcoded target')\n", encoding="utf-8")
            # 7) Oversized >16KB -> rejected
            (sdir / "bad_huge.py").write_text(
                "import argparse\n# " + ("x" * 17000) + "\n", encoding="utf-8"
            )
            # 8) Fails --help dry run -> rejected
            (sdir / "bad_exit.py").write_text(
                "import sys\n_ = sys.argv\nsys.exit(2)\n", encoding="utf-8"
            )

            # Unsolved challenge must promote NOTHING
            self.assertEqual(
                evo.promote_verified_scripts(
                    challenge_id="chal-1", solve_scripts_dir=sdir, solved=False
                ),
                [],
            )

            # Solved challenge promotes ONLY the 2 valid scripts atomically
            promoted = evo.promote_verified_scripts(
                challenge_id="chal-1", solve_scripts_dir=sdir, solved=True
            )
            names = sorted(p.name for p in promoted)
            self.assertEqual(names, ["chal-1_good_argparse.py", "chal-1_good_argv.py"])
            for p in promoted:
                self.assertTrue(p.is_file())
            self.assertEqual(list(evo.scripts_dir.glob("*.tmp")), [])

    async def test_wait_window_at_most_once_0_llm_preemption_and_ledger_conservation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            settings = Settings(workspace_dir=tmp_dir, platform_adapter="aliyun", hint_mode="disabled")
            settings.llm.api_key = "test-key"
            settings.llm.base_url = "https://dashscope.aliyuncs.com/compatible-mode/v1"
            settings.llm.fast_model = "qwen3-flash"
            settings.llm.pro_model = "qwen3-max"
            settings.budget.schedule_mode = "single_challenge_stream"
            settings.budget.solver_mode = "continuous"
            settings.budget.stream_poll_interval_sec = 0.03
            settings.budget.stream_wait_evolution_enabled = True
            settings.budget.stream_wait_evolution_max_calls = 2
            settings.budget.stream_wait_evolution_max_cost_usd = 0.05

            wait_polls = 0
            evo_llm_calls = 0

            class _WaitStreamAdapter(PlatformAdapter):
                def __init__(self) -> None:
                    self.solved = False
                    self.finished = False

                async def list_challenges(self) -> list[ChallengeSpec]:
                    return [
                        ChallengeSpec(
                            challenge_id="evo-w1",
                            title="Evolution Wave 1",
                            description="Flask template service",
                            category="web",
                            points=200,
                            solved=self.solved,
                        )
                    ]

                async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
                    return ChallengeInstance(challenge_id=challenge_id, target_url="http://127.0.0.1:18111")

                async def close_challenge(self, challenge_id: str) -> None:
                    return None

                async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
                    self.solved = True
                    return SubmitResult(
                        accepted=True,
                        challenge_completed=True,
                        score_delta=200.0,
                        message="ok",
                        correct_flag_count=1,
                        total_flag_count=1,
                    )

                async def get_hint_info(self, challenge_id: str) -> HintInfo:
                    return HintInfo(available=False)

                async def unlock_hint(self, challenge_id: str) -> str:
                    return ""

                async def is_waiting_for_next_challenge(self) -> bool:
                    return self.solved and not self.finished

                async def poll_injected_message(self) -> str | None:
                    return None

                async def is_stream_finished(self) -> bool:
                    nonlocal wait_polls
                    if self.solved:
                        wait_polls += 1
                        if wait_polls >= 6:
                            self.finished = True
                            return True
                    return False

            async def _llm_handler(req: httpx.Request) -> httpx.Response:
                nonlocal evo_llm_calls
                body = json.loads(req.content.decode("utf-8"))
                if not body.get("tools"):
                    evo_llm_calls += 1
                    return httpx.Response(
                        200,
                        json={
                            "model": "qwen3-flash",
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": json.dumps(
                                            {
                                                "target_signatures": ["flask", "jinja"],
                                                "effective_tactics": [
                                                    "Check template expression rendering on profile route"
                                                ],
                                                "dead_ends": ["Static health route has no parameters"],
                                                "signal_pattern": "flask template error",
                                                "verification_method": "Arithmetic output probe",
                                                "boundary_pattern": "Health endpoint static",
                                            }
                                        ),
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 1000, "completion_tokens": 200},
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "model": "qwen3-flash",
                        "choices": [
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": "",
                                    "tool_calls": [
                                        {
                                            "id": "sub_evo",
                                            "type": "function",
                                            "function": {
                                                "name": "submit_flag",
                                                "arguments": json.dumps({"answer": "flag{evo_wave1_ok}"}),
                                            },
                                        }
                                    ],
                                }
                            }
                        ],
                        "usage": {"prompt_tokens": 500, "completion_tokens": 50},
                    },
                )

            router = LLMRouter(
                settings,
                transport=httpx.MockTransport(_llm_handler),
                supports_distillation=True,
            )
            orch = Orchestrator(
                settings=settings,
                adapter=_WaitStreamAdapter(),
                llm_router=router,
                tools=[MockTool()],
            )
            state = await orch.run()
            self.assertIn("evo-w1", state.evolved_challenge_ids)
            # Even across 6 wait polls, wait-window evolution triggered AT MOST ONCE (1 post-mortem + 1 wait-window max)
            self.assertLessEqual(evo_llm_calls, 2)
            self.assertGreater(state.manifest.wait_window_evolution_cost_usd, 0.0)

            # Verify SQLite usage_receipts SUM(cost_usd) == BudgetTracker.total_cost_usd (<= 1e-6)
            conn = sqlite3.connect(str(settings.sqlite_db_path))
            try:
                row = conn.execute("SELECT COALESCE(SUM(cost_usd), 0.0) FROM usage_receipts").fetchone()
                sqlite_total = float(row[0])
            finally:
                conn.close()
            self.assertLessEqual(abs(sqlite_total - state.budget.total_cost_usd), 1e-6)

        # Part B: Verify <200ms preemption cancellation when a new wave arrives mid-evolution
        with tempfile.TemporaryDirectory() as tmp2:
            tmp_dir2 = Path(tmp2)
            settings2 = Settings(workspace_dir=tmp_dir2, platform_adapter="aliyun", hint_mode="disabled")
            settings2.llm.api_key = "test-key"
            settings2.llm.base_url = "https://dashscope.aliyuncs.com/compatible-mode/v1"
            settings2.budget.schedule_mode = "single_challenge_stream"
            settings2.budget.solver_mode = "continuous"
            settings2.budget.stream_poll_interval_sec = 0.02

            evo_started = asyncio.Event()
            preempt_trigger_mono: float | None = None
            preempt_cancelled_mono: float | None = None

            class _SlowEvoMemory(EvolutionMemory):
                async def run_wait_window_evolution(self, **kwargs: Any) -> dict[str, Any]:
                    nonlocal preempt_cancelled_mono
                    evo_started.set()
                    try:
                        await asyncio.sleep(5.0)
                    except asyncio.CancelledError:
                        preempt_cancelled_mono = time.monotonic()
                        raise
                    return {"card": None, "promoted_scripts": [], "cost_usd": 0.0, "within_cap": True}

            class _PreemptAdapter(PlatformAdapter):
                def __init__(self) -> None:
                    self.wave = 1
                    self.solved: set[str] = set()
                    self.wait_checks = 0

                async def list_challenges(self) -> list[ChallengeSpec]:
                    if self.wave == 1:
                        return [
                            ChallengeSpec(
                                challenge_id="p-w1",
                                title="W1",
                                description="Wave 1 desc",
                                category="web",
                                points=100,
                                solved="p-w1" in self.solved,
                            )
                        ]
                    return [
                        ChallengeSpec(
                            challenge_id="p-w2",
                            title="W2",
                            description="Wave 2 desc",
                            category="web",
                            points=100,
                            solved="p-w2" in self.solved,
                        )
                    ]

                async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
                    return ChallengeInstance(challenge_id=challenge_id, target_url="")

                async def close_challenge(self, challenge_id: str) -> None:
                    return None

                async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
                    self.solved.add(challenge_id)
                    return SubmitResult(
                        accepted=True,
                        challenge_completed=True,
                        score_delta=100.0,
                        message="ok",
                        correct_flag_count=1,
                        total_flag_count=1,
                    )

                async def get_hint_info(self, challenge_id: str) -> HintInfo:
                    return HintInfo(available=False)

                async def unlock_hint(self, challenge_id: str) -> str:
                    return ""

                async def is_waiting_for_next_challenge(self) -> bool:
                    nonlocal preempt_trigger_mono
                    if "p-w1" in self.solved and self.wave == 1:
                        self.wait_checks += 1
                        if evo_started.is_set() and self.wait_checks >= 2:
                            self.wave = 2
                            preempt_trigger_mono = time.monotonic()
                            return False
                        return True
                    return False

                async def is_stream_finished(self) -> bool:
                    return "p-w2" in self.solved

                async def poll_injected_message(self) -> str | None:
                    return None

            async def _fast_llm(req: httpx.Request) -> httpx.Response:
                blob = req.content.decode("utf-8")
                flag = "flag{preempt_w2_ok}" if "p-w2" in blob else "flag{preempt_w1_ok}"
                return httpx.Response(
                    200,
                    json={
                        "model": "qwen3-flash",
                        "choices": [
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": "",
                                    "tool_calls": [
                                        {
                                            "id": "tc_p",
                                            "type": "function",
                                            "function": {
                                                "name": "submit_flag",
                                                "arguments": json.dumps({"answer": flag}),
                                            },
                                        }
                                    ],
                                }
                            }
                        ],
                        "usage": {"prompt_tokens": 50, "completion_tokens": 10},
                    },
                )

            router2 = LLMRouter(settings2, transport=httpx.MockTransport(_fast_llm))
            orch2 = Orchestrator(
                settings=settings2,
                adapter=_PreemptAdapter(),
                llm_router=router2,
                tools=[MockTool()],
            )
            orch2.evolution = _SlowEvoMemory(
                settings2.evolution_db_dir, evidence_store=orch2.evidence_store
            )
            t0 = time.monotonic()
            st2 = await orch2.run()
            total_ms = (time.monotonic() - t0) * 1000.0
            self.assertIn("p-w1", st2.solved_ids)
            self.assertIn("p-w2", st2.solved_ids)
            self.assertTrue(evo_started.is_set(), "Background wait-window evolution must have started")
            self.assertIsNotNone(preempt_trigger_mono)
            self.assertIsNotNone(preempt_cancelled_mono, "Slow evolution must be cancelled on new wave")
            assert preempt_trigger_mono is not None and preempt_cancelled_mono is not None
            preempt_ms = (preempt_cancelled_mono - preempt_trigger_mono) * 1000.0
            self.assertLess(preempt_ms, 200.0, f"Preemption cancel took too long ({preempt_ms:.1f}ms)")
            self.assertLess(total_ms, 2500.0, f"Total run took too long ({total_ms:.1f}ms)")
            self.assertEqual(list(orch2.evolution.scripts_dir.glob("*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
