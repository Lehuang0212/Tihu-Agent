"""Offline unit tests for v0.9.0 Sprint 1 flag candidate precision & pre-close guard gating (P0-3)."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec, SubmitResult
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.pre_recon import (
    extract_non_placeholder_flags,
    validate_flag_candidate_format,
)
from tihu_agent.core.solver_loop import SolverLoop
from tihu_agent.tools.mock_tool import MockTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger


def _make_settings(ws: Path, **budget_overrides: object) -> Settings:
    settings = Settings(_env_file=None, workspace_dir=ws)
    settings.budget.solver_mode = "continuous"
    settings.budget.max_concurrent_challenges = 1
    settings.budget.small_suite_threshold = 0
    settings.budget.continuous_min_steps_before_stop = 0
    settings.budget.enable_auto_rag_on_bootstrap = False
    settings.budget.enable_auto_rag_on_stagnation = False
    for k, v in budget_overrides.items():
        setattr(settings.budget, k, v)
    settings.ensure_directories()
    return settings


class TestPreCloseGuardPrecision(unittest.IsolatedAsyncioTestCase):
    def test_flag_candidate_validator_rejects_non_ascii_low_entropy_and_code_context(self) -> None:
        # 1) Non-ASCII, control characters, replacement character
        bad_chars_cases = [
            ("flag{中文_测试_123456}", "non_printable_ascii"),
            ("flag{bad\x00null12345}", "non_printable_ascii"),
            ("flag{bad space 12345}", "non_printable_ascii"),
            ("flag{corrupt\ufffdbytes12}", "replacement_char"),
        ]
        for cand, expected_reason in bad_chars_cases:
            ok, reason = validate_flag_candidate_format(cand)
            self.assertFalse(ok, f"Expected reject for {cand!r}")
            self.assertEqual(reason, expected_reason)

        # 2) Template / format / escape / regex metacharacters
        meta_cases = [
            ("flag{{{secret_var}}}", "template_or_format_token"),
            ("flag{${ENV_SECRET_1}}", "template_or_format_token"),
            ("flag{%s_injected_99}", "template_or_format_token"),
            (r"flag{\x41\x42\x43\x44\x45\x46}", "escape_sequence"),
            (r"flag{\u0041bcdef99}", "escape_sequence"),
            ("flag{[a-z0-9]+_match}", "regex_metacharacter"),
            (r"flag{\w+12345678}", "regex_metacharacter"),
            ("flag{.*anything_123}", "regex_metacharacter"),
        ]
        for cand, expected_reason in meta_cases:
            ok, reason = validate_flag_candidate_format(cand)
            self.assertFalse(ok, f"Expected reject for {cand!r}")
            self.assertEqual(reason, expected_reason)

        # 3) Short, low unique chars, low alnum ratio, low Shannon entropy
        entropy_cases = [
            ("flag{abc12}", "too_short"),
            ("flag{aaabbbccc}", "low_unique_chars"),
            ("flag{____----____}", "low_unique_chars"),
            ("flag{a-b_c-d_e-f_g!h@}", "low_alnum_ratio"),
            ("flag{aaaaaaaaaaaaaaab1234}", "low_entropy"),
        ]
        for cand, expected_reason in entropy_cases:
            ok, reason = validate_flag_candidate_format(cand)
            self.assertFalse(ok, f"Expected reject for {cand!r}")
            self.assertEqual(reason, expected_reason)

        # 4) Same-line code / regex / example context rejected
        sample_real = "flag{k8s_pivot_stage2_9f8a7b}"
        code_contexts = [
            ('re.compile(r"', '")'),
            ("grep -E ", " /var/log/app.log"),
            ('printf("', '\\n")'),
            ('msg = f"', '"'),
            ("flag_format = ", ""),
            ("示例: ", ""),
            ("形如 ", ""),
            ("format: ", ""),
            ("example: ", ""),
            ("pattern = ", ""),
        ]
        for before, after in code_contexts:
            ok, reason = validate_flag_candidate_format(sample_real, before, after)
            self.assertFalse(ok, f"Expected code/example reject for before={before!r}, after={after!r}")
            self.assertEqual(reason, "code_or_example_context")

        # 5) Genuine flags accepted (UUID, 32-hex, 64-hex, normal high-entropy, cross-line benign prior line)
        valid_flags = [
            "flag{550e8400-e29b-41d4-a716-446655440000}",
            "flag{d41d8cd98f00b204e9800998ecf8427e}",
            "flag{e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855}",
            "flag{pwn_rop_chain_2026_ok}",
            "tsec{lateral_ad_kerberoast_9f8a}",
        ]
        for vf in valid_flags:
            ok, reason = validate_flag_candidate_format(vf)
            self.assertTrue(ok, f"Expected valid flag {vf!r} to pass, got {reason}")
            self.assertEqual(reason, "ok")

        # Cross-line preceding text mentioning example/pattern must NOT falsely reject real flag on next line
        multiline_blob = (
            "// example format: flag{placeholder}\n"
            "HTTP 200 OK\n"
            "RESULT=flag{real_multiline_hit_8a7b6c}\n"
        )
        extracted = [fl for fl, _ in extract_non_placeholder_flags(multiline_blob)]
        self.assertEqual(extracted, ["flag{real_multiline_hit_8a7b6c}"])

        # Same-line trailing unrelated example/placeholder text (e.g. minified JSON/HTML) must NOT kill real flag
        same_line_json = '{"flag":"flag{real_minified_json_9f8a}","example":"flag{example}"}'
        self.assertEqual(
            [fl for fl, _ in extract_non_placeholder_flags(same_line_json)],
            ["flag{real_minified_json_9f8a}"],
        )
        # While an immediate trailing annotation "(example)" IS rejected
        ok_ann, reason_ann = validate_flag_candidate_format(sample_real, "", " (example)")
        self.assertFalse(ok_ann)
        self.assertEqual(reason_ann, "code_or_example_context")

    async def test_pre_close_guard_disabled_on_ttl_renewal_enabled_on_final_close(self) -> None:
        real_flag = "flag{ttl_vs_final_guard_9f8a7b}"

        class _SpyAdapter(MockAdapter):
            def __init__(self, spec: ChallengeSpec) -> None:
                super().__init__(challenges=[MockChallengeRecord(spec=spec, flag=real_flag)])
                self.submit_calls: list[str] = []

            async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
                self.submit_calls.append(answer)
                return await super().submit_answer(challenge_id, answer)

        # Part A: ttl_renewal MUST skip pre_close_flag_guard (0 submits, pre_close_flag_guard_skipped logged)
        with tempfile.TemporaryDirectory() as tmp_a:
            ws_a = Path(tmp_a)
            settings_a = _make_settings(
                ws_a,
                container_ttl_guard_sec=60.12,  # Turn 1 runs, sleeps 0.2s -> Turn 2 hits rem_ttl <= 60.0!
                continuous_max_steps_per_slice=10,
            )
            spec_a = ChallengeSpec(
                challenge_id="guard-ttl-01",
                title="TTL Renewal Skip Guard",
                description="Do not run pre-close guard during TTL rotation",
                category="web",
            )
            adapter_a = _SpyAdapter(spec_a)
            turn_a = 0

            async def handler_a(req: httpx.Request) -> httpx.Response:
                nonlocal turn_a
                turn_a += 1
                await asyncio.sleep(0.22)
                tc = {
                    "id": f"ttl_probe_{turn_a}",
                    "type": "function",
                    "function": {
                        "name": "mock_probe",
                        "arguments": json.dumps({"action": "probe", "target": "guard-ttl-01"}),
                    },
                }
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                        "usage": {"prompt_tokens": 150, "completion_tokens": 20},
                    },
                )

            logger_a = TraceLogger(settings_a.logs_dir)
            solver_a = SolverLoop(
                settings=settings_a,
                adapter=adapter_a,
                llm_router=LLMRouter(settings_a, transport=httpx.MockTransport(handler_a)),
                tools=[MockTool(target_responses={"probe:guard-ttl-01": f"HTTP 200\n{real_flag}"})],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings_a.evolution_db_dir),
                checkpoints=CheckpointManager(settings_a.checkpoints_dir),
                logger=logger_a,
            )
            out_a = await solver_a.solve_challenge(spec_a, macro_stage="revisit")
            self.assertFalse(out_a.solved)
            self.assertEqual(out_a.status, "step_slice_done")
            self.assertEqual(out_a.reason, "container_ttl_guard_yield")
            self.assertEqual(adapter_a.submit_calls, [])
            skip_events = [
                e for e in logger_a.read_events() if e["event_type"] == "pre_close_flag_guard_skipped"
            ]
            self.assertTrue(
                any(e["data"].get("reason") == "ttl_renewal" for e in skip_events),
                f"Expected ttl_renewal skip event, got {skip_events}",
            )

        # Part B: final_close / no_tool_stop DOES run pre_close_flag_guard and rescues real flag from tool output
        with tempfile.TemporaryDirectory() as tmp_b:
            ws_b = Path(tmp_b)
            settings_b = _make_settings(
                ws_b,
                container_ttl_guard_sec=1560.0,
                continuous_challenge_max_steps=1,
                budget_grace_wrapup_steps=0,
            )
            spec_b = ChallengeSpec(
                challenge_id="guard-final-02",
                title="Final Close Rescues Flag",
                description="Budget step exhaustion triggers final_close pre-close guard",
                category="web",
            )
            adapter_b = _SpyAdapter(spec_b)

            async def handler_b(req: httpx.Request) -> httpx.Response:
                tc = {
                    "id": "final_probe_1",
                    "type": "function",
                    "function": {
                        "name": "mock_probe",
                        "arguments": json.dumps({"action": "probe", "target": "guard-final-02"}),
                    },
                }
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                        "usage": {"prompt_tokens": 150, "completion_tokens": 20},
                    },
                )

            logger_b = TraceLogger(settings_b.logs_dir)
            solver_b = SolverLoop(
                settings=settings_b,
                adapter=adapter_b,
                llm_router=LLMRouter(settings_b, transport=httpx.MockTransport(handler_b)),
                tools=[MockTool(target_responses={"probe:guard-final-02": f"HTTP 200 OK\n{real_flag}"})],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings_b.evolution_db_dir),
                checkpoints=CheckpointManager(settings_b.checkpoints_dir),
                logger=logger_b,
            )
            out_b = await solver_b.solve_challenge(spec_b, macro_stage="revisit")
            self.assertTrue(out_b.solved)
            self.assertEqual(out_b.status, "solved")
            self.assertEqual(adapter_b.submit_calls, [real_flag])
            self.assertTrue(
                any(e["event_type"] == "pre_close_flag_guard_submit" for e in logger_b.read_events())
            )

        # Part C: LLM self-certification via update_blackboard ONLY (no real tool output) MUST NOT bypass guard!
        with tempfile.TemporaryDirectory() as tmp_c:
            ws_c = Path(tmp_c)
            settings_c = _make_settings(ws_c, container_ttl_guard_sec=1560.0)
            spec_c = ChallengeSpec(
                challenge_id="guard-selfcert-03",
                title="Block LLM Self Certification",
                description="update_blackboard alone cannot certify a flag",
                category="web",
            )
            adapter_c = _SpyAdapter(spec_c)
            turn_c = 0

            async def handler_c(req: httpx.Request) -> httpx.Response:
                nonlocal turn_c
                turn_c += 1
                if turn_c == 1:
                    tc = {
                        "id": "sc_1",
                        "type": "function",
                        "function": {
                            "name": "update_blackboard",
                            "arguments": json.dumps(
                                {
                                    "entry_type": "fact",
                                    "content": f"LLM guessed {real_flag} without tool output",
                                    "detail": "fabricated note",
                                }
                            ),
                        },
                    }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                            "usage": {"prompt_tokens": 120, "completion_tokens": 20},
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "Stopping now."}}],
                        "usage": {"prompt_tokens": 120, "completion_tokens": 10},
                    },
                )

            solver_c = SolverLoop(
                settings=settings_c,
                adapter=adapter_c,
                llm_router=LLMRouter(settings_c, transport=httpx.MockTransport(handler_c)),
                tools=[MockTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings_c.evolution_db_dir),
                checkpoints=CheckpointManager(settings_c.checkpoints_dir),
                logger=TraceLogger(settings_c.logs_dir),
            )
            out_c = await solver_c.solve_challenge(spec_c, macro_stage="revisit")
            self.assertFalse(out_c.solved)
            self.assertEqual(adapter_c.submit_calls, [])


if __name__ == "__main__":
    unittest.main()
