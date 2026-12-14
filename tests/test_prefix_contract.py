"""Prefix Caching contract, tool schema fingerprint invariance, and cache-rate ledger tests (v0.3)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.core.llm_router import build_epoch_initial_messages
from tihu_agent.core.receipts import ReceiptLedger, UsageReceipt
from tihu_agent.tools.base import ToolRegistry
from tihu_agent.tools.http_tool import HttpTool
from tihu_agent.tools.mock_tool import MockTool


class TestPrefixContract(unittest.TestCase):
    def test_tool_registry_fingerprint_and_deep_copy_protection(self) -> None:
        reg = ToolRegistry([MockTool(), HttpTool()])
        frozen = reg.freeze_schemas()
        fp1 = reg.schema_fingerprint
        self.assertIsNotNone(fp1)
        self.assertTrue(reg.verify_frozen_integrity())

        # Mutating returned schemas copy must NOT mutate internal frozen cache or fingerprint
        returned = reg.openai_schemas()
        returned[0]["function"]["description"] = "MUTATED_BY_CALLER"
        self.assertTrue(reg.verify_frozen_integrity())
        self.assertNotEqual(reg.openai_schemas()[0]["function"]["description"], "MUTATED_BY_CALLER")

        # Mutating frozen internal object directly must be detected by verify_frozen_integrity()
        frozen[0]["function"]["parameters"]["properties"]["action"]["description"] = "TAMPERED"
        self.assertFalse(reg.verify_frozen_integrity())

    def test_skill_guide_placed_before_dynamic_brief_for_cross_task_prefix_sharing(self) -> None:
        skill = "## Domain Skill Checklist\n- Step A\n- Step B\n" * 5
        c1 = ChallengeSpec(
            challenge_id="web-01",
            title="Alpha",
            description="Desc A",
            category="web",
            target_url="http://10.0.0.1:8001",
        )
        c2 = ChallengeSpec(
            challenge_id="web-02",
            title="Beta",
            description="Desc B",
            category="web",
            target_url="http://10.0.0.2:8002",
        )
        m1 = build_epoch_initial_messages(
            system_prompt="STATIC_SYS",
            challenge=c1,
            skill_content=skill,
            blackboard_snapshot="BB1",
            experiences_md="EXP1",
        )
        m2 = build_epoch_initial_messages(
            system_prompt="STATIC_SYS",
            challenge=c2,
            skill_content=skill,
            blackboard_snapshot="BB2",
            experiences_md="EXP2",
        )
        self.assertEqual(m1[0], m2[0])
        skill_prefix = f"## Domain Skill Guide (web)\n{skill.strip()}"
        self.assertTrue(m1[1]["content"].startswith(skill_prefix))
        self.assertTrue(m2[1]["content"].startswith(skill_prefix))
        # Dynamic Chinese Challenge Brief comes AFTER shared skill guide
        self.assertLess(
            m1[1]["content"].index("## Domain Skill Guide"),
            m1[1]["content"].index("【语言要求】"),
        )
        self.assertLess(
            m1[1]["content"].index("【语言要求】"),
            m1[1]["content"].index("## 题目简报"),
        )

    def test_receipt_ledger_computes_exact_sigma_hit_rate_and_unknown_rate_per_model_role(self) -> None:
        ledger = ReceiptLedger()
        # Two cache-complete Fast solver calls: (800+200) / (1000+1000) = 0.50 exact (not unweighted average!)
        ledger.record(
            UsageReceipt(
                scope_key="s1",
                logical_call_id="lc1",
                attempt_id="att1",
                role="solver",
                model="deepseek-flash",
                input_tokens=1000,
                cached_tokens=800,
                output_tokens=20,
                usage_known=True,
                cache_known=True,
                cost_usd=0.001,
                status="ok",
            )
        )
        ledger.record(
            UsageReceipt(
                scope_key="s1",
                logical_call_id="lc2",
                attempt_id="att2",
                role="solver",
                model="deepseek-flash",
                input_tokens=3000,
                cached_tokens=0,
                output_tokens=20,
                usage_known=True,
                cache_known=True,
                cost_usd=0.002,
                status="ok",
            )
        )
        # One call with unknown usage and one with known tokens but unknown cache
        ledger.record(
            UsageReceipt(
                scope_key="s1",
                logical_call_id="lc3",
                attempt_id="att3",
                role="solver",
                model="deepseek-flash",
                usage_known=False,
                cache_known=False,
                status="timeout",
            )
        )
        ledger.record(
            UsageReceipt(
                scope_key="s1",
                logical_call_id="lc4",
                attempt_id="att4",
                role="chap",
                model="deepseek-flash",
                input_tokens=500,
                output_tokens=40,
                usage_known=True,
                cache_known=False,
                cost_usd=0.0005,
                status="ok",
            )
        )
        stats = ledger.summary_by_model_and_role()
        solver_fast = stats["deepseek-flash::solver"]
        self.assertEqual(solver_fast["attempts"], 3)
        self.assertEqual(solver_fast["unknown_usage_attempts"], 1)
        self.assertAlmostEqual(solver_fast["unknown_usage_rate"], 1 / 3, places=5)
        # ΣH / ΣI = 800 / 4000 = 0.2 (excludes att3 unknown usage; distinct from mean(0.8, 0.0)=0.4)
        self.assertAlmostEqual(solver_fast["cache_hit_rate"], 0.2, places=6)

        chap_fast = stats["deepseek-flash::chap"]
        self.assertIsNone(chap_fast["cache_hit_rate"])
        self.assertEqual(chap_fast["known_usage_attempts"], 1)


if __name__ == "__main__":
    unittest.main()
