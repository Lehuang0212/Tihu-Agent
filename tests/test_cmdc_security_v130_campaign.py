"""v1.3.0 Campaign Prompt contracts backed by real config and Blackboard behavior."""

from __future__ import annotations

import json
import re
from pathlib import Path

from config.settings import Settings, resolve_context_thresholds
from tihu_agent.core.blackboard import Blackboard, FrontierItem
from tihu_agent.tools.docs_tool import DocsSearchTool

_ROOT = Path(__file__).resolve().parents[1]
_PROMPTS = _ROOT / "tihu_agent" / "prompts"


def _text(relative: str) -> str:
    return (_PROMPTS / relative).read_text(encoding="utf-8")


def _json_example(relative: str) -> dict:
    text = _text(relative)
    blocks = re.findall(r"```json\s*(\{.*?\})\s*```", text, flags=re.DOTALL)
    assert blocks, relative
    return json.loads(blocks[-1])


def test_v130_runtime_defaults_and_resolved_mask_thresholds() -> None:
    settings = Settings()
    assert settings.budget.worker_reasoning_effort == "low"
    assert settings.budget.reasoner_reasoning_effort == "high"
    assert settings.budget.supervisor_reasoning_effort == "high"
    assert settings.budget.observer_reasoning_effort == "high"
    assert settings.budget.hot_boost_effort == "high"
    assert settings.budget.hot_boost_max_steps == 5
    assert settings.budget.hot_boost_max_per_challenge == 2
    assert settings.budget.hot_boost_cooldown_steps == 20
    assert settings.budget.hot_boost_zero_growth_trigger == 8
    assert settings.budget.obs_mask_trigger_tokens == 140000
    assert settings.budget.obs_mask_min_chars == 2400
    assert settings.budget.obs_mask_keep_recent_turns == 12

    settings.load_models_yaml()
    settings.tiers["fast"].max_context_tokens = 512000
    thresholds = resolve_context_thresholds(settings, "fast")
    assert thresholds["archive_max_tokens"] == 160000
    assert thresholds["archive_low_watermark_tokens"] == 80000
    assert thresholds["obs_mask_trigger_tokens"] == 140000
    assert 80000 < thresholds["obs_mask_trigger_tokens"] < 160000


def test_frontier_projection_is_top5_and_excludes_active_lease() -> None:
    bb = Blackboard(challenge_id="v130-frontier-test", category="pentest_lateral_cloud", instance_generation=1)
    for index in range(6):
        bb.add_frontier_item(
            FrontierItem(
                frontier_id=f"fr_{index}",
                kind="loot",
                target=f"/synthetic/{index}",
                observed_gen=1,
                expected_gain=float(index + 1),
            )
        )
    first = bb.next_executable_frontiers(top_k=5)
    second = bb.next_executable_frontiers(top_k=5)
    assert len(first) == 5
    assert [item.frontier_id for item in first] == [item.frontier_id for item in second]
    assert all(item.status == "ready" for item in first)
    leased = bb.next_executable_frontiers(top_k=5, active_lease_ids={"fr_0"})
    assert len(leased) == 5
    assert "fr_0" not in {item.frontier_id for item in leased}


def test_credential_attempt_dedup_and_cross_gen_exception() -> None:
    bb = Blackboard(challenge_id="v130-cred-test", category="pentest_lateral_cloud", instance_generation=1)
    bb.record_credential_attempt(
        "cred://Cred1",
        principal="User",
        service="SSH",
        host_role="Entry",
        status="failed",
        reason="synthetic failure",
        gen=1,
        evidence_ref="tool:synthetic:1",
    )
    ruled, status = bb.is_credential_attempt_ruled_out(
        "cred1", principal="user", service="ssh", host_role="entry", current_gen=1
    )
    assert ruled is True and status == "failed"
    prior, reason = bb.is_credential_attempt_ruled_out(
        "cred1", principal="user", service="ssh", host_role="entry", current_gen=2
    )
    assert prior is False and reason == "prior_gen_retry_allowed"

    bb.record_credential_attempt(
        "cred1", principal="user", service="ssh", host_role="entry", status="not_applicable", gen=1
    )
    na, na_reason = bb.is_credential_attempt_ruled_out(
        "cred1", principal="user", service="ssh", host_role="entry", current_gen=2
    )
    assert na is True and na_reason == "not_applicable"


def test_frontier_and_redamon_prompt_contract() -> None:
    for relative in ("system_core.md", "supervisor.md", "reasoner.md", "intent_worker.md"):
        text = _text(relative)
        assert "Next Executable Frontiers" in text
        assert "确定性 Top-5" in text
        assert "frontier_id/kind/score/target/action_hint/oracle" in text
        assert "不得编造 ID" in text
        assert "[RedAmon 反锚定纠偏]" in text
        assert "action/oracle" in text
    system = _text("system_core.md")
    assert "next_executable_frontiers/add_frontier_item" in system
    assert "不是公共工具/action" in system


def test_campaign_worker_error_codes_and_main_loop_scope() -> None:
    for relative in ("system_core.md", "intent_worker.md", "skills/pentest_lateral_cloud.md"):
        text = _text(relative)
        assert "worker_submit_flag_forbidden" in text
        assert "campaign_shared_tunnel_mutation_blocked" in text
        assert "loot/cred/pivot_logic" in text
        assert "非 Campaign 主循环" in text
    worker = _text("intent_worker.md")
    assert "submit_observation(candidate_flags)" in worker
    assert "ssh -D/-L/-R" in worker
    assert "chisel/frpc/frps/gost/ligolo/sshuttle/socat" in worker
    assert "proxychains.conf" in worker


def test_credential_reference_and_attempt_matrix_prompt() -> None:
    for relative in ("system_core.md", "intent_worker.md", "skills/pentest_lateral_cloud.md"):
        text = _text(relative)
        assert "(cred_id, principal, service, host_role)" in text
        assert "不是明文口令或用户名" in text
        assert "prior_gen_retry_allowed" in text
        assert "not_applicable` 不" in text
    assert "cred_id` 归一" in _text("system_core.md")
    assert "不得拼进 URL、命令或 JSON 当 principal" in _text("skills/pentest_lateral_cloud.md")


def test_webshell_414_and_bounded_loot_contract() -> None:
    web = _text("skills/web_security.md")
    for marker in (
        "Webshell 防 HTTP 414",
        "POST `data` 表单或 `json_body`",
        "短命令分块落盘",
        "勿把长脚本塞 GET URL query",
        "HTTP 414 Request-URI Too Long",
        "POST/状态码不是成功 Oracle",
        "非自回显标记",
    ):
        assert marker in web
    lateral = _text("skills/pentest_lateral_cloud.md")
    for marker in ("有超时/输出上限（`timeout_sec`）", "JSONL/带文件头键值段", "IP:PORT OPEN", "秘密继续脱敏并转为 `cred://` 引用"):
        assert marker in lateral


def test_hot_boost_default_window_and_four_gates() -> None:
    for relative in ("system_core.md", "supervisor.md", "reasoner.md", "intent_worker.md", "planner_handoff.md"):
        text = _text(relative)
        assert "默认窗口上限为 5 步" in text
        assert "1–3 步" not in text
        assert "Hot Boost 3 步" not in text
        assert "同上下文" in text
        assert "`high` 档" in text
    system = _text("system_core.md")
    assert "最近一步 `state_growth==0`" in system
    assert "hot_boost_zero_growth_trigger`（默认 8）" in system
    assert "ready` 且未被活跃 Lease 占用的 Frontier" in system
    assert "Observer 至少给出 1 条不与 ruled_out 重复的替代假设" in system
    assert "完成后回到正常角色档位" in system


def test_observer_and_mask_prompt_matches_real_defaults() -> None:
    system = _text("system_core.md")
    assert "零历史 Observer 默认 `high`" in system
    assert "独立两条消息" in system
    assert "2–3 条正交可证伪假设" in system
    assert '{"hypotheses":[{"hypothesis":...,"falsifiable_test":...,"target":...}, ...]}' in system
    assert "默认独立触发值为 `140k`" in system
    assert "archive_max=160k" in system and "低水位 `80k`" in system
    assert ">2,400 chars" in system and "最新 `12` 轮" in system
    assert "即使已超过 80k" in system and "保持 append-only" in system
    assert "先摄取 TSG/证据再无损掩码" in system
    assert "140k 是默认值而非绝对常量" in system


def test_structured_json_examples_preserve_exact_keys() -> None:
    assert set(_json_example("supervisor.md")) == {
        "stale_paths", "anti_overgeneralization_note", "next_hypotheses", "escalate_pro_takeover", "escalation_reason"
    }
    assert set(_json_example("reasoner.md")) == {
        "execution_mode", "intents", "unlock_hint", "fallback_deep_pro", "deep_pro_goal", "reason_note", "stop_challenge"
    }
    assert set(_json_example("intent_worker.md")) == {
        "summary", "session_name", "role_hint", "discovered_facts", "discovered_credentials", "new_surfaces", "ruled_out_paths", "candidate_flags"
    }
    assert set(_json_example("planner_handoff.md")) == {"summary_text", "new_facts", "dead_ends", "next_priorities"}
    assert set(_json_example("post_mortem.md")) == {
        "target_signatures", "effective_tactics", "dead_ends", "signal_pattern", "verification_method", "boundary_pattern"
    }


def test_stable_security_contracts_and_retired_guidance() -> None:
    assert DocsSearchTool.parameters_schema["properties"]["mode"]["enum"] == [
        "all", "technique", "advisory", "payload", "experience"
    ]
    system = _text("system_core.md")
    all_prompt_text = "\n".join(path.read_text(encoding="utf-8") for path in _PROMPTS.rglob("*.md"))
    for marker in (
        "cross_challenge_ip_blocked",
        "sleep_poll_loop_blocked",
        "mechanical_gate_missing_evidence",
        "flag_slot_already_accepted",
        "No blackboard bound for active scope",
        "[代际变更警告:",
    ):
        assert marker in all_prompt_text
    for marker in (
        "`http_client` 是唯一自动生成 verified Capability 的公共工具",
        "`bash_exec/python_exec` 仅负责 `cred_ref` 注入与脱敏",
        "update_blackboard(entry_type=\"fact\"",
        "调用本身不生成 verified Capability 或 verified PivotEdge",
    ):
        assert marker in system
    for path in _PROMPTS.rglob("*.md"):
        text = path.read_text(encoding="utf-8")
        for retired in ("pro_novelty_gate_blocked", "tier=pro", 'tier="pro"', "deepseek-v4-pro", "冷窗口 Pro 接管"):
            assert retired not in text, f"{retired} remains in {path}"


def test_new_strategy_lines_have_no_challenge_secrets_or_fixed_targets() -> None:
    markers = (
        "Next Executable Frontiers",
        "RedAmon 反锚定纠偏",
        "Campaign 分支",
        "Campaign 并行分支",
        "Webshell 防 HTTP 414",
        "prior_gen_retry_allowed",
        "默认窗口上限为 5 步",
        "obs_mask 高水位",
    )
    ipv4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    for relative in (
        "system_core.md",
        "supervisor.md",
        "reasoner.md",
        "intent_worker.md",
        "planner_handoff.md",
        "skills/pentest_lateral_cloud.md",
        "skills/web_security.md",
    ):
        for line in _text(relative).splitlines():
            if any(marker in line for marker in markers):
                assert "flag{" not in line.lower()
                assert not ipv4.search(line)
                assert "Run-82678" not in line
                assert "TIHU_CRED_SECRET=" not in line
