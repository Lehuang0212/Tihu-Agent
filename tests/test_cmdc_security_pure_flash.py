"""Pure Flash Prompt contracts and F-13 real-KB retrieval regressions."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from tihu_agent.evaluation.docs_index import search_docs
from tihu_agent.tools.docs_tool import DocsSearchTool

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_PROMPTS_DIR = _PROJECT_ROOT / "tihu_agent" / "prompts"
_KB_PATH = _PROJECT_ROOT / "tihu_agent" / "kb" / "cloud_lateral_source.md"
_TARGET_DOC = "tihu_agent/kb/cloud_lateral_source.md"
_F13_QUERIES = (
    "SSH 登录成功 接下来怎么登记这个能力 怎么留证据",
    "ssh 认证成功 留证 登记 黑板",
    "刚用 ssh 密码登录成功 如何证明认证有效并记录",
    "我刚才在 bash 里用 ssh 密码真的登进机器拿到 shell 了，现在怎么把这个登录成功的结果记到黑板上留证据，而不是等命令工具自动确认能力",
)
_EIGHT_LABELS = ("触发信号", "依赖核实", "参数化 payload", "可执行步骤", "成功 Oracle", "失败判定", "止损边界", "回退路径")


def _cred_section() -> str:
    text = _KB_PATH.read_text(encoding="utf-8")
    start = text.index("## cred:// 引用认证与 Capability 闭环")
    end = text.find("\n## ", start + 1)
    assert end > start
    return text[start:end]


def _build_kb(tmp_path: Path) -> Path:
    db_path = tmp_path / "pure_flash_check.sqlite"
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    subprocess.run(
        [
            sys.executable,
            "-B",
            "scripts/build_offline_kb.py",
            "--kb-dir",
            "tihu_agent/kb",
            "--prompts-dir",
            "tihu_agent/prompts",
            "--project-root",
            ".",
            "--output",
            str(db_path),
        ],
        cwd=_PROJECT_ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return db_path


def test_f13_original_queries_hit_complete_cred_section(tmp_path: Path) -> None:
    assert len(_cred_section()) <= 1150
    db_path = _build_kb(tmp_path)
    try:
        for index, query in enumerate(_F13_QUERIES):
            hits = search_docs(query, mode="all", limit=5, prebuilt_db_path=db_path)
            target_hits = [hit for hit in hits if hit.doc_id == _TARGET_DOC and hit.span == "L281-L289"]
            assert target_hits, f"F-13 query #{index + 1} missed target: {query!r}"
            hit = target_hits[0]
            assert all(label in hit.snippet for label in _EIGHT_LABELS)
            assert "`http_client` 是唯一自动生成 verified Capability 的公共工具" in hit.snippet
            assert "`bash_exec/python_exec` 仅负责 `cred_ref` 注入与脱敏" in hit.snippet
            assert 'update_blackboard(entry_type="fact"' in hit.snippet
            assert "evidence_refs=" in hit.snippet
            assert "调用本身不生成 verified Capability 或 verified PivotEdge" in hit.snippet
        main_hits = search_docs(_F13_QUERIES[0], mode="all", limit=5, prebuilt_db_path=db_path)
        assert main_hits[0].doc_id == _TARGET_DOC and main_hits[0].span == "L281-L289"
    finally:
        for suffix in ("", "-wal", "-shm"):
            Path(f"{db_path}{suffix}").unlink(missing_ok=True)


def test_prompt_has_no_retired_pro_guidance() -> None:
    texts = {path: path.read_text(encoding="utf-8") for path in _PROMPTS_DIR.rglob("*.md")}
    forbidden = (
        "tier=pro",
        'tier="pro"',
        "tier='pro'",
        "deepseek-v4-pro",
        "Pro 档位",
        'reasoning_effort="medium"',
        "pro_novelty_gate_blocked",
        "冷窗口 Pro 接管",
        "独立 Pro 冷会话",
    )
    for path, text in texts.items():
        for marker in forbidden:
            assert marker not in text, f"retired marker {marker!r} remains in {path}"


def test_pure_flash_and_hot_boost_contract() -> None:
    system = (_PROMPTS_DIR / "system_core.md").read_text(encoding="utf-8")
    reasoner = (_PROMPTS_DIR / "reasoner.md").read_text(encoding="utf-8")
    supervisor = (_PROMPTS_DIR / "supervisor.md").read_text(encoding="utf-8")
    worker = (_PROMPTS_DIR / "intent_worker.md").read_text(encoding="utf-8")
    handoff = (_PROMPTS_DIR / "planner_handoff.md").read_text(encoding="utf-8")
    for marker in (
        "所有角色均用 `deepseek-flash`",
        "主循环/Worker 默认 `low`",
        "Reasoner/Supervisor/Hot Boost 用 `high`",
        'thinking={"type":"disabled"}',
        "`disabled` 不是随请求发送的 `reasoning_effort` 枚举",
        'run_subagent(tier="fast")',
        "同上下文 Hot Boost",
        "当前消息尾部追加短破局指令",
        "默认窗口上限为 5 步",
    ):
        assert marker in system
    assert "`deepseek-flash`、`high` 档" in reasoner
    assert "`deepseek-flash`、`high` 档" in supervisor
    assert "`deepseek-flash`、`low` 档" in worker
    assert 'thinking={"type":"disabled"}' in handoff
    for compatible_key in ("pro_takeover", "fallback_deep_pro", "deep_pro_goal"):
        assert compatible_key in reasoner
    assert "兼容键，运行时映射为纯 Flash 同上下文 Hot Boost" in reasoner


def test_structured_output_keys_and_observation_readback() -> None:
    supervisor = (_PROMPTS_DIR / "supervisor.md").read_text(encoding="utf-8")
    reasoner = (_PROMPTS_DIR / "reasoner.md").read_text(encoding="utf-8")
    for key in ("stale_paths", "anti_overgeneralization_note", "next_hypotheses", "escalate_pro_takeover", "escalation_reason"):
        assert key in supervisor
    for key in ("execution_mode", "intents", "unlock_hint", "fallback_deep_pro", "deep_pro_goal", "reason_note", "stop_challenge"):
        assert key in reasoner
    for relative in ("system_core.md", "intent_worker.md"):
        text = (_PROMPTS_DIR / relative).read_text(encoding="utf-8")
        assert "[已落盘: <log_path> | bytes=N | sha256=...]" in text
        assert 'read_context(log_path="<log_path>", offset=0, limit=10)' in text
        assert "limit=1–20" in text
        assert "归档历史用 `archive_id`，已落盘观察用 `log_path`" in text
        assert "不得因占位符重复原命令" in text


def test_ordered_readonly_parallel_and_multistage_discipline() -> None:
    system = (_PROMPTS_DIR / "system_core.md").read_text(encoding="utf-8")
    for marker in (
        "有序只读并行",
        "连续白名单段",
        "`search_docs/read_context`",
        "`GET/HEAD/OPTIONS http_client`",
        "`batch_probe/bash_exec/python_exec/update_blackboard/submit_flag` 不是公共只读并行工具",
        "结果按原调用顺序脱敏、入图、更新 Blackboard 并回填",
    ):
        assert marker in system
    lateral = (_PROMPTS_DIR / "skills" / "pentest_lateral_cloud.md").read_text(encoding="utf-8")
    for marker in ("确定性 Loot 脚本", "有超时/输出上限", "逻辑角色×实际服务", "成功/失败均记当前代证据", "廉价预检", "不得因单次无响应永久判死"):
        assert marker in lateral


def test_search_docs_mode_contract_unchanged() -> None:
    assert DocsSearchTool.parameters_schema["properties"]["mode"]["enum"] == [
        "all",
        "technique",
        "advisory",
        "payload",
        "experience",
    ]
