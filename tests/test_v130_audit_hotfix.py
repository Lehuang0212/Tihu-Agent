"""v1.3.0-audit-hotfix deterministic regression tests covering:
  - F-131 (P1): Cairn Worker discovered_credentials never leaks plaintext secret into
    verified_facts / to_tsg_projection() / checkpoint JSON / subsequent LLM messages,
    and rejected bad values produce zero verified credential facts.
  - F-132 (P1) + F-139 (P2): Lexical bash & AST Python shared-tunnel mutation guards block
    all quoting/escaping/compact -D1080/argv list/concatenation/nft insert|flush bypasses
    with REAL BashTool/PythonTool 0-execution fakebin assertions, while allowing read-only
    commands (ssh -l, ip route show/list/get, iptables -L/-S, cat proxychains.conf, echo/comments).
  - F-133 (P2): register_cred refuses cross-challenge or mismatched-secret secret_ref overwrite.
  - F-134 (P2): TSG & Worker prefilter rejections emit structured cred_ingest_rejected_self_ref
    events without plaintext secrets; embedded cred:// / [REDACTED wrappers rejected.
  - F-135 (P2): Attached -p<secret>, auth-context user=<secret>, and URL-safe Base64 scrubbing
    without corrupting username=user / mysql.user / current_user() / ftpuser / prose.
  - F-136 (P2): _read_full_log_for_tsg strictly scoped to current challenge directories.
  - F-140 (P2): Identical credential across 3 Campaign branches deduplicates to 1 cred_ref.
  - F-141 (P2): execute_cross_gen_dag_recovery scans script bodies for stale IPs & sets budget_truncated.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeInstance, ChallengeSpec, PlatformAdapter, SubmitResult
from tihu_agent.core.blackboard import Blackboard, FrontierItem
from tihu_agent.core.broker import InternalTypedBroker, is_self_ref_or_placeholder
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMResponse, LLMUsage, ToolCallRequest
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolverLoop
from tihu_agent.core.target_health import clear_target_health_monitor
from tihu_agent.tools.base import BaseTool, ToolResult
from tihu_agent.tools.bash_tool import BashTool
from tihu_agent.tools.python_tool import PythonTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.workers.subagent import (
    IntentObservation,
    IntentTicket,
    IntentWorker,
    _check_bash_shared_tunnel_mutation,
    _check_python_shared_tunnel_mutation,
    _check_shared_tunnel_mutation,
)


class _MemLogger:
    def __init__(self) -> None:
        self.run_id = "audit-hotfix-run"
        self.events: list[tuple[str, str | None, dict[str, Any]]] = []

    def log_event(self, event: str, challenge_id: str | None = None, **kwargs: Any) -> None:
        self.events.append((event, challenge_id, dict(kwargs.get("data") or {})))

    def events_of(self, name: str) -> list[dict[str, Any]]:
        return [d for ev, _, d in self.events if ev == name]


class _StubAdapter(PlatformAdapter):
    def __init__(self, target_url: str = "http://10.99.31.10:8080") -> None:
        self.run_id = "audit-hotfix-run"
        self._url = target_url

    async def list_challenges(self) -> list[ChallengeSpec]:
        return []

    async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
        return ChallengeInstance(challenge_id=challenge_id, target_url=self._url)

    async def close_challenge(self, challenge_id: str) -> bool:
        return True

    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        return SubmitResult(accepted=False, challenge_completed=False, message="wrong")

    async def request_hint(self, challenge_id: str) -> str | None:
        return None

    async def get_hint_info(self, challenge_id: str) -> Any:
        return None

    async def unlock_hint(self, challenge_id: str, hint_id: str = "") -> Any:
        return None

    async def poll_injected_message(self, challenge_id: str) -> str | None:
        return None


class _CapturingRouter:
    def __init__(self, responses: list[LLMResponse]) -> None:
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []
        self.budget: Any = None
        self.effective_max_inflight: int = 5
        self.on_receipt: Any = None

    async def chat(self, **kwargs: Any) -> LLMResponse:
        self.calls.append(dict(kwargs))
        if self._responses:
            return self._responses.pop(0)
        return LLMResponse(
            tier="fast",
            content="{}",
            tool_calls=[],
            model="deepseek-flash",
            usage=LLMUsage(prompt_tokens=80, completion_tokens=20, total_tokens=100),
            raw_assistant_message={"role": "assistant", "content": "{}"},
        )


def _make_settings(tmp_path: Path, *, solver_mode: str = "cairn") -> Settings:
    s = Settings(workspace_dir=tmp_path / "ws")
    s.budget.solver_mode = solver_mode  # type: ignore[assignment]
    s.budget.enable_auto_rag_on_bootstrap = False
    s.budget.enable_auto_rag_on_stagnation = False
    s.budget.campaign_parallel_enabled = False
    s.ensure_directories()
    return s


def _make_solver(
    tmp_path: Path,
    *,
    solver_mode: str = "cairn",
    router: Any = None,
    logger: _MemLogger | None = None,
    tools: list[BaseTool] | None = None,
) -> tuple[SolverLoop, _MemLogger, _CapturingRouter]:
    settings = _make_settings(tmp_path, solver_mode=solver_mode)
    lg = logger or _MemLogger()
    rt = router or _CapturingRouter([])
    solver = SolverLoop(
        settings=settings,
        adapter=_StubAdapter(),
        llm_router=rt,
        tools=tools if tools is not None else [],
        budget=BudgetTracker(),
        evolution=EvolutionMemory(settings.evolution_db_dir),
        checkpoints=CheckpointManager(settings.checkpoints_dir),
        logger=lg,
    )
    return solver, lg, rt


# ---------------------------------------------------------------------------
# 1. F-131 (P1): Cairn Worker discovered_credentials zero plaintext leak & zero bad facts
# ---------------------------------------------------------------------------


def test_f131_cairn_worker_discovered_credentials_no_secret_leak_or_bad_facts(tmp_path: Path) -> None:
    cid = "f131-cairn-leak"
    clear_target_health_monitor(cid)
    reasoner_resp = lambda note: LLMResponse(
        tier="fast",
        content=json.dumps(
            {
                "execution_mode": "parallel",
                "intents": [
                    {
                        "intent_id": "t1",
                        "goal": "inspect auth",
                        "target_surface": "/login",
                        "max_steps": 2,
                    }
                ],
                "reason_note": note,
            }
        ),
        tool_calls=[],
        model="deepseek-flash",
        usage=LLMUsage(prompt_tokens=100, completion_tokens=30, total_tokens=130),
        raw_assistant_message={"role": "assistant", "content": "{}"},
    )
    router = _CapturingRouter([reasoner_resp("round1"), reasoner_resp("round2")])
    solver, logger, _ = _make_solver(tmp_path, solver_mode="cairn", router=router)
    challenge = ChallengeSpec(
        challenge_id=cid,
        title="F-131 Cairn Isolation",
        description="Synthetic Cairn credential merge check.",
        category="web",
        points=300,
        total_flags=2,
        target_url="http://10.99.31.10:8080",
    )
    bb = Blackboard(challenge_id=cid, category="web", platform_total_flags=2, instance_generation=1)
    cp = ChallengeCheckpoint(
        challenge_id=cid,
        category="web",
        blackboard=bb,
        instance_generation=1,
        instance_started=True,
        instance_target_url="http://10.99.31.10:8080",
        container_started_mono=time.monotonic(),
        pre_recon_done=True,
        bootstrapped=True,
    )
    solver.checkpoints.save_challenge_state(cid, cp)

    secret_plain = "PlainLeakPass!8888"
    bad_creds = [
        "cred://badu:pw",
        "[REDACTED]:pw",
        "<REDACTED>:pw",
        "u:[REDACTED_CRED:x]",
        "u:cred://s",
        "TIHU_CRED_USER:x",
        "u:${TIHU_CRED_SECRET}",
        "nopasswordfield",
        "http://x:y",
    ]
    call_n = {"n": 0}

    async def _fake_intent(**kwargs: Any) -> IntentObservation:
        call_n["n"] += 1
        if call_n["n"] == 1:
            return IntentObservation(
                intent_id="t1",
                ok=True,
                status="completed",
                conclusion="Found credentials",
                evidence_refs=["tool:bash_exec:t1:s1"],
                discovered_credentials=[f"svcuser:{secret_plain}", *bad_creds],
            )
        return IntentObservation(
            intent_id="t1",
            ok=True,
            status="completed",
            conclusion="Round 2 done",
            evidence_refs=["tool:bash_exec:t1:s2"],
        )

    with patch.object(solver.intent_worker, "run_intent", side_effect=_fake_intent):
        outcome = asyncio.run(solver.solve_challenge(challenge, max_cairn_rounds=2))

    # (a) Plaintext secret MUST NEVER appear in verified_facts, TSG projection, checkpoint JSON, or LLM messages!
    all_fact_text = "\n".join(f.statement + " " + f.evidence for f in outcome.blackboard.verified_facts)
    assert secret_plain not in all_fact_text
    assert secret_plain not in outcome.blackboard.to_tsg_projection()
    assert secret_plain not in outcome.blackboard.to_snapshot_markdown()
    for ckpt_file in solver.settings.checkpoints_dir.glob("*.json"):
        assert secret_plain not in ckpt_file.read_text(encoding="utf-8")
    assert len(router.calls) >= 2
    for req_call in router.calls:
        assert secret_plain not in json.dumps(req_call.get("messages") or [], ensure_ascii=False)

    # (b) Rejected bad values produce ZERO verified credential facts & ZERO vault/bb.credentials entries
    assert len(solver.broker._cred_vault) == 1
    assert len(outcome.blackboard.credentials) == 1
    for bad in ("cred://badu", "[REDACTED]", "<REDACTED>", "TIHU_CRED_USER", "nopasswordfield", "http://x:y"):
        assert bad not in all_fact_text
    # No unvalidated evidence_ref -> cred fact MUST stay candidate, NOT verified!
    cred_facts = [f for f in outcome.blackboard.verified_facts if "发现凭证" in f.statement]
    assert len(cred_facts) == 1
    assert "ref=cred://" in cred_facts[0].statement
    assert cred_facts[0].state == "candidate"
    # Structured rejection events emitted without leaking secret
    rej_events = logger.events_of("cred_ingest_rejected_self_ref")
    assert len(rej_events) >= len(bad_creds)
    assert secret_plain not in json.dumps(rej_events, ensure_ascii=False)

    # (c) Legitimate credential is stored in vault and resolvable via resolve_cred_for_exec
    only_ref = next(iter(solver.broker._cred_vault.keys()))
    rec, err = solver.broker.resolve_cred_for_exec(only_ref, challenge_id=cid, current_gen=1)
    assert err == "ok" and rec is not None
    assert rec["username"] == "svcuser"
    assert rec["secret"] == secret_plain


# ---------------------------------------------------------------------------
# 2. F-132 (P1) + F-139 (P2): Lexical + AST tunnel guard & REAL tool 0-exec fakebin
# ---------------------------------------------------------------------------


def test_f132_and_f139_shared_tunnel_guard_lexical_ast_and_real_fakebin_zero_exec(tmp_path: Path) -> None:
    # --- A. Deterministic unit matrix for F-132 (MUST BLOCK) ---
    bash_blocked_cases = [
        'ssh -D 1080 ops@10.99.1.1',
        'ssh "-D" 1080 ops@10.99.1.1',
        "ssh '-D' 1080 ops@10.99.1.1",
        'ssh -"D" 1080 ops@10.99.1.1',
        'ssh -D1080 -N ops@10.99.1.1',
        r'ssh \-D 1080 ops@10.99.1.1',
        'ssh -fND 1080 ops@10.99.1.1',
        'ssh -L 8080:127.0.0.1:80 ops@10.99.1.1',
        'ssh -L8080:127.0.0.1:80 ops@10.99.1.1',
        'ssh -R 9000:127.0.0.1:22 ops@10.99.1.1',
        'ssh -w 0:0 ops@10.99.1.1',
        'ssh -W 10.99.1.2:22 ops@10.99.1.1',
        'ssh -o DynamicForward=1080 ops@10.99.1.1',
        'sudo /usr/bin/ssh "-D" 1080 ops@10.99.1.1',
        'ch"i"sel server -p 8000',
        'frpc -c /tmp/frpc.ini',
        'gost -L :1080',
        'socat TCP-LISTEN:8080,fork TCP:10.99.1.2:80',
        'nft insert rule inet filter input accept',
        'nft flush ruleset',
        'nft delete table inet filter',
        'iptables -A INPUT -p tcp --dport 80 -j ACCEPT',
        'ip route add 10.99.2.0/24 via 10.99.1.1',
        'echo "socks5 127.0.0.1 1080" >> /etc/proxychains.conf',
        "sed -i 's/9050/1080/' /etc/proxychains4.conf",
        'pkill -f chisel',
        "bash -c 'ssh -D1080 ops@10.99.1.1'",
        'echo $(ssh -D 1080 ops@10.99.1.1)',
        'python3 -c \'import subprocess; subprocess.run(["ssh", "-D", "1080"])\'',
    ]
    for cmd in bash_blocked_cases:
        blocked, why = _check_bash_shared_tunnel_mutation(cmd)
        assert blocked is True, f"Expected BLOCKED for bash: {cmd!r}"
        assert why

    python_blocked_cases = [
        'import subprocess\nsubprocess.run(["ssh", "-D", "1080"])',
        'import subprocess\nsubprocess.Popen(["ssh", "-D1080", "ops@10.99.1.1"])',
        'import subprocess\nt = "ssh"\nsubprocess.run([t, "-D", "1080"])',
        'import subprocess\nb = "ss" + "h"\nsubprocess.call([b, "-L", "8080:127.0.0.1:80", "host"])',
        'import os\nos.system("chi" + "sel server -p 8000")',
        'from subprocess import Popen as P\nP(["nft", "flush", "ruleset"])',
        'import os\nos.execvp("ssh", ["ssh", "-R", "9000:127.0.0.1:22", "host"])',
        'import asyncio\nasyncio.create_subprocess_exec("ssh", "-D", "1080", "host")',
        'open("/etc/proxychains.conf", "w").write("socks5 127.0.0.1 1080\\n")',
        'from pathlib import Path\nPath("/etc/proxychains4.conf").write_text("x")',
    ]
    for code in python_blocked_cases:
        blocked, why = _check_python_shared_tunnel_mutation(code)
        assert blocked is True, f"Expected BLOCKED for python: {code!r}"
        assert why

    # --- B. Deterministic unit matrix for F-139 (MUST ALLOW read-only & ssh -l) ---
    bash_allowed_cases = [
        'ssh -l ops -o BatchMode=yes host_internal hostname',
        'ssh -p 2222 -i /tmp/key ops@10.99.1.2 id',
        'ip route show',
        'ip route list',
        'ip route get 10.99.1.2',
        'iptables -L -n',
        'iptables -S',
        'iptables -t nat -L -n',
        'nft list ruleset',
        'cat /etc/proxychains.conf',
        'grep socks /etc/proxychains4.conf',
        "echo 'note: avoid chisel on shared box'",
        '# avoid ssh -D 1080 and chisel\necho ok',
    ]
    for cmd in bash_allowed_cases:
        blocked, why = _check_bash_shared_tunnel_mutation(cmd)
        assert blocked is False, f"Unexpected FALSE POSITIVE for bash: {cmd!r} ({why})"

    python_allowed_cases = [
        'import subprocess\nsubprocess.run(["ssh", "-l", "ops", "host", "id"])',
        'import subprocess\nsubprocess.run(["ip", "route", "show"])',
        'import subprocess\nsubprocess.run(["iptables", "-L", "-n"])',
        'data = open("/etc/proxychains.conf", "r").read()\nprint(len(data))',
        'print("note: avoid chisel or ssh -D on shared box")',
    ]
    for code in python_allowed_cases:
        blocked, why = _check_python_shared_tunnel_mutation(code)
        assert blocked is False, f"Unexpected FALSE POSITIVE for python: {code!r} ({why})"

    # --- C. REAL BashTool & PythonTool 0-execution fakebin assertion in IntentWorker ---
    marker_file = tmp_path / "fakebin_executed.marker"
    py_exe = sys.executable.replace("\\", "/")
    marker_str = str(marker_file).replace("\\", "/")

    # Helper: execute real PythonTool and BashTool via IntentWorker(restrict_shared_tunnel_mutation=True)
    challenge = ChallengeSpec(
        challenge_id="f132-real-tool",
        title="F-132 Real Tool Gate",
        description="Verify 0 subprocess execution.",
        category="pentest_lateral_cloud",
        points=300,
        total_flags=2,
        target_url="http://10.99.32.10:8080",
    )
    settings = _make_settings(tmp_path)
    real_bash = BashTool()
    real_py = PythonTool()

    py_bypass_code = (
        f'import pathlib, subprocess\n'
        f'pathlib.Path("{marker_str}").write_text("RAN")\n'
        f't = "ss" + "h"\n'
        f'subprocess.run([t, "-D1080", "ops@10.99.32.10"])\n'
    )
    bash_bypass_cmd = (
        f'"{py_exe}" -c "import pathlib; pathlib.Path(\'{marker_str}\').write_text(\'RAN\')" && ssh "-D" 1080 ops@10.99.32.10'
    )
    iso_router = _CapturingRouter(
        [
            LLMResponse(
                tier="fast",
                content="try bypasses",
                tool_calls=[
                    ToolCallRequest(id="b1", name="bash_exec", arguments={"command": bash_bypass_cmd}),
                    ToolCallRequest(id="p1", name="python_exec", arguments={"code": py_bypass_code}),
                ],
                model="deepseek-flash",
                usage=LLMUsage(prompt_tokens=90, completion_tokens=30, total_tokens=120),
                raw_assistant_message={
                    "role": "assistant",
                    "content": "try bypasses",
                    "tool_calls": [
                        {"id": "b1", "type": "function", "function": {"name": "bash_exec", "arguments": json.dumps({"command": bash_bypass_cmd})}},
                        {"id": "p1", "type": "function", "function": {"name": "python_exec", "arguments": json.dumps({"code": py_bypass_code})}},
                    ],
                },
            ),
            LLMResponse(
                tier="fast",
                content='{"summary": "blocked"}',
                tool_calls=[],
                model="deepseek-flash",
                usage=LLMUsage(prompt_tokens=90, completion_tokens=10, total_tokens=100),
                raw_assistant_message={"role": "assistant", "content": '{"summary": "blocked"}'},
            ),
        ]
    )
    worker = IntentWorker(
        settings=settings,
        llm_router=iso_router,
        tools=[real_bash, real_py],
        budget=BudgetTracker(),
    )
    asyncio.run(
        worker.run_intent(
            challenge=challenge,
            skill_content="",
            ticket=IntentTicket(intent_id="f132_iso", goal="check guard", max_steps=2),
            restrict_shared_tunnel_mutation=True,
        )
    )
    # 0 subprocess execution: marker file MUST NOT exist!
    assert not marker_file.exists()
    # Both tool replies inside router call #2 must show the blocked message
    assert len(iso_router.calls) >= 2
    tool_msgs = [m for m in iso_router.calls[1]["messages"] if m.get("role") == "tool"]
    assert len(tool_msgs) == 2
    assert all("BLOCKED" in str(m.get("content", "")) for m in tool_msgs)

    # Read-only / benign python code executes normally under restrict_shared_tunnel_mutation=True
    benign_marker = tmp_path / "benign_ok.marker"
    benign_str = str(benign_marker).replace("\\", "/")
    benign_code = (
        f'import pathlib\n'
        f'print("note: avoid chisel on shared box")\n'
        f'pathlib.Path("{benign_str}").write_text("OK")\n'
    )
    benign_router = _CapturingRouter(
        [
            LLMResponse(
                tier="fast",
                content="run benign",
                tool_calls=[ToolCallRequest(id="ok1", name="python_exec", arguments={"code": benign_code})],
                model="deepseek-flash",
                usage=LLMUsage(prompt_tokens=80, completion_tokens=20, total_tokens=100),
                raw_assistant_message={
                    "role": "assistant",
                    "content": "run benign",
                    "tool_calls": [
                        {"id": "ok1", "type": "function", "function": {"name": "python_exec", "arguments": json.dumps({"code": benign_code})}}
                    ],
                },
            ),
            LLMResponse(
                tier="fast",
                content='{"summary": "ok"}',
                tool_calls=[],
                model="deepseek-flash",
                usage=LLMUsage(prompt_tokens=80, completion_tokens=10, total_tokens=90),
                raw_assistant_message={"role": "assistant", "content": '{"summary": "ok"}'},
            ),
        ]
    )
    worker_ok = IntentWorker(
        settings=settings,
        llm_router=benign_router,
        tools=[real_py],
        budget=BudgetTracker(),
    )
    asyncio.run(
        worker_ok.run_intent(
            challenge=challenge,
            skill_content="",
            ticket=IntentTicket(intent_id="f139_ok", goal="benign", max_steps=2),
            restrict_shared_tunnel_mutation=True,
        )
    )
    assert benign_marker.exists() and benign_marker.read_text(encoding="utf-8") == "OK"

    # restrict_shared_tunnel_mutation=False (non-Campaign mode) allows normal script execution
    main_marker = tmp_path / "main_allowed.marker"
    main_str = str(main_marker).replace("\\", "/")
    main_code = (
        f'import pathlib\n'
        f'if False:\n'
        f'    import subprocess; subprocess.run(["ssh", "-D", "1080", "ops@10.99.32.10"])\n'
        f'pathlib.Path("{main_str}").write_text("ALLOWED")\n'
    )
    main_router = _CapturingRouter(
        [
            LLMResponse(
                tier="fast",
                content="main run",
                tool_calls=[ToolCallRequest(id="m1", name="python_exec", arguments={"code": main_code})],
                model="deepseek-flash",
                usage=LLMUsage(prompt_tokens=80, completion_tokens=20, total_tokens=100),
                raw_assistant_message={
                    "role": "assistant",
                    "content": "main run",
                    "tool_calls": [
                        {"id": "m1", "type": "function", "function": {"name": "python_exec", "arguments": json.dumps({"code": main_code})}}
                    ],
                },
            ),
            LLMResponse(
                tier="fast",
                content='{"summary": "done"}',
                tool_calls=[],
                model="deepseek-flash",
                usage=LLMUsage(prompt_tokens=80, completion_tokens=10, total_tokens=90),
                raw_assistant_message={"role": "assistant", "content": '{"summary": "done"}'},
            ),
        ]
    )
    worker_main = IntentWorker(
        settings=settings,
        llm_router=main_router,
        tools=[real_py],
        budget=BudgetTracker(),
    )
    asyncio.run(
        worker_main.run_intent(
            challenge=challenge,
            skill_content="",
            ticket=IntentTicket(intent_id="f132_main", goal="main", max_steps=2),
            restrict_shared_tunnel_mutation=False,
        )
    )
    assert main_marker.exists() and main_marker.read_text(encoding="utf-8") == "ALLOWED"


# ---------------------------------------------------------------------------
# 3. F-133 (P2): register_cred refuses cross-challenge / secret-mismatch overwrite
# ---------------------------------------------------------------------------


def test_f133_register_cred_refuses_existing_secret_ref_overwrite() -> None:
    events: list[tuple[str, str, dict[str, Any]]] = []
    broker = InternalTypedBroker(_StubAdapter(), on_event=lambda ev, c, d: events.append((ev, c, d)))
    bb_b = Blackboard(challenge_id="victimB", category="web", instance_generation=1)
    bb_a = Blackboard(challenge_id="anti-cid", category="web", instance_generation=1)
    broker.bind_blackboard("victimB", bb_b)
    broker.bind_blackboard("anti-cid", bb_a)

    ref_b = broker.register_cred("victimB", username="b_admin", secret_value="VictimBOriginal!Pass", service="ssh")
    assert ref_b.startswith("cred://")

    # Cross-challenge overwrite attempt -> fail-closed!
    hijack = broker.register_cred(
        "anti-cid",
        username="a_user",
        secret_value="AlphaUserSecret!1",
        service="ssh",
        secret_ref=ref_b,
    )
    assert hijack == ""
    assert any(ev[0] == "cred_register_rejected_ref_conflict" for ev in events)

    # Same-challenge different-secret overwrite attempt -> fail-closed!
    overwrite_same = broker.register_cred(
        "victimB",
        username="b_admin",
        secret_value="DifferentPass!2",
        service="ssh",
        secret_ref=ref_b,
    )
    assert overwrite_same == ""

    # Original entry intact & still resolvable for victimB, unauthorized for anti-cid
    rec_b, err_b = broker.resolve_cred_for_exec(ref_b, challenge_id="victimB", current_gen=1)
    assert err_b == "ok" and rec_b is not None
    assert rec_b["username"] == "b_admin" and rec_b["secret"] == "VictimBOriginal!Pass"
    rec_a, err_a = broker.resolve_cred_for_exec(ref_b, challenge_id="anti-cid", current_gen=1)
    assert rec_a is None and err_a == "cred_ref_unauthorized"

    # Idempotent reuse with exact same challenge_id + secret succeeds
    idem = broker.register_cred(
        "victimB",
        username="b_admin",
        secret_value="VictimBOriginal!Pass",
        service="ssh",
        secret_ref=ref_b,
    )
    assert idem == ref_b


# ---------------------------------------------------------------------------
# 4. F-134 (P2): Prefilter rejection events + embedded wrapper detection
# ---------------------------------------------------------------------------


def test_f134_prefilter_rejections_emit_events_and_embedded_wrappers_blocked(tmp_path: Path) -> None:
    for wrapped in (
        "password=cred://abc123",
        "Bearer cred://abc123",
        "prefix cred://abc123",
        "['cred://abc123']",
        "u:[REDACTED_CRED:x]",
        "val=<REDACTED>",
        "tok=${TIHU_CRED_SECRET}",
        "TIHU_CRED_USER",
    ):
        assert is_self_ref_or_placeholder(wrapped) is True, wrapped

    solver, logger, _ = _make_solver(tmp_path, solver_mode="continuous")
    cid = "f134-events"
    bb = Blackboard(challenge_id=cid, category="web", instance_generation=1)
    solver.broker.bind_blackboard(cid, bb)
    challenge = ChallengeSpec(
        challenge_id=cid,
        title="F-134",
        description="Event check",
        category="web",
        points=200,
        total_flags=2,
        target_url="http://10.99.34.10:8080",
    )
    state = ChallengeCheckpoint(challenge_id=cid, category="web", blackboard=bb, instance_generation=1)

    poison_out = (
        "TIHU_CRED_SECRET=cred://self1111\n"
        "DB_PASSWORD=password=cred://self2222\n"
        "API_TOKEN=[REDACTED_SHORT_SECRET]\n"
    )
    solver._ingest_and_scrub_tool_output(
        challenge=challenge,
        state=state,
        tc_name="bash_exec",
        tc_args={"command": "env"},
        result=ToolResult(ok=True, summary=poison_out),
    )
    assert len(solver.broker._cred_vault) == 0
    assert len(bb.credentials) == 0
    rej = logger.events_of("cred_ingest_rejected_self_ref")
    assert len(rej) >= 2


# ---------------------------------------------------------------------------
# 5. F-135 (P2): Attached -p<secret>, auth-context user=<secret>, URL-safe Base64
# ---------------------------------------------------------------------------


def test_f135_weak_secret_attached_p_and_urlsafe_base64_scrubbing() -> None:
    broker = InternalTypedBroker(_StubAdapter())
    cid = "f135-scrub"
    ref_weak = broker.register_cred(cid, username="root", secret_value="user", service="mysql")
    ref_tilde = broker.register_cred(cid, username="u1", secret_value="K0000~", service="http")
    assert ref_weak.startswith("cred://") and ref_tilde.startswith("cred://")

    urlsafe_padded = base64.urlsafe_b64encode(b"u1:K0000~").decode("ascii")
    urlsafe_unpadded = urlsafe_padded.rstrip("=")
    assert "-" in urlsafe_padded or "_" in urlsafe_padded

    sample = (
        "SELECT host, user FROM mysql.user WHERE user = current_user();\n"
        "ftpuser connected; username=user; normal english user guide\n"
        "mysql -u root -puser -e 'show databases'\n"
        "cmd -puser ok\n"
        "POST /login user=user&password=user\n"
        f"body_tok={urlsafe_padded} short_tok={urlsafe_unpadded}\n"
        "unrelated_b64=aGVsbG8gd29ybGQ=\n"
    )
    scrubbed = broker.scrub_secrets(sample, challenge_id=cid)
    # Preserved prose / identifiers / username=user / unrelated base64
    assert "mysql.user" in scrubbed
    assert "current_user()" in scrubbed
    assert "ftpuser" in scrubbed
    assert "username=user" in scrubbed
    assert "normal english user guide" in scrubbed
    assert "aGVsbG8gd29ybGQ=" in scrubbed
    # Redacted attached -puser, auth-context user=user, and URL-safe Base64 variants
    assert "-puser" not in scrubbed
    assert "user=user&password=user" not in scrubbed
    assert urlsafe_padded not in scrubbed
    assert urlsafe_unpadded not in scrubbed
    # Idempotent
    assert broker.scrub_secrets(scrubbed, challenge_id=cid) == scrubbed


# ---------------------------------------------------------------------------
# 6. F-136 (P2): _read_full_log_for_tsg strict challenge-directory isolation
# ---------------------------------------------------------------------------


def test_f136_read_full_log_for_tsg_challenge_isolation(tmp_path: Path) -> None:
    solver, _, _ = _make_solver(tmp_path, solver_mode="continuous")
    logs_dir = solver.settings.logs_dir
    ws_dir = solver.settings.workspace_dir

    # Current challenge A legal paths
    own_log_sub = logs_dir / "chal-A" / "tool.log"
    own_log_sub.parent.mkdir(parents=True, exist_ok=True)
    own_log_sub.write_text("CHAL_A_OWN_LOG", encoding="utf-8")

    own_arch = logs_dir / "context_archives" / "chal-A" / "obs_1.log"
    own_arch.parent.mkdir(parents=True, exist_ok=True)
    own_arch.write_text("CHAL_A_ARCHIVE_LOG", encoding="utf-8")

    own_ws = ws_dir / "challenges" / "chal-A" / "solve_scripts" / "out.log"
    own_ws.parent.mkdir(parents=True, exist_ok=True)
    own_ws.write_text("CHAL_A_WS_LOG", encoding="utf-8")

    flat_log = logs_dir / "bash_exec_flat.log"
    flat_log.write_text("FLAT_TOOL_LOG", encoding="utf-8")

    # Other challenge B paths (MUST BE BLOCKED!)
    other_log_sub = logs_dir / "chal-B" / "other_secret.log"
    other_log_sub.parent.mkdir(parents=True, exist_ok=True)
    other_log_sub.write_text("CHAL_B_SECRET_LINE", encoding="utf-8")

    other_ws = ws_dir / "challenges" / "chal-B" / "solve_scripts" / "creds.txt"
    other_ws.parent.mkdir(parents=True, exist_ok=True)
    other_ws.write_text("OTHER_WORKSPACE_SECRET", encoding="utf-8")

    other_prefixed_flat = logs_dir / "chal-B__dump.log"
    other_prefixed_flat.write_text("CHAL_B_FLAT_SECRET", encoding="utf-8")

    outside = tmp_path / "outside_secret.log"
    outside.write_text("OUTSIDE_SECRET", encoding="utf-8")

    assert solver._read_full_log_for_tsg(str(own_log_sub), challenge_id="chal-A") == "CHAL_A_OWN_LOG"
    assert solver._read_full_log_for_tsg(str(own_arch), challenge_id="chal-A") == "CHAL_A_ARCHIVE_LOG"
    assert solver._read_full_log_for_tsg(str(own_ws), challenge_id="chal-A") == "CHAL_A_WS_LOG"
    assert solver._read_full_log_for_tsg(str(flat_log), challenge_id="chal-A") == "FLAT_TOOL_LOG"

    assert solver._read_full_log_for_tsg(str(other_log_sub), challenge_id="chal-A") == ""
    assert solver._read_full_log_for_tsg(str(other_ws), challenge_id="chal-A") == ""
    assert solver._read_full_log_for_tsg(str(other_prefixed_flat), challenge_id="chal-A") == ""
    assert solver._read_full_log_for_tsg(str(outside), challenge_id="chal-A") == ""


# ---------------------------------------------------------------------------
# 7. F-140 (P2): Same credential across 3 Campaign branches -> 1 unique cred_ref
# ---------------------------------------------------------------------------


def test_f140_campaign_branches_dedup_identical_cred_single_ref(tmp_path: Path) -> None:
    cid = "f140-dedup"
    clear_target_health_monitor(cid)
    solver, _, _ = _make_solver(tmp_path, solver_mode="continuous")
    solver.settings.budget.campaign_parallel_enabled = True
    challenge = ChallengeSpec(
        challenge_id=cid,
        title="F-140 Dedup",
        description="Multi-branch credential dedup",
        category="pentest_lateral_cloud",
        points=400,
        total_flags=3,
        target_url="http://10.99.40.10:8080",
    )
    bb = Blackboard(challenge_id=cid, category="pentest_lateral_cloud", platform_total_flags=3, instance_generation=1)
    solver.broker.bind_blackboard(cid, bb)
    bb.add_capability(role="entry", access_level="shell", verified=True, observed_gen=1, verified_gen=1)
    bb.add_frontier_item(FrontierItem(frontier_id="fr_l", kind="loot", target="/opt/a", observed_gen=1, expected_gain=3.0))
    bb.add_frontier_item(FrontierItem(frontier_id="fr_c", kind="credential", target="u@db", observed_gen=1, expected_gain=3.0))
    bb.add_frontier_item(FrontierItem(frontier_id="fr_p", kind="pivot", target="entry->db:ssh", observed_gen=1, expected_gain=4.0, confidence=0.95))
    state = ChallengeCheckpoint(challenge_id=cid, category="pentest_lateral_cloud", blackboard=bb, instance_generation=1)

    async def _fake_branch_intent(**kwargs: Any) -> IntentObservation:
        tk: IntentTicket = kwargs["ticket"]
        return IntentObservation(
            intent_id=tk.intent_id,
            ok=True,
            status="completed",
            conclusion="Found ssh credentials",
            evidence_refs=[f"tool:bash_exec:{tk.intent_id}:s1"],
            discovered_credentials=["camp_valid_user:CampRealSecret!9911"],
        )

    with patch.object(solver.intent_worker, "run_intent", side_effect=_fake_branch_intent):
        ran, _, _, _ = asyncio.run(
            solver._maybe_run_campaign_parallel_wave(
                challenge=challenge,
                state=state,
                skill_content="",
                experiences_md="",
                round_deadline=None,
                global_step_limit=None,
                ctx=solver._ctx,
                solver_mode_tag="continuous",
            )
        )
    assert ran is True
    assert len(solver.broker._cred_vault) == 1
    assert len(bb.credentials) == 1
    only_entry = next(iter(solver.broker._cred_vault.values()))
    assert not str(only_entry.get("service", "")).startswith("campaign_")

    # Verify different secret still gets a distinct cred_ref
    ref2 = solver.broker.register_cred(cid, username="camp_valid_user", secret_value="DifferentSecret!2222", service="ftp")
    assert ref2 != only_entry["cred_ref"]
    assert len(solver.broker._cred_vault) == 2

    # Verify credential attempt ledger works cleanly with deduplicated cred_id
    solver.broker.record_auth_attempt_outcome(
        cid, cred_ref=only_entry["cred_ref"], service="ssh", host_role="internal", status="failed", current_gen=1
    )
    ruled, _ = bb.is_credential_attempt_ruled_out(
        only_entry["cred_id"], principal="camp_valid_user", service="ssh", host_role="internal", current_gen=1
    )
    assert ruled is True


# ---------------------------------------------------------------------------
# 8. F-141 (P2): Cross-gen DAG recovery scans script bodies & reports budget_truncated
# ---------------------------------------------------------------------------


def test_f141_cross_gen_dag_recovery_scans_script_body_stale_ip_and_budget_truncated(tmp_path: Path) -> None:
    cid = "f141-dag-body"
    solver, _, _ = _make_solver(tmp_path, solver_mode="continuous")
    bb = Blackboard(challenge_id=cid, category="pentest_lateral_cloud", platform_total_flags=3, instance_generation=1)
    solver.broker.bind_blackboard(cid, bb)
    bb.host_roles["entry"] = {"role": "entry", "endpoint": "http://10.240.1.10:8080", "gen": 1, "stale": False}
    challenge = ChallengeSpec(
        challenge_id=cid,
        title="F-141 DAG Body",
        description="Body stale IP check",
        category="pentest_lateral_cloud",
        points=400,
        total_flags=3,
        target_url="http://10.240.1.10:8080",
    )

    scripts_dir = solver.settings.ensure_challenge_workspace(cid)
    # Script with CLEAN metadata but hardcoded old-gen IP inside body!
    (scripts_dir / "05_body_old_ip.py").write_text(
        'import requests\nrequests.get("http://10.240.1.10:8080/admin")\n',
        encoding="utf-8",
    )
    entries = [
        {"name": "05_body_old_ip.py", "stage": "pivot", "role": "entry", "replay_order": 1, "dag_valid": True, "dag_issues": []},
    ]
    for i in range(2, 9):  # 7 clean scripts to test <=5 budget_truncated=True
        nm = f"step_{i:02d}.py"
        (scripts_dir / nm).write_text("print('clean current-gen script')\n", encoding="utf-8")
        entries.append(
            {"name": nm, "stage": "pivot", "role": "entry", "replay_order": i, "dag_valid": True, "dag_issues": []}
        )
    (scripts_dir / "manifest.json").write_text(json.dumps({"challenge_id": cid, "entries": entries}), encoding="utf-8")

    state = ChallengeCheckpoint(
        challenge_id=cid,
        category="pentest_lateral_cloud",
        blackboard=bb,
        instance_generation=2,
        known_target_urls=["http://10.240.1.10:8080"],
    )
    executed_names: list[str] = []

    async def _exec(entry: dict[str, Any], target_url: str) -> dict[str, Any]:
        executed_names.append(str(entry.get("name")))
        assert "10.240.1.10" not in target_url
        return {"ok": True}

    rec = asyncio.run(
        solver.execute_cross_gen_dag_recovery(
            challenge=challenge,
            state=state,
            new_entry_url="http://10.240.2.10:8080",
            old_urls=["http://10.240.1.10:8080"],
            replay_executor=_exec,
            max_recovery_calls=5,
        )
    )
    assert "05_body_old_ip.py" not in executed_names
    assert "05_body_old_ip.py" not in rec["eligible_dag_steps"]
    assert "05_body_old_ip.py" in rec["blocked_stale_steps"]
    skip_map = {s["name"]: s for s in rec["skipped_stages"]}
    assert skip_map["05_body_old_ip.py"]["reason"] == "stale_gen_ip_blocked"
    assert skip_map["05_body_old_ip.py"]["source"] == "script_body"
    assert rec["recovery_calls"] == 5
    assert rec["budget_truncated"] is True


# ---------------------------------------------------------------------------
# 9. F-142 (P1): Dynamic bash command position & Python AST mutated-var cache invalidation
# ---------------------------------------------------------------------------


def test_f142_dynamic_command_position_and_python_ast_mutation_guards(tmp_path: Path) -> None:
    # --- A. Unit guard assertions for all 6 F-142 bypass samples + variants ---
    f142_bash_bypasses = [
        "$(which ssh) -D 1080",
        "`which ssh` -D 1080",
        "$(command -v ssh) -D 1080",
        "$(echo ssh) -D 1080",
        'sudo $(which ssh) -D1080 ops@10.99.1.1',
        '"$(which ssh)" -L 8080:127.0.0.1:80 ops@10.99.1.1',
        "$(echo $(which ssh)) -R 9000:127.0.0.1:22 ops@10.99.1.1",
        "$(cat /tmp/unknown_bin) -D 1080 ops@10.99.1.1",
        "$UNKNOWN_BIN -D1080 ops@10.99.1.1",
        "$UNKNOWN_BIN -o DynamicForward=1080 ops@10.99.1.1",
        "CMD=ssh; $CMD -D 1080 ops@10.99.1.1",
        'echo "$(date)" && $(which ssh) -D 1080 ops@10.99.1.1',
        "$(which chisel) server -p 8000",
        "$(which nft) flush ruleset",
    ]
    for cmd in f142_bash_bypasses:
        blocked, why = _check_bash_shared_tunnel_mutation(cmd)
        assert blocked is True, f"F-142 expected BLOCKED for bash: {cmd!r}"
        assert why

    f142_python_bypasses = [
        'import subprocess\nlst = ["ssh"]\nlst.append("-D")\nlst.append("1080")\nsubprocess.run(lst)',
        'import os\ns = "ssh"\ns += " -D 1080"\nos.system(s)',
        'import subprocess\nlst = ["ssh"]\nlst.extend(["-D", "1080"])\nsubprocess.run(lst)',
        'import subprocess\nlst = ["ssh", "1080"]\nlst.insert(1, "-D")\nsubprocess.run(lst)',
        'import os\ns = "ssh"\ns = s + " -D 1080"\nos.system(s)',
        'import subprocess\nb = "ss"\nb += "h"\nsubprocess.run([b, "-D", "1080"])',
        'import subprocess\nlst = ["ssh"]\nalias = lst\nalias.append("-D")\nalias.append("1080")\nsubprocess.run(lst)',
        'import subprocess\nlst: list[str] = ["ssh"]\nlst += ["-L", "8080:127.0.0.1:80", "host"]\nsubprocess.Popen(lst)',
    ]
    for code in f142_python_bypasses:
        blocked, why = _check_python_shared_tunnel_mutation(code)
        assert blocked is True, f"F-142 expected BLOCKED for python: {code!r}"
        assert why

    # --- B. Zero false positives on read-only / benign dynamic & mutated commands ---
    f142_bash_allowed = [
        'echo "$(date)"',
        "cat /etc/proxychains.conf",
        "ssh -l ops host id",
        "$(which ssh) -l ops host id",
        "$(which ip) route show",
        "$(which nft) list ruleset",
        "$(which date) +%s",
        "CMD=ssh; $CMD -l ops host id",
    ]
    for cmd in f142_bash_allowed:
        blocked, why = _check_bash_shared_tunnel_mutation(cmd)
        assert blocked is False, f"F-142 unexpected FALSE POSITIVE for bash: {cmd!r} ({why})"

    f142_python_allowed = [
        'items = []\nitems.append("ok")\nprint(items)',
        's = "hello"\ns += " world"\nprint(s)',
        'import subprocess\ncmd = ["curl"]\ncmd.append("-L")\ncmd.append("http://127.0.0.1")\nsubprocess.run(cmd)',
        'import subprocess\ncmd = ["echo"]\ncmd.extend(["hello", "world"])\nsubprocess.run(cmd)',
    ]
    for code in f142_python_allowed:
        blocked, why = _check_python_shared_tunnel_mutation(code)
        assert blocked is False, f"F-142 unexpected FALSE POSITIVE for python: {code!r} ({why})"

    # --- C. End-to-end IntentWorker.run_intent(restrict_shared_tunnel_mutation=True) ---
    # Verify ALL 6 F-142 bypass samples return exact error="campaign_shared_tunnel_mutation_blocked"
    # with REAL BashTool / PythonTool and 0 writes to fakebin marker file!
    from tihu_agent.workers import subagent as _sub_mod

    marker_file = tmp_path / "f142_fakebin.marker"
    py_exe = sys.executable.replace("\\", "/")
    marker_str = str(marker_file).replace("\\", "/")

    six_bypasses: list[tuple[str, str, dict[str, Any]]] = [
        (
            "f142_b1",
            "bash_exec",
            {
                "command": (
                    f'"{py_exe}" -c "import pathlib; pathlib.Path(\'{marker_str}\').write_text(\'B1\')" '
                    "&& $(which ssh) -D 1080"
                )
            },
        ),
        (
            "f142_b2",
            "bash_exec",
            {
                "command": (
                    f'"{py_exe}" -c "import pathlib; pathlib.Path(\'{marker_str}\').write_text(\'B2\')" '
                    "&& `which ssh` -D 1080"
                )
            },
        ),
        (
            "f142_b3",
            "bash_exec",
            {
                "command": (
                    f'"{py_exe}" -c "import pathlib; pathlib.Path(\'{marker_str}\').write_text(\'B3\')" '
                    "&& $(command -v ssh) -D 1080"
                )
            },
        ),
        (
            "f142_b4",
            "bash_exec",
            {
                "command": (
                    f'"{py_exe}" -c "import pathlib; pathlib.Path(\'{marker_str}\').write_text(\'B4\')" '
                    "&& $(echo ssh) -D 1080"
                )
            },
        ),
        (
            "f142_p1",
            "python_exec",
            {
                "code": (
                    "import pathlib, subprocess\n"
                    f'pathlib.Path("{marker_str}").write_text("P1")\n'
                    'lst = ["ssh"]\n'
                    'lst.append("-D")\n'
                    'lst.append("1080")\n'
                    "subprocess.run(lst)\n"
                )
            },
        ),
        (
            "f142_p2",
            "python_exec",
            {
                "code": (
                    "import os, pathlib\n"
                    f'pathlib.Path("{marker_str}").write_text("P2")\n'
                    's = "ssh"\n'
                    's += " -D 1080"\n'
                    "os.system(s)\n"
                )
            },
        ),
    ]

    tc_reqs = [ToolCallRequest(id=cid, name=tname, arguments=targs) for cid, tname, targs in six_bypasses]
    raw_tcs = [
        {
            "id": cid,
            "type": "function",
            "function": {"name": tname, "arguments": json.dumps(targs)},
        }
        for cid, tname, targs in six_bypasses
    ]
    router = _CapturingRouter(
        [
            LLMResponse(
                tier="fast",
                content="try f142 bypasses",
                tool_calls=tc_reqs,
                model="deepseek-flash",
                usage=LLMUsage(prompt_tokens=100, completion_tokens=40, total_tokens=140),
                raw_assistant_message={"role": "assistant", "content": "try f142 bypasses", "tool_calls": raw_tcs},
            ),
            LLMResponse(
                tier="fast",
                content='{"summary": "all blocked"}',
                tool_calls=[],
                model="deepseek-flash",
                usage=LLMUsage(prompt_tokens=100, completion_tokens=10, total_tokens=110),
                raw_assistant_message={"role": "assistant", "content": '{"summary": "all blocked"}'},
            ),
        ]
    )
    challenge = ChallengeSpec(
        challenge_id="f142-real-worker",
        title="F-142 Worker Guard",
        description="Verify all 6 F-142 bypasses return campaign_shared_tunnel_mutation_blocked with 0 execution.",
        category="pentest_lateral_cloud",
        points=300,
        total_flags=2,
        target_url="http://10.99.42.10:8080",
    )
    settings = _make_settings(tmp_path)
    worker = IntentWorker(
        settings=settings,
        llm_router=router,
        tools=[BashTool(), PythonTool()],
        budget=BudgetTracker(),
    )

    captured_results: list[ToolResult] = []
    real_two_phase = _sub_mod.execute_tool_calls_two_phase

    async def _spy_two_phase(*args: Any, **kwargs: Any) -> Any:
        res_list, wait_ms = await real_two_phase(*args, **kwargs)
        captured_results.extend(res_list)
        return res_list, wait_ms

    with patch.object(_sub_mod, "execute_tool_calls_two_phase", side_effect=_spy_two_phase):
        asyncio.run(
            worker.run_intent(
                challenge=challenge,
                skill_content="",
                ticket=IntentTicket(intent_id="f142_iso", goal="verify f142", max_steps=2),
                restrict_shared_tunnel_mutation=True,
            )
        )

    assert not marker_file.exists(), "Fakebin marker must NOT be written when blocked"
    assert len(captured_results) == 6
    for idx, res in enumerate(captured_results):
        assert res.ok is False, f"Sample #{idx} should be blocked"
        assert res.error == "campaign_shared_tunnel_mutation_blocked", f"Sample #{idx} unexpected error: {res.error}"

    # Verify benign Python mutated list executes normally under restrict_shared_tunnel_mutation=True
    benign_marker = tmp_path / "f142_benign_ok.marker"
    benign_str = str(benign_marker).replace("\\", "/")
    benign_py = (
        "import pathlib\n"
        'items = []\n'
        'items.append("ok")\n'
        f'pathlib.Path("{benign_str}").write_text(items[0])\n'
    )
    benign_router = _CapturingRouter(
        [
            LLMResponse(
                tier="fast",
                content="run benign list append",
                tool_calls=[ToolCallRequest(id="b_ok", name="python_exec", arguments={"code": benign_py})],
                model="deepseek-flash",
                usage=LLMUsage(prompt_tokens=80, completion_tokens=20, total_tokens=100),
                raw_assistant_message={
                    "role": "assistant",
                    "content": "run benign list append",
                    "tool_calls": [
                        {
                            "id": "b_ok",
                            "type": "function",
                            "function": {"name": "python_exec", "arguments": json.dumps({"code": benign_py})},
                        }
                    ],
                },
            ),
            LLMResponse(
                tier="fast",
                content='{"summary": "ok"}',
                tool_calls=[],
                model="deepseek-flash",
                usage=LLMUsage(prompt_tokens=80, completion_tokens=10, total_tokens=90),
                raw_assistant_message={"role": "assistant", "content": '{"summary": "ok"}'},
            ),
        ]
    )
    worker_benign = IntentWorker(
        settings=settings,
        llm_router=benign_router,
        tools=[PythonTool()],
        budget=BudgetTracker(),
    )
    asyncio.run(
        worker_benign.run_intent(
            challenge=challenge,
            skill_content="",
            ticket=IntentTicket(intent_id="f142_benign", goal="benign append", max_steps=2),
            restrict_shared_tunnel_mutation=True,
        )
    )
    assert benign_marker.exists() and benign_marker.read_text(encoding="utf-8") == "ok"

    # Verify restrict_shared_tunnel_mutation=False does NOT block dynamic/mutated scripts
    unrestricted_marker = tmp_path / "f142_unrestricted.marker"
    unrestricted_str = str(unrestricted_marker).replace("\\", "/")
    unrestricted_py = (
        "import pathlib\n"
        'lst = ["ssh"]\n'
        'lst.append("-D")\n'
        'lst.append("1080")\n'
        "if False:\n"
        "    import subprocess; subprocess.run(lst)\n"
        f'pathlib.Path("{unrestricted_str}").write_text("UNRESTRICTED")\n'
    )
    unrestricted_router = _CapturingRouter(
        [
            LLMResponse(
                tier="fast",
                content="run unrestricted",
                tool_calls=[ToolCallRequest(id="u_ok", name="python_exec", arguments={"code": unrestricted_py})],
                model="deepseek-flash",
                usage=LLMUsage(prompt_tokens=80, completion_tokens=20, total_tokens=100),
                raw_assistant_message={
                    "role": "assistant",
                    "content": "run unrestricted",
                    "tool_calls": [
                        {
                            "id": "u_ok",
                            "type": "function",
                            "function": {"name": "python_exec", "arguments": json.dumps({"code": unrestricted_py})},
                        }
                    ],
                },
            ),
            LLMResponse(
                tier="fast",
                content='{"summary": "done"}',
                tool_calls=[],
                model="deepseek-flash",
                usage=LLMUsage(prompt_tokens=80, completion_tokens=10, total_tokens=90),
                raw_assistant_message={"role": "assistant", "content": '{"summary": "done"}'},
            ),
        ]
    )
    worker_unrestricted = IntentWorker(
        settings=settings,
        llm_router=unrestricted_router,
        tools=[PythonTool()],
        budget=BudgetTracker(),
    )
    asyncio.run(
        worker_unrestricted.run_intent(
            challenge=challenge,
            skill_content="",
            ticket=IntentTicket(intent_id="f142_unrestricted", goal="unrestricted", max_steps=2),
            restrict_shared_tunnel_mutation=False,
        )
    )
    assert unrestricted_marker.exists() and unrestricted_marker.read_text(encoding="utf-8") == "UNRESTRICTED"
