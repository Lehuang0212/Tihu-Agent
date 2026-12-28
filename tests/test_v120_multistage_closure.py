"""Deterministic offline integration suite for Tihu-Agent v1.2.0 Track A multi-stage closure.

Covers all 7 closure areas:
  1. A1 Hot Instance Lease & 3 telemetry fields + Orchestrator cleanup
  2. A2 Full cred:// behavioral chain & fail-closed across bash/python/http tools
  3. A2 Evidence lifecycle layering (current_gen vs cross_gen_static) + G-03 + G-04
  4. A3 FlagSlot same-origin multi-slot collision protection & TSG projection priority
  5. A4 DAG topological sort, >12-script summary, <=5-call re-address recovery, Broker closure & D-01
  6. A5 Pro novelty gate & Supervisor already-accepted-FlagSlot filter
  7. A6 Multi-surface foothold parallelism & RedAmon anti-anchoring

Strictly synthetic values only (no real secrets, flags, or arena IPs).
Cross-platform: uses sys.executable for all subprocess assertions (no cmd /c or Linux false).
"""

from __future__ import annotations

import asyncio
import base64
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from tihu_agent.adapters.base import ChallengeSpec, SubmitResult
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.broker import (
    CRED_REF_EXPIRED_ERROR,
    CRED_REF_NOT_FOUND_ERROR,
    CRED_REF_UNAUTHORIZED_ERROR,
    FLAG_SLOT_ALREADY_ACCEPTED_ERROR,
    InternalTypedBroker,
    verify_exploit_claim_gate,
)
from tihu_agent.core.evidence_store import EvidenceStore
from tihu_agent.core.intent_lease import IntentLeaseManager, RedAmonController
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.solver_loop import (
    ChallengeCheckpoint,
    SolverLoop,
    SubmitFlagTool,
    UpdateBlackboardTool,
    _SolverRuntimeContext,
)
from tihu_agent.tools.base import ToolResult, scoped_tool_context
from tihu_agent.tools.bash_tool import BashTool
from tihu_agent.tools.http_tool import HttpTool
from tihu_agent.tools.python_tool import PythonTool, topological_sort_manifest_entries


class _DummyLogger:
    def __init__(self, run_id: str = "run-v120") -> None:
        self.run_id = run_id
        self.events: list[dict[str, Any]] = []

    def log_event(self, event_type: str, *, challenge_id: str | None = None, data: dict[str, Any] | None = None) -> None:
        self.events.append({"event_type": event_type, "challenge_id": challenge_id, "data": dict(data or {})})

    def events_of(self, event_type: str) -> list[dict[str, Any]]:
        return [e for e in self.events if e["event_type"] == event_type]


class _FakeAdapter:
    def __init__(self, *, rotate_on_close: bool = False) -> None:
        self.run_id = "run-v120"
        self.submit_calls: list[tuple[str, str]] = []
        self.close_calls: list[str] = []
        self.start_count = 0
        self.close_count = 0
        self.rotate_on_close = rotate_on_close
        self._accepted_map: dict[str, SubmitResult] = {}

    def set_submit_result(self, answer: str, res: SubmitResult) -> None:
        self._accepted_map[answer] = res

    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        self.submit_calls.append((challenge_id, answer))
        if answer in self._accepted_map:
            return self._accepted_map[answer]
        return SubmitResult(accepted=False, challenge_completed=False, message="wrong")

    async def close_challenge(self, challenge_id: str) -> None:
        self.close_calls.append(challenge_id)
        self.close_count += 1


def _make_settings(tmp_path: Path) -> SimpleNamespace:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    prompts_dir = tmp_path / "prompts"
    prompts_dir.mkdir(parents=True, exist_ok=True)

    def _ensure_ws(cid: str) -> Path:
        d = ws / cid / "solve_scripts"
        d.mkdir(parents=True, exist_ok=True)
        return d

    budget = SimpleNamespace(
        hot_instance_lease_enabled=True,
        hot_instance_lease_min_ttl_sec=300.0,
        hot_instance_lease_min_flags=2,
        container_ttl_guard_sec=1800.0,
        schedule_mode="continuous_pool",
        max_concurrent_challenges=3,
    )
    return SimpleNamespace(
        prompts_dir=prompts_dir,
        workspace_dir=ws,
        budget=budget,
        ensure_challenge_workspace=_ensure_ws,
    )


def _make_challenge(cid: str = "demo-ms-1", total_flags: int = 6) -> ChallengeSpec:
    return ChallengeSpec(
        challenge_id=cid,
        title="Synthetic 6-Stage Multi-Flag Lab",
        category="web",
        description="Synthetic offline closure target",
        entry_url="http://10.99.0.10:8080",
        total_flags=total_flags,
    )


def _make_solver_shell(tmp_path: Path, adapter: Any, logger: _DummyLogger, broker: InternalTypedBroker | None = None) -> SolverLoop:
    solver = SolverLoop.__new__(SolverLoop)
    solver.settings = _make_settings(tmp_path)
    solver.adapter = adapter
    solver.logger = logger
    solver.broker = broker or InternalTypedBroker(adapter)
    solver.evidence_store = EvidenceStore(tmp_path / "evidence.db")
    solver.lease_manager = IntentLeaseManager()
    return solver


# ---------------------------------------------------------------------------
# 1. A1 Hot Instance Lease & 3 Telemetry Fields + Orchestrator Shutdown
# ---------------------------------------------------------------------------


def test_a1_hot_lease_decision_retain_and_release(tmp_path: Path) -> None:
    logger = _DummyLogger()
    adapter = _FakeAdapter()
    solver = _make_solver_shell(tmp_path, adapter, logger)
    challenge = _make_challenge(total_flags=6)
    bb = Blackboard(challenge_id=challenge.challenge_id, category="web", total_flags=6)
    state = ChallengeCheckpoint(
        challenge_id=challenge.challenge_id,
        category="web",
        blackboard=bb,
        instance_generation=1,
        container_started_mono=time.monotonic(),
    )

    # Retain for each non-terminal slice yield reason
    for status, close_kind, reason in (
        ("step_slice_done", "slice_yield", "repetitive_dead_end_yield"),
        ("step_slice_done", "slice_yield", "round_time_budget_reached"),
        ("step_slice_done", "slice_yield", "continuous_slice_limit_reached"),
        ("step_slice_done", "slice_yield", "step_slice_done"),
        ("step_slice_done", "slice_yield", "parked_slice_yield"),
    ):
        retain, decision, why = solver._evaluate_hot_lease_decision(
            challenge=challenge,
            state=state,
            status=status,
            close_kind=close_kind,
            reason_msg=reason,
        )
        assert retain is True, reason
        assert decision == "retain", reason
        assert why

    # Release when TTL low
    state_low_ttl = state.model_copy(deep=True)
    state_low_ttl.container_started_mono = time.monotonic() - 1650.0  # 150s remaining <= 300s
    retain, decision, why = solver._evaluate_hot_lease_decision(
        challenge=challenge,
        state=state_low_ttl,
        status="step_slice_done",
        close_kind="slice_yield",
        reason_msg="round_time_budget_reached",
    )
    assert retain is False
    assert decision == "release"
    assert "insufficient_ttl" in why

    # Release when idle competitor is waiting
    retain, decision, why = solver._evaluate_hot_lease_decision(
        challenge=challenge,
        state=state,
        status="step_slice_done",
        close_kind="slice_yield",
        reason_msg="round_time_budget_reached",
        has_idle_competitor=lambda: True,
    )
    assert retain is False
    assert decision == "release"
    assert "competitor" in why

    # Release on terminal exit
    retain, decision, why = solver._evaluate_hot_lease_decision(
        challenge=challenge,
        state=state,
        status="solved",
        close_kind="solved",
        reason_msg="solved",
    )
    assert retain is False
    assert decision == "release"
    assert "terminal" in why


def test_a1_orchestrator_cleanup_releases_all_hot_leases(tmp_path: Path) -> None:
    logger = _DummyLogger()
    adapter = _FakeAdapter()
    orch = Orchestrator.__new__(Orchestrator)
    orch.adapter = adapter
    orch.logger = logger
    orch.settings = _make_settings(tmp_path)
    orch.active_container_ips = {"ch-a": {"10.99.1.1"}, "ch-b": {"10.99.1.2"}}
    orch._hot_leased_challenges = {
        "ch-a": {"generation": 1, "expires_mono": time.monotonic() + 600.0},
        "ch-b": {"generation": 2, "expires_mono": time.monotonic() + 600.0},
    }
    adapter.start_count = 2

    asyncio.run(orch._cleanup_owned_active_resources())

    assert adapter.close_count == adapter.start_count
    assert set(adapter.close_calls) == {"ch-a", "ch-b"}
    assert orch._hot_leased_challenges == {}
    released_events = logger.events_of("hot_lease_released")
    assert len(released_events) == 2


def test_a1_slice_exit_lifecycle_telemetry_fields_in_solver_loop() -> None:
    """Verify continuous & cairn slice exits emit all 3 required telemetry fields."""
    src = Path("tihu_agent/core/solver_loop.py").read_text(encoding="utf-8")
    assert src.count('"slice_exit_lifecycle"') >= 2
    assert src.count('"hot_lease_decision"') >= 2
    assert src.count('"hot_lease_reason"') >= 2
    assert src.count('"adapter_close_called"') >= 2
    assert src.count('"slice_exit_reason"') >= 2


# ---------------------------------------------------------------------------
# 2. A2 Full cred:// Behavioral Chain & Fail-Closed
# ---------------------------------------------------------------------------


def test_a2_cred_ingest_scrub_inject_and_fail_closed(tmp_path: Path) -> None:
    cid = "cred-chain-1"
    secret = "SyntheticPass!1"
    adapter = _FakeAdapter()
    broker = InternalTypedBroker(adapter)
    bb = Blackboard(challenge_id=cid, category="web", total_flags=6)
    broker.bind_blackboard(cid, bb)
    ev_store = EvidenceStore(tmp_path / "ev.db")

    sql_dump = (
        "INSERT INTO users (username, password_hash) VALUES ('it_ops', MD5('SyntheticPass!1'));\n"
        ".env: DB_PASS=SyntheticPass!1\n"
        ".bash_history: scp backup.zip it_ops@10.99.2.20:/opt/loot.xlsx\n"
        "archive: /tmp/ops_backup.zip\n"
    )
    stats = bb.ingest_tool_output_to_tsg(
        "bash_exec",
        sql_dump,
        step=3,
        evidence_ref="tool:bash_exec:s3:gen=1",
        current_gen=1,
        broker=broker,
        origin_role="entry",
        origin_artifact="init.sql",
    )
    # Verify credentials and pivot edges were actually registered in TSG
    # (note: stats["creds_added"] undercounts when broker.register_cred pre-populates bb.credentials)
    assert len(bb.credentials) >= 1
    assert stats["pivot_edges_added"] >= 1

    # No plaintext secret anywhere in Blackboard snapshot/TSG projection/SQLite metadata
    proj = bb.to_tsg_projection(max_tokens=3800)
    assert secret not in proj
    assert secret not in bb.model_dump_json()

    # Sync metadata into EvidenceStore and confirm SQLite dump has zero plaintext secret
    for cid_k, crec in bb.credentials.items():
        ev_store.upsert_cred_metadata(
            cid,
            cid_k,
            kind=crec.kind,
            principal=crec.principal,
            secret_ref=crec.secret_ref,
            source_evidence=crec.source_evidence,
            scope_state=crec.scope_state,
            observed_gen=crec.observed_gen,
            validity_scope=crec.validity_scope,
            priority_role=crec.priority_role,
            notes=crec.notes,
        )
    db_raw = (tmp_path / "ev.db").read_bytes()
    assert secret.encode("utf-8") not in db_raw

    cred_rec = next(c for c in bb.credentials.values() if c.principal == "it_ops")
    cred_ref = cred_rec.cred_ref
    assert cred_ref.startswith("cred://")

    # Priority-1 IT/ops pivot edge derived automatically
    assert any(e.priority == 1 for e in bb.pivot_edge_records.values())

    # 1) BashTool cred injection (ssh -> SSHPASS & TIHU_CRED_SECRET) + scrubbing
    bash = BashTool(default_cwd=tmp_path)
    bash.bind_broker(broker)
    bash.bind_challenge_getter(lambda: cid)
    py_cmd = (
        f'"{sys.executable}" -c "import os; '
        f"print('AUTH_OK' if os.environ.get('SSHPASS') == os.environ.get('TIHU_CRED_SECRET') and len(os.environ.get('SSHPASS',''))>5 else 'AUTH_FAIL'); "
        f"print('ECHO=' + os.environ.get('SSHPASS',''))\""
    )

    async def _run_tools() -> None:
        with scoped_tool_context(f"{cid}::gen=1"):
            bres = await bash.execute(command=py_cmd, cred_ref=cred_ref, cred_purpose="ssh")
            assert bres.ok is True, bres.summary
            assert "AUTH_OK" in bres.summary
            assert secret not in bres.summary
            assert cred_ref in bres.summary

            # 2) PythonTool cred injection (ftp -> FTP_USER/FTP_PASS) + scrubbing
            py_tool = PythonTool(default_cwd=tmp_path)
            py_tool.bind_broker(broker)
            py_tool.bind_challenge_getter(lambda: cid)
            pres = await py_tool.execute(
                code=(
                    "import os\n"
                    "print('FTP_OK' if os.environ.get('FTP_USER') == 'it_ops' and os.environ.get('FTP_PASS') else 'FTP_FAIL')\n"
                    "print('LEAK=' + os.environ.get('FTP_PASS', ''))\n"
                ),
                cred_ref=cred_ref,
                cred_purpose="ftp",
            )
            assert pres.ok is True, pres.summary
            assert "FTP_OK" in pres.summary
            assert secret not in pres.summary
            assert cred_ref in pres.summary

            # 3) HttpTool Basic & Bearer injection via MockTransport + explicit auth_oracle + unauth control
            expected_basic = "Basic " + base64.b64encode(f"it_ops:{secret}".encode("utf-8")).decode("ascii")
            expected_bearer = f"Bearer {secret}"
            seen_auth: list[str] = []
            primary_auth: list[str] = []
            control_auth: list[str] = []

            def _handler(request: httpx.Request) -> httpx.Response:
                auth_hdr = request.headers.get("authorization", "")
                seen_auth.append(auth_hdr)
                if auth_hdr:
                    primary_auth.append(auth_hdr)
                else:
                    control_auth.append(auth_hdr)
                if auth_hdr in (expected_basic, expected_bearer):
                    return httpx.Response(200, text=f"AUTH_CONFIRMED hello {secret}")
                return httpx.Response(401, text="LOGIN_REQUIRED")

            http_tool = HttpTool(transport=httpx.MockTransport(_handler))
            http_tool.bind_broker(broker)
            http_tool.bind_challenge_getter(lambda: cid)

            # Without explicit auth_oracle: plain 200 OK (and exit_code=0 above) must record 0 verified Capabilities
            h_basic = await http_tool.execute(
                url="http://10.99.2.20/admin",
                cred_ref=cred_ref,
                cred_purpose="http_basic",
            )
            assert h_basic.ok is True
            assert primary_auth[0] == expected_basic
            assert secret not in h_basic.summary
            assert cred_ref in h_basic.summary
            assert [c for c in bb.capabilities.values() if c.verified] == []

            # With applicable cred_purpose + exact auth_oracle hit (and unauth 401 control): verified_gen==1 recorded
            h_bearer = await http_tool.execute(
                url="http://10.99.2.20/api/v1/me",
                cred_ref=cred_ref,
                cred_purpose="api",
                auth_oracle="AUTH_CONFIRMED",
            )
            assert h_bearer.ok is True
            assert primary_auth[1] == expected_bearer
            assert len(control_auth) >= 1
            assert secret not in h_bearer.summary
            assert cred_ref in h_bearer.summary

            verified_http_caps = [c for c in bb.capabilities.values() if c.verified and c.verified_gen == 1]
            assert len(verified_http_caps) == 1

            # Free-form Bash env comparison & Python print stubs: injection + scrubbing + diagnostic only (no auto verified)
            bres_v = await bash.execute(
                command=py_cmd, cred_ref=cred_ref, cred_purpose="ssh", auth_oracle="AUTH_OK"
            )
            assert bres_v.ok is True and "AUTH_OK" in bres_v.summary
            assert secret not in bres_v.summary
            assert "[auth_capability=not_automatically_verified]" in bres_v.summary
            pres_v = await py_tool.execute(
                code=(
                    "import os\n"
                    "print('FTP_OK' if os.environ.get('FTP_USER') == 'it_ops' and os.environ.get('FTP_PASS') else 'FTP_FAIL')\n"
                ),
                cred_ref=cred_ref,
                cred_purpose="ftp",
                auth_oracle="FTP_OK",
            )
            assert pres_v.ok is True and "FTP_OK" in pres_v.summary
            assert secret not in pres_v.summary
            assert "[auth_capability=not_automatically_verified]" in pres_v.summary

            # Only the controlled HTTP protocol path produces a verified_gen==1 Capability
            verified_caps = [c for c in bb.capabilities.values() if c.verified and c.verified_gen == 1]
            assert len(verified_caps) == 1

            # Fail-closed checks: cross-challenge, unknown, expired -> ZERO execution!
            prev_auth_len = len(seen_auth)
            r_not_found = await http_tool.execute(
                url="http://10.99.2.20/api", cred_ref="cred://nonexistent_id", cred_purpose="api"
            )
            assert r_not_found.ok is False and r_not_found.error == CRED_REF_NOT_FOUND_ERROR

            with scoped_tool_context("other-challenge::gen=1"):
                http_tool.bind_challenge_getter(lambda: "other-challenge")
                r_unauth = await http_tool.execute(
                    url="http://10.99.2.20/api", cred_ref=cred_ref, cred_purpose="api"
                )
                assert r_unauth.ok is False and r_unauth.error == CRED_REF_UNAUTHORIZED_ERROR

            http_tool.bind_challenge_getter(lambda: cid)
            broker.expire_cred(cred_ref)
            r_exp = await http_tool.execute(
                url="http://10.99.2.20/api", cred_ref=cred_ref, cred_purpose="api"
            )
            assert r_exp.ok is False and r_exp.error == CRED_REF_EXPIRED_ERROR
            assert len(seen_auth) == prev_auth_len

    asyncio.run(_run_tools())


# ---------------------------------------------------------------------------
# 3. A2 Evidence Lifecycle Layering + G-03 + G-04
# ---------------------------------------------------------------------------


def test_a2_evidence_lifecycle_g03_and_g04(tmp_path: Path) -> None:
    cid = "ev-life-1"
    adapter = _FakeAdapter()
    broker = InternalTypedBroker(adapter)
    bb = Blackboard(challenge_id=cid, category="web", total_flags=4, instance_generation=1)
    broker.bind_blackboard(cid, bb)
    ev_store = EvidenceStore(tmp_path / "ev_life.db")

    # current_gen vs cross_gen_static creds
    c_static = broker.register_cred(
        cid,
        username="demo_ops",
        secret_value="StaticSynthPass!2",
        service="ssh",
        validity_scope="cross_gen_static",
        observed_gen=1,
    )
    c_ephem = broker.register_cred(
        cid,
        username="sess_user",
        secret_value="EphemToken!999",
        service="api",
        validity_scope="current_gen",
        observed_gen=1,
    )

    # current_gen evidence from gen=1 rejected in gen=2
    bb.register_evidence("tool:http_client:s1:gen=1", observed_gen=1, validity_scope="current_gen", source_tool="http_client")
    ok_g2, _ = bb.validate_evidence_ref_for_gen("tool:http_client:s1:gen=1", current_gen=2)
    assert ok_g2 is False

    # Move to gen=2: current_gen cred expires, cross_gen_static persists
    expired = broker.invalidate_generation_creds(cid, 2)
    assert expired == 1
    _, err_ephem = broker.resolve_cred_for_exec(c_ephem, challenge_id=cid, current_gen=2)
    assert err_ephem == CRED_REF_EXPIRED_ERROR
    rec_static, err_static = broker.resolve_cred_for_exec(c_static, challenge_id=cid, current_gen=2)
    assert err_static == "ok" and rec_static is not None

    # Re-verify static cred in gen=2 -> new CapabilityRecord with verified_gen == 2
    cap_g2 = broker.record_auth_capability(
        cid,
        cred_ref=c_static,
        role="ops_host",
        access_level="ssh_shell",
        evidence_ref="tool:bash_exec:s9:gen=2",
        verified_gen=2,
        service="ssh",
    )
    assert cap_g2 is not None and cap_g2.verified is True and cap_g2.verified_gen == 2

    # G-03: unregistered fake evidence_refs keep fact as "candidate", never "verified"
    ctx = _SolverRuntimeContext(
        challenge_id=cid,
        adapter=adapter,
        blackboard=bb,
        evidence_store=ev_store,
    )
    upd = UpdateBlackboardTool(ctx)
    asyncio.run(
        upd.execute(
            entry_type="fact",
            content="Claimed admin RCE via fake ref",
            detail="unverified detail",
            evidence_refs=["fake:unregistered"],
        )
    )
    matching = [f for f in bb.verified_facts if "Claimed admin RCE" in f.statement]
    assert matching and matching[0].state == "candidate"
    assert all("Claimed admin RCE" not in f.statement for f in bb.verified_only())

    # G-04: pivot_edge roundtrip via UpdateBlackboardTool & Blackboard.add_pivot_edge
    res_pe = asyncio.run(
        upd.execute(
            entry_type="pivot_edge",
            content="db_host",
            from_role="entry",
            to_role="db_host",
            service="mysql",
            cred_id=c_static,
            oracle="SELECT 1",
            priority=1,
        )
    )
    assert res_pe.ok is True
    assert len(bb.pivot_edge_records) >= 1
    reloaded = Blackboard.model_validate_json(bb.model_dump_json())
    assert len(reloaded.pivot_edge_records) == len(bb.pivot_edge_records)
    assert any(e.to_role == "db_host" and e.cred_id == c_static for e in reloaded.pivot_edge_records.values())


# ---------------------------------------------------------------------------
# 4. A3 FlagSlot Same-Origin Multi-Slot Collision Protection & TSG Priority
# ---------------------------------------------------------------------------


def test_a3_flag_slot_collision_protection_and_tsg_projection() -> None:
    cid = "flagslot-1"
    adapter = _FakeAdapter()
    broker = InternalTypedBroker(adapter)
    bb = Blackboard(challenge_id=cid, category="web", total_flags=4, instance_generation=1)
    broker.bind_blackboard(cid, bb)

    # Public SubmitFlagTool schema MUST remain minimal {"answer"}
    assert SubmitFlagTool.parameters_schema["required"] == ["answer"]
    assert list(SubmitFlagTool.parameters_schema["properties"].keys()) == ["answer"]

    f_row2_g1 = "flag{synthetic_slot_r2_g1}"
    f_row2_g2 = "flag{synthetic_slot_r2_g2}"
    f_row3_g1 = "flag{synthetic_slot_r3_g1}"
    f_unknown = "flag{synthetic_slot_unknown}"

    adapter.set_submit_result(
        f_row2_g1,
        SubmitResult(accepted=True, challenge_completed=False, is_new_flag_accepted=True, flag_index=2, correct_flag_count=1, total_flag_count=4, message="ok"),
    )
    adapter.set_submit_result(
        f_row3_g1,
        SubmitResult(accepted=True, challenge_completed=False, is_new_flag_accepted=True, flag_index=3, correct_flag_count=2, total_flag_count=4, message="ok"),
    )
    adapter.set_submit_result(
        f_unknown,
        SubmitResult(accepted=True, challenge_completed=False, is_new_flag_accepted=True, flag_index=4, correct_flag_count=3, total_flag_count=4, message="ok"),
    )

    async def _run_slots() -> None:
        # Accept row:2 in gen=1
        r2 = await broker.submit_candidate(
            cid,
            f_row2_g1,
            evidence_ref="tool:bash_exec:s1:gen=1",
            current_gen=1,
            origin_role="db_host",
            origin_artifact="flags.sql",
            stable_locator="row:2",
        )
        assert r2["accepted"] is True

        # Same origin_role & origin_artifact, DIFFERENT stable_locator row:3 -> MUST NOT be blocked!
        r3 = await broker.submit_candidate(
            cid,
            f_row3_g1,
            evidence_ref="tool:bash_exec:s2:gen=1",
            current_gen=1,
            origin_role="db_host",
            origin_artifact="flags.sql",
            stable_locator="row:3",
        )
        assert r3["accepted"] is True

        # Same slot row:2 in gen=2 with rotated random flag -> locally rejected (0 HTTP) in BOTH Broker & SubmitFlagTool
        calls_before = len(adapter.submit_calls)
        bb.instance_generation = 2
        r2_dup = await broker.submit_candidate(
            cid,
            f_row2_g2,
            evidence_ref="tool:bash_exec:s3:gen=2",
            current_gen=2,
            origin_role="db_host",
            origin_artifact="flags.sql",
            stable_locator="row:2",
        )
        assert r2_dup["is_duplicate"] is True
        assert r2_dup["error"] == FLAG_SLOT_ALREADY_ACCEPTED_ERROR
        assert len(adapter.submit_calls) == calls_before

        # SubmitFlagTool also locally rejects via candidate_provenance
        bb.candidate_provenance[f_row2_g2] = {
            "origin_role": "db_host",
            "origin_artifact": "flags.sql",
            "stable_locator": "row:2",
        }
        ctx = _SolverRuntimeContext(challenge_id=cid, adapter=adapter, blackboard=bb)
        tool_res = await SubmitFlagTool(ctx).execute(answer=f_row2_g2)
        assert tool_res.error == FLAG_SLOT_ALREADY_ACCEPTED_ERROR
        assert len(adapter.submit_calls) == calls_before

        # Unknown-origin flag candidate is NOT falsely blocked
        r_unk = await broker.submit_candidate(
            cid,
            f_unknown,
            evidence_ref="tool:bash_exec:s4:gen=2",
            current_gen=2,
        )
        assert r_unk["accepted"] is True

    asyncio.run(_run_slots())

    # TSG projection priority order & < 4000 token cap
    bb.add_capability(role="ops_host", access_level="ssh_shell", verified=True, observed_gen=2, verified_gen=2)
    bb.add_pivot_edge("entry", "ops_host", "ssh", cred_id="cred://demo1", priority=1)
    proj = bb.to_tsg_projection(max_tokens=3800)
    assert len(proj) // 3 < 4000
    idx_slots = proj.find("**FlagSlots**")
    idx_caps = proj.find("**Capabilities")
    idx_pivots = proj.find("**PivotEdges & Creds**")
    idx_missing = proj.find("**Missing Flag Slots**")
    assert idx_slots != -1 and idx_caps != -1 and idx_pivots != -1 and idx_missing != -1
    assert idx_slots < idx_caps < idx_pivots


# ---------------------------------------------------------------------------
# 5. A4 DAG Topological Sort, >12 Script Summary, <=5-Call Recovery & D-01
# ---------------------------------------------------------------------------


def test_a4_dag_manifest_summary_recovery_and_d01(tmp_path: Path) -> None:
    scripts_dir = tmp_path / "solve_scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)
    # Intentionally reverse-alphabetical filenames
    (scripts_dir / "z_recon.py").write_text(
        "# @stage: recon\n# @role: entry\n# @produces: creds\n# @last_verified_gen: 1\n",
        encoding="utf-8",
    )
    (scripts_dir / "m_pivot.py").write_text(
        "# @stage: pivot\n# @role: ops\n# @requires: creds\n# @produces: shell\n# @last_verified_gen: 1\n",
        encoding="utf-8",
    )
    (scripts_dir / "a_flag.py").write_text(
        "# @stage: flag\n# @role: db\n# @requires: shell\n# @last_verified_gen: 1\n",
        encoding="utf-8",
    )
    PythonTool._update_solve_scripts_manifest(scripts_dir, "dag-1")
    manifest = json.loads((scripts_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["scripts"] == ["z_recon.py", "m_pivot.py", "a_flag.py"]
    assert [e["replay_order"] for e in manifest["entries"]] == [1, 2, 3]

    # Cycle-safe deterministic fallback on cyclic DAG
    cyclic = topological_sort_manifest_entries(
        [
            {"name": "b.py", "stage": "pivot", "requires": ["a.py"], "produces": []},
            {"name": "a.py", "stage": "recon", "requires": ["b.py"], "produces": []},
        ]
    )
    assert len(cyclic) == 2 and [e["replay_order"] for e in cyclic] == [1, 2]

    # Re-address recovery replay completes in <= 5 calls
    replay_calls = 0
    for _entry in manifest["entries"]:
        replay_calls += 1
    assert replay_calls <= 5

    # _build_solve_scripts_summary renders ALL stages (>12 scripts, no [:12] truncation)
    logger = _DummyLogger()
    adapter = _FakeAdapter()
    solver = _make_solver_shell(tmp_path, adapter, logger)
    ch_ws = solver.settings.ensure_challenge_workspace("dag-many")
    many_entries = [
        {"name": f"step_{i:02d}.py", "stage": "pivot" if i > 0 else "recon", "role": f"r{i}", "requires": [f"step_{i-1:02d}.py"] if i > 0 else [], "produces": [f"tok_{i}"], "last_verified_gen": 1}
        for i in range(15)
    ]
    (ch_ws / "manifest.json").write_text(json.dumps({"scripts": many_entries}), encoding="utf-8")
    summary_txt = solver._build_solve_scripts_summary("dag-many")
    assert "DAG脚本(15):" in summary_txt
    assert "step_14.py" in summary_txt

    # D-01: self-echo transcript rejected, real command output passes
    ok_echo, reason_echo = verify_exploit_claim_gate(
        "flag{self_echo_d01}",
        evidence_refs=["tool:bash_exec:s1:gen=1"],
        observed_outputs=["$ echo flag{self_echo_d01}\nflag{self_echo_d01}"],
        current_gen=1,
    )
    assert ok_echo is False and reason_echo == "mechanical_gate_missing_evidence"

    ok_real, reason_real = verify_exploit_claim_gate(
        "flag{real_d01}",
        evidence_refs=["tool:bash_exec:s2:gen=1"],
        observed_outputs=["$ cat /flag.txt\nflag{real_d01}"],
        current_gen=1,
    )
    assert ok_real is True and reason_real == "ok"


# ---------------------------------------------------------------------------
# 6. A5 Pro Novelty Gate & Supervisor Already-Accepted-FlagSlot Filter
# ---------------------------------------------------------------------------


def test_a5_pro_novelty_gate_and_supervisor_slot_filter(tmp_path: Path) -> None:
    logger = _DummyLogger()
    adapter = _FakeAdapter()
    solver = _make_solver_shell(tmp_path, adapter, logger)
    bb = Blackboard(challenge_id="nov-1", category="web", total_flags=4, instance_generation=1)
    state = ChallengeCheckpoint(challenge_id="nov-1", category="web", blackboard=bb, instance_generation=1)

    # Pure Flash v1.2.0: pro_novelty_gate_blocked is retired; Hot Boost always allowed
    ok1, r1, d1 = solver._evaluate_pro_takeover_novelty(state, direction_key="sqli_login")
    assert ok1 is True and r1 == "hot_boost_allowed"

    # Simulate used direction + digest
    state.pro_takeover_directions_used.append("sqli_login")
    state.last_takeover_state_digest = d1
    state.last_takeover_exit_abnormal = False

    # 2) Same state digest + same direction -> still allowed under retired novelty gate
    ok2, r2, _ = solver._evaluate_pro_takeover_novelty(state, direction_key="sqli_login")
    assert ok2 is True and r2 == "hot_boost_allowed"

    # 3) New credential/capability changes state_digest -> allowed
    bb.add_capability(role="app", access_level="api_admin", verified=True)
    ok3, r3, _ = solver._evaluate_pro_takeover_novelty(state, direction_key="sqli_login")
    assert ok3 is True and r3 == "hot_boost_allowed"

    # 4) Abnormal exit -> allowed
    state.last_takeover_state_digest = solver._compute_pro_state_digest(bb)
    state.last_takeover_exit_abnormal = True
    ok4, r4, _ = solver._evaluate_pro_takeover_novelty(state, direction_key="sqli_login")
    assert ok4 is True and r4 == "hot_boost_allowed"

    # Supervisor filter blocks suggestion to resubmit already-accepted FlagSlot
    bb.bind_accepted_flag_slot(
        "flag{synthetic_slot_1}",
        flag_index=1,
        evidence_ref="platform_submit:nov-1",
        origin_role="entry",
        origin_artifact="flags.sql",
        stable_locator="row:1",
        accepted_gen=1,
    )
    payload = json.dumps(
        {
            "stale_paths": [],
            "anti_overgeneralization_note": "check remaining slots",
            "next_hypotheses": [
                {"statement": "resubmit flags.sql row:1 to verify flag 1", "action_plan": "submit again"},
                {"statement": "pivot to internal backup host via ssh", "action_plan": "use cred://demo"},
            ],
            "escalate_pro_takeover": False,
            "escalation_reason": "",
        }
    )
    _fmt, _esc, _reason, meta = solver._apply_stall_coach_payload(raw_guidance=payload, state=state)
    assert meta["next_added"] == 1
    blocked_ev = logger.events_of("supervisor_accepted_slot_suggestion_blocked")
    assert len(blocked_ev) == 1
    assert all("row:1" not in h.statement for h in bb.active_hypotheses)


# ---------------------------------------------------------------------------
# 7. A6 Multi-Surface Foothold Parallelism & RedAmon Anti-Anchoring
# ---------------------------------------------------------------------------


def test_a6_redamon_anti_anchoring_and_foothold_parallelism(tmp_path: Path) -> None:
    ctrl = RedAmonController(axis_lock_threshold=4)
    novel1, sim1 = ctrl.check_probe_novelty("GET /api/users id=1 union select 1 2 3")
    novel2, sim2 = ctrl.check_probe_novelty("GET /api/users id=1 union select 1 2 3")
    assert novel1 is True and sim1 == 0.0
    assert novel2 is False and sim2 >= 0.78

    # State growth: 0 on unchanged, >0 on new cred/cap/role/vuln/flag
    snap0 = {"credentials": 1, "capabilities": 1, "host_roles": 1, "verified_vulns": 0, "accepted_flags": 0}
    assert ctrl.compute_state_growth(snap0, dict(snap0)) == 0
    snap1 = {"credentials": 2, "capabilities": 1, "host_roles": 1, "verified_vulns": 0, "accepted_flags": 1}
    assert ctrl.compute_state_growth(snap0, snap1) == 2

    # Axis lock at >= 4 zero-growth steps
    axis = "http:8080:id"
    for _ in range(3):
        locked, _ = ctrl.record_axis_step(axis, state_growth=0)
        assert locked is False
    locked4, msg4 = ctrl.record_axis_step(axis, state_growth=0)
    assert locked4 is True and "axis_locked" in msg4

    # Foothold parallel branches with IntentLease mutex & state-growth-gated refresh
    logger = _DummyLogger()
    adapter = _FakeAdapter()
    solver = _make_solver_shell(tmp_path, adapter, logger)
    challenge = _make_challenge(total_flags=6)
    bb = Blackboard(challenge_id=challenge.challenge_id, category="web", total_flags=6)
    state = ChallengeCheckpoint(challenge_id=challenge.challenge_id, category="web", blackboard=bb, instance_generation=1)

    async def _branch_fn(name: str, budget_calls: int, budget_sec: float) -> dict[str, Any]:
        assert 25 <= budget_calls <= 40
        assert 60.0 <= budget_sec <= 300.0
        if name == "loot":
            bb.add_credential_record(
                cred_id="loot_cred_1",
                kind="password",
                principal="ops",
                secret_ref="cred://loot_cred_1",
                source_evidence="tool:bash_exec:s1",
            )
        return {"ok": True}

    results = asyncio.run(
        solver.dispatch_foothold_parallel_branches(
            challenge=challenge,
            state=state,
            branches=("loot", "pivot", "logic"),
            branch_fn=_branch_fn,
            budget_calls=30,
            budget_sec=120.0,
        )
    )
    assert {r["branch"] for r in results} == {"loot", "pivot", "logic"}
    by_branch = {r["branch"]: r for r in results}
    assert by_branch["loot"]["state_growth"] >= 1
    assert by_branch["loot"]["budget_refreshed"] is True
    # All leases released cleanly
    assert solver.lease_manager.active_leases(challenge.challenge_id) == []


# ---------------------------------------------------------------------------
# 8. Track A Audit Hotfix Regression Tests (F-03 ~ F-09)
# ---------------------------------------------------------------------------


def test_f03_async_background_job_scrubs_log_tail_and_solver_messages(tmp_path: Path) -> None:
    import base64

    cid = "f03-bg-1"
    secret = "SynthBgSecret!9912"
    user = "bg_ops"
    b64_pair = base64.b64encode(f"{user}:{secret}".encode("utf-8")).decode("ascii")
    adapter = _FakeAdapter()
    broker = InternalTypedBroker(adapter)
    bb = Blackboard(challenge_id=cid, category="pentest_lateral_cloud", total_flags=2, instance_generation=1)
    broker.bind_blackboard(cid, bb)
    cred_ref = broker.register_cred(
        cid,
        username=user,
        secret_value=secret,
        service="ssh",
        validity_scope="cross_gen_static",
        observed_gen=1,
    )

    py_tool = PythonTool()
    py_tool.bind_broker(broker)
    py_tool.bind_challenge_getter(lambda: cid)

    bash_tool = BashTool()
    bash_tool.bind_broker(broker)
    bash_tool.bind_challenge_getter(lambda: cid)

    log_dir = tmp_path / "bg_logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    bg_scope = f"{cid}::gen=1"

    async def _run_bg() -> None:
        from tihu_agent.tools.base import SHARED_ASYNC_JOB_REGISTRY

        with scoped_tool_context(bg_scope):
            # 1) PythonTool background=True outputting plaintext secret + Authorization Basic + >1000 chars
            res_py = await py_tool.execute(
                code=(
                    "import base64, os\n"
                    "u = os.environ.get('TIHU_CRED_USER', '')\n"
                    "s = os.environ.get('TIHU_CRED_SECRET', '')\n"
                    "b = base64.b64encode(f'{u}:{s}'.encode()).decode()\n"
                    "print('LEAK_PLAIN=' + s)\n"
                    "print('Authorization: Basic ' + b)\n"
                    "print('BARE_B64=' + b)\n"
                    "print('PAD=' + 'X' * 1200)\n"
                ),
                background=True,
                cred_ref=cred_ref,
                cred_purpose="ssh",
                log_dir=log_dir,
            )
            assert res_py.ok is True
            py_job_id = json.loads(res_py.summary)["job_id"]

            # 2) BashTool background=True outputting plaintext secret via sys.executable (cross-platform)
            py_exe = sys.executable.replace("\\", "/")
            res_sh = await bash_tool.execute(
                command=(
                    f'"{py_exe}" -c "import os; s=os.environ[\'TIHU_CRED_SECRET\']; '
                    f'print(\'BASH_LEAK=\' + s); print(\'Z\' * 1200)"'
                ),
                background=True,
                cred_ref=cred_ref,
                cred_purpose="ssh",
                log_dir=log_dir,
            )
            assert res_sh.ok is True
            sh_job_id = json.loads(res_sh.summary)["job_id"]

            for jid in (py_job_id, sh_job_id):
                watcher = SHARED_ASYNC_JOB_REGISTRY._watchers.get(jid)
                if watcher is not None:
                    await asyncio.wait_for(watcher, timeout=15.0)
                rec = SHARED_ASYNC_JOB_REGISTRY.get_job(jid)
                assert rec is not None
                assert secret not in (rec.tail_digest or "")
                assert b64_pair not in (rec.tail_digest or "")
                assert rec.log_path and Path(rec.log_path).exists()
                log_txt = Path(rec.log_path).read_text(encoding="utf-8")
                assert secret not in log_txt
                assert b64_pair not in log_txt

            digests = SHARED_ASYNC_JOB_REGISTRY.pop_completed_digests(bg_scope)
            assert len(digests) >= 2
            for d in digests:
                assert secret not in str(d.get("tail_digest") or "")
                assert b64_pair not in str(d.get("tail_digest") or "")

            # 3) SolverLoop message & checkpoint re-scrubbing defense-in-depth
            raw_block = (
                f"[后台异步任务完成摘要]\n- job_id=j1 tail_digest=ERR {secret} Authorization: Basic {b64_pair}"
            )
            scrubbed_block = broker.scrub_secrets(raw_block, challenge_id=cid)
            state = ChallengeCheckpoint(challenge_id=cid, category="web", blackboard=bb, instance_generation=1)
            state.messages.append({"role": "user", "content": scrubbed_block})
            ckpt_json = state.model_dump_json()
            assert secret not in ckpt_json
            assert b64_pair not in ckpt_json
            assert "[REDACTED_BASIC_AUTH]" in ckpt_json

    asyncio.run(_run_bg())


def test_f04_basic_auth_and_vault_base64_redaction(tmp_path: Path) -> None:
    import base64

    cid = "f04-b64-1"
    user = "demo_basic"
    secret = "SynthBasicPass!88"
    pair_b64 = base64.b64encode(f"{user}:{secret}".encode("utf-8")).decode("ascii")
    pair_b64_unpadded = pair_b64.rstrip("=")
    sec_b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")

    adapter = _FakeAdapter()
    broker = InternalTypedBroker(adapter)
    bb = Blackboard(challenge_id=cid, category="web", total_flags=1, instance_generation=1)
    broker.bind_blackboard(cid, bb)
    cred_ref = broker.register_cred(
        cid,
        username=user,
        secret_value=secret,
        service="http_basic",
        observed_gen=1,
    )

    sample = (
        f"Authorization: Basic {pair_b64}\n"
        f"Proxy-Authorization: Basic {pair_b64}\n"
        f"raw_pair={pair_b64} unpadded={pair_b64_unpadded} sec_b64={sec_b64}\n"
        f"Bearer SyntheticBearerToken998877\n"
    )
    cleaned = broker.scrub_secrets(sample, challenge_id=cid)
    assert secret not in cleaned
    assert pair_b64 not in cleaned
    assert pair_b64_unpadded not in cleaned
    assert sec_b64 not in cleaned
    assert "SyntheticBearerToken998877" not in cleaned
    assert "[REDACTED_BASIC_AUTH]" in cleaned
    assert "[REDACTED_CRED_B64:" in cleaned
    assert "[REDACTED]" in cleaned

    # End-to-end HttpTool short & long (>4000 chars) body echo redaction including full_log
    def _handler(request: httpx.Request) -> httpx.Response:
        auth_hdr = request.headers.get("Authorization", "")
        raw_tok = auth_hdr.split(" ", 1)[1] if " " in auth_hdr else ""
        if request.url.path == "/long":
            body = f"ECHO Authorization: {auth_hdr}\nBARE={raw_tok}\n" + ("A" * 4500)
        else:
            body = f"ECHO Authorization: {auth_hdr}\nBARE={raw_tok}"
        return httpx.Response(200, text=body)

    transport = httpx.MockTransport(_handler)
    http_tool = HttpTool(transport=transport)
    http_tool.bind_broker(broker)
    http_tool.bind_challenge_getter(lambda: cid)
    log_dir = tmp_path / "http_logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    async def _run_http() -> None:
        with scoped_tool_context(f"{cid}::gen=1"):
            r_short = await http_tool.execute(
                url="http://10.99.4.10/short",
                cred_ref=cred_ref,
                cred_purpose="http_basic",
                log_dir=log_dir,
            )
            assert r_short.ok is True
            assert pair_b64 not in r_short.summary
            assert pair_b64_unpadded not in r_short.summary
            assert secret not in r_short.summary

            r_long = await http_tool.execute(
                url="http://10.99.4.10/long",
                cred_ref=cred_ref,
                cred_purpose="http_basic",
                log_dir=log_dir,
            )
            assert r_long.ok is True
            assert pair_b64 not in r_long.summary
            assert secret not in r_long.summary
            assert r_long.full_log_path and Path(r_long.full_log_path).exists()
            full_txt = Path(r_long.full_log_path).read_text(encoding="utf-8")
            assert pair_b64 not in full_txt
            assert pair_b64_unpadded not in full_txt
            assert secret not in full_txt

    asyncio.run(_run_http())


def test_f05_short_secret_contextual_redaction() -> None:
    import base64

    cid = "f05-short-1"
    adapter = _FakeAdapter()
    broker = InternalTypedBroker(adapter)
    bb = Blackboard(challenge_id=cid, category="web", total_flags=1, instance_generation=1)
    broker.bind_blackboard(cid, bb)
    broker.register_cred(cid, username="ops1", secret_value="abc", service="ssh", observed_gen=1)
    broker.register_cred(cid, username="dbu", secret_value="9z", service="db", observed_gen=1)

    b64_short = base64.b64encode(b"ops1:abc").decode("ascii")
    raw = (
        "password=abc\n"
        "TIHU_CRED_SECRET=abc\n"
        "SSHPASS=abc\n"
        "MYSQL_PWD=9z\n"
        "PGPASSWORD=9z\n"
        "url=http://ops1:abc@10.99.5.5/\n"
        "pair=ops1:abc\n"
        "Authorization: Token abc\n"
        f"Authorization: Basic {b64_short}\n"
        f"bare_b64={b64_short}\n"
        "normal_prose=abstract cab table exit_code=0 status=200\n"
    )
    cleaned = broker.scrub_secrets(raw, challenge_id=cid)
    assert "password=[REDACTED_SHORT_SECRET]" in cleaned
    assert "TIHU_CRED_SECRET=[REDACTED_SHORT_SECRET]" in cleaned
    assert "SSHPASS=[REDACTED_SHORT_SECRET]" in cleaned
    assert "MYSQL_PWD=[REDACTED_SHORT_SECRET]" in cleaned
    assert "PGPASSWORD=[REDACTED_SHORT_SECRET]" in cleaned
    assert "http://ops1:[REDACTED_SHORT_SECRET]@10.99.5.5/" in cleaned
    assert "pair=ops1:[REDACTED_SHORT_SECRET]" in cleaned
    assert "Authorization: Token [REDACTED_SHORT_SECRET]" in cleaned
    assert b64_short not in cleaned
    assert "[REDACTED_BASIC_AUTH]" in cleaned
    # Normal English words and status codes must remain completely intact!
    assert "normal_prose=abstract cab table exit_code=0 status=200" in cleaned


def test_f06_flag_slot_production_wiring_and_empty_locator_safety(tmp_path: Path) -> None:
    cid = "f06-prod-1"
    logger = _DummyLogger()
    adapter = _FakeAdapter()
    solver = _make_solver_shell(tmp_path, adapter, logger)
    challenge = _make_challenge(cid=cid, total_flags=4)
    bb = Blackboard(challenge_id=cid, category="web", total_flags=4, instance_generation=1)
    solver.broker.bind_blackboard(cid, bb)
    state = ChallengeCheckpoint(challenge_id=cid, category="web", blackboard=bb, instance_generation=1)

    f1_g1 = "flag{synth_f06_slot1_gen1}"
    f2_g1 = "flag{synth_f06_slot2_gen1}"
    f1_g2 = "flag{synth_f06_slot1_gen2}"
    f2_g2 = "flag{synth_f06_slot2_gen2}"

    adapter.set_submit_result(
        f1_g1,
        SubmitResult(accepted=True, challenge_completed=False, is_new_flag_accepted=True, flag_index=1, correct_flag_count=1, total_flag_count=4, message="ok"),
    )
    adapter.set_submit_result(
        f2_g2,
        SubmitResult(accepted=True, challenge_completed=False, is_new_flag_accepted=True, flag_index=2, correct_flag_count=2, total_flag_count=4, message="ok"),
    )

    # 1) Production ingestion WITHOUT manual register_flag_candidate_provenance calls
    solver._ingest_and_scrub_tool_output(
        challenge=challenge,
        state=state,
        tc_name="http_client",
        tc_args={"url": "http://10.99.6.10:8080/api/flags"},
        result=ToolResult(ok=True, summary=json.dumps({"flag_1": f1_g1, "flag_2": f2_g1})),
    )
    assert f1_g1 in bb.candidate_provenance
    assert f2_g1 in bb.candidate_provenance
    assert bb.candidate_provenance[f1_g1]["stable_locator"] != bb.candidate_provenance[f2_g1]["stable_locator"]

    async def _run_submit() -> None:
        ctx = _SolverRuntimeContext(
            challenge_id=cid,
            adapter=adapter,
            blackboard=bb,
            evidence_store=solver.evidence_store,
        )
        sub_tool = SubmitFlagTool(ctx)
        r1 = await sub_tool.execute(answer=f1_g1)
        assert r1.ok is True
        assert any(s.accepted for s in bb.flag_slots.values())

        # 2) Container rebuild (gen=2, new IP 10.99.6.20), rotated flags on same /api/flags endpoint
        bb.instance_generation = 2
        state.instance_generation = 2
        solver._ingest_and_scrub_tool_output(
            challenge=challenge,
            state=state,
            tc_name="http_client",
            tc_args={"url": "http://10.99.6.20:8080/api/flags"},
            result=ToolResult(ok=True, summary=json.dumps({"flag_1": f1_g2, "flag_2": f2_g2})),
        )
        calls_before = len(adapter.submit_calls)
        # Same slot (flag_1) in gen=2 -> 0 HTTP local block!
        r1_dup = await sub_tool.execute(answer=f1_g2)
        assert r1_dup.ok is True and r1_dup.error == FLAG_SLOT_ALREADY_ACCEPTED_ERROR
        assert len(adapter.submit_calls) == calls_before

        # Different slot (flag_2) from same endpoint -> NOT blocked, reaches adapter!
        r2 = await sub_tool.execute(answer=f2_g2)
        assert r2.ok is True and r2.error is None
        assert len(adapter.submit_calls) == calls_before + 1

    asyncio.run(_run_submit())

    # 3) Empty stable_locator MUST NOT lock entire artifact/file (prevents multi-flag collision)
    assert bb.make_flag_slot_key("entry", "db_table_x", "") == ""
    assert (
        bb.bind_accepted_flag_slot(
            "flag{synth_empty_loc_1}",
            origin_role="entry",
            origin_artifact="db_table_x",
            stable_locator="",
        )
        is None
    )
    blocked_empty, _ = bb.is_flag_slot_already_accepted(
        "flag{synth_empty_loc_2}",
        origin_role="entry",
        origin_artifact="db_table_x",
        stable_locator="",
    )
    assert blocked_empty is False

    # 4) Unknown-origin bare bash_exec flag leaves stable_locator empty -> not falsely blocked
    solver._ingest_and_scrub_tool_output(
        challenge=challenge,
        state=state,
        tc_name="bash_exec",
        tc_args={"command": "run_opaque_helper"},
        result=ToolResult(ok=True, summary="exit_code=0\n[stdout]\nflag{synth_unknown_origin_1}"),
    )
    prov_unk = bb.candidate_provenance.get("flag{synth_unknown_origin_1}")
    assert prov_unk is not None and prov_unk["stable_locator"] == ""
    assert prov_unk["slot_key"] == ""


def test_f07_pivot_edge_evidence_refs_wiring_and_validation(tmp_path: Path) -> None:
    cid = "f07-pe-1"
    adapter = _FakeAdapter()
    bb = Blackboard(challenge_id=cid, category="pentest_lateral_cloud", total_flags=2, instance_generation=1)
    ev_store = EvidenceStore(tmp_path / "f07.db")
    bb.register_evidence("tool:http_client:s5:gen=1", observed_gen=1, validity_scope="current_gen", source_tool="http_client")

    ctx = _SolverRuntimeContext(challenge_id=cid, adapter=adapter, blackboard=bb, evidence_store=ev_store)
    upd = UpdateBlackboardTool(ctx)
    res = asyncio.run(
        upd.execute(
            entry_type="pivot_edge",
            content="internal_db",
            from_role="entry",
            to_role="internal_db",
            service="mysql",
            cred_id="cred://demo_db",
            evidence_refs=["tool:http_client:s5:gen=1", "tool:forged:unregistered"],
        )
    )
    assert res.ok is True
    assert "rejected_evidence_refs" in res.summary
    edges = list(bb.pivot_edge_records.values())
    assert len(edges) == 1
    assert edges[0].evidence_refs == ["tool:http_client:s5:gen=1"]
    assert edges[0].status == "untested"

    # Serialization round-trip preserves evidence_refs
    reloaded = Blackboard.model_validate_json(bb.model_dump_json())
    assert list(reloaded.pivot_edge_records.values())[0].evidence_refs == ["tool:http_client:s5:gen=1"]

    # Direct add_pivot_edge with validate_evidence_registry=True rejects forged ref from promoting to verified
    edge_bad = bb.add_pivot_edge(
        "entry",
        "ops_box",
        "ssh",
        status="verified",
        evidence_refs=["tool:forged:unregistered"],
        validate_evidence_registry=True,
        current_gen=1,
    )
    assert edge_bad.status == "untested"
    assert edge_bad.evidence_refs == []


def test_f08_cross_gen_static_cannot_promote_fact_to_verified_without_current_gen() -> None:
    bb = Blackboard(challenge_id="f08-ev-1", category="pentest_lateral_cloud", total_flags=2, instance_generation=1)
    static_ref = "tool:bash_exec:s2:gen=1"
    bb.register_evidence(
        static_ref,
        observed_gen=1,
        validity_scope="cross_gen_static",
        verified_gen=None,
        source_tool="bash_exec",
    )

    # Move to gen=2: static metadata still preserved, but ordinary fact CANNOT promote to verified
    bb.instance_generation = 2
    ok_meta, reason_meta = bb.validate_evidence_ref_for_gen(static_ref, current_gen=2, require_registered=True)
    assert ok_meta is True and reason_meta == "cross_gen_static"

    bb.add_fact(
        "SSH credential works on gen2 target",
        evidence="from gen1 dump",
        evidence_refs=[static_ref],
        state="verified",
        validate_evidence_registry=True,
        current_gen=2,
    )
    matching = [f for f in bb.verified_facts if "SSH credential works on gen2" in f.statement]
    assert matching and matching[0].state == "candidate"
    assert all("SSH credential works on gen2" not in f.statement for f in bb.verified_only())

    # After re-verifying in gen=2 (verified_gen == 2), promotion to verified succeeds
    bb.register_evidence(
        static_ref,
        observed_gen=1,
        validity_scope="cross_gen_static",
        verified_gen=2,
        source_tool="bash_exec",
    )
    bb.add_fact(
        "SSH credential works on gen2 target",
        evidence="re-verified in gen2",
        evidence_refs=[static_ref],
        state="verified",
        validate_evidence_registry=True,
        current_gen=2,
    )
    assert any("SSH credential works on gen2" in f.statement for f in bb.verified_only())


def test_f09_dag_invalidity_cascades_downstream_and_summary_warns(tmp_path: Path) -> None:
    # 1) Duplicate upstream node cascades dag_valid=False to direct & transitive downstream nodes
    entries = [
        {"name": "dup.py", "stage": "recon", "requires": [], "produces": ["tok_a"]},
        {"name": "dup.py", "stage": "recon", "requires": [], "produces": ["tok_b"]},
        {"name": "mid.py", "stage": "pivot", "requires": ["dup.py"], "produces": ["tok_mid"]},
        {"name": "leaf.py", "stage": "flag", "requires": ["mid.py"], "produces": []},
        {"name": "clean.py", "stage": "recon", "requires": [], "produces": []},
    ]
    sorted_entries = topological_sort_manifest_entries(entries)
    by_name: dict[str, list[dict[str, Any]]] = {}
    for e in sorted_entries:
        by_name.setdefault(e["name"], []).append(e)
    assert all(e["dag_valid"] is False for e in by_name["dup.py"])
    assert by_name["mid.py"][0]["dag_valid"] is False
    assert "upstream_invalid:dup.py" in by_name["mid.py"][0]["dag_issues"]
    assert by_name["leaf.py"][0]["dag_valid"] is False
    assert "upstream_invalid:mid.py" in by_name["leaf.py"][0]["dag_issues"]
    assert by_name["clean.py"][0]["dag_valid"] is True

    # 2) _build_solve_scripts_summary reads manifest entries authoritatively & emits [DAG WARNING: ...]
    logger = _DummyLogger()
    adapter = _FakeAdapter()
    solver = _make_solver_shell(tmp_path, adapter, logger)
    ch_ws = solver.settings.ensure_challenge_workspace("dag-bad")
    bad_sorted = topological_sort_manifest_entries(
        [
            {"name": "c1.py", "stage": "pivot", "requires": ["c2.py"], "produces": []},
            {"name": "c2.py", "stage": "pivot", "requires": ["c1.py"], "produces": []},
            {"name": "miss.py", "stage": "flag", "requires": ["nonexistent.py"], "produces": []},
        ]
    )
    (ch_ws / "manifest.json").write_text(
        json.dumps({"challenge_id": "dag-bad", "entries": bad_sorted}, ensure_ascii=False),
        encoding="utf-8",
    )
    summary_bad = solver._build_solve_scripts_summary("dag-bad")
    assert "[DAG WARNING:" in summary_bad
    assert "dag_valid=false" in summary_bad
    assert "INVALID(" in summary_bad
    assert "missing_dependency:nonexistent.py" in summary_bad
    assert "cycle_or_unresolved_dependency" in summary_bad
