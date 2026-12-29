"""Deterministic offline tests for Tihu-Agent v1.3.0-M1 (WP-A1, WP-A2, WP-A3, WP-B).

Covers:
1. WP-A1: Boundary-aware & common-word secret scrubbing (preserving mysql.user, current_user(),
   ftpuser, and normal English) + full strong-secret & Base64 redaction + 3-point anti-self-poisoning
   with zero vault/Credential/Capability/PivotEdge/auth side effects + SQL/MD5 dedup & attempt ledger.
2. WP-A2: Full-log TSG ingestion (up to 256 KiB, 3KB summary fallback), IP:PORT OPEN, nmap, HTTP title,
   JSON health, Loot JSONL, conservative role resolution (never guessing), structured error alerts,
   and sanitized Run-82678 B-01 / B-02 equivalent trajectory replay.
3. WP-A3: Normalized state_growth delta (fake routes/HTTP 200/exit 0 yield 0; real services/hosts/
   creds/caps/dead_ends/flags yield >=1; repeat ingest yields 0) & normalized (host|service|route|param)
   axis_key (never code[:48]).
4. WP-B: Deterministic FrontierItem + next_executable_frontiers(top_k=5, active_lease_ids=...) with
   zero reverse dependency on LeaseManager, TSG projection top injection, RedAmon alternative Frontier
   hints, and zero-growth in-place continuation hard gates (<=1 ext, never resetting stagnation counters).
"""

from __future__ import annotations

import base64
import inspect
import json
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from config.settings import BudgetConfig, Settings
from tihu_agent.adapters.base import ChallengeSpec, SubmitResult
from tihu_agent.core.blackboard import Blackboard, FrontierItem
from tihu_agent.core.broker import (
    CRED_REF_NOT_FOUND_ERROR,
    InternalTypedBroker,
    is_self_ref_or_placeholder,
)
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evidence_store import EvidenceStore
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolverLoop
from tihu_agent.tools.base import ToolResult
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger


class _MemLogger:
    def __init__(self) -> None:
        self.run_id = "run-v130-m1"
        self.events: list[dict[str, Any]] = []

    def log_event(
        self,
        event_type: str,
        *,
        challenge_id: str | None = None,
        data: dict[str, Any] | None = None,
    ) -> None:
        self.events.append(
            {
                "event_type": event_type,
                "challenge_id": challenge_id,
                "data": dict(data or {}),
            }
        )

    def events_of(self, event_type: str) -> list[dict[str, Any]]:
        return [e for e in self.events if e["event_type"] == event_type]


class _StubAdapter:
    run_id = "run-v130-m1"

    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        return SubmitResult(accepted=False, challenge_completed=False, message="stub")


def _make_solver(tmp_path: Path, logger: _MemLogger) -> SolverLoop:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    settings = Settings(workspace_dir=ws, budget=BudgetConfig())
    settings.ensure_directories()
    adapter = _StubAdapter()
    router = LLMRouter(settings)
    ev_store = EvidenceStore(settings.sqlite_db_path)
    return SolverLoop(
        settings=settings,
        adapter=adapter,  # type: ignore[arg-type]
        llm_router=router,
        tools=[],
        budget=BudgetTracker(),
        evolution=EvolutionMemory(settings.evolution_db_dir),
        checkpoints=CheckpointManager(settings.checkpoints_dir),
        logger=logger,  # type: ignore[arg-type]
        evidence_store=ev_store,
    )


# ---------------------------------------------------------------------------
# 1. WP-A1: Boundary-aware scrubbing & 3-point anti-self-poisoning
# ---------------------------------------------------------------------------


def test_wp_a1_boundary_and_common_word_scrubbing_preserves_sql_and_prose() -> None:
    cid = "m1-scrub-1"
    broker = InternalTypedBroker(_StubAdapter())
    bb = Blackboard(challenge_id=cid, category="pentest_lateral_cloud", total_flags=4, instance_generation=1)
    broker.bind_blackboard(cid, bb)

    ref_user = broker.register_cred(cid, username="bob", secret_value="user", service="ftp", observed_gen=1)
    ref_root = broker.register_cred(cid, username="sys", secret_value="root", service="mysql", observed_gen=1)
    ref_ftp = broker.register_cred(cid, username="ops", secret_value="ftp", service="ftp", observed_gen=1)
    ref_strong = broker.register_cred(
        cid, username="deploy_ops", secret_value="SynthStr0ng!9821", service="ssh", observed_gen=1
    )
    assert all(r.startswith("cred://") for r in (ref_user, ref_root, ref_ftp, ref_strong))

    # 1) SQL identifiers, usernames, and normal English MUST be byte-for-byte untouched!
    safe_prose = (
        "SELECT Host, User FROM mysql.user;\n"
        "SELECT current_user();\n"
        "ftpuser:x:1001:1001::/home/ftpuser:/bin/bash\n"
        "The user checked root admin test pass ftp ssh http host name code data cleanly.\n"
    )
    assert broker.scrub_secrets(safe_prose, challenge_id=cid) == safe_prose

    # 2) Credential contexts for weak/common words + high-entropy strong secret + Base64 MUST be redacted!
    pair_b64 = base64.b64encode(b"deploy_ops:SynthStr0ng!9821").decode("ascii")
    sec_b64 = base64.b64encode(b"SynthStr0ng!9821").decode("ascii")
    weak_b64 = base64.b64encode(b"bob:user").decode("ascii")
    sensitive = (
        "password=user\n"
        "DB_PASS=root\n"
        "SSHPASS=ftp\n"
        "mysql -u bob -p user -h 10.99.1.5\n"
        "curl --password=root http://10.99.1.5/\n"
        "ftp://bob:user@10.99.1.5/pub\n"
        "cred_pair=bob:user\n"
        "LEAK=SynthStr0ng!9821\n"
        f"Authorization: Basic {pair_b64}\n"
        f"bare_strong_b64={sec_b64}\n"
        f"bare_weak_b64={weak_b64}\n"
    )
    cleaned = broker.scrub_secrets(sensitive, challenge_id=cid)
    assert f"password={ref_user}" in cleaned
    assert f"DB_PASS={ref_root}" in cleaned
    assert "SSHPASS=[REDACTED_SHORT_SECRET]" in cleaned
    assert f"-p {ref_user}" in cleaned
    assert f"--password={ref_root}" in cleaned
    assert f"ftp://bob:{ref_user}@10.99.1.5/pub" in cleaned
    assert f"cred_pair=bob:{ref_user}" in cleaned
    assert f"LEAK={ref_strong}" in cleaned
    assert "SynthStr0ng!9821" not in cleaned
    assert pair_b64 not in cleaned
    assert sec_b64 not in cleaned
    assert weak_b64 not in cleaned
    assert "[REDACTED_BASIC_AUTH]" in cleaned
    assert "[REDACTED_CRED_B64:" in cleaned


def test_wp_a1_three_point_anti_self_poisoning_and_dedup_and_attempts() -> None:
    cid = "m1-poison-1"
    events: list[tuple[str, str, dict[str, Any]]] = []
    broker = InternalTypedBroker(
        _StubAdapter(),
        on_event=lambda ev, c, d: events.append((ev, c, d)),
    )
    bb = Blackboard(challenge_id=cid, category="pentest_lateral_cloud", total_flags=3, instance_generation=1)
    broker.bind_blackboard(cid, bb)

    # Point 3: broker.register_cred fail-closed on self-refs, redaction markers, placeholders, empty secret
    for bad_user, bad_secret in (
        ("ops", "cred://cred_abc12345"),
        ("ops", "[REDACTED_BASIC_AUTH]"),
        ("ops", "[REDACTED_SHORT_SECRET]"),
        ("ops", "placeholder"),
        ("ops", ""),
        ("ops", None),
        ("cred://cred_abc12345", "RealSynthPass!99"),
        ("[REDACTED]", "RealSynthPass!99"),
    ):
        assert is_self_ref_or_placeholder(bad_secret) or is_self_ref_or_placeholder(bad_user)
        res = broker.register_cred(cid, username=bad_user, secret_value=bad_secret, service="ssh")
        assert res == ""

    assert len(broker._cred_vault) == 0
    assert len(bb.credentials) == 0
    assert len(bb.capabilities) == 0
    assert len(bb.pivot_edge_records) == 0
    assert any(ev[0] == "cred_register_rejected_self_ref" for ev in events)
    # Fail-closed resolution -> zero auth execution
    rec_none, err_none = broker.resolve_cred_for_exec("cred://cred_abc12345", challenge_id=cid, current_gen=1)
    assert rec_none is None and err_none == CRED_REF_NOT_FOUND_ERROR

    # Point 1: Blackboard ingest ignores TIHU_CRED_*, cred://, [REDACTED, and never fakes principal from DB_PASSWORD
    poison_output = (
        "TIHU_CRED_REF=cred://cred_self1111\n"
        "TIHU_CRED_SECRET=cred://cred_self2222\n"
        "API_TOKEN=cred://cred_self3333\n"
        "DB_PASSWORD=[REDACTED_SHORT_SECRET]\n"
        "mysql://cred://u1:[REDACTED]@10.99.2.10/app\n"
    )
    res_p = bb.ingest_tool_output_to_tsg("bash_exec", poison_output, step=1, current_gen=1, broker=broker)
    assert res_p["creds_added"] == 0
    assert len(broker._cred_vault) == 0
    assert len(bb.credentials) == 0
    assert len(bb.pivot_edge_records) == 0

    # Config key name (DB_PASSWORD) MUST NOT masquerade as username/principal; SQL INSERT + MD5 dedup -> 1 cred
    legit_output = (
        "DB_PASSWORD=SynthDbPass!551\n"
        "INSERT INTO accounts (username, pass_hash) VALUES ('it_admin', MD5('SynthAdmin!882'));\n"
    )
    res_l = bb.ingest_tool_output_to_tsg("bash_exec", legit_output, step=2, current_gen=1, broker=broker)
    assert res_l["creds_added"] == 2
    assert len(bb.credentials) == 2
    by_notes = {c.notes: c for c in bb.credentials.values()}
    db_cred = next(c for c in bb.credentials.values() if "key=DB_PASSWORD" in c.notes)
    assert db_cred.principal == ""  # NOT "DB_PASSWORD"!
    sql_cred = next(c for c in bb.credentials.values() if c.principal == "it_admin")
    assert sql_cred.kind == "md5_plaintext"
    assert len([c for c in bb.credentials.values() if c.kind == "md5_plaintext"]) == 1  # No duplicate md5_literal!

    # Per-(cred_id, principal, service, host_role) failure ledger prevents blind retries
    broker.record_auth_attempt_outcome(
        cid,
        cred_ref=sql_cred.cred_ref,
        service="ssh",
        host_role="internal",
        status="failed",
        reason="permission_denied",
        current_gen=1,
    )
    ruled, st = bb.is_credential_attempt_ruled_out(
        sql_cred.cred_id, principal="it_admin", service="ssh", host_role="internal", current_gen=1
    )
    assert ruled is True and st == "failed"
    # Different service (ftp) is NOT ruled out by ssh failure!
    ruled_ftp, _ = bb.is_credential_attempt_ruled_out(
        sql_cred.cred_id, principal="it_admin", service="ftp", host_role="internal", current_gen=1
    )
    assert ruled_ftp is False

    # Point 2: Cairn Worker discovered_credentials anti-self-poisoning guard exists in solver_loop
    cairn_src = inspect.getsource(SolverLoop)
    idx_dc = cairn_src.find("for cred in obs.discovered_credentials:")
    assert idx_dc != -1
    idx_dc_end = cairn_src.find("for surf in obs.new_surfaces:", idx_dc)
    assert idx_dc_end > idx_dc
    dc_block = cairn_src[idx_dc:idx_dc_end]
    assert "is_self_ref_or_placeholder" in dc_block
    assert "secret_value=s_clean" in dc_block
    assert 'username=raw_cred_s' not in dc_block


# ---------------------------------------------------------------------------
# 2. WP-A2: Full-log ingestion, Run-82678 B-01 / B-02 sanitized trajectory replay
# ---------------------------------------------------------------------------


def test_wp_a2_run82678_b01_b02_sanitized_trajectory_replay_and_error_alerts(tmp_path: Path) -> None:
    logger = _MemLogger()
    solver = _make_solver(tmp_path, logger)
    cid = "replay-82678-b02"
    challenge = ChallengeSpec(
        challenge_id=cid,
        title="Multi-Host Lateral Replay",
        category="pentest_lateral_cloud",
        description="Sanitized multi-host scenario",
        target_url="http://10.99.82.10:8080/",
        total_flags=4,
    )
    bb = Blackboard(challenge_id=cid, category="pentest_lateral_cloud", total_flags=4, instance_generation=1)
    bb.host_roles["entry"] = {"endpoint": "http://10.99.82.10:8080", "gen": 1, "stale": False}
    solver.broker.bind_blackboard(cid, bb)
    state = ChallengeCheckpoint(challenge_id=cid, blackboard=bb, instance_generation=1, global_step=3)

    # --- B-01/B-02 Equivalent Output 1: >4.5KB full_log where real creds sit AFTER the 3,000-char summary cutoff ---
    noise_prefix = (
        "HTTP/1.1 200 OK\n"
        "<title>Internal Corp Portal v2</title>\n"
        '{"status": "ok", "service": "portal-api", "version": "2.4"}\n'
        + ("<!-- padding_banner_line -->\n" * 130)  # ~3,770 chars before secrets!
    )
    tail_loot = (
        "TIHU_CRED_SECRET=cred://cred_self_ref_999\n"
        "INSERT INTO sys_users (user, pwd) VALUES ('ops_deploy', MD5('SynthDeploy!4421'));\n"
        '{"username": "backup_svc", "password": "SynthBackup!9910", "host": "10.99.82.20", "service": "ftp"}\n'
        '{"file": "/opt/backups/hr_dump.zip", "type": "loot"}\n'
    )
    full_log_file = solver.settings.logs_dir / "replay_b01_full.log"
    full_log_file.write_text(noise_prefix + tail_loot, encoding="utf-8")

    truncated_summary = noise_prefix[:2900] + "\n... [TRUNCATED]"
    assert "SynthDeploy!4421" not in truncated_summary
    assert "SynthBackup!9910" not in truncated_summary

    solver._ingest_and_scrub_tool_output(
        challenge=challenge,
        state=state,
        tc_name="http_client",
        tc_args={"url": "http://10.99.82.10:8080/debug/dump"},
        result=ToolResult(ok=True, summary=truncated_summary, full_log_path=str(full_log_file)),
    )

    # Credentials hidden past 3KB MUST be ingested; self-ref MUST be rejected (zero self-ref creds!)
    principals = {c.principal for c in bb.credentials.values()}
    assert "ops_deploy" in principals
    assert "backup_svc" in principals
    assert all(not c.principal.startswith("cred://") for c in bb.credentials.values())
    assert len(bb.credentials) == 2
    assert any(a["kind"] == "http_title" and "Internal Corp Portal v2" in a["value"] for a in bb.assets)
    assert any(a["kind"] == "service_info" and "portal-api@2.4" in a["value"] for a in bb.assets)
    assert any(a["kind"] == "loot_file" and "/opt/backups/hr_dump.zip" in a["value"] for a in bb.assets)

    # --- B-02 Equivalent Output 2: IP:PORT OPEN + nmap scanner output on unknown internal hosts ---
    scan_out = (
        "10.99.82.10:22 OPEN\n"
        "10.99.82.20:21 OPEN\n"
        "10.99.82.30:3306 open (mysql)\n"
        "Nmap scan report for internal-db (10.99.82.30)\n"
        "3306/tcp open mysql\n"
    )
    snap_before_scan = solver._snapshot_growth_counters(bb)
    solver._ingest_and_scrub_tool_output(
        challenge=challenge,
        state=state,
        tc_name="bash_exec",
        tc_args={"command": "python3 scan.py 10.99.82.20"},
        result=ToolResult(ok=True, summary=scan_out),
    )
    snap_after_scan = solver._snapshot_growth_counters(bb)
    assert solver._compute_state_growth(snap_before_scan, snap_after_scan) >= 3

    port_assets = {a["value"] for a in bb.assets if a["kind"] == "port_service"}
    assert "10.99.82.10:22/tcp:ssh" in port_assets
    assert "10.99.82.20:21/tcp:ftp" in port_assets
    assert "10.99.82.30:3306/tcp:mysql" in port_assets

    # Unmapped internal host 10.99.82.20 MUST keep role "unknown" (never guessed as "db" / "admin")
    ftp_asset = next(a for a in bb.assets if a["kind"] == "port_service" and a["value"] == "10.99.82.20:21/tcp:ftp")
    assert ftp_asset["role"] == "unknown"
    # Known entry host 10.99.82.10 resolves to "entry"
    ssh_asset = next(a for a in bb.assets if a["kind"] == "port_service" and a["value"] == "10.99.82.10:22/tcp:ssh")
    assert ssh_asset["role"] == "entry"

    # Repeat ingest MUST be 100% idempotent (0 growth!)
    snap_repeat_before = solver._snapshot_growth_counters(bb)
    assets_count_before = len(bb.assets)
    creds_count_before = len(bb.credentials)
    solver._ingest_and_scrub_tool_output(
        challenge=challenge,
        state=state,
        tc_name="bash_exec",
        tc_args={"command": "python3 scan.py 10.99.82.20"},
        result=ToolResult(ok=True, summary=scan_out),
    )
    snap_repeat_after = solver._snapshot_growth_counters(bb)
    assert solver._compute_state_growth(snap_repeat_before, snap_repeat_after) == 0
    assert len(bb.assets) == assets_count_before
    assert len(bb.credentials) == creds_count_before

    # Executable Frontiers MUST be synthesized from the discovered services, loot, creds, and pivots
    frontiers = bb.next_executable_frontiers(top_k=5)
    assert len(frontiers) >= 3
    assert any(f.kind in ("pivot", "credential", "loot", "service") for f in frontiers)

    # Structured error alerts on ingest/scrub failures (NO silent `pass`!)
    from unittest.mock import patch

    with (
        patch.object(Blackboard, "ingest_tool_output_to_tsg", side_effect=RuntimeError("boom_ingest")),
        patch.object(solver.broker, "scrub_secrets", side_effect=RuntimeError("boom_scrub")),
    ):
        solver._ingest_and_scrub_tool_output(
            challenge=challenge,
            state=state,
            tc_name="bash_exec",
            tc_args={"command": "id"},
            result=ToolResult(ok=True, summary="uid=1000"),
        )

    assert len(logger.events_of("tsg_ingest_error")) == 1
    assert len(logger.events_of("secret_scrub_error")) == 1


# ---------------------------------------------------------------------------
# 3. WP-A3: Normalized state_growth & normalized (host|service|route|param) axis_key
# ---------------------------------------------------------------------------


def test_wp_a3_normalized_state_growth_and_axis_key_precision() -> None:
    bb = Blackboard(challenge_id="m1-growth-1", category="web", total_flags=2, instance_generation=1)
    snap0 = bb.state_growth_snapshot()

    # Fake progress: 50 new HTTP route strings + HTTP 200 + normal exit_code=0 -> MUST produce 0 growth!
    fake_routes = "\n".join(f"GET /api/v1/fake_item_{i} HTTP/1.1 200 OK\nexit_code=0" for i in range(50))
    bb.ingest_tool_output_to_tsg("http_client", fake_routes, step=1, current_gen=1)
    snap_fake = bb.state_growth_snapshot()
    assert Blackboard.compute_state_growth_delta(snap0, snap_fake) == 0

    # Genuine new open port/service -> growth >= 1
    bb.ingest_tool_output_to_tsg("bash_exec", "10.99.3.15:6379 OPEN\n", step=2, current_gen=1)
    snap_svc = bb.state_growth_snapshot()
    assert Blackboard.compute_state_growth_delta(snap_fake, snap_svc) >= 1

    # Explicit dead-end rule_out -> growth >= 1 (and repeating same rule_out -> 0)
    bb.rule_out("redis_unauth_6379", reason="NOAUTH required", step=3)
    snap_dead = bb.state_growth_snapshot()
    assert Blackboard.compute_state_growth_delta(snap_svc, snap_dead) >= 1
    bb.rule_out("redis_unauth_6379", reason="NOAUTH required", step=4)
    assert Blackboard.compute_state_growth_delta(snap_dead, bb.state_growth_snapshot()) == 0

    # Normalized axis_key: never code[:48]!
    boilerplate = "import os, json, sys, urllib.request, socket, time\n"  # > 50 identical chars!
    k_py_a = SolverLoop._build_normalized_axis_key(
        "python_exec",
        {"code": boilerplate + "r = urllib.request.urlopen('http://10.99.5.10/api/users?id=1')"},
    )
    k_py_b = SolverLoop._build_normalized_axis_key(
        "python_exec",
        {"code": boilerplate + "r = urllib.request.urlopen('http://10.99.5.20/admin/export?file=a')"},
    )
    assert k_py_a != k_py_b
    assert "10.99.5.10" in k_py_a and "/api/users" in k_py_a and "id" in k_py_a
    assert "10.99.5.20" in k_py_b and "/admin/export" in k_py_b and "file" in k_py_b

    # Two HTTP probes hitting the same (host, service, route, param) collapse to the SAME axis_key
    k_http_1 = SolverLoop._build_normalized_axis_key(
        "http_client", {"url": "http://10.99.5.10/login?user=alice", "method": "GET"}
    )
    k_http_2 = SolverLoop._build_normalized_axis_key(
        "http_client", {"url": "http://10.99.5.10/login?user=bob", "method": "GET"}
    )
    assert k_http_1 == k_http_2 == "10.99.5.10|http|/login|user"


# ---------------------------------------------------------------------------
# 4. WP-B: Deterministic Frontier, TSG Top-5, zero reverse dependency & hard gates
# ---------------------------------------------------------------------------


def test_wp_b_frontier_filtering_ranking_tsg_and_zero_growth_gates(tmp_path: Path) -> None:
    # 1) Blackboard MUST NOT reverse-depend on IntentLeaseManager
    import tihu_agent.core.blackboard as bb_mod

    bb_src = inspect.getsource(bb_mod)
    assert "IntentLeaseManager" not in bb_src and "intent_lease" not in bb_src

    bb = Blackboard(challenge_id="m1-fr-1", category="pentest_lateral_cloud", total_flags=4, instance_generation=2)
    bb.host_roles["stale_box"] = {"endpoint": "10.99.7.99", "gen": 1, "stale": True}
    bb.add_credential_record(
        cred_id="valid_c1",
        kind="password",
        principal="ops",
        secret_ref="cred://valid_c1",
        scope_state="untested",
        observed_gen=1,
        validity_scope="cross_gen_static",
    )
    bb.add_credential_record(
        cred_id="expired_c2",
        kind="token",
        principal="tok",
        secret_ref="cred://expired_c2",
        scope_state="expired",
        observed_gen=1,
        validity_scope="current_gen",
    )
    bb.bind_accepted_flag_slot(
        "flag{synth_slot_done_1}",
        flag_index=1,
        origin_role="entry",
        origin_artifact="/app/f1.txt",
        stable_locator="line:1",
        accepted_gen=2,
    )
    bb.register_flag_candidate_provenance(
        "flag{synth_slot_pending_2}",
        origin_role="ops_box",
        origin_artifact="/app/f2.txt",
        stable_locator="line:1",
        evidence_ref="tool:bash_exec:s5",
        observed_gen=2,
    )
    bb.rule_out("10.99.7.10:23/tcp:telnet", reason="closed", step=4)

    # Register explicit frontier items covering all filter & ranking conditions
    bb.add_frontier_item(
        FrontierItem(
            frontier_id="fr_leased",
            kind="service",
            target="10.99.7.10:22/tcp:ssh",
            observed_gen=2,
            expected_gain=5.0,
            confidence=0.95,
            estimated_cost=0.5,
        )
    )
    bb.add_frontier_item(
        FrontierItem(
            frontier_id="fr_stale_gen",
            kind="route",
            target="/old-gen-only",
            observed_gen=1,
            validity_scope="current_gen",
            expected_gain=4.0,
        )
    )
    bb.add_frontier_item(
        FrontierItem(
            frontier_id="fr_stale_host",
            kind="pivot",
            target="entry->stale_box:ssh",
            to_role="stale_box",
            observed_gen=2,
            expected_gain=4.0,
        )
    )
    bb.add_frontier_item(
        FrontierItem(
            frontier_id="fr_unsat_req",
            kind="pivot",
            target="entry->db:mysql",
            requires=["cred://expired_c2"],
            observed_gen=2,
            expected_gain=4.0,
        )
    )
    bb.add_frontier_item(
        FrontierItem(
            frontier_id="fr_dead_ruled",
            kind="service",
            target="10.99.7.10:23/tcp:telnet",
            observed_gen=2,
            expected_gain=4.0,
        )
    )
    bb.add_frontier_item(
        FrontierItem(
            frontier_id="fr_high",
            kind="pivot",
            target="entry->ops_box:ssh",
            to_role="ops_box",
            requires=["cred://valid_c1"],
            observed_gen=2,
            expected_gain=2.5,
            confidence=0.9,
            estimated_cost=0.5,
            novelty=1.0,
            unlocks=1.5,
        )
    )
    bb.add_frontier_item(
        FrontierItem(
            frontier_id="fr_low",
            kind="route",
            target="/minor-info",
            observed_gen=2,
            expected_gain=0.5,
            confidence=0.4,
            estimated_cost=2.0,
        )
    )

    ranked = bb.next_executable_frontiers(top_k=5, active_lease_ids={"fr_leased"})
    ids = [f.frontier_id for f in ranked]
    assert "fr_leased" not in ids
    assert "fr_stale_gen" not in ids
    assert "fr_stale_host" not in ids
    assert "fr_unsat_req" not in ids
    assert "fr_dead_ruled" not in ids
    # Pending missing FlagSlot sorts FIRST when remaining_flags > 0, followed by higher score before lower score
    assert ids[0].startswith("flag:")
    assert "fr_high" in ids and "fr_low" in ids
    assert ids.index("fr_high") < ids.index("fr_low")
    # Deterministic on repeated call
    assert [f.frontier_id for f in bb.next_executable_frontiers(top_k=5, active_lease_ids={"fr_leased"})] == ids

    # TSG projection places Next Executable Frontiers first while preserving FlagSlots < Capabilities < PivotEdges
    bb.add_capability(role="ops_box", access_level="ssh_shell", verified=True, observed_gen=2, verified_gen=2)
    bb.add_pivot_edge("entry", "ops_box", "ssh", cred_id="cred://valid_c1", priority=1, observed_gen=2)
    proj = bb.to_tsg_projection(max_tokens=3800)
    idx_fr = proj.find("**Next Executable Frontiers**")
    idx_fl = proj.find("**FlagSlots**")
    idx_cap = proj.find("**Capabilities")
    idx_pe = proj.find("**PivotEdges & Creds**")
    assert idx_fr != -1 and idx_fl != -1 and idx_cap != -1 and idx_pe != -1
    assert idx_fr < idx_fl < idx_cap < idx_pe
    assert len(proj) // 3 < 4000

    # 2) Zero-growth in-place extension hard cap (<= 1) & real-growth preservation
    logger = _MemLogger()
    solver = _make_solver(tmp_path, logger)
    challenge = ChallengeSpec(
        challenge_id="m1-ext-1",
        title="Ext Gate Test",
        category="web",
        description="test",
        target_url="http://10.99.8.1/",
        total_flags=2,
    )
    state = ChallengeCheckpoint(
        challenge_id="m1-ext-1",
        blackboard=Blackboard(challenge_id="m1-ext-1", category="web", total_flags=2),
        instance_generation=1,
    )
    state.container_started_mono = time.monotonic()

    # 1st zero-growth extension allowed (zero_growth_extensions_used=0 < 1)
    ok0, _ = solver._try_extend_slice_in_place(
        challenge=challenge,
        state=state,
        reason="slice_limit",
        global_step_limit=200,
        has_idle_competitor=lambda: False,
        has_progress=False,
        state_growth_since_last_ext=0,
        zero_growth_extensions_used=0,
    )
    assert ok0 is True

    # 2nd consecutive zero-growth extension HARD BLOCKED (zero_growth_extensions_used=1 >= 1)
    ok1, _ = solver._try_extend_slice_in_place(
        challenge=challenge,
        state=state,
        reason="slice_limit",
        global_step_limit=200,
        has_idle_competitor=lambda: False,
        has_progress=False,
        state_growth_since_last_ext=0,
        zero_growth_extensions_used=1,
    )
    assert ok1 is False
    assert len(logger.events_of("in_place_slice_extend_blocked_zero_growth")) == 1

    # With genuine external state growth > 0, extension MUST NOT be falsely braked!
    ok_real, _ = solver._try_extend_slice_in_place(
        challenge=challenge,
        state=state,
        reason="slice_limit",
        global_step_limit=200,
        has_idle_competitor=lambda: False,
        has_progress=True,
        state_growth_since_last_ext=2,
        zero_growth_extensions_used=1,
    )
    assert ok_real is True

    # 3) _try_sole_task_inplace_continue MUST NEVER zero consecutive_zero_progress_reviews or stagnant_steps_in_slice
    cont_src = inspect.getsource(SolverLoop._solve_continuous_in_scope)
    sole_start = cont_src.find("def _try_sole_task_inplace_continue")
    sole_end = cont_src.find("while True:", sole_start)
    assert sole_start != -1 and sole_end != -1
    sole_body = cont_src[sole_start:sole_end]
    assert "consecutive_zero_progress_reviews = 0" not in sole_body
    assert "stagnant_steps_in_slice = 0" not in sole_body
    assert "next_executable_frontiers" in sole_body
