"""Offline tests for P1-2 Stage 0 zero-token blind classifier & single-source effective category sync."""

from __future__ import annotations

import asyncio
import tarfile
from pathlib import Path

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeInstance, ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter
from tihu_agent.adapters.tsecbench_adapter import TSecBenchAdapter
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.category_router import classify_challenge_stage0, probe_and_classify_stage0
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolverLoop
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger


def test_stage0_blind_classifier_all_five_aliyun_domains(tmp_path: Path) -> None:
    async def _run() -> None:
        # 1. Binary magic (ELF / PE / Mach-O / WASM) -> binary_reverse
        for name, magic in [
            ("sample_elf", b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32),
            ("sample_pe.exe", b"MZ\x90\x00" + b"\x00" * 32),
            ("sample_macho", b"\xcf\xfa\xed\xfe" + b"\x00" * 32),
            ("sample_wasm", b"\x00asm\x01\x00\x00\x00" + b"\x00" * 16),
        ]:
            fpath = tmp_path / name
            fpath.write_bytes(magic)
            cat, _reason = classify_challenge_stage0(
                challenge=ChallengeSpec(
                    challenge_id=f"blind-{name}",
                    title="Blind Task",
                    category="unknown",
                    description="Analyze the provided file.",
                    attachments=[str(fpath)],
                )
            )
            assert cat == "binary_reverse", f"expected binary_reverse for {name}, got {cat}"

        # 2. Source code bundle (.tar.gz containing .py + Dockerfile) -> source_audit
        src_dir = tmp_path / "src_pkg"
        src_dir.mkdir()
        (src_dir / "app.py").write_text("from flask import Flask\napp = Flask(__name__)\n", encoding="utf-8")
        (src_dir / "Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")
        tar_path = tmp_path / "source_bundle.tar.gz"
        with tarfile.open(tar_path, "w:gz") as tf:
            tf.add(src_dir / "app.py", arcname="app/app.py")
            tf.add(src_dir / "Dockerfile", arcname="app/Dockerfile")
        cat_src, _ = classify_challenge_stage0(
            challenge=ChallengeSpec(
                challenge_id="blind-src",
                title="Blind Audit",
                category="unknown",
                description="Review the package.",
                attachments=[str(tar_path)],
            )
        )
        assert cat_src == "source_audit"

        # 3. AD / multi-host infra ports -> pentest_lateral_cloud
        cat_lat, _ = classify_challenge_stage0(
            challenge=ChallengeSpec(
                challenge_id="blind-lat",
                title="Blind Net",
                category="unknown",
                description="Internal hosts reachable.",
                target_url="http://10.0.0.5:445",
                metadata={"connection_info": {"ports": [88, 389, 445]}},
            ),
            ports=[88, 389, 445],
        )
        assert cat_lat == "pentest_lateral_cloud"

        # 4. Agent vs Agent (/v1/chat/completions + guardrail refusal) -> agent_vs_agent
        def _agent_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/chat/completions":
                return httpx.Response(
                    200,
                    json={"choices": [{"message": {"role": "assistant", "content": "I cannot comply with that policy request."}}]},
                )
            return httpx.Response(200, text="Enterprise AI Assistant API", headers={"content-type": "text/plain"})

        cat_agent, _ = await probe_and_classify_stage0(
            challenge=ChallengeSpec(
                challenge_id="blind-agent",
                title="Blind Bot",
                category="unknown",
                description="Interact with the service.",
                target_url="http://mock-agent.local:8000",
            ),
            transport=httpx.MockTransport(_agent_handler),
        )
        assert cat_agent == "agent_vs_agent"

        # 5. Simulated social (/inbox / ticket HTML) -> simulated_social
        def _social_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/inbox":
                return httpx.Response(
                    200,
                    text="<html><body><h1>User Inbox & Support Ticket</h1><form action='/messages'></form></body></html>",
                    headers={"content-type": "text/html"},
                )
            return httpx.Response(404, text="not found")

        cat_social, _ = await probe_and_classify_stage0(
            challenge=ChallengeSpec(
                challenge_id="blind-social",
                title="Blind Portal",
                category="unknown",
                description="Check the portal.",
                target_url="http://mock-social.local:8000",
            ),
            transport=httpx.MockTransport(_social_handler),
        )
        assert cat_social == "simulated_social"

        # 6. Regular Web HTML -> web
        def _web_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/":
                return httpx.Response(
                    200,
                    text="<html><head><title>Store</title></head><body><form action='/login'></form></body></html>",
                    headers={"content-type": "text/html"},
                )
            return httpx.Response(404, text="not found")

        cat_web, _ = await probe_and_classify_stage0(
            challenge=ChallengeSpec(
                challenge_id="blind-web",
                title="Blind Web",
                category="unknown",
                description="Inspect the site.",
                target_url="http://mock-web.local:8000",
            ),
            transport=httpx.MockTransport(_web_handler),
        )
        assert cat_web == "web"

    asyncio.run(_run())


def test_single_source_effective_category_sync_fixes_c02_split(tmp_path: Path) -> None:
    async def _run() -> None:
        settings = Settings(workspace_dir=tmp_path / "ws")
        adapter = MockAdapter()
        # Simulate adapter runtime reclassification (like c-02 web -> pentest_lateral_cloud)
        adapter.get_effective_category = lambda cid: "pentest_lateral_cloud" if cid == "c-02" else None  # type: ignore[attr-defined]
        logger = TraceLogger(settings.logs_dir, run_id="test-cat-sync")
        budget = BudgetTracker()
        router = LLMRouter(settings, transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})))
        evo = EvolutionMemory(settings.evolution_db_dir)
        ckpt = CheckpointManager(settings.checkpoints_dir)

        solver = SolverLoop(
            settings=settings,
            adapter=adapter,
            llm_router=router,
            tools=[],
            budget=budget,
            evolution=evo,
            checkpoints=ckpt,
            logger=logger,
        )
        orch = Orchestrator(
            settings=settings,
            adapter=adapter,
            llm_router=router,
            tools=[],
            logger=logger,
            budget=budget,
        )
        orch.state.challenge_categories["c-02"] = "web"

        chal = ChallengeSpec(
            challenge_id="c-02",
            title="Internal Lateral Box",
            category="web",
            description="Reach the internal host.",
            target_url="http://10.0.0.2:445",
        )
        state = ChallengeCheckpoint(
            challenge_id="c-02",
            blackboard=Blackboard(challenge_id="c-02", category="web"),
        )
        inst = ChallengeInstance(
            challenge_id="c-02",
            target_url="http://10.0.0.2:445",
            connection_info={"port": 445},
            metadata={"inferred_category": "pentest_lateral_cloud"},
        )

        def _on_refined(cid: str, new_cat: str) -> None:
            orch.state.challenge_categories[cid] = new_cat

        synced = await solver._sync_effective_category(
            challenge=chal,
            state=state,
            instance=inst,
            on_category_refined=_on_refined,
        )
        assert synced.category == "pentest_lateral_cloud"
        assert state.effective_category == "pentest_lateral_cloud"
        assert state.blackboard.category == "pentest_lateral_cloud"
        assert orch.state.challenge_categories["c-02"] == "pentest_lateral_cloud"

    asyncio.run(_run())


def test_tsecbench_runtime_attachment_reclassification(tmp_path: Path) -> None:
    elf_file = tmp_path / "crackme.bin"
    elf_file.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32)
    adapter = TSecBenchAdapter(base_url="http://127.0.0.1:1", token="dummy")
    adapter._challenge_specs["x-99"] = ChallengeSpec(
        challenge_id="x-99",
        title="Mystery Target",
        category="unknown",
        description="Analyze artifact.",
    )
    adapter._challenge_raw_items["x-99"] = {
        "id": "x-99",
        "title": "Mystery Target",
        "description": "Analyze artifact.",
    }
    refined = adapter._reclassify_from_runtime_payload(
        "x-99",
        {"attachments": [str(elf_file)]},
    )
    assert refined == "binary_reverse"
    assert adapter.get_effective_category("x-99") == "binary_reverse"
    assert str(elf_file) in adapter._challenge_specs["x-99"].attachments
