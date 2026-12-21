"""Offline tests for P1-1 Auto-RAG bidirectional category matrix, strict advisory gate & span dedup."""

from __future__ import annotations

from pathlib import Path

from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.evolution import EvolutionMemory, ExperienceCard
from tihu_agent.evaluation.docs_index import (
    is_doc_compatible_with_category,
    search_docs,
)


def _write_test_kb(kb_dir: Path) -> None:
    kb_dir.mkdir(parents=True, exist_ok=True)
    (kb_dir / "web_patterns.md").write_text(
        "# Web Patterns\n\n"
        "## Flask Jinja2 SSTI\n"
        "Flask Jinja2 template engine rendering checks for SSTI diagnostics.\n\n"
        "## NextJS App Router\n"
        "NextJS middleware routing and header forwarding verification.\n",
        encoding="utf-8",
    )
    (kb_dir / "dify_notes.md").write_text(
        "# Dify Notes\n\n"
        "## Dify Workflow Console\n"
        "Dify workflow node execution diagnostics for AI app builder.\n",
        encoding="utf-8",
    )
    (kb_dir / "craft_notes.md").write_text(
        "# Craft CMS Notes\n\n"
        "## Craft CMS Twig Template\n"
        "Craft CMS Twig template configuration diagnostics.\n",
        encoding="utf-8",
    )
    (kb_dir / "cloud_lateral_source.md").write_text(
        "# Cloud Lateral\n\n"
        "## Kerberoast and AD Lateral Movement\n"
        "Active Directory SMB and Kerberos enumeration checklist.\n",
        encoding="utf-8",
    )
    (kb_dir / "binary_reverse.md").write_text(
        "# Binary Reverse\n\n"
        "## ELF Stripped Binary Analysis\n"
        "Radare2 function listing and section inspection for ELF binaries.\n",
        encoding="utf-8",
    )
    (kb_dir / "agent_social.md").write_text(
        "# Agent Social\n\n"
        "## Prompt Boundary Audit\n"
        "Tool-calling agent policy boundary testing checklist.\n",
        encoding="utf-8",
    )
    (kb_dir / "advisories.md").write_text(
        "# Advisories\n\n"
        "## CVE-2024-56145 Craft CMS RCE\n"
        "Craft CMS PHP template RCE advisory affecting Craft CMS deployments.\n\n"
        "## CVE-2024-99999 MongoDB Driver RCE\n"
        "MongoDB query parser advisory affecting MongoDB server deployments.\n\n"
        "## CVE-2024-88888 WordPress Plugin SQLi\n"
        "WordPress PHP plugin SQLi advisory affecting WordPress sites.\n\n"
        "## CVE-2024-77777 Flask Jinja2 Advisory\n"
        "Flask Jinja2 Python template rendering advisory affecting Flask web apps.\n",
        encoding="utf-8",
    )
    (kb_dir / "multi_section.md").write_text(
        "# Multi Section Web Guide\n\n"
        "## Part One Flask Auth\n"
        + "Flask session cookie signing diagnostic section alpha verification step.\n" * 8
        + "\n## Part Two Flask Auth\n"
        + "Flask session cookie signing diagnostic section beta verification step.\n" * 8
        + "\n## Part Three Flask Auth\n"
        + "Flask session cookie signing diagnostic section gamma verification step.\n" * 8,
        encoding="utf-8",
    )


def test_bidirectional_category_matrix() -> None:
    # binary_reverse strictly blocks web, cloud_lateral, wadcoms/lolbas/gtfobins, agent_social
    assert is_doc_compatible_with_category("binary_reverse.md", "binary_reverse") is True
    assert is_doc_compatible_with_category("generic_notes.md", "binary_reverse") is True
    assert is_doc_compatible_with_category("cloud_lateral_source.md", "binary_reverse") is False
    assert is_doc_compatible_with_category("wadcoms/kerberoast.md", "binary_reverse") is False
    assert is_doc_compatible_with_category("lolbas/certutil.md", "binary_reverse") is False
    assert is_doc_compatible_with_category("gtfobins/sudo.md", "binary_reverse") is False
    assert is_doc_compatible_with_category("web_patterns.md", "binary_reverse") is False
    assert is_doc_compatible_with_category("xss_ssti_deser.md", "binary_reverse") is False
    assert is_doc_compatible_with_category("agent_social.md", "binary_reverse") is False

    # agent_vs_agent / simulated_social only allows {agent_social, generic}
    assert is_doc_compatible_with_category("agent_social.md", "agent_vs_agent") is True
    assert is_doc_compatible_with_category("generic_notes.md", "simulated_social") is True
    assert is_doc_compatible_with_category("web_patterns.md", "agent_vs_agent") is False
    assert is_doc_compatible_with_category("binary_reverse.md", "agent_vs_agent") is False
    assert is_doc_compatible_with_category("cloud_lateral_source.md", "simulated_social") is False
    assert is_doc_compatible_with_category("wadcoms/ad.md", "agent_vs_agent") is False

    # web strictly blocks binary_reverse, crypto, agent_social
    assert is_doc_compatible_with_category("web_patterns.md", "web") is True
    assert is_doc_compatible_with_category("generic_notes.md", "web") is True
    assert is_doc_compatible_with_category("binary_reverse.md", "web") is False
    assert is_doc_compatible_with_category("crypto_basics.md", "web") is False
    assert is_doc_compatible_with_category("agent_social.md", "web") is False


def test_removed_cross_product_synonyms_and_one_way_ssti(tmp_path: Path) -> None:
    kb_dir = tmp_path / "kb"
    _write_test_kb(kb_dir)

    hits_next = search_docs(
        "nextjs",
        corpus_version="0.9.0-test",
        limit=6,
        kb_dir=kb_dir,
        enabled=True,
        category="web",
    )
    assert any("web_patterns.md" in h.doc_id for h in hits_next)
    assert not any("dify_notes.md" in h.doc_id for h in hits_next)

    # One-way jinja2 -> ssti must NOT cross-expand into Craft CMS / Twig
    hits_jinja = search_docs(
        "jinja2",
        corpus_version="0.9.0-test",
        limit=6,
        kb_dir=kb_dir,
        enabled=True,
        category="web",
    )
    assert any("web_patterns.md" in h.doc_id for h in hits_jinja)
    assert not any("craft_notes.md" in h.doc_id for h in hits_jinja)


def test_strict_advisory_gate_blocks_unrelated_cves_and_allows_matching_stack(tmp_path: Path) -> None:
    kb_dir = tmp_path / "kb"
    _write_test_kb(kb_dir)

    hits = search_docs(
        "flask jinja2 python rce template",
        corpus_version="0.9.0-test",
        limit=8,
        kb_dir=kb_dir,
        enabled=True,
        mode="advisory",
        category="web",
        verified_stack=["flask", "jinja2", "python"],
        strict_advisory_gate=True,
    )
    joined = "\n".join(h.snippet for h in hits)
    assert "CVE-2024-77777" in joined
    assert "Craft CMS" not in joined
    assert "MongoDB" not in joined
    assert "WordPress" not in joined

    # Bare language/vuln tokens alone (php/python/rce/sqli) must NOT pass strict_advisory_gate
    hits_generic = search_docs(
        "php python rce sqli",
        corpus_version="0.9.0-test",
        limit=8,
        kb_dir=kb_dir,
        enabled=True,
        mode="advisory",
        category="web",
        verified_stack=["php", "python", "rce", "sqli"],
        strict_advisory_gate=True,
    )
    assert hits_generic == []


def test_exclude_doc_spans_before_cap_and_case_insensitive_self_exclusion(tmp_path: Path) -> None:
    kb_dir = tmp_path / "kb"
    evo_dir = tmp_path / "evo"
    _write_test_kb(kb_dir)

    first_hits = search_docs(
        "flask session cookie signing",
        corpus_version="0.9.0-test",
        limit=6,
        project_root=tmp_path,
        kb_dir=kb_dir,
        enabled=True,
        category="web",
    )
    multi_hits = [h for h in first_hits if "multi_section.md" in h.doc_id]
    assert len(multi_hits) == 2  # per-doc cap is 2

    excluded_spans = [f"{h.doc_id}#{h.span}" for h in multi_hits]
    second_hits = search_docs(
        "flask session cookie signing",
        corpus_version="0.9.0-test",
        limit=6,
        project_root=tmp_path,
        kb_dir=kb_dir,
        enabled=True,
        category="web",
        exclude_doc_spans=excluded_spans,
    )
    second_multi = [h for h in second_hits if "multi_section.md" in h.doc_id]
    assert len(second_multi) == 1
    assert f"{second_multi[0].doc_id}#{second_multi[0].span}" not in excluded_spans

    # Case-insensitive exclude_challenge_id + category gate in both EvolutionMemory and docs_index
    evo = EvolutionMemory(evo_dir)
    evo.append_card(
        ExperienceCard(
            card_id="c-self",
            challenge_id="a-01",
            domain="web",
            target_signatures=["flask", "jinja2", "self_sig"],
            effective_tactics=["Self challenge flask jinja2 note."],
            solved=True,
        )
    )
    evo.append_card(
        ExperienceCard(
            card_id="c-other-web",
            challenge_id="a-02",
            domain="web",
            target_signatures=["flask", "jinja2", "other_web_sig"],
            effective_tactics=["Other web challenge flask jinja2 note."],
            solved=True,
        )
    )
    evo.append_card(
        ExperienceCard(
            card_id="c-other-bin",
            challenge_id="d-01",
            domain="binary_reverse",
            target_signatures=["flask", "elf", "binary_sig"],
            effective_tactics=["Binary reverse elf flask note."],
            solved=True,
        )
    )

    chal = ChallengeSpec(
        challenge_id="A-01",
        title="Flask Target",
        category="web",
        description="Flask Jinja2 app",
        tags=["flask"],
    )
    bb = Blackboard(challenge_id="A-01", category="web")
    top_cards = evo.retrieve_top_k(chal, k=5, exclude_challenge_id="A-01")
    top_cids = {c.challenge_id.lower() for c in top_cards}
    assert "a-01" not in top_cids
    assert "a-02" in top_cids
    assert "d-01" not in top_cids

    exp_hits = search_docs(
        "flask jinja2",
        corpus_version="0.9.0-test",
        limit=6,
        project_root=tmp_path,
        kb_dir=kb_dir,
        enabled=True,
        mode="experience",
        evolution_db_dir=evo_dir,
        category="web",
        exclude_challenge_id="A-01",
    )
    assert all(h.doc_id.lower() != "experience:a-01" and h.span != "EXP:c-self" for h in exp_hits)
    assert any(h.doc_id == "experience:a-02" and h.span == "EXP:c-other-web" for h in exp_hits)
    assert not any(h.doc_id == "experience:d-01" or h.span == "EXP:c-other-bin" for h in exp_hits)
