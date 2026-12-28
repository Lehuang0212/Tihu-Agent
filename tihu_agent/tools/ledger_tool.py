"""Read-only scoped ledger query tool exposing verified facts, surfaces, credentials, and ruled-out paths."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from tihu_agent.core.blackboard import Blackboard, shorten_evidence_ref
from tihu_agent.tools.base import (
    MAX_TOOL_SUMMARY_CHARS,
    BaseTool,
    ToolResult,
    get_active_tool_scope,
    truncate_output,
)

if TYPE_CHECKING:
    from tihu_agent.core.evidence_store import EvidenceStore


class LedgerQueryTool(BaseTool):
    """Query the current challenge's Blackboard and EvidenceStore strictly read-only."""

    name = "query_ledger"
    default_timeout_sec = 5.0
    description = (
        "Read-only query of current challenge's verified facts, candidates, attack surface, auth sessions, flags, and ruled-out paths."
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "section": {
                "type": "string",
                "enum": [
                    "all",
                    "verified_facts",
                    "candidates",
                    "attack_surface",
                    "auth_sessions",
                    "ruled_out",
                    "flags",
                    "hypotheses",
                ],
                "description": "Ledger section (default 'all').",
            },
            "keyword": {"type": "string", "description": "Optional substring filter."},
        },
        "additionalProperties": False,
    }

    def __init__(self, evidence_store: EvidenceStore | None = None) -> None:
        self.evidence_store = evidence_store
        self._scoped_blackboards: dict[str, Blackboard] = {}
        self._by_challenge: dict[str, Blackboard] = {}

    def bind_evidence_store(self, store: EvidenceStore | None) -> None:
        self.evidence_store = store

    def bind_blackboard(self, blackboard: Blackboard, *, scope: str | None = None) -> None:
        if scope:
            self._scoped_blackboards[scope] = blackboard
        else:
            self._scoped_blackboards[get_active_tool_scope()] = blackboard
        self._by_challenge[blackboard.challenge_id] = blackboard

    def clear_scope(self, challenge_id: str | None = None) -> None:
        if challenge_id is None:
            self._scoped_blackboards.pop(get_active_tool_scope(), None)
            return
        self._by_challenge.pop(challenge_id, None)
        prefix = f"{challenge_id}::"
        for k in [key for key in self._scoped_blackboards if key == challenge_id or key.startswith(prefix)]:
            self._scoped_blackboards.pop(k, None)

    def _resolve_blackboard(self) -> Blackboard | None:
        scope = get_active_tool_scope()
        bb = self._scoped_blackboards.get(scope)
        if bb is not None:
            return bb
        # Challenge-ID fallback allows worker sub-scopes (cid::gen=1::w=w1) to read parent challenge's ledger
        cid_part = scope.split("::", 1)[0]
        if cid_part and cid_part in self._by_challenge:
            return self._by_challenge[cid_part]
        if scope == "__default__" and len(self._by_challenge) == 1:
            return next(iter(self._by_challenge.values()))
        return None

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        bb = self._resolve_blackboard()
        if bb is None:
            return ToolResult(ok=False, summary="No blackboard bound for active scope.", error="no_blackboard")

        section = str(kwargs.get("section", "all") or "all")
        kw = str(kwargs.get("keyword", "") or "").strip().lower()

        def _match(text: str) -> bool:
            return not kw or kw in text.lower()

        lines: list[str] = [
            f"账本查询 ({bb.challenge_id} | section={section} | "
            f"Flags {bb.effective_correct_flags}/{bb.effective_total_flags}, "
            f"remaining={bb.remaining_flags}, duplicates={len(bb.duplicate_flags)})："
        ]

        if section in ("all", "verified_facts"):
            verified = [f for f in bb.verified_only() if _match(f.statement + " " + f.evidence)]
            lines.append(f"\n已验证事实（Verified Facts, {len(verified)}）：")
            for f in verified[-20:]:
                ref_s = shorten_evidence_ref(f.evidence_refs[0]) if f.evidence_refs else ""
                ref_tag = f" [ref:{ref_s}]" if ref_s else ""
                lines.append(f"- [{f.fact_id}] {f.statement}{ref_tag}（依据={f.evidence[:120]}）")
            if not verified:
                lines.append("- （无）")

        if section in ("all", "candidates"):
            cands = [c for c in bb.candidate_only() if _match(c.statement + " " + c.evidence)]
            lines.append(f"\n待验证候选（Candidate Claims, {len(cands)}）：")
            for c in cands[-12:]:
                lines.append(f"- [{c.fact_id}] {c.statement}（来源={c.evidence[:100]}）")
            if not cands:
                lines.append("- （无）")

        if section in ("all", "attack_surface"):
            nodes = [
                n for _, n in sorted(bb.attack_surface.items())
                if _match(f"{n.node_id} {n.surface_type} {n.target} {n.notes}")
            ]
            lines.append(f"\n攻击面清单（Attack Surface, {len(nodes)}）：")
            for n in nodes[-20:]:
                lines.append(f"- `{n.node_id}` [{n.surface_type}] {n.target} 状态={n.status} {n.notes[:80]}")
            if not nodes:
                lines.append("- （暂未测绘）")

        if section in ("all", "auth_sessions"):
            sessions = [
                s for s in bb.auth_sessions.values()
                if (s.cookies or s.headers) and _match(f"{s.session_name} {s.role_hint} {' '.join(s.cookies.keys())}")
            ]
            lines.append(f"\n已存认证会话（Auth Sessions, {len(sessions)}）：")
            for s in sessions[:10]:
                keys_s = ", ".join(list(s.cookies.keys())[:6]) or "(headers)"
                lines.append(f"- `{s.session_name}` 角色={s.role_hint or '默认'} cookie键=[{keys_s}] gen={s.generation}")
            if not sessions:
                lines.append("- （无）")

        if section in ("all", "ruled_out"):
            dead = [r for r in bb.ruled_out if _match(f"{r.item} {r.reason}")]
            lines.append(f"\n已排除死路（Ruled Out, {len(dead)}）：")
            for r in dead[-15:]:
                lines.append(f"- {r.item}: {r.reason}")
            if not dead:
                lines.append("- （无）")

        if section in ("all", "flags"):
            flags = [fl for fl in bb.discovered_flags if _match(fl)]
            dup_count = len(bb.duplicate_flags)
            lines.append(
                f"\n已验收 Flag（权威进度 {bb.effective_correct_flags}/{bb.effective_total_flags}，"
                f"仍缺 {bb.remaining_flags}，重复提交 {dup_count}）: {flags or '（无）'}"
            )
            if dup_count > 0:
                dup_flags = [fl for fl in bb.duplicate_flags if _match(fl)]
                lines.append(f"- 重复提交 Flag（Duplicate Flags, {dup_count}）: {dup_flags[-10:] or '（无匹配）'}")
            if bb.flag_slots:
                slots = [
                    s for s in bb.flag_slots.values()
                    if _match(f"{s.slot_key} {s.origin_role} {s.origin_artifact} {s.stable_locator}")
                ]
                if slots:
                    lines.append(f"- Flag 槽位（FlagSlots, {len(slots)}）：")
                    for s in slots[:12]:
                        st = "accepted" if s.accepted else "pending"
                        idx_s = f"#{s.flag_index}" if s.flag_index is not None else "#?"
                        lines.append(
                            f"  - [{idx_s} {st}] role={s.origin_role} artifact={s.origin_artifact} loc={s.stable_locator}"
                        )

        if section in ("all", "auth_sessions"):
            if bb.credentials:
                creds = [
                    c for c in bb.credentials.values()
                    if _match(f"{c.cred_ref} {c.kind} {c.principal} {c.scope_state}")
                ]
                if creds:
                    lines.append(f"\n凭据元数据（Credentials, {len(creds)}，仅含引用）：")
                    for c in creds[:15]:
                        prio_tag = " [priority]" if c.priority_role else ""
                        lines.append(
                            f"- `{c.cred_ref}` kind={c.kind} principal={c.principal or '?'} state={c.scope_state}{prio_tag}"
                        )
            if bb.capabilities:
                caps = [
                    c for c in bb.capabilities.values()
                    if _match(f"{c.cap_id} {c.role} {c.access_level}")
                ]
                if caps:
                    lines.append(f"\n已获能力（Capabilities, {len(caps)}）：")
                    for c in caps[:12]:
                        st = "consumed" if c.consumed else ("verified" if c.verified else "unverified")
                        lines.append(
                            f"- `{c.cap_id}` role={c.role} level={c.access_level} ({st}, gen={c.verified_gen or c.observed_gen})"
                        )

        if section in ("all", "attack_surface") and bb.pivot_edge_records:
            edges = [
                e for e in bb.pivot_edge_records.values()
                if _match(f"{e.from_role} {e.to_role} {e.service} {e.cred_id} {e.status}")
            ]
            if edges:
                lines.append(f"\n横向拓扑边（PivotEdges, {len(edges)}）：")
                for e in sorted(edges, key=lambda x: (0 if x.status == "untested" else 1, x.priority))[:15]:
                    cref = e.cred_id if (not e.cred_id or e.cred_id.startswith("cred://")) else f"cred://{e.cred_id}"
                    lines.append(
                        f"- {e.from_role} -> {e.to_role} [{e.service}] status={e.status} p={e.priority} {cref}".rstrip()
                    )

        if section in ("all", "hypotheses"):
            hyps = [h for h in bb.active_hypotheses if h.status == "active" and _match(h.statement)]
            lines.append(f"\n有效猜想（Active Hypotheses, {len(hyps)}）：")
            for h in hyps[-10:]:
                lines.append(f"- [{h.hypothesis_id} p={h.priority}] {h.statement}")
            if not hyps:
                lines.append("- （无）")

        summary, truncated, full_log = truncate_output(
            "\n".join(lines),
            max_chars=MAX_TOOL_SUMMARY_CHARS,
            log_dir=log_dir,
            tool_name=self.name,
        )
        return ToolResult(ok=True, summary=summary, full_log_path=full_log, truncated=truncated)
