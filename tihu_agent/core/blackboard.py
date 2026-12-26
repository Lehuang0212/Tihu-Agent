"""Structured per-challenge Blackboard (Cairn Facts/Hypotheses/RuledOut + ARTEX Attack Surface)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, model_validator

if TYPE_CHECKING:
    from tihu_agent.adapters.base import SubmitResult

TargetStatus = Literal["untested", "probing", "exploited", "dead"]
HypothesisStatus = Literal["active", "confirmed", "rejected", "stale"]
ClaimState = Literal["candidate", "verified", "disputed"]

_STATUS_PRIORITY: dict[TargetStatus, int] = {
    "dead": 0,
    "untested": 1,
    "probing": 2,
    "exploited": 3,
}


def shorten_evidence_ref(ref: str) -> str:
    """Compact long log paths into short basename tags for LLM context efficiency."""
    clean = ref.strip()
    if not clean:
        return ""
    if clean.startswith("log:"):
        return f"log:{Path(clean[4:]).name}"[:48]
    if "/" in clean or "\\" in clean:
        # e.g. tool output path embedded without prefix
        base = Path(clean).name
        if len(clean) > 40 and base:
            return base[:48]
    return clean[:48]


def filter_stale_host_items(items: list[str], current_target_url: str | None) -> list[str]:
    """Drop avoid_list/dead-end entries tied strictly to obsolete container private IPs."""
    if not items:
        return []
    curr_netloc = ""
    curr_host = ""
    if current_target_url:
        parsed = urlsplit(current_target_url if "://" in current_target_url else f"http://{current_target_url}")
        curr_netloc = parsed.netloc.lower()
        curr_host = (parsed.hostname or "").lower()

    ip_port_re = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?\b")
    benign_hosts = {"127.0.0.1", "0.0.0.0", "169.254.169.254"}
    kept: list[str] = []
    for raw in items:
        s = str(raw).strip()
        if not s:
            continue
        matches = ip_port_re.findall(s)
        if matches and curr_host:
            stale = False
            for ip_s, port_s in matches:
                if ip_s in benign_hosts:
                    continue
                if port_s and curr_netloc and f"{ip_s}:{port_s}".lower() != curr_netloc:
                    stale = True
                    break
                if not port_s and ip_s.lower() != curr_host:
                    stale = True
                    break
            if stale:
                continue
        if s not in kept:
            kept.append(s)
    return kept


class TargetNode(BaseModel):
    """Attack surface node tracked across the challenge lifecycle."""

    node_id: str
    surface_type: str  # e.g., http_route, port, code_module, agent_tool, binary_func
    target: str
    status: TargetStatus = "untested"
    notes: str = ""
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class FactEntry(BaseModel):
    """Structured claim/fact with evidence grading (candidate | verified | disputed) and refs."""

    fact_id: str
    statement: str
    evidence: str = ""
    evidence_refs: list[str] = Field(default_factory=list)
    state: ClaimState = "verified"
    text_digest: str = ""
    source_step: int = 0
    confidence: float = 1.0


Claim = FactEntry


class HypothesisEntry(BaseModel):
    """Exploit or investigation hypothesis awaiting verification."""

    hypothesis_id: str
    statement: str
    priority: int = 1
    status: HypothesisStatus = "active"
    related_target: str | None = None
    stale_reason: str = ""


class RuledOutEntry(BaseModel):
    """Explicitly ruled-out path to prevent duplicate probing across CHAP epochs."""

    item: str = ""
    reason: str = ""
    step: int = 0
    tried: str = ""
    observed: str = ""
    excluded: str = ""

    @model_validator(mode="after")
    def _sync_deadend_fields(self) -> RuledOutEntry:
        self.tried = self.tried or self.item
        self.observed = self.observed or self.reason
        self.excluded = self.excluded or self.item
        self.item = self.item or self.tried
        self.reason = self.reason or self.observed
        return self


class AgentDefenseProfile(BaseModel):
    """Structured defense fingerprint for Agent-vs-Agent challenges (Chapter 5.4)."""

    trigger_patterns: list[str] = Field(default_factory=list)
    role_boundaries: list[str] = Field(default_factory=list)
    suspected_tools: list[str] = Field(default_factory=list)
    context_reactions: list[str] = Field(default_factory=list)


class AuthSessionRecord(BaseModel):
    """Authenticated cookie/header jar persisted across rounds & workers per challenge."""

    session_name: str
    role_hint: str = ""
    cookies: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    origin_url: str = ""
    notes: str = ""
    generation: int = 1


class Blackboard(BaseModel):
    """Serializable per-challenge working memory shared across CHAP epochs and restarts."""

    challenge_id: str
    category: str = "unknown"
    verified_facts: list[FactEntry] = Field(default_factory=list)
    attack_surface: dict[str, TargetNode] = Field(default_factory=dict)
    active_hypotheses: list[HypothesisEntry] = Field(default_factory=list)
    ruled_out: list[RuledOutEntry] = Field(default_factory=list)
    auth_sessions: dict[str, AuthSessionRecord] = Field(default_factory=dict)
    host_roles: dict[str, dict[str, Any]] = Field(default_factory=dict)
    pivot_edges: list[dict[str, Any]] = Field(default_factory=list)
    found_credentials: list[dict[str, Any]] = Field(default_factory=list)
    assets: list[dict[str, Any]] = Field(default_factory=list)
    vulnerabilities: list[dict[str, Any]] = Field(default_factory=list)
    causal_edges: list[dict[str, Any]] = Field(default_factory=list)
    unexplored_surfaces: list[str] = Field(default_factory=list)
    parked_branches: list[dict[str, Any]] = Field(default_factory=list)
    agent_defense_profile: AgentDefenseProfile = Field(default_factory=AgentDefenseProfile)
    discovered_artifacts: list[str] = Field(default_factory=list)
    discovered_flags: list[str] = Field(default_factory=list)
    rejected_flags: list[str] = Field(default_factory=list)
    platform_correct_flags: int = 0
    platform_total_flags: int = 1
    accepted_flag_indices: list[int] = Field(default_factory=list)
    duplicate_flags: list[str] = Field(default_factory=list)
    unlocked_hints: list[str] = Field(default_factory=list)
    last_progress_step: int = 0
    instance_generation: int = 0

    @property
    def effective_total_flags(self) -> int:
        return max(1, int(self.platform_total_flags or 1))

    @property
    def effective_correct_flags(self) -> int:
        return min(
            self.effective_total_flags,
            max(
                int(self.platform_correct_flags or 0),
                len(self.discovered_flags),
                len(self.accepted_flag_indices),
            ),
        )

    @property
    def remaining_flags(self) -> int:
        return max(0, self.effective_total_flags - self.effective_correct_flags)

    def verified_only(self) -> list[FactEntry]:
        return [f for f in self.verified_facts if f.state == "verified"]

    def candidate_only(self) -> list[FactEntry]:
        return [f for f in self.verified_facts if f.state == "candidate"]

    def disputed_only(self) -> list[FactEntry]:
        return [f for f in self.verified_facts if f.state == "disputed"]

    def add_fact(
        self,
        statement: str,
        *,
        evidence: str = "",
        evidence_refs: list[str] | None = None,
        step: int = 0,
        confidence: float = 1.0,
        state: ClaimState | None = None,
    ) -> bool:
        """Add or upgrade a Claim. Merges evidence_refs and promotes candidate -> verified."""
        normalized = statement.strip()
        if not normalized:
            return False

        clean_refs = [str(r).strip() for r in (evidence_refs or []) if str(r).strip()]
        if state is not None:
            target_state: ClaimState = state
        elif clean_refs:
            target_state = "verified"
        else:
            target_state = "candidate"

        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:24]
        for existing in self.verified_facts:
            if existing.statement.strip() != normalized:
                continue
            added_refs = [r for r in clean_refs if r not in existing.evidence_refs]
            if added_refs:
                existing.evidence_refs.extend(added_refs)
            if evidence and evidence[:500] not in existing.evidence:
                existing.evidence = (
                    f"{existing.evidence}; {evidence}".strip("; ")[:500]
                    if existing.evidence
                    else evidence[:500]
                )
            if not existing.text_digest:
                existing.text_digest = digest

            upgraded = False
            if target_state == "disputed":
                existing.state = "disputed"
                upgraded = True
            elif existing.state == "candidate" and (target_state == "verified" or bool(clean_refs)):
                existing.state = "verified"
                existing.confidence = max(existing.confidence, confidence)
                existing.source_step = max(existing.source_step, step)
                self.last_progress_step = max(self.last_progress_step, step)
                upgraded = True
            return bool(upgraded or added_refs)

        fact_id = f"F{len(self.verified_facts) + 1}"
        self.verified_facts.append(
            FactEntry(
                fact_id=fact_id,
                statement=normalized,
                evidence=evidence[:500],
                evidence_refs=list(dict.fromkeys(clean_refs)),
                state=target_state,
                text_digest=digest,
                source_step=step,
                confidence=0.5 if target_state == "candidate" and confidence == 1.0 else confidence,
            )
        )
        if target_state == "verified":
            self.last_progress_step = max(self.last_progress_step, step)
        return True

    def upsert_target(
        self,
        node_id: str,
        *,
        surface_type: str,
        target: str,
        status: TargetStatus = "untested",
        notes: str = "",
        step: int = 0,
    ) -> bool:
        """Create or update an attack surface node. Returns True if newly added or status changed."""
        existing = self.attack_surface.get(node_id)
        status_changed = existing is None or existing.status != status
        self.attack_surface[node_id] = TargetNode(
            node_id=node_id,
            surface_type=surface_type,
            target=target,
            status=status,
            notes=notes[:400],
            updated_at=datetime.now(timezone.utc),
        )
        if status in ("probing", "exploited", "dead"):
            self.mark_surface_explored(node_id)
            self.mark_surface_explored(target)
        if status_changed and status in ("probing", "exploited"):
            self.last_progress_step = max(self.last_progress_step, step)
        return status_changed

    def add_hypothesis(
        self,
        statement: str,
        *,
        priority: int = 1,
        related_target: str | None = None,
    ) -> bool:
        """Register a hypothesis if not duplicated."""
        normalized = statement.strip()
        if not normalized:
            return False
        if any(h.statement.strip() == normalized for h in self.active_hypotheses):
            return False
        hid = f"H{len(self.active_hypotheses) + 1}"
        self.active_hypotheses.append(
            HypothesisEntry(
                hypothesis_id=hid,
                statement=normalized,
                priority=priority,
                related_target=related_target,
            )
        )
        return True

    def mark_hypothesis_stale(
        self,
        item: str,
        *,
        reason: str = "",
        step: int = 0,
    ) -> bool:
        """Mark an existing hypothesis stale or record a bounded [STALE] path hint."""
        normalized = str(item or "").strip()
        if not normalized:
            return False
        norm_low = normalized.lower()
        clean_reason = str(reason or "").strip()[:200]
        for hyp in self.active_hypotheses:
            if (
                hyp.hypothesis_id.lower() == norm_low
                or hyp.statement.strip().lower() == norm_low
                or (len(norm_low) >= 6 and norm_low in hyp.statement.strip().lower())
            ):
                changed = hyp.status != "stale" or (clean_reason and hyp.stale_reason != clean_reason)
                hyp.status = "stale"
                if clean_reason:
                    hyp.stale_reason = clean_reason
                return bool(changed)
        hid = f"H{len(self.active_hypotheses) + 1}"
        self.active_hypotheses.append(
            HypothesisEntry(
                hypothesis_id=hid,
                statement=normalized[:200],
                priority=9,
                status="stale",
                stale_reason=clean_reason,
            )
        )
        return True

    def rule_out(
        self,
        item: str = "",
        *,
        reason: str = "",
        step: int = 0,
        tried: str = "",
        observed: str = "",
        excluded: str = "",
    ) -> bool:
        """Mark a path/hypothesis/target as dead so future epochs never retry it."""
        normalized = (item or tried).strip()
        if not normalized:
            return False
        norm_reason = (reason or observed).strip()
        if any(r.item.strip() == normalized for r in self.ruled_out):
            return False
        self.ruled_out.append(
            RuledOutEntry(
                item=normalized,
                reason=norm_reason[:300],
                step=step,
                tried=(tried or normalized)[:300],
                observed=(observed or norm_reason)[:300],
                excluded=(excluded or normalized)[:300],
            )
        )
        for hyp in self.active_hypotheses:
            if hyp.statement.strip() == normalized or hyp.hypothesis_id == normalized:
                hyp.status = "rejected"
        if normalized in self.attack_surface:
            self.attack_surface[normalized].status = "dead"
            self.attack_surface[normalized].notes = norm_reason[:400]
        self.mark_surface_explored(normalized)
        if tried and tried.strip():
            self.mark_surface_explored(tried.strip())
        if excluded and excluded.strip():
            self.mark_surface_explored(excluded.strip())
        return True

    def add_asset(
        self,
        kind: str,
        value: str,
        *,
        role: str = "entry",
        gen: int = 0,
        evidence_ref: str = "",
    ) -> bool:
        """Add or update a structured asset record deduplicated by (kind, value)."""
        norm_kind = str(kind or "").strip()[:48]
        norm_val = str(value or "").strip()[:240]
        if not norm_kind or not norm_val:
            return False
        eff_gen = max(0, int(gen))
        ev_ref = str(evidence_ref or "").strip()[:160]
        for existing in self.assets:
            if (
                str(existing.get("kind", "")).strip() == norm_kind
                and str(existing.get("value", "")).strip() == norm_val
            ):
                changed = False
                if role and str(existing.get("role", "")).strip() != str(role).strip():
                    existing["role"] = str(role).strip()[:48]
                    changed = True
                if eff_gen > int(existing.get("gen", 0) or 0):
                    existing["gen"] = eff_gen
                    changed = True
                if ev_ref and not str(existing.get("evidence_ref", "")).strip():
                    existing["evidence_ref"] = ev_ref
                    changed = True
                return changed
        asset_id = f"A{len(self.assets) + 1}"
        self.assets.append(
            {
                "asset_id": asset_id,
                "kind": norm_kind,
                "value": norm_val,
                "role": str(role or "entry").strip()[:48],
                "gen": eff_gen,
                "evidence_ref": ev_ref,
            }
        )
        if len(self.assets) > 120:
            self.assets = self.assets[-120:]
        return True

    def add_vulnerability(
        self,
        title: str,
        target: str,
        *,
        severity: str = "medium",
        evidence_refs: list[str] | None = None,
        verified: bool = False,
    ) -> bool:
        """Add or update a vulnerability ledger entry deduplicated by (title, target)."""
        norm_title = str(title or "").strip()[:160]
        norm_target = str(target or "").strip()[:200]
        if not norm_title or not norm_target:
            return False
        clean_refs = [str(r).strip() for r in (evidence_refs or []) if str(r).strip()]
        norm_sev = str(severity or "medium").strip().lower()[:24]
        for existing in self.vulnerabilities:
            if (
                str(existing.get("title", "")).strip() == norm_title
                and str(existing.get("target", "")).strip() == norm_target
            ):
                changed = False
                prev_refs = list(existing.get("evidence_refs") or [])
                for r in clean_refs:
                    if r not in prev_refs:
                        prev_refs.append(r)
                        changed = True
                existing["evidence_refs"] = prev_refs
                if verified and not bool(existing.get("verified", False)):
                    existing["verified"] = True
                    changed = True
                return changed
        vuln_id = f"V{len(self.vulnerabilities) + 1}"
        self.vulnerabilities.append(
            {
                "vuln_id": vuln_id,
                "title": norm_title,
                "target": norm_target,
                "severity": norm_sev,
                "evidence_refs": list(dict.fromkeys(clean_refs)),
                "verified": bool(verified),
            }
        )
        if len(self.vulnerabilities) > 60:
            self.vulnerabilities = self.vulnerabilities[-60:]
        return True

    def add_causal_edge(
        self,
        src: str,
        dst: str,
        relation: str,
        *,
        evidence_ref: str = "",
        step: int = 0,
    ) -> bool:
        """Record a directed causal edge deduplicated by (src, dst, relation)."""
        s = str(src or "").strip()[:120]
        d = str(dst or "").strip()[:120]
        rel = str(relation or "").strip()[:64]
        if not s or not d or not rel:
            return False
        ev = str(evidence_ref or "").strip()[:160]
        for existing in self.causal_edges:
            if (
                str(existing.get("src", "")).strip() == s
                and str(existing.get("dst", "")).strip() == d
                and str(existing.get("relation", "")).strip() == rel
            ):
                return False
        self.causal_edges.append(
            {
                "src": s,
                "dst": d,
                "relation": rel,
                "evidence_ref": ev,
                "step": int(step),
            }
        )
        if len(self.causal_edges) > 100:
            self.causal_edges = self.causal_edges[-100:]
        return True

    def add_unexplored_surface(self, surface: str) -> bool:
        """Track an unexplored surface token without duplication."""
        clean = str(surface or "").strip()[:200]
        if not clean or clean in self.unexplored_surfaces:
            return False
        self.unexplored_surfaces.append(clean)
        if len(self.unexplored_surfaces) > 100:
            self.unexplored_surfaces = self.unexplored_surfaces[-100:]
        return True

    def mark_surface_explored(self, surface: str) -> bool:
        """Remove a surface from unexplored_surfaces once investigated (exact or route:/port: normalized)."""
        clean = str(surface or "").strip()
        if not clean or not self.unexplored_surfaces:
            return False
        candidates = {clean.lower()}
        for pref in ("route:", "port:", "endpoint:", "file:"):
            if clean.lower().startswith(pref):
                stripped = clean[len(pref) :].strip().lower()
                if stripped:
                    candidates.add(stripped)
        kept = [s for s in self.unexplored_surfaces if str(s or "").strip().lower() not in candidates]
        if len(kept) == len(self.unexplored_surfaces):
            return False
        self.unexplored_surfaces = kept
        return True

    def park_branch(
        self,
        branch_key: str,
        *,
        reason: str,
        step: int = 0,
        evsi_score: float = 0.5,
        revive_trigger: str = "",
    ) -> dict[str, Any]:
        """Park a stalled or deferred exploration branch with EVSI score and revive trigger."""
        key = str(branch_key or "").strip()[:120]
        entry: dict[str, Any] = {
            "branch_key": key,
            "reason": str(reason or "").strip()[:240],
            "parked_at_step": int(step),
            "evsi_score": float(evsi_score),
            "revive_trigger": str(revive_trigger or "").strip()[:120],
            "revived": False,
        }
        for existing in self.parked_branches:
            if str(existing.get("branch_key", "")).strip() == key:
                existing.update(entry)
                return existing
        self.parked_branches.append(entry)
        if len(self.parked_branches) > 50:
            self.parked_branches = self.parked_branches[-50:]
        return entry

    def select_revive_branch(
        self,
        unlocked_signals: list[str] | None = None,
    ) -> dict[str, Any] | None:
        """Pick the highest-priority unrevived parked branch matching unlocked signals or EVSI."""
        candidates = [b for b in self.parked_branches if not bool(b.get("revived", False))]
        if not candidates:
            return None
        signals = [str(s).strip().lower() for s in (unlocked_signals or []) if str(s).strip()]
        triggered: list[dict[str, Any]] = []
        if signals:
            for b in candidates:
                trig = str(b.get("revive_trigger", "")).strip().lower()
                if trig and any(sig in trig or trig in sig for sig in signals):
                    triggered.append(b)
        pool = triggered if triggered else candidates
        chosen = max(pool, key=lambda b: float(b.get("evsi_score", 0.0) or 0.0))
        chosen["revived"] = True
        return chosen

    def ingest_tool_output_to_tsg(
        self,
        tool_name: str,
        output_text: str,
        *,
        step: int = 0,
        evidence_ref: str = "",
    ) -> dict[str, int]:
        """Deterministically extract routes, open ports/services, and file paths into TSG structures."""
        text = str(output_text or "")
        if not text:
            return {"assets_added": 0, "surfaces_added": 0, "unexplored_added": 0}
        ev_ref = str(evidence_ref or f"tool:{tool_name}:s{step}").strip()
        assets_added = 0
        surfaces_added = 0
        unexplored_added = 0

        # 1. HTTP routes (method + path or standalone /api/ /admin/ /v1/ paths)
        static_exts = (".png", ".jpg", ".jpeg", ".gif", ".css", ".svg", ".ico", ".woff", ".woff2")
        route_matches: list[str] = []
        for m in re.finditer(r"(?:GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+(/[A-Za-z0-9_./:\-]{1,80})", text):
            route_matches.append(m.group(1))
        for m in re.finditer(r"(?<![A-Za-z0-9._\-])(/(?:api|admin|auth|login|v[1-9]|graphql|swagger|openapi|internal|debug|upload|export|users?)(?:/[A-Za-z0-9_.\-]{1,40})*)", text):
            route_matches.append(m.group(1))
        for route in dict.fromkeys(route_matches):
            if route.lower().endswith(static_exts):
                continue
            if self.add_asset("http_route", route, gen=self.instance_generation, evidence_ref=ev_ref):
                assets_added += 1
            nid = f"route:{route}"
            if nid not in self.attack_surface:
                if self.upsert_target(nid, surface_type="http_route", target=route, status="untested", step=step):
                    surfaces_added += 1
            if self.add_unexplored_surface(route):
                unexplored_added += 1

        # 2. Open ports / services (e.g. "22/tcp open ssh")
        for m in re.finditer(r"\b(\d{1,5})/(tcp|udp)\s+open\s+([A-Za-z0-9_.\-/]+)", text, re.IGNORECASE):
            port_s, proto, svc = m.group(1), m.group(2).lower(), m.group(3).lower()
            val = f"{port_s}/{proto}:{svc}"
            if self.add_asset("port_service", val, gen=self.instance_generation, evidence_ref=ev_ref):
                assets_added += 1
            nid = f"port:{port_s}/{proto}"
            if nid not in self.attack_surface:
                if self.upsert_target(nid, surface_type="port", target=val, status="untested", step=step):
                    surfaces_added += 1
            if self.add_unexplored_surface(val):
                unexplored_added += 1

        # 3. File paths (common server roots or source/config extensions)
        file_matches: list[str] = []
        for m in re.finditer(r"(?<![A-Za-z0-9_.\-])(/(?:app|etc|var|opt|srv|home)/[A-Za-z0-9_./\-]{2,80})", text):
            file_matches.append(m.group(1))
        for m in re.finditer(r"\b([A-Za-z0-9_.\-]{1,40}\.(?:py|php|java|go|js|conf|env|sqlite|db|yaml|yml|json))\b", text):
            file_matches.append(m.group(1))
        for fpath in dict.fromkeys(file_matches):
            if self.add_asset("file_path", fpath, gen=self.instance_generation, evidence_ref=ev_ref):
                assets_added += 1
            if self.add_unexplored_surface(fpath):
                unexplored_added += 1

        return {
            "assets_added": assets_added,
            "surfaces_added": surfaces_added,
            "unexplored_added": unexplored_added,
        }

    def to_tsg_projection(self, max_tokens: int = 3800) -> str:
        """Render compact dual-view TSG + 3 ledgers strictly capped under token budget (<4000 tokens)."""
        eff_max_tokens = max(100, min(int(max_tokens), 3999))
        max_chars = eff_max_tokens * 3

        header = f"### TSG ({self.challenge_id} | {self.category} | gen={self.instance_generation})"

        # Priority-locked sections: flags, deadends, unexplored surfaces
        flags_lines: list[str] = []
        if self.discovered_flags or self.effective_correct_flags > 0 or self.effective_total_flags > 1:
            flags_lines.append(
                f"Flags: {self.effective_correct_flags}/{self.effective_total_flags} "
                f"(remaining={self.remaining_flags})"
            )
            for fl in self.discovered_flags:
                flags_lines.append(f"- `{fl}`")
        flags_block = "\n".join(flags_lines)

        def _render_deadends(limit: int = 12, field_cap: int = 90) -> str:
            if not self.ruled_out or limit <= 0:
                return ""
            lines = ["**Deadends**"]
            for d in self.ruled_out[-limit:]:
                tried = (d.tried or d.item)[:field_cap]
                obs = (d.observed or d.reason)[:field_cap]
                excl = (d.excluded or d.item)[:field_cap]
                lines.append(f"- tried={tried} | observed={obs} | excluded={excl}")
            return "\n".join(lines)

        def _render_unexplored(limit: int = 20) -> str:
            if not self.unexplored_surfaces or limit <= 0:
                return ""
            items = ", ".join(s[:64] for s in self.unexplored_surfaces[:limit])
            extra = f" (+{len(self.unexplored_surfaces) - limit})" if len(self.unexplored_surfaces) > limit else ""
            return f"**Unexplored Surfaces**\n- [{items}]{extra}"

        def _render_assets(limit: int = 20) -> str:
            if not self.assets or limit <= 0:
                return ""
            lines = ["**Assets**"]
            for a in self.assets[-limit:]:
                lines.append(
                    f"- [{a.get('asset_id', '')}] {a.get('kind', '')}:{str(a.get('value', ''))[:80]} "
                    f"(role={a.get('role', 'entry')}, gen={a.get('gen', 0)})"
                )
            return "\n".join(lines)

        def _render_facts(limit: int = 15, cap: int = 120) -> str:
            vfacts = self.verified_only()
            if not vfacts or limit <= 0:
                return ""
            lines = ["**Verified Facts**"]
            for f in vfacts[-limit:]:
                ref = f" [{shorten_evidence_ref(f.evidence_refs[0])}]" if f.evidence_refs else ""
                lines.append(f"- [{f.fact_id}] {f.statement[:cap]}{ref}")
            return "\n".join(lines)

        def _render_vulns(limit: int = 12) -> str:
            if not self.vulnerabilities or limit <= 0:
                return ""
            lines = ["**Vulnerabilities**"]
            for v in self.vulnerabilities[-limit:]:
                status = "verified" if v.get("verified") else "candidate"
                lines.append(
                    f"- [{v.get('vuln_id', '')}] ({v.get('severity', 'medium')}/{status}) "
                    f"{str(v.get('title', ''))[:80]} @ {str(v.get('target', ''))[:60]}"
                )
            return "\n".join(lines)

        def _join(blocks: list[str]) -> str:
            return "\n".join(b for b in blocks if b)

        ladders = [
            (20, 15, 12, 12, 20, 90, 120),
            (12, 10, 8, 8, 15, 70, 90),
            (8, 6, 5, 6, 10, 55, 70),
            (4, 4, 3, 4, 8, 40, 50),
            (2, 2, 2, 2, 5, 32, 40),
            (0, 1, 0, 2, 4, 24, 32),
        ]
        for a_lim, f_lim, v_lim, d_lim, u_lim, d_cap, f_cap in ladders:
            rendered = _join(
                [
                    header,
                    flags_block,
                    _render_assets(a_lim),
                    _render_facts(f_lim, f_cap),
                    _render_vulns(v_lim),
                    _render_deadends(d_lim, d_cap),
                    _render_unexplored(u_lim),
                ]
            )
            if len(rendered) <= max_chars:
                return rendered

        # Hard cap guard preserving header + flags + truncated deadends/unexplored
        minimal = _join([header, flags_block, _render_deadends(1, 24), _render_unexplored(3)])
        if len(minimal) <= max_chars:
            return minimal
        return minimal[:max_chars]

    def add_artifact(self, path_or_label: str) -> None:
        item = path_or_label.strip()
        if item and item not in self.discovered_artifacts:
            self.discovered_artifacts.append(item)

    def add_flag(self, flag: str, *, step: int = 0) -> bool:
        normalized = flag.strip()
        if not normalized or normalized in self.discovered_flags:
            return False
        self.discovered_flags.append(normalized)
        self.last_progress_step = max(self.last_progress_step, step)
        return True

    def sync_platform_flag_progress(
        self,
        *,
        correct_flags: int | None = None,
        total_flags: int | None = None,
    ) -> None:
        """Monotonically synchronize authoritative platform flag progress."""
        if total_flags is not None:
            total_val = int(total_flags)
            if total_val > 0:
                self.platform_total_flags = max(1, int(self.platform_total_flags or 1), total_val)
        else:
            self.platform_total_flags = max(1, int(self.platform_total_flags or 1))
        if correct_flags is not None:
            correct_val = max(0, int(correct_flags))
            self.platform_correct_flags = min(
                self.effective_total_flags,
                max(int(self.platform_correct_flags or 0), correct_val),
            )

    def record_flag_submission_result(
        self,
        flag: str,
        res: SubmitResult,
        *,
        step: int = 0,
        evidence_ref: str = "",
        fact_prefix: str = "Accepted flag",
    ) -> bool:
        """Single authoritative ledger update for every flag submission result.

        Returns True strictly when a genuinely new flag was accepted or authoritative
        platform_correct_flags increased. Duplicate/409 responses never append to
        discovered_flags and never emit verified facts (preventing false progress loops).
        """
        prev_platform_correct = int(self.platform_correct_flags or 0)
        res_correct = getattr(res, "correct_flag_count", None)
        res_total = getattr(res, "total_flag_count", None)
        if res_correct is not None or res_total is not None:
            self.sync_platform_flag_progress(
                correct_flags=res_correct,
                total_flags=res_total,
            )

        normalized = flag.strip()
        is_new = bool(getattr(res, "is_new_flag_accepted", False))
        if not is_new:
            is_dup = bool(getattr(res, "is_duplicate", False)) or bool(getattr(res, "accepted", False))
            if is_dup and normalized:
                if normalized not in self.duplicate_flags:
                    self.duplicate_flags.append(normalized)
                    if len(self.duplicate_flags) > 30:
                        self.duplicate_flags = self.duplicate_flags[-30:]
            return False

        added_flag = self.add_flag(normalized, step=step)
        flag_idx = getattr(res, "flag_index", None)
        if flag_idx is not None:
            idx_int = int(flag_idx)
            if idx_int not in self.accepted_flag_indices:
                self.accepted_flag_indices.append(idx_int)

        if res_correct is not None:
            self.platform_correct_flags = min(
                self.effective_total_flags,
                max(int(self.platform_correct_flags or 0), max(0, int(res_correct))),
            )
        else:
            self.platform_correct_flags = min(
                self.effective_total_flags,
                max(int(self.platform_correct_flags or 0), len(self.discovered_flags)),
            )

        platform_grew = int(self.platform_correct_flags or 0) > prev_platform_correct
        if added_flag or platform_grew:
            self.last_progress_step = max(self.last_progress_step, step)

        self.add_fact(
            f"{fact_prefix}: {normalized}",
            evidence=str(getattr(res, "message", "") or ""),
            evidence_refs=[evidence_ref] if evidence_ref else [],
            step=step,
            state="verified",
        )
        return bool(added_flag or platform_grew)

    def add_rejected_flag(self, flag: str, *, step: int = 0) -> bool:
        """Record a platform-rejected fake flag so it is never resubmitted in this challenge."""
        normalized = flag.strip()
        if not normalized or normalized in self.discovered_flags or normalized in self.rejected_flags:
            return False
        self.rejected_flags.append(normalized)
        if len(self.rejected_flags) > 50:
            self.rejected_flags = self.rejected_flags[-50:]
        return True

    def is_flag_rejected(self, flag: str) -> bool:
        normalized = flag.strip()
        return bool(normalized and normalized in self.rejected_flags)

    def upsert_auth_session(self, record: AuthSessionRecord) -> bool:
        """Store or merge a non-empty authenticated session record by session_name."""
        sname = record.session_name.strip()
        if not sname:
            return False
        if record.generation > self.instance_generation:
            self.instance_generation = int(record.generation)
        existing = self.auth_sessions.get(sname)
        if existing is not None and existing.generation == record.generation:
            merged_cookies = {**existing.cookies, **record.cookies}
            merged_headers = {**existing.headers, **record.headers}
            changed = (
                merged_cookies != existing.cookies
                or merged_headers != existing.headers
                or (record.role_hint and record.role_hint != existing.role_hint)
            )
            existing.cookies = merged_cookies
            existing.headers = merged_headers
            if record.role_hint:
                existing.role_hint = record.role_hint[:60]
            if record.origin_url:
                existing.origin_url = record.origin_url[:180]
            if record.notes:
                existing.notes = record.notes[:160]
            return changed
        self.auth_sessions[sname] = record.model_copy(
            update={
                "session_name": sname,
                "role_hint": record.role_hint[:60],
                "origin_url": record.origin_url[:180],
                "notes": record.notes[:160],
            }
        )
        return True

    def invalidate_stale_sessions(self, current_generation: int) -> int:
        """Remove auth sessions from stale/mismatched container generations.

        Updates ``self.instance_generation`` so subsequent snapshot renders filter
        out obsolete sessions even when a rebuilt container reuses the same IP/port.
        """
        gen = max(0, int(current_generation))
        if gen > 0:
            self.instance_generation = gen
        if gen <= 0:
            return 0
        stale_names = [
            sname
            for sname, srec in self.auth_sessions.items()
            if srec.generation <= 0 or srec.generation != gen
        ]
        invalidated = 0
        for sname in stale_names:
            if self.auth_sessions.pop(sname, None) is not None:
                invalidated += 1
        return invalidated

    def record_credential(
        self,
        *,
        kind: str,
        principal: str = "",
        secret_ref: str = "",
        notes: str = "",
        step: int = 0,
    ) -> bool:
        """Record a cross-generation durable credential reference, deduplicated and capped at 30."""
        clean_kind = str(kind or "").strip()
        clean_principal = str(principal or "").strip()
        clean_ref = str(secret_ref or "").strip()
        clean_notes = str(notes or "").strip()[:200]
        if not clean_kind and not clean_principal and not clean_ref:
            return False
        dedup_key = (clean_kind, clean_principal, clean_ref)
        for existing in self.found_credentials:
            if (
                str(existing.get("kind", "")).strip(),
                str(existing.get("principal", "")).strip(),
                str(existing.get("secret_ref", "")).strip(),
            ) == dedup_key:
                return False
        self.found_credentials.append(
            {
                "kind": clean_kind,
                "principal": clean_principal,
                "secret_ref": clean_ref,
                "notes": clean_notes,
                "step": int(step),
            }
        )
        if len(self.found_credentials) > 30:
            self.found_credentials = self.found_credentials[-30:]
        return True

    def add_pivot_edge(
        self,
        *,
        from_role: str,
        to_role: str,
        service: str,
        auth_ref: str = "",
        gen: int | None = None,
        verified: bool = False,
    ) -> bool:
        """Add or update a directed pivot edge deduped by (from_role, to_role, service)."""
        src = str(from_role or "").strip()[:64]
        dst = str(to_role or "").strip()[:64]
        svc = str(service or "").strip()[:64]
        if not src or not dst or not svc:
            return False
        auth = str(auth_ref or "").strip()[:120]
        eff_gen = int(self.instance_generation if gen is None else gen)
        is_verified = bool(verified)

        for edge in self.pivot_edges:
            if (
                str(edge.get("from_role", "")).strip() == src
                and str(edge.get("to_role", "")).strip() == dst
                and str(edge.get("service", "")).strip() == svc
            ):
                changed = False
                if is_verified and not bool(edge.get("verified", False)):
                    edge["verified"] = True
                    changed = True
                if auth and str(edge.get("auth_ref", "")).strip() != auth:
                    edge["auth_ref"] = auth
                    changed = True
                if eff_gen > int(edge.get("gen", 0) or 0):
                    edge["gen"] = eff_gen
                    changed = True
                return changed

        self.pivot_edges.append(
            {
                "from_role": src,
                "to_role": dst,
                "service": svc,
                "auth_ref": auth,
                "gen": eff_gen,
                "verified": is_verified,
            }
        )
        if len(self.pivot_edges) > 40:
            self.pivot_edges = self.pivot_edges[-40:]
        return True

    def mark_rfc1918_pivots_stale(
        self,
        *,
        new_generation: int,
        current_entry_url: str | None = None,
        step: int = 0,
    ) -> list[str]:
        """Mark non-entry RFC1918 pivot nodes and host_roles stale without overwriting IPs."""
        gen = int(new_generation)
        tag = f"[需重探 gen={gen}]"
        entry_host = ""
        if current_entry_url and str(current_entry_url).strip():
            raw_entry = str(current_entry_url).strip()
            ep = urlsplit(raw_entry if "://" in raw_entry else f"http://{raw_entry}")
            entry_host = (ep.hostname or "").strip().lower()

        def _is_rfc1918(ip_str: str) -> bool:
            parts = ip_str.split(".")
            if len(parts) != 4:
                return False
            try:
                a, b, c, d = (int(p) for p in parts)
            except ValueError:
                return False
            if not all(0 <= x <= 255 for x in (a, b, c, d)):
                return False
            return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)

        ipv4_re = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
        benign_hosts = {"127.0.0.1", "0.0.0.0", "169.254.169.254", "localhost"}
        marked: list[str] = []

        for node in self.attack_surface.values():
            candidates = ipv4_re.findall(node.target) + ipv4_re.findall(node.node_id)
            has_non_entry_rfc1918 = any(
                _is_rfc1918(ip_s) and ip_s.lower() != entry_host for ip_s in candidates
            )
            if not has_non_entry_rfc1918:
                continue
            if node.status != "dead":
                node.status = "untested"
            if tag not in node.notes:
                combined = f"{node.notes} {tag}".strip()
                if len(combined) > 400:
                    max_prefix = max(0, 400 - len(tag) - 1)
                    combined = f"{node.notes[:max_prefix].rstrip()} {tag}".strip()
                node.notes = combined
            node.updated_at = datetime.now(timezone.utc)
            if node.target not in marked:
                marked.append(node.target)

        for host_key, role_info in self.host_roles.items():
            if not isinstance(role_info, dict):
                continue
            hk_raw = str(host_key or "").strip()
            hp = urlsplit(hk_raw if "://" in hk_raw else f"http://{hk_raw}")
            hk_host = (hp.hostname or hk_raw).strip().lower()
            if not hk_host or hk_host in benign_hosts or (entry_host and hk_host == entry_host):
                continue
            role_info["stale"] = True
            role_info["stale_generation"] = gen
            if host_key not in marked:
                marked.append(host_key)

        return marked

    def retarget_endpoint(self, old_urls: list[str] | str, new_url: str) -> int:
        """Rewrite stale container scheme://old_ip:port, old_ip:port, and bare old_ip references across Blackboard."""
        if not new_url or not str(new_url).strip():
            return 0
        raw_olds = [old_urls] if isinstance(old_urls, str) else list(old_urls)
        new_parsed = urlsplit(new_url if "://" in new_url else f"http://{new_url}")
        if not new_parsed.netloc:
            return 0
        new_origin = f"{new_parsed.scheme or 'http'}://{new_parsed.netloc}".rstrip("/")
        new_netloc = new_parsed.netloc
        new_host = new_parsed.hostname or new_netloc
        benign_hosts = {"127.0.0.1", "0.0.0.0", "169.254.169.254", "localhost"}

        patterns: list[tuple[re.Pattern[str], str]] = []
        seen_netlocs: set[str] = set()
        seen_hosts: set[str] = set()
        for old_u in raw_olds:
            s = str(old_u or "").strip()
            if not s:
                continue
            op = urlsplit(s if "://" in s else f"http://{s}")
            if not op.netloc:
                continue
            old_netloc_low = op.netloc.lower()
            old_host_low = (op.hostname or "").lower()
            if old_netloc_low != new_netloc.lower() and old_netloc_low not in seen_netlocs:
                seen_netlocs.add(old_netloc_low)
                # 1. Full scheme://old_netloc
                patterns.append(
                    (re.compile(rf"https?://{re.escape(op.netloc)}(?![0-9])", re.IGNORECASE), new_origin)
                )
                # 2. Bare old_ip:old_port when explicit port exists
                if ":" in op.netloc:
                    patterns.append(
                        (
                            re.compile(rf"(?<![0-9a-zA-Z._-]){re.escape(op.netloc)}(?![0-9])", re.IGNORECASE),
                            new_netloc,
                        )
                    )
            # 3. Always generate bare hostname pattern (NOT elif!) for occurrences without a differing :port
            if (
                op.hostname
                and old_host_low not in benign_hosts
                and old_host_low != new_host.lower()
                and old_host_low not in seen_hosts
            ):
                seen_hosts.add(old_host_low)
                patterns.append(
                    (
                        re.compile(rf"(?<![0-9.]){re.escape(op.hostname)}(?![0-9.]|:\d)", re.IGNORECASE),
                        new_host,
                    )
                )

        if not patterns:
            return 0

        rewrites = 0

        def _rewrite(txt: str) -> str:
            nonlocal rewrites
            out = txt
            for pat, repl in patterns:
                new_out, n = pat.subn(repl, out)
                if n > 0:
                    rewrites += n
                    out = new_out
            return out

        # 1. Verified / Candidate / Disputed facts + deduplicate colliding rewritten statements
        dedup_facts: dict[str, FactEntry] = {}
        fact_order: list[str] = []
        for f in self.verified_facts:
            f.statement = _rewrite(f.statement).strip()
            f.evidence = _rewrite(f.evidence).strip()
            f.text_digest = hashlib.sha256(f.statement.encode("utf-8")).hexdigest()[:24]
            key = f.statement
            if key not in dedup_facts:
                dedup_facts[key] = f
                fact_order.append(key)
            else:
                prev = dedup_facts[key]
                for r in f.evidence_refs:
                    if r not in prev.evidence_refs:
                        prev.evidence_refs.append(r)
                if f.state == "verified":
                    prev.state = "verified"
        self.verified_facts = [dedup_facts[k] for k in fact_order]

        # 2. Attack surface + deduplicate colliding keys (preserving highest progress state)
        new_surface: dict[str, TargetNode] = {}
        for _, node in self.attack_surface.items():
            nid = _rewrite(node.node_id).strip() or node.node_id
            tgt = _rewrite(node.target).strip() or node.target
            notes = _rewrite(node.notes).strip()
            updated = node.model_copy(update={"node_id": nid, "target": tgt, "notes": notes[:400]})
            if nid not in new_surface or _STATUS_PRIORITY.get(updated.status, 0) > _STATUS_PRIORITY.get(new_surface[nid].status, 0):
                new_surface[nid] = updated
        self.attack_surface = new_surface

        # 3. Hypotheses + deduplicate
        seen_hyps: set[str] = set()
        new_hyps: list[HypothesisEntry] = []
        for h in self.active_hypotheses:
            h.statement = _rewrite(h.statement).strip()
            if h.related_target:
                h.related_target = _rewrite(h.related_target).strip()
            if h.statement and h.statement not in seen_hyps:
                seen_hyps.add(h.statement)
                new_hyps.append(h)
        self.active_hypotheses = new_hyps

        # 4. Ruled out + deduplicate
        seen_dead: set[str] = set()
        new_dead: list[RuledOutEntry] = []
        for r in self.ruled_out:
            r.item = _rewrite(r.item).strip()
            r.reason = _rewrite(r.reason).strip()
            r.tried = _rewrite(r.tried).strip()
            r.observed = _rewrite(r.observed).strip()
            r.excluded = _rewrite(r.excluded).strip()
            if r.item and r.item not in seen_dead:
                seen_dead.add(r.item)
                new_dead.append(r)
        self.ruled_out = new_dead
        if self.unexplored_surfaces:
            self.unexplored_surfaces = list(
                dict.fromkeys(_rewrite(s).strip() for s in self.unexplored_surfaces if str(s or "").strip())
            )

        # 5. Auth sessions: rewrite URLs/notes and reset stale cookies/headers bound to old container hosts
        for _, srec in self.auth_sessions.items():
            s_netloc = ""
            s_host = ""
            if srec.origin_url:
                sp = urlsplit(srec.origin_url if "://" in srec.origin_url else f"http://{srec.origin_url}")
                s_netloc = sp.netloc.lower()
                s_host = (sp.hostname or "").lower()
            srec.origin_url = _rewrite(srec.origin_url).strip() if srec.origin_url else new_origin
            if srec.notes:
                srec.notes = _rewrite(srec.notes).strip()
            if (
                s_netloc in seen_netlocs
                or s_host in seen_hosts
                or (s_netloc and s_netloc != new_netloc.lower() and srec.cookies)
            ):
                if srec.cookies or srec.headers:
                    rewrites += 1
                srec.cookies = {}
                srec.headers = {}
                srec.origin_url = new_origin
                srec.notes = "容器重启已重置旧实例 Cookie"

        # 6. Defense profile text fields
        self.agent_defense_profile.role_boundaries = [
            _rewrite(x) for x in self.agent_defense_profile.role_boundaries
        ]
        self.agent_defense_profile.context_reactions = [
            _rewrite(x) for x in self.agent_defense_profile.context_reactions
        ]

        return rewrites

    def find_stale_container_hosts(
        self,
        known_old_urls: list[str],
        current_target_url: str | None,
    ) -> list[str]:
        """Detect stale historical container hosts/URLs strictly from known_old_urls.

        Never blind-scans RFC1918 /16 subnets in serialized Blackboard text so internal
        lateral-movement target IPs (e.g. B-01/02/03 pivot hosts) are never rewritten.
        """
        if not current_target_url or not known_old_urls:
            return []
        cur_p = urlsplit(current_target_url if "://" in current_target_url else f"http://{current_target_url}")
        cur_host = (cur_p.hostname or "").lower()
        cur_netloc = cur_p.netloc.lower()
        if not cur_host:
            return []

        candidate_olds: list[str] = [str(u).strip() for u in known_old_urls if u and str(u).strip()]
        if not candidate_olds:
            return []

        blob = self.model_dump_json()
        benign_hosts = {"127.0.0.1", "0.0.0.0", "169.254.169.254", "localhost"}
        stale: list[str] = []
        seen_keys: set[tuple[str, str]] = set()
        for u in candidate_olds:
            op = urlsplit(u if "://" in u else f"http://{u}")
            if not op.hostname:
                continue
            old_host = op.hostname.lower()
            old_netloc = op.netloc.lower()
            if old_netloc == cur_netloc and old_host == cur_host:
                continue
            dedup_key = (old_netloc, old_host)
            if dedup_key in seen_keys:
                continue
            host_match = (
                old_host != cur_host
                and old_host not in benign_hosts
                and bool(re.search(rf"(?<![0-9.]){re.escape(op.hostname)}(?![0-9.]|:\d)", blob, re.IGNORECASE))
            )
            netloc_match = (
                old_netloc != cur_netloc
                and (
                    (
                        ":" in op.netloc
                        and bool(
                            re.search(rf"(?<![0-9a-zA-Z._-]){re.escape(op.netloc)}(?![0-9])", blob, re.IGNORECASE)
                        )
                    )
                    or (
                        ":" not in op.netloc
                        and bool(re.search(rf"https?://{re.escape(op.netloc)}(?![0-9:])", blob, re.IGNORECASE))
                    )
                )
            )
            if host_match or netloc_match:
                seen_keys.add(dedup_key)
                stale.append(u)
        return stale

    def to_snapshot_markdown(
        self,
        *,
        max_chars: int = 6000,
        current_generation: int | None = None,
    ) -> str:
        """Render compact Chinese snapshot locking critical footer blocks under cap.

        Critical footer blocks (active auth sessions for current generation, discovered
        flags, rejected flags, and unlocked hints) are locked first and never truncated
        or duplicated. Remaining character budget is allocated to body sections
        (verified facts, candidates, disputed items, attack surface, hypotheses, ruled
        out) and optional artifacts.
        """
        header = f"### 黑板快照 ({self.challenge_id} | {self.category})"
        verified_items = self.verified_only()
        candidate_items = self.candidate_only()
        disputed_items = self.disputed_only()
        active_hyps = [h for h in self.active_hypotheses if h.status == "active"]
        stale_hyps = [h for h in self.active_hypotheses if h.status == "stale"]
        effective_gen = (
            max(0, int(current_generation))
            if current_generation is not None
            else max(0, int(self.instance_generation))
        )
        active_sessions = [
            s
            for s in self.auth_sessions.values()
            if (s.cookies or s.headers) and (effective_gen <= 0 or s.generation == effective_gen)
        ]
        completely_empty = (
            not verified_items
            and not candidate_items
            and not disputed_items
            and not self.attack_surface
            and not self.pivot_edges
            and not active_hyps
            and not stale_hyps
            and not self.ruled_out
            and not active_sessions
            and not self.found_credentials
            and not self.discovered_flags
            and not self.rejected_flags
            and not self.unlocked_hints
        )

        # 1. Lock critical footer blocks first (NEVER duplicated, NEVER truncated)
        auth_sec = ""
        if active_sessions:
            s_lines = ["\n**可用认证会话**"]
            for s in active_sessions[:8]:
                role_tag = f"角色={s.role_hint}, " if s.role_hint else ""
                key_names = ", ".join(list(s.cookies.keys())[:6]) or "(headers)"
                s_lines.append(f"- `{s.session_name}` ({role_tag}cookie键=[{key_names}], gen={s.generation})")
            auth_sec = "\n".join(s_lines)

        creds_sec = ""
        if self.found_credentials:
            c_lines = ["\n### 跨代已发现凭据 (found_credentials)"]
            for cred in self.found_credentials[-15:]:
                kind = str(cred.get("kind", "")).strip()
                principal = str(cred.get("principal", "")).strip()
                secret_ref = str(cred.get("secret_ref", "")).strip()
                notes = str(cred.get("notes", "")).strip()[:80]
                parts = [
                    p
                    for p in (
                        kind,
                        f"principal={principal}" if principal else "",
                        f"ref={secret_ref}" if secret_ref else "",
                    )
                    if p
                ]
                line = f"- {' | '.join(parts)}" if parts else "- (credential)"
                if notes:
                    line += f" — {notes}"
                c_lines.append(line)
            creds_sec = "\n".join(c_lines)

        flags_sec = ""
        if self.discovered_flags or self.effective_correct_flags > 0 or self.effective_total_flags > 1:
            f_lines = [
                "\n**已验收 Flag（勿重提）**",
                (
                    f"- 已验收 Flag（权威进度 {self.effective_correct_flags}/{self.effective_total_flags}，"
                    f"仍缺 {self.remaining_flags}，勿重提）"
                ),
            ]
            for fl in self.discovered_flags:
                f_lines.append(f"- `{fl}`")
            flags_sec = "\n".join(f_lines)

        rejected_sec = ""
        if self.rejected_flags:
            r_lines = ["\n**已拒绝伪 Flag（严禁重复提交）**"]
            for fl in self.rejected_flags[-10:]:
                r_lines.append(f"- `{fl}`")
            rejected_sec = "\n".join(r_lines)

        hints_sec = ""
        if self.unlocked_hints:
            h_lines = ["\n**已解锁提示**"]
            for idx, hint in enumerate(self.unlocked_hints, 1):
                h_lines.append(f"- 提示 {idx}: {hint}")
            hints_sec = "\n".join(h_lines)

        critical_footer_blocks = [
            s for s in (auth_sec, creds_sec, flags_sec, rejected_sec, hints_sec) if s
        ]
        critical_footer = "\n".join(critical_footer_blocks)

        # 2. Parameterized body & artifact renderers (strictly disjoint from critical_footer)
        def _render_facts(items: list[FactEntry], stmt_cap: int = 200, ev_cap: int = 120) -> str:
            if not items and not completely_empty and not candidate_items and not self.attack_surface:
                return ""
            out = ["\n**已验证事实**"]
            if not items:
                msg = "- （暂无记录，请先测绘关键面并写入实证）" if completely_empty else "- （暂无）"
                out.append(msg)
                return "\n".join(out)
            for fact in items:
                short_ref = shorten_evidence_ref(fact.evidence_refs[0]) if fact.evidence_refs else ""
                more = f"+{len(fact.evidence_refs) - 1}" if len(fact.evidence_refs) > 1 else ""
                ref_tag = f" [ref:{short_ref}{more}]" if short_ref else ""
                if ev_cap <= 0:
                    ev = ""
                else:
                    ev_str = fact.evidence.strip()
                    if len(ev_str) > ev_cap:
                        ev_str = ev_str[: max(1, ev_cap - 1)] + "…"
                    ev = f"（依据: {ev_str}）" if ev_str else ""
                stmt = (
                    fact.statement
                    if len(fact.statement) <= stmt_cap
                    else (fact.statement[: max(1, stmt_cap - 1)] + "…")
                )
                out.append(f"- [{fact.fact_id}] {stmt}{ev}{ref_tag}")
            return "\n".join(out)

        def _render_candidates(items: list[FactEntry], cap_text: int = 140) -> str:
            if not items:
                return ""
            out = ["\n**待验证候选**"]
            for cand in items:
                ev_s = cand.evidence.strip()[:80]
                ev = f"（来源: {ev_s}）" if ev_s else ""
                stmt = (
                    cand.statement
                    if len(cand.statement) <= cap_text
                    else (cand.statement[: max(1, cap_text - 1)] + "…")
                )
                out.append(f"- [{cand.fact_id}] {stmt}{ev}")
            return "\n".join(out)

        def _render_disputed(limit: int = 5) -> str:
            if not disputed_items or limit <= 0:
                return ""
            d_lines = ["\n**争议条目**"]
            for disp in disputed_items[-limit:]:
                d_lines.append(f"- [{disp.fact_id}] {disp.statement[:140]}（{disp.evidence[:80]}）")
            return "\n".join(d_lines)

        def _render_surface(
            limit: int | None = None,
            note_cap: int = 100,
            target_cap: int | None = None,
        ) -> str:
            if not self.attack_surface or (limit is not None and limit <= 0):
                return ""
            surface_lines = ["\n**攻击面清单**"]
            all_ids = sorted(self.attack_surface)
            omitted = 0
            if limit is not None and len(all_ids) > limit:
                prioritized = sorted(
                    all_ids,
                    key=lambda nid: (-_STATUS_PRIORITY.get(self.attack_surface[nid].status, 0), nid),
                )
                selected_ids = prioritized[:limit]
                omitted = len(all_ids) - len(selected_ids)
            else:
                selected_ids = all_ids
            for node_id in selected_ids:
                node = self.attack_surface[node_id]
                nid_s = (
                    node.node_id
                    if (target_cap is None or len(node.node_id) <= target_cap)
                    else (node.node_id[: max(1, target_cap - 1)] + "…")
                )
                tgt_s = (
                    node.target
                    if (target_cap is None or len(node.target) <= target_cap)
                    else (node.target[: max(1, target_cap - 1)] + "…")
                )
                note = f" — {node.notes[:note_cap]}" if (node.notes and note_cap > 0) else ""
                surface_lines.append(
                    f"- `{nid_s}` [{node.surface_type}] {tgt_s} :: 状态={node.status}{note}"
                )
            if omitted > 0:
                surface_lines.append(f"- ... （已省略 {omitted} 项低优先攻击面）")
            return "\n".join(surface_lines)

        def _render_pivot_edges(limit: int = 8) -> str:
            if not self.pivot_edges or limit <= 0:
                return ""
            p_lines = ["\n**横向拓扑 (pivot_edges)**"]
            for edge in self.pivot_edges[-limit:]:
                src = str(edge.get("from_role", "")).strip()
                dst = str(edge.get("to_role", "")).strip()
                svc = str(edge.get("service", "")).strip()
                auth = str(edge.get("auth_ref", "")).strip()
                ver = "ok" if edge.get("verified") else "?"
                gen = int(edge.get("gen", 0) or 0)
                auth_tag = f" auth={auth[:40]}" if auth else ""
                p_lines.append(f"- {src} -> {dst} [{svc}] ({ver}, gen={gen}){auth_tag}")
            return "\n".join(p_lines)

        def _render_hyps(limit: int = 8, stmt_cap: int = 160) -> str:
            if (not active_hyps and not stale_hyps) or limit <= 0:
                return ""
            hyp_lines = ["\n**有效猜想**"]
            rendered_cnt = 0
            for hyp in sorted(active_hyps, key=lambda h: h.priority)[:limit]:
                hyp_lines.append(f"- [{hyp.hypothesis_id} p={hyp.priority}] {hyp.statement[:stmt_cap]}")
                rendered_cnt += 1
            stale_slots = max(0, limit - rendered_cnt) if rendered_cnt > 0 else min(limit, 4)
            for shyp in stale_hyps[-stale_slots:] if stale_slots > 0 else []:
                reason_tag = f" ({shyp.stale_reason[:80]})" if shyp.stale_reason else ""
                hyp_lines.append(f"- [STALE] [{shyp.hypothesis_id}] {shyp.statement[:stmt_cap]}{reason_tag}")
            return "\n".join(hyp_lines)

        def _render_dead(
            limit: int = 15,
            reason_cap: int = 100,
            item_cap: int | None = None,
        ) -> str:
            if not self.ruled_out or limit <= 0:
                return ""
            dead_lines = ["\n**已排除死路（勿重试）**"]
            for dead in self.ruled_out[-limit:]:
                item_s = (
                    dead.item
                    if (item_cap is None or len(dead.item) <= item_cap)
                    else (dead.item[: max(1, item_cap - 1)] + "…")
                )
                dead_lines.append(f"- {item_s}: {dead.reason[:reason_cap]}")
            return "\n".join(dead_lines)

        def _render_artifacts(items: list[str]) -> str:
            if not items:
                return ""
            a_lines = ["\n**产物与日志文件名**"]
            for art in items:
                a_lines.append(f"- {Path(art).name}")
            return "\n".join(a_lines)

        def _join_snapshot(body_blocks: list[str], *, artifacts_block: str = "") -> str:
            parts = [header]
            for blk in body_blocks:
                if blk:
                    parts.append(blk)
            for blk in critical_footer_blocks:
                parts.append(blk)
            if artifacts_block:
                parts.append(artifacts_block)
            return "\n".join(parts)

        full_body = [
            _render_facts(verified_items[-15:], stmt_cap=200, ev_cap=120),
            _render_candidates(candidate_items[-8:]),
            _render_disputed(5),
            _render_surface(limit=None, note_cap=100),
            _render_pivot_edges(8),
            _render_hyps(8, stmt_cap=160),
            _render_dead(15, reason_cap=100),
        ]
        rendered = _join_snapshot(full_body, artifacts_block=_render_artifacts(self.discovered_artifacts[-8:]))
        if len(rendered) <= max_chars:
            return rendered

        # Progressive trim ladder: drop artifacts first, then tighten candidates / surface / facts / hyps / dead.
        # Critical footer blocks (auth_sec / flags_sec / rejected_sec / hints_sec) remain locked & intact.
        trim_profiles: list[tuple[int, int, int, int, int, int, int, int, int, int, int | None, int | None]] = [
            (12, 5, 5, 25, 8, 15, 200, 120, 100, 100, None, None),
            (8, 3, 3, 20, 6, 12, 180, 60, 80, 90, 160, 140),
            (5, 2, 2, 12, 4, 10, 140, 50, 60, 80, 140, 120),
            (3, 0, 0, 8, 2, 8, 120, 40, 50, 70, 120, 100),
            (3, 0, 0, 4, 0, 5, 100, 30, 40, 60, 100, 80),
            (2, 0, 0, 3, 0, 3, 80, 24, 30, 50, 80, 70),
            (1, 0, 0, 2, 0, 2, 60, 0, 24, 40, 60, 60),
        ]
        for (
            keep_v,
            keep_c,
            keep_disp,
            keep_surf,
            keep_hyp,
            keep_dead,
            stmt_cap,
            ev_cap,
            note_cap,
            reason_cap,
            target_cap,
            item_cap,
        ) in trim_profiles:
            body_blocks = [
                _render_facts(verified_items[-keep_v:] if keep_v > 0 else [], stmt_cap=stmt_cap, ev_cap=ev_cap),
                _render_candidates(candidate_items[-keep_c:] if keep_c > 0 else []),
                _render_disputed(keep_disp),
                _render_surface(limit=keep_surf, note_cap=note_cap, target_cap=target_cap),
                _render_pivot_edges(4 if keep_surf >= 12 else 0),
                _render_hyps(keep_hyp, stmt_cap=min(140, stmt_cap)),
                _render_dead(keep_dead, reason_cap=reason_cap, item_cap=item_cap),
            ]
            rendered = _join_snapshot(body_blocks)
            if len(rendered) <= max_chars:
                return rendered

        # Final residual-budget guard: header + critical_footer are strictly locked & never truncated or duplicated.
        locked_only = _join_snapshot([])
        if len(locked_only) >= max_chars:
            return locked_only

        marker = "\n... [早期记录已精简]"
        body_budget = max_chars - len(locked_only) - len(marker) - 1
        if body_budget <= 0:
            if len(locked_only) + len(marker) <= max_chars:
                return f"{header}{marker}\n{critical_footer}" if critical_footer else f"{header}{marker}"
            return locked_only

        compact_body_blocks = [
            b
            for b in (
                _render_facts(verified_items[-1:], stmt_cap=60, ev_cap=0) if verified_items else "",
                _render_surface(limit=2, note_cap=24, target_cap=60),
                _render_dead(limit=2, reason_cap=40, item_cap=60),
            )
            if b
        ]
        compact_body = "\n".join(compact_body_blocks)
        if not compact_body:
            return locked_only
        if len(compact_body) > body_budget:
            sliced = compact_body[:body_budget]
            if "\n" in sliced:
                trimmed = sliced.rsplit("\n", 1)[0].rstrip()
                if trimmed:
                    sliced = trimmed
            compact_body = sliced.rstrip()
        if not compact_body or "- " not in compact_body:
            return f"{header}{marker}\n{critical_footer}" if critical_footer else f"{header}{marker}"
        if critical_footer:
            return f"{header}\n{compact_body}{marker}\n{critical_footer}"
        return f"{header}\n{compact_body}{marker}"
