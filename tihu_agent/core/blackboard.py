"""Structured per-challenge Blackboard (Cairn Facts/Hypotheses/RuledOut + ARTEX Attack Surface)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

TargetStatus = Literal["untested", "probing", "exploited", "dead"]
HypothesisStatus = Literal["active", "confirmed", "rejected"]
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


class RuledOutEntry(BaseModel):
    """Explicitly ruled-out path to prevent duplicate probing across CHAP epochs."""

    item: str
    reason: str
    step: int = 0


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
    agent_defense_profile: AgentDefenseProfile = Field(default_factory=AgentDefenseProfile)
    discovered_artifacts: list[str] = Field(default_factory=list)
    discovered_flags: list[str] = Field(default_factory=list)
    rejected_flags: list[str] = Field(default_factory=list)
    unlocked_hints: list[str] = Field(default_factory=list)
    last_progress_step: int = 0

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
        ev_lower = evidence.lower()
        if state is not None:
            target_state: ClaimState = state
        elif clean_refs:
            target_state = "verified"
        elif "unverified" in ev_lower or "model summary" in ev_lower:
            target_state = "candidate"
        else:
            target_state = "verified"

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

    def rule_out(self, item: str, *, reason: str, step: int = 0) -> bool:
        """Mark a path/hypothesis/target as dead so future epochs never retry it."""
        normalized = item.strip()
        if not normalized:
            return False
        if any(r.item.strip() == normalized for r in self.ruled_out):
            return False
        self.ruled_out.append(RuledOutEntry(item=normalized, reason=reason[:300], step=step))
        for hyp in self.active_hypotheses:
            if hyp.statement.strip() == normalized or hyp.hypothesis_id == normalized:
                hyp.status = "rejected"
        if normalized in self.attack_surface:
            self.attack_surface[normalized].status = "dead"
            self.attack_surface[normalized].notes = reason[:400]
        return True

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
            if r.item and r.item not in seen_dead:
                seen_dead.add(r.item)
                new_dead.append(r)
        self.ruled_out = new_dead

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
        """Detect stale historical container hosts/URLs still lingering in serialized Blackboard text."""
        if not current_target_url:
            return []
        cur_p = urlsplit(current_target_url if "://" in current_target_url else f"http://{current_target_url}")
        cur_host = (cur_p.hostname or "").lower()
        cur_netloc = cur_p.netloc.lower()
        if not cur_host:
            return []

        candidate_olds: list[str] = [u for u in known_old_urls if u]
        cur_parts = cur_host.split(".")
        is_rfc1918 = (
            len(cur_parts) == 4
            and all(p.isdigit() for p in cur_parts)
            and (
                cur_parts[0] == "10"
                or (cur_parts[0] == "172" and 16 <= int(cur_parts[1]) <= 31)
                or (cur_parts[0] == "192" and cur_parts[1] == "168")
            )
        )
        blob = self.model_dump_json()
        if is_rfc1918:
            prefix16 = f"{cur_parts[0]}.{cur_parts[1]}."
            cur_port_str = str(cur_p.port or "")
            # Only flag unrecorded RFC1918 URLs matching scheme://ip:same_port (never distinct ports or sibling IPs in text)
            for m in re.finditer(r"https?://(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?", blob):
                ip_s, port_s = m.group(1), m.group(2) or ""
                if ip_s.startswith(prefix16) and ip_s.lower() != cur_host:
                    if not cur_port_str or not port_s or port_s == cur_port_str:
                        val = f"http://{ip_s}:{port_s}" if port_s else f"http://{ip_s}"
                        if val not in candidate_olds:
                            candidate_olds.append(val)

        stale: list[str] = []
        for u in candidate_olds:
            op = urlsplit(u if "://" in u else f"http://{u}")
            if not op.hostname:
                continue
            if op.netloc.lower() == cur_netloc and op.hostname.lower() == cur_host:
                continue
            host_pat = re.compile(rf"(?<![0-9.]){re.escape(op.hostname)}(?![0-9.]|:\d)", re.IGNORECASE)
            netloc_pat = re.compile(rf"(?<![0-9a-zA-Z._-]){re.escape(op.netloc)}(?![0-9])", re.IGNORECASE)
            if (host_pat.search(blob) or (":" in op.netloc and netloc_pat.search(blob))) and u not in stale:
                stale.append(u)
        return stale

    def to_snapshot_markdown(self, *, max_chars: int = 6000) -> str:
        """Render compact Chinese snapshot preserving Attack Surface, Ruled Out, and Hints under cap."""
        header = f"### 黑板快照 ({self.challenge_id} | {self.category})"
        verified_items = self.verified_only()
        candidate_items = self.candidate_only()
        disputed_items = self.disputed_only()
        active_hyps = [h for h in self.active_hypotheses if h.status == "active"]
        active_sessions = [s for s in self.auth_sessions.values() if s.cookies or s.headers]
        completely_empty = (
            not verified_items
            and not candidate_items
            and not disputed_items
            and not self.attack_surface
            and not active_hyps
            and not self.ruled_out
            and not active_sessions
            and not self.discovered_flags
            and not self.rejected_flags
            and not self.unlocked_hints
        )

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
                ev_str = fact.evidence.strip()
                if len(ev_str) > ev_cap:
                    ev_str = ev_str[: ev_cap - 1] + "…"
                ev = f"（依据: {ev_str}）" if ev_str else ""
                stmt = fact.statement if len(fact.statement) <= stmt_cap else (fact.statement[: stmt_cap - 1] + "…")
                out.append(f"- [{fact.fact_id}] {stmt}{ev}{ref_tag}")
            return "\n".join(out)

        def _render_candidates(items: list[FactEntry], cap_text: int = 140) -> str:
            if not items:
                return ""
            out = ["\n**待验证候选**"]
            for cand in items:
                ev_s = cand.evidence.strip()[:80]
                ev = f"（来源: {ev_s}）" if ev_s else ""
                stmt = cand.statement if len(cand.statement) <= cap_text else (cand.statement[: cap_text - 1] + "…")
                out.append(f"- [{cand.fact_id}] {stmt}{ev}")
            return "\n".join(out)

        disputed_sec = ""
        if disputed_items:
            d_lines = ["\n**争议条目**"]
            for disp in disputed_items[-5:]:
                d_lines.append(f"- [{disp.fact_id}] {disp.statement[:140]}（{disp.evidence[:80]}）")
            disputed_sec = "\n".join(d_lines)

        surface_sec = ""
        if self.attack_surface:
            surface_lines = ["\n**攻击面清单**"]
            for node_id in sorted(self.attack_surface):
                node = self.attack_surface[node_id]
                note = f" — {node.notes[:100]}" if node.notes else ""
                surface_lines.append(
                    f"- `{node.node_id}` [{node.surface_type}] {node.target} :: 状态={node.status}{note}"
                )
            surface_sec = "\n".join(surface_lines)

        hyp_sec = ""
        if active_hyps:
            hyp_lines = ["\n**有效猜想**"]
            for hyp in sorted(active_hyps, key=lambda h: h.priority)[:8]:
                hyp_lines.append(f"- [{hyp.hypothesis_id} p={hyp.priority}] {hyp.statement[:160]}")
            hyp_sec = "\n".join(hyp_lines)

        dead_sec = ""
        if self.ruled_out:
            dead_lines = ["\n**已排除死路（勿重试）**"]
            for dead in self.ruled_out[-15:]:
                dead_lines.append(f"- {dead.item}: {dead.reason[:100]}")
            dead_sec = "\n".join(dead_lines)

        flags_sec = ""
        if self.discovered_flags:
            f_lines = ["\n**已验收 Flag（勿重提）**"]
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

        auth_sec = ""
        if active_sessions:
            s_lines = ["\n**可用认证会话**"]
            for s in active_sessions[:8]:
                role_tag = f"角色={s.role_hint}, " if s.role_hint else ""
                key_names = ", ".join(list(s.cookies.keys())[:6]) or "(headers)"
                s_lines.append(f"- `{s.session_name}` ({role_tag}cookie键=[{key_names}], gen={s.generation})")
            auth_sec = "\n".join(s_lines)

        def _render_artifacts(items: list[str]) -> str:
            if not items:
                return ""
            a_lines = ["\n**产物与日志文件名**"]
            for art in items:
                a_lines.append(f"- {Path(art).name}")
            return "\n".join(a_lines)

        def _assemble(v_list: list[FactEntry], c_list: list[FactEntry], art_list: list[str], ev_cap: int = 120) -> str:
            parts = [header]
            for blk in (
                _render_facts(v_list, ev_cap=ev_cap),
                _render_candidates(c_list),
                disputed_sec,
                surface_sec,
                hyp_sec,
                dead_sec,
                auth_sec,
                flags_sec,
                rejected_sec,
                hints_sec,
                _render_artifacts(art_list),
            ):
                if blk:
                    parts.append(blk)
            return "\n".join(parts)

        rendered = _assemble(verified_items[-15:], candidate_items[-8:], self.discovered_artifacts[-8:])
        if len(rendered) <= max_chars:
            return rendered

        # Step 1 trim: drop verbose artifacts first (never touch Attack Surface, Ruled Out, or Hints)
        rendered = _assemble(verified_items[-12:], candidate_items[-5:], [])
        if len(rendered) <= max_chars:
            return rendered

        # Step 2 trim: tighten earlier facts while keeping high-priority footer blocks intact
        for keep_v in (8, 5, 3):
            rendered = _assemble(verified_items[-keep_v:], candidate_items[-3:], [], ev_cap=60)
            if len(rendered) <= max_chars:
                return rendered

        # Last-resort guard: keep Attack Surface + Ruled Out + Flags + Hints intact cleanly
        footer = "\n".join([s for s in (surface_sec, auth_sec, dead_sec, flags_sec, rejected_sec, hints_sec) if s])
        head_budget = max(400, max_chars - len(footer) - 60)
        head = _assemble(verified_items[-3:], [], [], ev_cap=40)[:head_budget]
        return f"{head}\n... [早期记录已精简]\n{footer}"[:max_chars]
