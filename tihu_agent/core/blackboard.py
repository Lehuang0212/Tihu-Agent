"""Structured per-challenge Blackboard (Cairn Facts/Hypotheses/RuledOut + ARTEX Attack Surface)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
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
EvidenceValidityScope = Literal["current_gen", "cross_gen_static"]
CredentialScopeState = Literal[
    "untested",
    "active",
    "verified",
    "failed",
    "blocked",
    "not_applicable",
    "expired",
    "invalid",
    "cross_gen_static",
]
PivotEdgeStatus = Literal["untested", "probing", "verified", "failed", "stale"]
FrontierKind = Literal["loot", "credential", "service", "route", "pivot", "privilege", "flag"]
FrontierStatus = Literal["ready", "leased", "done", "blocked", "dead", "stale"]

_COMMON_PORT_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    88: "kerberos",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    389: "ldap",
    443: "https",
    445: "smb",
    636: "ldaps",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    3306: "mysql",
    3389: "rdp",
    5000: "http",
    5432: "postgres",
    5900: "vnc",
    5985: "winrm",
    6379: "redis",
    8000: "http",
    8080: "http",
    8443: "https",
    8888: "http",
    9000: "http",
    9200: "elasticsearch",
    27017: "mongodb",
}

_BB_SELF_REF_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "none",
        "null",
        "true",
        "false",
        "changeme",
        "xxx",
        "xxxx",
        "placeholder",
        "example",
        "dummy",
        "sample",
        "redacted",
        "<redacted>",
        "<secret>",
        "<password>",
        "<token>",
        "<api_key>",
        "your_password",
        "your_token",
        "your_secret",
        "tihu_cred_secret",
        "$tihu_cred_secret",
        "${tihu_cred_secret}",
        "$sshpass",
        "${sshpass}",
        "$ftp_pass",
        "${ftp_pass}",
        "$mysql_pwd",
        "${mysql_pwd}",
        "$pgpassword",
        "${pgpassword}",
    }
)


_BB_EMBEDDED_SELF_REF_RE = re.compile(
    r"(?i)(?:cred://|\[redacted|<redacted|\$\{?tihu_cred_[a-z0-9_]+\}?|\btihu_cred_[a-z0-9_]+\b)"
)


def _is_self_ref_or_placeholder(val: str | None) -> bool:
    """Return True if value is empty, cred:// self-ref, [REDACTED marker, embedded wrapper, or placeholder."""
    if val is None:
        return True
    raw = str(val).strip().strip("'\"`")
    if not raw:
        return True
    low = raw.lower()
    if low.startswith(("cred://", "[redacted", "<redacted", "tihu_cred_")):
        return True
    if _BB_EMBEDDED_SELF_REF_RE.search(raw):
        return True
    if low in _BB_SELF_REF_PLACEHOLDERS:
        return True
    if raw.startswith("${") and raw.endswith("}"):
        return True
    return False


_IP_PORT_OPEN_RE = re.compile(
    r"(?im)\b(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})\s+(?:open|listening|up)\b"
    r"(?:\s*[\(\[]?([A-Za-z][A-Za-z0-9_.\-/]{1,23})[\)\]]?)?"
)
_NMAP_HOST_RE = re.compile(
    r"(?im)^Nmap scan report for\s+(?:[^\r\n(]+\()?(\d{1,3}(?:\.\d{1,3}){3})\)?"
)
_HTTP_TITLE_RE = re.compile(r"(?is)<title[^>]*>\s*([^<\r\n]{2,120}?)\s*</title>")
_ENV_USER_RE = re.compile(
    r"(?im)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.\-]*(?:user|username|login|account)[A-Za-z0-9_.\-]*)\s*[:=]\s*[\"']?([^\s\"';,#]{1,80})[\"']?"
)

_PRIORITY_ROLE_RE = re.compile(
    r"(?i)(?:^|[^a-z0-9])(?:it|ops|devops|admin|root|svc|sysadmin|infra|sre|backup|deploy|dba|operator)(?:$|[^a-z0-9])"
)
_SOURCE_CRED_KINDS: frozenset[str] = frozenset(
    {"password", "md5_plaintext", "ssh_key", "token", "api_key", "db"}
)
_SQL_INSERT_RE = re.compile(
    r"(?is)INSERT\s+INTO\s+[`\"'\[]?([A-Za-z0-9_.\-]+)[`\"'\]]?\s*(?:\([^)]*\))?\s*VALUES\s*(.+?)(?:;|$)"
)
_SQL_MD5_RE = re.compile(r"(?i)MD5\s*\(\s*['\"]([^'\"]{2,128})['\"]\s*\)")
_ENV_CRED_RE = re.compile(
    r"(?im)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.\-]*(?:password|passwd|pwd|secret|token|api_key|db_pass|auth_token|access_key)[A-Za-z0-9_.\-]*)\s*[:=]\s*[\"']?([^\s\"';,#]{2,128})[\"']?"
)
_URL_CRED_RE = re.compile(
    r"\b([a-zA-Z][a-zA-Z0-9+.\-]{1,15})://([A-Za-z0-9._\-]{1,64}):([^\s/@\"']{2,128})@([A-Za-z0-9._\-:\[\]]{1,128})"
)
_SSH_KEY_RE = re.compile(
    r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{16,8192}?-----END [A-Z0-9 ]*PRIVATE KEY-----)"
)
_BASH_SSH_SCP_RE = re.compile(
    r"(?im)\b(ssh|scp)\b[^\n;]*?\b([A-Za-z0-9._\-]{1,48})@([A-Za-z0-9._\-]{1,120})(?::([^\s\"';]+))?"
)
_LOOT_FILE_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-])((?:/[A-Za-z0-9_.\-]+)+|[A-Za-z0-9_.\-]{1,64})\.(zip|xlsx|docx|tar\.gz|tgz|sql|bak)\b",
    re.IGNORECASE,
)
_FLAG_CANDIDATE_RE = re.compile(r"\b((?:flag|ctf|tsec|xben)\{[^}\r\n]{4,160}\})", re.IGNORECASE)
_PLACEHOLDER_FLAG_INNER_RE = re.compile(
    r"(?i)^(?:\.{3}|xxx+|placeholder|example|dummy|sample|test_?flag|your_?flag|flag_?here|redacted)$"
)
_GENERIC_TOOL_ARTIFACTS: frozenset[str] = frozenset(
    {
        "bash_exec",
        "python_exec",
        "http_client",
        "batch_probe",
        "binary_inspect",
        "code_inspect",
        "agent_prober",
    }
)
_FILE_HEADER_RE = re.compile(r"^\s*==>\s*(.+?)\s*<==\s*$")
_GREP_FILE_LINE_RE = re.compile(
    r"^\s*((?:/[A-Za-z0-9_.\-]+)+|[A-Za-z0-9_.\-]{1,64}\.[A-Za-z0-9]{1,8}):(\d+):(.*)$"
)
_KV_FLAG_LINE_RE = re.compile(
    r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.\-]{0,63})\s*[:=]\s*['\"]?((?:flag|ctf|tsec|xben)\{[^}\r\n]{4,160}\})['\"]?",
    re.IGNORECASE,
)
_JSON_KV_FLAG_RE = re.compile(
    r"\"([A-Za-z0-9_.\-]{1,64})\"\s*:\s*\"((?:flag|ctf|tsec|xben)\{[^}\r\n]{4,160}\})\"",
    re.IGNORECASE,
)
_TABLE_ROW_ID_RE = re.compile(r"^\s*\|?\s*([A-Za-z0-9_.\-]{1,32})\s*(?:\||\t|,)\s*")
_SQL_ROW_TUPLE_RE = re.compile(
    r"\(\s*['\"]?([A-Za-z0-9_.\-]{1,32})['\"]?\s*,[^)]*?['\"]((?:flag|ctf|tsec|xben)\{[^}\r\n]{4,160}\})['\"]",
    re.IGNORECASE,
)
_TOOL_WRAPPER_LINE_RE = re.compile(r"^(?:exit_code=\-?\d+|\[stdout\]|\[stderr\]|HTTP/\d(?:\.\d)?\s+\d{3}.*)$")


def _extract_json_flag_locators(text: str) -> list[tuple[str, str]]:
    """Parse JSON body (if present) and return [(flag_candidate, 'json:$.path'), ...]."""
    candidates_to_parse: list[str] = []
    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        candidates_to_parse.append(stripped)
    else:
        for sep in ("\r\n\r\n", "\n\n"):
            if sep in text:
                tail = text.split(sep, 1)[1].strip()
                if tail.startswith(("{", "[")):
                    candidates_to_parse.append(tail)
                    break
        if not candidates_to_parse:
            first_obj = text.find("{")
            first_arr = text.find("[")
            starts = [p for p in (first_obj, first_arr) if p != -1]
            if starts:
                s_idx = min(starts)
                end_char = "}" if text[s_idx] == "{" else "]"
                e_idx = text.rfind(end_char)
                if e_idx > s_idx:
                    candidates_to_parse.append(text[s_idx : e_idx + 1])

    for blob in candidates_to_parse:
        try:
            parsed = json.loads(blob)
        except Exception:
            continue
        found: list[tuple[str, str]] = []

        def _walk(node: Any, path: str) -> None:
            if isinstance(node, dict):
                for k, v in node.items():
                    _walk(v, f"{path}.{k}")
            elif isinstance(node, list):
                for i, item in enumerate(node):
                    if isinstance(item, dict) and "id" in item and isinstance(item["id"], (int, str)):
                        _walk(item, f"{path}[id={item['id']}]")
                    else:
                        _walk(item, f"{path}[{i}]")
            elif isinstance(node, str):
                for m in _FLAG_CANDIDATE_RE.finditer(node):
                    found.append((m.group(1), f"json:{path}"))

        _walk(parsed, "$")
        if found:
            return found
    return []


def _extract_flag_provenance_entries(
    text: str,
    origin_artifact: str = "",
) -> list[tuple[str, str, str]]:
    """Extract [(candidate, eff_artifact, stable_locator), ...] from tool output (F-06).

    Leaves `stable_locator == ""` when no fine-grained anchor exists so unknown-origin
    flags are never falsely blocked and multi-flag files never collide.
    """
    if not text or not _FLAG_CANDIDATE_RE.search(text):
        return []

    raw_art = str(origin_artifact or "").strip()
    is_concrete_art = bool(raw_art) and raw_art.lower() not in _GENERIC_TOOL_ARTIFACTS
    results: list[tuple[str, str, str]] = []
    seen_cands: set[str] = set()

    def _is_valid_cand(cand: str) -> bool:
        inner = cand[cand.find("{") + 1 : cand.rfind("}")].strip()
        return bool(inner) and not _PLACEHOLDER_FLAG_INNER_RE.match(inner)

    # 1. Structured JSON body (exact JSONPath per flag)
    for cand, loc in _extract_json_flag_locators(text):
        if cand not in seen_cands and _is_valid_cand(cand):
            seen_cands.add(cand)
            results.append((cand, raw_art if is_concrete_art else "", loc))

    # 2. SQL INSERT INTO <table> ... VALUES (row_id, ..., 'flag{...}')
    for ins_m in _SQL_INSERT_RE.finditer(text):
        tbl = ins_m.group(1).strip()
        vals_chunk = ins_m.group(2)
        sql_art = raw_art if is_concrete_art else f"sql:{tbl}"
        for idx_r, row_m in enumerate(_SQL_ROW_TUPLE_RE.finditer(vals_chunk), start=1):
            row_id, cand = row_m.group(1).strip(), row_m.group(2)
            if cand not in seen_cands and _is_valid_cand(cand):
                seen_cands.add(cand)
                results.append((cand, sql_art, f"row:{row_id or idx_r}"))

    # 3. Line-by-line scan (file headers, grep file:line:, JSON key fallback, KV, table rows, concrete file lines)
    cur_file = raw_art if is_concrete_art else ""
    file_line_no = 0
    json_key_counts: dict[str, int] = {}
    kv_key_counts: dict[str, int] = {}
    for raw_line in text.splitlines():
        hdr_m = _FILE_HEADER_RE.match(raw_line)
        if hdr_m:
            cur_file = hdr_m.group(1).strip()
            file_line_no = 0
            continue
        if _TOOL_WRAPPER_LINE_RE.match(raw_line.strip()):
            continue
        file_line_no += 1

        if not _FLAG_CANDIDATE_RE.search(raw_line):
            continue

        grep_m = _GREP_FILE_LINE_RE.match(raw_line)
        if grep_m:
            g_file, g_lno, g_rest = grep_m.group(1).strip(), grep_m.group(2), grep_m.group(3)
            for fm in _FLAG_CANDIDATE_RE.finditer(g_rest):
                cand = fm.group(1)
                if cand not in seen_cands and _is_valid_cand(cand):
                    seen_cands.add(cand)
                    results.append((cand, g_file, f"line:{g_lno}"))
            continue

        # Fallback regex for truncated/partial JSON lines
        json_kv_matches = list(_JSON_KV_FLAG_RE.finditer(raw_line))
        if json_kv_matches:
            for jm in json_kv_matches:
                jkey, cand = jm.group(1).strip(), jm.group(2)
                if cand not in seen_cands and _is_valid_cand(cand):
                    cnt = json_key_counts.get(jkey, 0)
                    json_key_counts[jkey] = cnt + 1
                    loc = f"json:{jkey}" if cnt == 0 else f"json:{jkey}#{cnt}"
                    seen_cands.add(cand)
                    results.append((cand, cur_file, loc))
            continue

        kv_m = _KV_FLAG_LINE_RE.match(raw_line)
        if kv_m:
            k_name, cand = kv_m.group(1).strip().lower(), kv_m.group(2)
            if cand not in seen_cands and _is_valid_cand(cand):
                kcnt = kv_key_counts.get(k_name, 0)
                kv_key_counts[k_name] = kcnt + 1
                loc = f"key:{k_name}" if kcnt == 0 else f"key:{k_name}#{kcnt}"
                seen_cands.add(cand)
                results.append((cand, cur_file, loc))
            continue

        tbl_m = _TABLE_ROW_ID_RE.match(raw_line)
        if tbl_m and ("|" in raw_line or "\t" in raw_line or "," in raw_line):
            row_id = tbl_m.group(1).strip()
            for fm in _FLAG_CANDIDATE_RE.finditer(raw_line):
                cand = fm.group(1)
                if cand not in seen_cands and _is_valid_cand(cand):
                    seen_cands.add(cand)
                    results.append((cand, cur_file, f"row:{row_id}"))
            continue

        for fm in _FLAG_CANDIDATE_RE.finditer(raw_line):
            cand = fm.group(1)
            if cand not in seen_cands and _is_valid_cand(cand):
                seen_cands.add(cand)
                # Only assign line:<N> when backed by a concrete file/path/URL artifact
                loc = f"line:{file_line_no}" if cur_file else ""
                results.append((cand, cur_file, loc))

    return results


class EvidenceRecord(BaseModel):
    """Structured evidence record with generation lifecycle metadata."""

    evidence_ref: str
    observed_gen: int = 1
    validity_scope: EvidenceValidityScope = "current_gen"
    verified_gen: int | None = None
    challenge_id: str = ""
    source_tool: str = ""
    summary: str = ""


class HostRoleRecord(BaseModel):
    """Structured host/role binding with generation tracking."""

    role: str
    endpoint: str = ""
    gen: int = 1
    services: list[str] = Field(default_factory=list)
    stale: bool = False
    notes: str = ""


class CredentialRecord(BaseModel):
    """Metadata-only credential record referencing an opaque cred:// vault entry."""

    cred_id: str
    kind: str = "password"
    principal: str = ""
    secret_ref: str = ""
    source_evidence: str = ""
    scope_state: CredentialScopeState = "untested"
    observed_gen: int = 1
    validity_scope: EvidenceValidityScope = "cross_gen_static"
    priority_role: bool = False
    notes: str = ""

    @property
    def cred_ref(self) -> str:
        return self.secret_ref if self.secret_ref.startswith("cred://") else f"cred://{self.cred_id}"


class CapabilityRecord(BaseModel):
    """Verified or observed access capability gained on a target role."""

    cap_id: str
    role: str
    access_level: str
    replay_ref: str = ""
    verified: bool = False
    consumed: bool = False
    observed_gen: int = 1
    verified_gen: int = 0
    evidence_ref: str = ""


class PivotEdgeRecord(BaseModel):
    """Structured lateral-movement edge between host roles (closes G-04)."""

    edge_id: str
    from_role: str
    to_role: str
    service: str
    cred_id: str = ""
    status: PivotEdgeStatus = "untested"
    oracle: str = ""
    last_error: str = ""
    priority: int = 5
    observed_gen: int = 1
    verified_gen: int = 0
    evidence_refs: list[str] = Field(default_factory=list)


class FlagSlotRecord(BaseModel):
    """Provenance-keyed flag slot preventing duplicate submission of the same logical flag."""

    slot_key: str
    flag_index: int | None = None
    origin_role: str = ""
    origin_artifact: str = ""
    stable_locator: str = ""
    accepted: bool = False
    evidence_ref: str = ""
    observed_gen: int = 1
    accepted_gen: int = 0
    last_candidate_sha8: str = ""


class FrontierItem(BaseModel):
    """Deterministic executable exploration frontier item (v1.3.0-M1 WP-B)."""

    frontier_id: str
    kind: FrontierKind
    target: str
    from_role: str = "entry"
    to_role: str = ""
    requires: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    observed_gen: int = 1
    validity_scope: EvidenceValidityScope = "current_gen"
    action_hint: str = ""
    oracle: str = ""
    stop_condition: str = ""
    expected_gain: float = 1.0
    confidence: float = 0.7
    estimated_cost: float = 1.0
    status: FrontierStatus = "ready"
    novelty: float = 1.0
    unlocks: float = 1.0
    score: float = 0.0
    flag_index: int | None = None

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
    evidence_registry: dict[str, EvidenceRecord] = Field(default_factory=dict)
    credentials: dict[str, CredentialRecord] = Field(default_factory=dict)
    capabilities: dict[str, CapabilityRecord] = Field(default_factory=dict)
    pivot_edge_records: dict[str, PivotEdgeRecord] = Field(default_factory=dict)
    flag_slots: dict[str, FlagSlotRecord] = Field(default_factory=dict)
    candidate_provenance: dict[str, dict[str, Any]] = Field(default_factory=dict)
    credential_attempts: dict[str, dict[str, Any]] = Field(default_factory=dict)
    frontiers: dict[str, FrontierItem] = Field(default_factory=dict)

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

    def register_evidence(
        self,
        evidence_ref: str,
        *,
        observed_gen: int | None = None,
        validity_scope: EvidenceValidityScope = "current_gen",
        verified_gen: int | None = None,
        source_tool: str = "",
        summary: str = "",
    ) -> EvidenceRecord:
        """Register or update a structured evidence record in the generation-aware registry."""
        ref = str(evidence_ref or "").strip()
        eff_gen = (
            max(1, int(observed_gen))
            if (observed_gen is not None and int(observed_gen) > 0)
            else max(1, int(self.instance_generation or 1))
        )
        eff_ver_gen = int(verified_gen) if (verified_gen is not None and int(verified_gen) > 0) else None
        rec = EvidenceRecord(
            evidence_ref=ref,
            observed_gen=eff_gen,
            validity_scope=validity_scope,
            verified_gen=eff_ver_gen,
            challenge_id=self.challenge_id,
            source_tool=str(source_tool or "").strip()[:64],
            summary=str(summary or "").strip()[:240],
        )
        if ref:
            self.evidence_registry[ref] = rec
        return rec

    def validate_evidence_ref_for_gen(
        self,
        evidence_ref: str,
        *,
        current_gen: int | None = None,
        require_registered: bool = False,
    ) -> tuple[bool, str]:
        """Validate evidence reference lifecycle against current generation."""
        ref = str(evidence_ref or "").strip()
        if not ref:
            return False, "empty_evidence_ref"
        eff_gen = (
            int(current_gen)
            if (current_gen is not None and int(current_gen) > 0)
            else max(1, int(self.instance_generation or 1))
        )
        rec = self.evidence_registry.get(ref)
        if rec is None:
            if require_registered:
                return False, "unregistered_evidence_ref"
            return True, "unregistered_allowed"
        if rec.challenge_id and self.challenge_id and rec.challenge_id != self.challenge_id:
            return False, f"cross_challenge_evidence:{rec.challenge_id}!={self.challenge_id}"
        if rec.validity_scope == "cross_gen_static":
            if rec.verified_gen == eff_gen or int(rec.observed_gen) == eff_gen:
                return True, "ok"
            return True, "cross_gen_static"
        if int(rec.observed_gen) != eff_gen:
            return False, f"stale_evidence_gen:{rec.observed_gen}!={eff_gen}"
        return True, "ok"

    def add_fact(
        self,
        statement: str,
        *,
        evidence: str = "",
        evidence_refs: list[str] | None = None,
        step: int = 0,
        confidence: float = 1.0,
        state: ClaimState | None = None,
        validate_evidence_registry: bool = False,
        current_gen: int | None = None,
    ) -> bool:
        """Add or upgrade a Claim. Merges evidence_refs and promotes candidate -> verified."""
        normalized = statement.strip()
        if not normalized:
            return False

        clean_refs = [str(r).strip() for r in (evidence_refs or []) if str(r).strip()]
        if validate_evidence_registry:
            # F-08: require at least one current-gen verified/observed ref (reason == "ok");
            # cross_gen_static from an older gen without verified_gen == current_gen stays candidate.
            has_valid_ref = any(
                (lambda res: res[0] and res[1] == "ok")(
                    self.validate_evidence_ref_for_gen(
                        r,
                        current_gen=current_gen,
                        require_registered=True,
                    )
                )
                for r in clean_refs
            )
            if not has_valid_ref:
                target_state: ClaimState = "candidate"
            elif state is not None:
                target_state = state
            else:
                target_state = "verified"
        elif state is not None:
            target_state = state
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
            elif existing.state == "candidate" and (
                target_state == "verified"
                or (not validate_evidence_registry and bool(clean_refs))
            ):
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
        current_gen: int | None = None,
        broker: Any = None,
        origin_role: str = "entry",
        origin_artifact: str = "",
    ) -> dict[str, Any]:
        """Deterministically extract routes, ports, files, credentials, history targets, and pivot edges."""
        text = str(output_text or "")
        if not text:
            return {
                "assets_added": 0,
                "surfaces_added": 0,
                "unexplored_added": 0,
                "creds_added": 0,
                "pivot_edges_added": 0,
                "loot_files_added": 0,
                "history_targets_added": 0,
            }
        eff_gen = (
            max(1, int(current_gen))
            if (current_gen is not None and int(current_gen) > 0)
            else max(1, int(self.instance_generation or 1))
        )
        ev_ref = str(evidence_ref or f"tool:{tool_name}:s{step}").strip()
        self.register_evidence(
            ev_ref,
            observed_gen=eff_gen,
            validity_scope="current_gen",
            source_tool=tool_name,
            summary=f"ingested from {tool_name} ({len(text)} chars)",
        )

        assets_added = 0
        surfaces_added = 0
        unexplored_added = 0
        creds_added = 0
        pivot_edges_added = 0
        loot_files_added = 0
        history_targets_added = 0
        discovered_services: list[str] = []
        new_cred_ids: list[tuple[str, bool, str]] = []  # (cred_id, is_priority_or_source, default_svc)

        def _emit_ingest_reject(reason: str, *, rule: str, kind: str = "", service: str = "") -> None:
            if broker is not None and hasattr(broker, "_emit_event") and callable(getattr(broker, "_emit_event")):
                try:
                    broker._emit_event(
                        "cred_ingest_rejected_self_ref",
                        self.challenge_id,
                        {
                            "reason": reason,
                            "rule": rule,
                            "tool": str(tool_name or "")[:48],
                            "kind": str(kind or "")[:32],
                            "service": str(service or "")[:32],
                            "evidence_ref": ev_ref[:120],
                        },
                    )
                except Exception:
                    pass

        def _register_extracted_cred(
            *,
            principal: str,
            secret_value: str,
            kind: str,
            service: str = "",
            notes: str = "",
            target_host: str = "",
        ) -> None:
            nonlocal creds_added
            sec = str(secret_value or "").strip()
            if len(sec) < 2 or _is_self_ref_or_placeholder(sec):
                _emit_ingest_reject(
                    "invalid_or_self_ref_secret", rule="extract_secret_prefilter", kind=kind, service=service
                )
                return
            clean_user = str(principal or "").strip()[:120]
            if clean_user and _is_self_ref_or_placeholder(clean_user):
                _emit_ingest_reject(
                    "invalid_or_self_ref_username", rule="extract_user_prefilter", kind=kind, service=service
                )
                return
            clean_kind = str(kind or "password").strip().lower()[:48]
            prev_cred_keys = set(self.credentials.keys())
            cred_ref = ""
            if broker is not None and hasattr(broker, "register_cred"):
                try:
                    res_ref = broker.register_cred(
                        self.challenge_id,
                        username=clean_user,
                        secret_value=sec,
                        kind=clean_kind,
                        service=service,
                        host_role=origin_role,
                        source_evidence=ev_ref,
                        validity_scope="cross_gen_static",
                        observed_gen=eff_gen,
                    )
                    if isinstance(res_ref, str) and res_ref.startswith("cred://"):
                        cred_ref = res_ref
                    else:
                        # WP-A1 fail-closed: broker rejected self-ref/placeholder -> zero Credential/PivotEdge!
                        return
                except Exception:
                    return
            if not cred_ref:
                cid_hash = hashlib.sha256(
                    f"{self.challenge_id}|{clean_kind}|{clean_user}|{sec}".encode("utf-8")
                ).hexdigest()[:10]
                cred_id = f"cred_{cid_hash}"
                cred_ref = f"cred://{cred_id}"
            else:
                cred_id = cred_ref[len("cred://"):]
            existed = cred_id in prev_cred_keys
            rec = self.add_credential_record(
                cred_id=cred_id,
                kind=clean_kind,
                principal=clean_user,
                secret_ref=cred_ref,
                source_evidence=ev_ref,
                scope_state="untested",
                observed_gen=eff_gen,
                validity_scope="cross_gen_static",
                notes=notes[:180],
            )
            if not existed:
                creds_added += 1
            is_high = bool(rec.priority_role or clean_kind in ("password", "md5_plaintext", "ssh_key", "token", "api_key"))
            new_cred_ids.append((rec.cred_id, is_high, service or "ssh", target_host))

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
            if self.add_asset("http_route", route, role=origin_role, gen=eff_gen, evidence_ref=ev_ref):
                assets_added += 1
            nid = f"route:{route}"
            if nid not in self.attack_surface:
                if self.upsert_target(nid, surface_type="http_route", target=route, status="untested", step=step):
                    surfaces_added += 1
            if self.add_unexplored_surface(route):
                unexplored_added += 1

        # 2. Open ports / services (nmap "22/tcp open ssh" AND "IP:PORT OPEN" scanner outputs)
        discovered_host_ports: list[tuple[str, int, str]] = []
        current_nmap_ip = ""
        for raw_ln in text.splitlines():
            nh_m = _NMAP_HOST_RE.match(raw_ln)
            if nh_m:
                current_nmap_ip = nh_m.group(1)
                if self.add_asset("host", current_nmap_ip, role=self.resolve_role_for_host(current_nmap_ip, default_role="unknown"), gen=eff_gen, evidence_ref=ev_ref):
                    assets_added += 1
                continue
            for m in re.finditer(r"\b(\d{1,5})/(tcp|udp)\s+open\s+([A-Za-z0-9_.\-/]+)", raw_ln, re.IGNORECASE):
                port_i = int(m.group(1))
                proto, svc = m.group(2).lower(), m.group(3).lower()
                if not (1 <= port_i <= 65535):
                    continue
                val = f"{current_nmap_ip}:{port_i}/{proto}:{svc}" if current_nmap_ip else f"{port_i}/{proto}:{svc}"
                svc_role = self.resolve_role_for_host(current_nmap_ip, default_role=origin_role) if current_nmap_ip else origin_role
                discovered_services.append(svc)
                discovered_host_ports.append((current_nmap_ip, port_i, svc))
                if self.add_asset("port_service", val, role=svc_role, gen=eff_gen, evidence_ref=ev_ref):
                    assets_added += 1
                nid = f"port:{current_nmap_ip}:{port_i}/{proto}" if current_nmap_ip else f"port:{port_i}/{proto}"
                if nid not in self.attack_surface:
                    if self.upsert_target(nid, surface_type="port", target=val, status="untested", step=step):
                        surfaces_added += 1
                if self.add_unexplored_surface(val):
                    unexplored_added += 1

        # 2b. Compact scanner lines: e.g. "10.0.0.10:22 OPEN" or "10.0.0.20:21 open (ftp)"
        for ip_m in _IP_PORT_OPEN_RE.finditer(text):
            host_ip = ip_m.group(1)
            port_i = int(ip_m.group(2))
            if not (1 <= port_i <= 65535):
                continue
            explicit_svc = (ip_m.group(3) or "").strip().lower()
            svc = explicit_svc if explicit_svc and explicit_svc not in ("tcp", "udp", "port", "host") else _COMMON_PORT_SERVICES.get(port_i, f"port{port_i}")
            host_role_resolved = self.resolve_role_for_host(host_ip, default_role="unknown")
            if self.add_asset("host", host_ip, role=host_role_resolved, gen=eff_gen, evidence_ref=ev_ref):
                assets_added += 1
            val = f"{host_ip}:{port_i}/tcp:{svc}"
            discovered_services.append(svc)
            discovered_host_ports.append((host_ip, port_i, svc))
            if self.add_asset("port_service", val, role=host_role_resolved, gen=eff_gen, evidence_ref=ev_ref):
                assets_added += 1
            nid = f"port:{host_ip}:{port_i}/tcp"
            if nid not in self.attack_surface:
                if self.upsert_target(nid, surface_type="port", target=val, status="untested", step=step):
                    surfaces_added += 1
            if self.add_unexplored_surface(val):
                unexplored_added += 1

        # 2c. HTTP <title> extraction
        for title_m in _HTTP_TITLE_RE.finditer(text):
            title_txt = " ".join(title_m.group(1).split())[:100]
            if title_txt:
                if self.add_asset("http_title", title_txt, role=origin_role, gen=eff_gen, evidence_ref=ev_ref):
                    assets_added += 1

        # 2d. JSON health / service info & Loot JSONL extraction
        for raw_ln in text.splitlines():
            s_ln = raw_ln.strip()
            if not (s_ln.startswith("{") and s_ln.endswith("}")):
                continue
            try:
                obj = json.loads(s_ln)
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            svc_val = str(obj.get("service") or obj.get("app") or obj.get("component") or "").strip()
            ver_val = str(obj.get("version") or "").strip()
            status_val = str(obj.get("status") or obj.get("health") or "").strip()
            if svc_val and (status_val or ver_val):
                info_str = f"{svc_val}" + (f"@{ver_val}" if ver_val else "") + (f" ({status_val})" if status_val else "")
                if self.add_asset("service_info", info_str[:120], role=origin_role, gen=eff_gen, evidence_ref=ev_ref):
                    assets_added += 1
            # Loot JSONL credential object
            l_pw = obj.get("password") or obj.get("passwd") or obj.get("secret") or obj.get("token")
            if isinstance(l_pw, str) and l_pw.strip() and not _is_self_ref_or_placeholder(l_pw):
                l_user = str(obj.get("username") or obj.get("user") or obj.get("principal") or "").strip()
                l_host = str(obj.get("host") or obj.get("ip") or "").strip()
                l_svc = str(obj.get("service") or obj.get("protocol") or "ssh").strip().lower()
                _register_extracted_cred(
                    principal=l_user,
                    secret_value=l_pw.strip(),
                    kind="token" if "token" in obj else "password",
                    service=l_svc,
                    notes=f"jsonl:{origin_artifact or tool_name}" + (f" host={l_host}" if l_host else ""),
                    target_host=l_host,
                )
            l_file = obj.get("file") or obj.get("loot_file") or obj.get("path")
            if isinstance(l_file, str) and l_file.strip() and obj.get("type") in ("loot", "file", "artifact"):
                if self.add_asset("loot_file", l_file.strip()[:120], role=origin_role, gen=eff_gen, evidence_ref=ev_ref):
                    loot_files_added += 1
                    assets_added += 1

        # 3. File paths (common server roots or source/config extensions)
        file_matches: list[str] = []
        for m in re.finditer(r"(?<![A-Za-z0-9_.\-])(/(?:app|etc|var|opt|srv|home)/[A-Za-z0-9_./\-]{2,80})", text):
            file_matches.append(m.group(1))
        for m in re.finditer(r"\b([A-Za-z0-9_.\-]{1,40}\.(?:py|php|java|go|js|conf|env|sqlite|db|yaml|yml|json))\b", text):
            file_matches.append(m.group(1))
        for fpath in dict.fromkeys(file_matches):
            if self.add_asset("file_path", fpath, role=origin_role, gen=eff_gen, evidence_ref=ev_ref):
                assets_added += 1
            if self.add_unexplored_surface(fpath):
                unexplored_added += 1

        # 4. SQL INSERT INTO ... VALUES (...) & MD5('<plaintext>') with span deduplication
        sql_insert_spans: list[tuple[int, int]] = []
        for ins_m in _SQL_INSERT_RE.finditer(text):
            sql_insert_spans.append((ins_m.start(), ins_m.end()))
            tbl = ins_m.group(1)
            vals_chunk = ins_m.group(2)
            for md5_m in _SQL_MD5_RE.finditer(vals_chunk):
                plain_pw = md5_m.group(1)
                prefix = vals_chunk[max(0, md5_m.start() - 120):md5_m.start()]
                user_candidates = re.findall(r"['\"]([A-Za-z0-9._\-]{2,48})['\"]", prefix)
                principal = user_candidates[-1] if user_candidates else ""
                _register_extracted_cred(
                    principal=principal,
                    secret_value=plain_pw,
                    kind="md5_plaintext",
                    service="ssh",
                    notes=f"sql:{tbl}",
                )
        # Standalone MD5('<plaintext>') strictly outside SQL INSERT spans (prevents duplicate cred extraction)
        for md5_m in _SQL_MD5_RE.finditer(text):
            if any(s <= md5_m.start() < e for s, e in sql_insert_spans):
                continue
            plain_pw = md5_m.group(1)
            prefix = text[max(0, md5_m.start() - 80):md5_m.start()]
            user_candidates = re.findall(r"['\"]([A-Za-z0-9._\-]{2,48})['\"]", prefix)
            principal = user_candidates[-1] if user_candidates else ""
            _register_extracted_cred(
                principal=principal,
                secret_value=plain_pw,
                kind="md5_plaintext",
                service="ssh",
                notes="md5_literal",
            )

        # 5. .env / config / JSON / YAML credential lines (WP-A1: skip TIHU_CRED_*, cred://, [REDACTED; never fake principal from key name)
        nearby_users: list[tuple[int, str, str]] = []
        for um in _ENV_USER_RE.finditer(text):
            u_key, u_val = um.group(1), um.group(2)
            if u_key.upper().startswith("TIHU_CRED_") or _is_self_ref_or_placeholder(u_val):
                continue
            nearby_users.append((um.start(), u_key.lower(), u_val))

        for m in _ENV_CRED_RE.finditer(text):
            key_name, val = m.group(1), m.group(2)
            key_up = key_name.upper()
            key_low = key_name.lower()
            if key_up.startswith("TIHU_CRED_"):
                _emit_ingest_reject("tihu_cred_env_key_skipped", rule="env_tihu_cred_prefix", kind="env")
                continue
            if _is_self_ref_or_placeholder(val):
                _emit_ingest_reject("invalid_or_self_ref_secret", rule="env_value_prefilter", kind="env")
                continue
            if "api_key" in key_low:
                kind = "api_key"
            elif "token" in key_low:
                kind = "token"
            elif "db" in key_low or "mysql" in key_low or "pg" in key_low:
                kind = "db"
            else:
                kind = "password"
            # Pair with nearby *_USER/*_USERNAME only if sharing prefix or immediately adjacent (within 160 chars)
            inferred_principal = ""
            key_prefix = re.split(r"[_.\-]", key_low, maxsplit=1)[0]
            for u_pos, u_key, u_val in nearby_users:
                if abs(u_pos - m.start()) <= 160:
                    u_prefix = re.split(r"[_.\-]", u_key, maxsplit=1)[0]
                    if u_prefix == key_prefix or u_key in ("user", "username", "login"):
                        inferred_principal = u_val
                        break
            _register_extracted_cred(
                principal=inferred_principal,
                secret_value=val,
                kind=kind,
                service="db" if kind == "db" else "api" if kind in ("token", "api_key") else "http",
                notes=f"key={key_name}, config:{origin_artifact or tool_name}",
            )

        # 6. URL credentials scheme://user:pass@host (WP-A1: reject cred:// / [REDACTED / placeholders)
        for m in _URL_CRED_RE.finditer(text):
            scheme, user, pw, host = m.group(1).lower(), m.group(2), m.group(3), m.group(4)
            if _is_self_ref_or_placeholder(pw) or _is_self_ref_or_placeholder(user):
                continue
            _register_extracted_cred(
                principal=user,
                secret_value=pw,
                kind="db" if scheme in ("mysql", "postgres", "postgresql", "redis", "mongodb") else "password",
                service=scheme,
                notes=f"url:{scheme}://{host}",
                target_host=host.split(":", 1)[0],
            )

        # 7. SSH private key blocks
        for m in _SSH_KEY_RE.finditer(text):
            key_block = m.group(1)
            _register_extracted_cred(
                principal="ssh_key",
                secret_value=key_block,
                kind="ssh_key",
                service="ssh",
                notes=f"key_block:{origin_artifact or tool_name}",
            )

        # 8. .bash_history ssh / scp targets
        history_targets: list[tuple[str, str, str]] = []
        for m in _BASH_SSH_SCP_RE.finditer(text):
            cmd, user, host, remote_path = m.group(1).lower(), m.group(2), m.group(3), m.group(4) or ""
            tgt = f"{user}@{host}" + (f":{remote_path}" if remote_path else "")
            if self.add_asset("history_target", f"{cmd}:{tgt}", role=origin_role, gen=eff_gen, evidence_ref=ev_ref):
                history_targets_added += 1
                assets_added += 1
            history_targets.append((user, host, cmd))
            if self.add_unexplored_surface(f"{cmd}:{user}@{host}"):
                unexplored_added += 1

        # 9. Attachment / archive loot paths
        for m in _LOOT_FILE_RE.finditer(text):
            loot_path = f"{m.group(1)}.{m.group(2)}"
            if self.add_asset("loot_file", loot_path, role=origin_role, gen=eff_gen, evidence_ref=ev_ref):
                loot_files_added += 1
                assets_added += 1
            if self.add_unexplored_surface(loot_path):
                unexplored_added += 1

        # 10. Auto-derive Credential x Service PivotEdgeRecords (deduplicated & respecting explicit target_host)
        target_svcs = list(dict.fromkeys(discovered_services)) or ["ssh"]
        for cred_id, is_high, default_svc, tgt_host in new_cred_ids:
            prio = 1 if is_high else 3
            edge_svcs = list(dict.fromkeys([default_svc, *target_svcs]))[:3]
            if tgt_host:
                dst_role = self.resolve_role_for_host(tgt_host, default_role=tgt_host)
                prev_count = len(self.pivot_edge_records)
                self.add_pivot_edge(
                    origin_role,
                    dst_role,
                    default_svc,
                    cred_id=f"cred://{cred_id}",
                    status="untested",
                    priority=prio,
                    observed_gen=eff_gen,
                )
                if len(self.pivot_edge_records) > prev_count:
                    pivot_edges_added += 1
            elif history_targets:
                for _u, host, cmd in history_targets[:3]:
                    prev_count = len(self.pivot_edge_records)
                    self.add_pivot_edge(
                        origin_role,
                        host,
                        cmd if cmd in ("ssh", "scp") else "ssh",
                        cred_id=f"cred://{cred_id}",
                        status="untested",
                        priority=prio,
                        observed_gen=eff_gen,
                    )
                    if len(self.pivot_edge_records) > prev_count:
                        pivot_edges_added += 1
            elif discovered_host_ports:
                for h_ip, _hp, h_svc in discovered_host_ports[:3]:
                    dst_role = self.resolve_role_for_host(h_ip, default_role=h_ip or "internal") if h_ip else "internal"
                    prev_count = len(self.pivot_edge_records)
                    self.add_pivot_edge(
                        origin_role,
                        dst_role,
                        h_svc,
                        cred_id=f"cred://{cred_id}",
                        status="untested",
                        priority=prio,
                        observed_gen=eff_gen,
                    )
                    if len(self.pivot_edge_records) > prev_count:
                        pivot_edges_added += 1
            else:
                for svc in edge_svcs:
                    prev_count = len(self.pivot_edge_records)
                    self.add_pivot_edge(
                        origin_role,
                        "internal",
                        svc,
                        cred_id=f"cred://{cred_id}",
                        status="untested",
                        priority=prio,
                        observed_gen=eff_gen,
                    )
                    if len(self.pivot_edge_records) > prev_count:
                        pivot_edges_added += 1

        # 11. F-06: Extract fine-grained flag candidate provenance into candidate_provenance & flag_slots
        flag_prov_added = 0
        for flag_cand, flag_art, flag_loc in _extract_flag_provenance_entries(text, origin_artifact):
            prev_had = flag_cand in self.candidate_provenance
            self.register_flag_candidate_provenance(
                flag_cand,
                origin_role=origin_role,
                origin_artifact=flag_art,
                stable_locator=flag_loc,
                evidence_ref=ev_ref,
                observed_gen=eff_gen,
            )
            if not prev_had:
                flag_prov_added += 1

        return {
            "assets_added": assets_added,
            "surfaces_added": surfaces_added,
            "unexplored_added": unexplored_added,
            "creds_added": creds_added,
            "pivot_edges_added": pivot_edges_added,
            "loot_files_added": loot_files_added,
            "history_targets_added": history_targets_added,
            "flag_provenance_added": flag_prov_added,
        }

    def to_tsg_projection(self, max_tokens: int = 3800) -> str:
        """Render compact dual-view TSG + 3 ledgers strictly capped under token budget (<4000 tokens)."""
        eff_max_tokens = max(100, min(int(max_tokens), 3999))
        max_chars = eff_max_tokens * 3

        header = f"### TSG ({self.challenge_id} | {self.category} | gen={self.instance_generation})"

        # WP-B: Priority-locked 0: Next Executable Frontiers (Top-5 deterministic)
        frontiers_block = ""
        top_frontiers = self.next_executable_frontiers(top_k=5)
        if top_frontiers:
            f_lines = ["**Next Executable Frontiers**"]
            for fr in top_frontiers:
                hint_s = f" | act={fr.action_hint[:70]}" if fr.action_hint else ""
                f_lines.append(
                    f"- [{fr.frontier_id}] ({fr.kind}, score={fr.score:.2f}) {fr.target[:72]}{hint_s}"
                )
            frontiers_block = "\n".join(f_lines)

        # Priority-locked 1: FlagSlots (accepted + missing count)
        flag_slots_lines: list[str] = []
        if (
            self.flag_slots
            or self.discovered_flags
            or self.effective_correct_flags > 0
            or self.effective_total_flags > 1
        ):
            flag_slots_lines.append(
                f"**FlagSlots**: {self.effective_correct_flags}/{self.effective_total_flags} "
                f"(remaining={self.remaining_flags})"
            )
            for slot in list(self.flag_slots.values())[:10]:
                st = "accepted" if slot.accepted else "pending"
                idx_s = f"#{slot.flag_index}" if slot.flag_index is not None else "#?"
                flag_slots_lines.append(
                    f"- [{idx_s} {st}] role={slot.origin_role} artifact={slot.origin_artifact} loc={slot.stable_locator}"
                )
            for fl in self.discovered_flags:
                flag_slots_lines.append(f"- `{fl}`")
        flags_block = "\n".join(flag_slots_lines)

        missing_slots_block = ""
        if self.remaining_flags > 0:
            missing_slots_block = f"**Missing Flag Slots**: {self.remaining_flags}"

        # Priority-locked 2: Capabilities (Unconsumed first)
        caps_block = ""
        if self.capabilities:
            sorted_caps = sorted(
                self.capabilities.values(),
                key=lambda c: (1 if c.consumed else 0, 0 if c.verified else 1, c.cap_id),
            )
            c_lines = ["**Capabilities (Unconsumed)**"]
            for cap in sorted_caps[:8]:
                st = "consumed" if cap.consumed else ("verified" if cap.verified else "unverified")
                c_lines.append(
                    f"- [{cap.cap_id}] role={cap.role} level={cap.access_level} ({st}, gen={cap.verified_gen or cap.observed_gen})"
                )
            caps_block = "\n".join(c_lines)

        # Priority-locked 3: PivotEdges & Creds (never plaintext secrets!)
        def _render_pivots_and_creds(edge_limit: int = 8, cred_limit: int = 8) -> str:
            lines: list[str] = []
            if self.pivot_edge_records and edge_limit > 0:
                sorted_edges = sorted(
                    self.pivot_edge_records.values(),
                    key=lambda e: (0 if e.status == "untested" else 1, int(e.priority), e.edge_id),
                )
                for e in sorted_edges[:edge_limit]:
                    cref = e.cred_id if (not e.cred_id or e.cred_id.startswith("cred://")) else f"cred://{e.cred_id}"
                    lines.append(
                        f"- edge[{e.status},p={e.priority}] {e.from_role}->{e.to_role} ({e.service}) {cref}".rstrip()
                    )
            if self.credentials and cred_limit > 0:
                sorted_creds = sorted(
                    self.credentials.values(),
                    key=lambda c: (0 if c.scope_state == "untested" else 1, 0 if c.priority_role else 1, c.cred_id),
                )
                for c in sorted_creds[:cred_limit]:
                    prio_tag = ",priority" if c.priority_role else ""
                    lines.append(
                        f"- {c.cred_ref} kind={c.kind} principal={c.principal or '?'} state={c.scope_state}{prio_tag}"
                    )
            if not lines:
                return ""
            return "**PivotEdges & Creds**\n" + "\n".join(lines)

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
            (20, 15, 12, 12, 20, 8, 8, 90, 120),
            (12, 10, 8, 8, 15, 6, 6, 70, 90),
            (8, 6, 5, 6, 10, 5, 5, 55, 70),
            (4, 4, 3, 4, 8, 4, 4, 40, 50),
            (2, 2, 2, 2, 5, 2, 2, 32, 40),
            (0, 1, 0, 2, 4, 2, 2, 24, 32),
        ]
        for a_lim, f_lim, v_lim, d_lim, u_lim, pe_lim, cr_lim, d_cap, f_cap in ladders:
            rendered = _join(
                [
                    header,
                    frontiers_block,
                    flags_block,
                    caps_block,
                    _render_pivots_and_creds(pe_lim, cr_lim),
                    missing_slots_block,
                    _render_assets(a_lim),
                    _render_facts(f_lim, f_cap),
                    _render_vulns(v_lim),
                    _render_deadends(d_lim, d_cap),
                    _render_unexplored(u_lim),
                ]
            )
            if len(rendered) <= max_chars:
                return rendered

        # Hard cap guard preserving header + frontiers + flags + caps + missing + truncated deadends/unexplored
        minimal = _join([header, frontiers_block, flags_block, caps_block, missing_slots_block, _render_deadends(1, 24), _render_unexplored(3)])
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

    def add_credential_record(
        self,
        *,
        cred_id: str = "",
        kind: str = "password",
        principal: str = "",
        secret_ref: str = "",
        source_evidence: str = "",
        scope_state: CredentialScopeState = "untested",
        observed_gen: int | None = None,
        validity_scope: EvidenceValidityScope = "cross_gen_static",
        notes: str = "",
    ) -> CredentialRecord:
        """Register metadata-only CredentialRecord (never plaintext) and dual-sync found_credentials."""
        clean_kind = str(kind or "password").strip().lower()[:48] or "password"
        clean_principal = str(principal or "").strip()[:120]
        clean_ref = str(secret_ref or "").strip()[:120]
        eff_gen = (
            max(1, int(observed_gen))
            if (observed_gen is not None and int(observed_gen) > 0)
            else max(1, int(self.instance_generation or 1))
        )
        if not cred_id:
            if clean_ref.startswith("cred://"):
                cred_id = clean_ref[len("cred://"):].strip()
            else:
                digest_src = f"{self.challenge_id}|{clean_kind}|{clean_principal}|{clean_ref}|{source_evidence}"
                cred_id = f"cred_{hashlib.sha256(digest_src.encode('utf-8')).hexdigest()[:10]}"
        cred_id = str(cred_id).strip()[:64]
        safe_ref = clean_ref if clean_ref.startswith("cred://") else f"cred://{cred_id}"
        is_priority = bool(_PRIORITY_ROLE_RE.search(f"{clean_principal} {notes}"))
        rec = CredentialRecord(
            cred_id=cred_id,
            kind=clean_kind,
            principal=clean_principal,
            secret_ref=safe_ref,
            source_evidence=str(source_evidence or "").strip()[:160],
            scope_state=scope_state,
            observed_gen=eff_gen,
            validity_scope=validity_scope,
            priority_role=is_priority,
            notes=str(notes or "").strip()[:200],
        )
        existing = self.credentials.get(cred_id)
        if existing is not None:
            if existing.priority_role and not rec.priority_role:
                rec.priority_role = True
            if existing.scope_state == "active" and rec.scope_state == "untested":
                rec.scope_state = "active"
            if not rec.principal and existing.principal:
                rec.principal = existing.principal
            if not rec.source_evidence and existing.source_evidence:
                rec.source_evidence = existing.source_evidence
        self.credentials[cred_id] = rec
        self.record_credential(
            kind=rec.kind,
            principal=rec.principal,
            secret_ref=rec.secret_ref,
            notes=rec.notes or (f"ev={rec.source_evidence}" if rec.source_evidence else ""),
        )
        return rec

    def add_capability(
        self,
        *,
        role: str,
        access_level: str,
        replay_ref: str = "",
        verified: bool = True,
        consumed: bool = False,
        observed_gen: int | None = None,
        verified_gen: int | None = None,
        evidence_ref: str = "",
        cap_id: str = "",
    ) -> CapabilityRecord:
        """Record an observed or verified access capability on a target role."""
        clean_role = str(role or "").strip().lower()[:64] or "entry"
        clean_level = str(access_level or "").strip()[:64] or "unknown"
        eff_gen = (
            max(1, int(observed_gen))
            if (observed_gen is not None and int(observed_gen) > 0)
            else max(1, int(self.instance_generation or 1))
        )
        eff_ver_gen = (
            int(verified_gen)
            if verified_gen is not None
            else (eff_gen if verified else 0)
        )
        cid = str(cap_id or "").strip()[:64]
        if not cid:
            digest_src = f"{self.challenge_id}|{clean_role}|{clean_level}|{replay_ref}"
            cid = f"cap_{hashlib.sha256(digest_src.encode('utf-8')).hexdigest()[:10]}"
        rec = CapabilityRecord(
            cap_id=cid,
            role=clean_role,
            access_level=clean_level,
            replay_ref=str(replay_ref or "").strip()[:160],
            verified=bool(verified),
            consumed=bool(consumed),
            observed_gen=eff_gen,
            verified_gen=eff_ver_gen,
            evidence_ref=str(evidence_ref or "").strip()[:160],
        )
        self.capabilities[cid] = rec
        return rec

    def mark_capability_consumed(self, cap_id: str) -> bool:
        """Mark a tracked capability as consumed."""
        rec = self.capabilities.get(str(cap_id or "").strip())
        if rec is None or rec.consumed:
            return False
        rec.consumed = True
        return True

    def has_untested_source_creds(self) -> bool:
        """Return True iff untested source credentials or high-priority untested pivot edges remain."""
        for cred in self.credentials.values():
            if cred.scope_state == "untested" and cred.kind in _SOURCE_CRED_KINDS:
                return True
        for edge in self.pivot_edge_records.values():
            if edge.status == "untested" and int(edge.priority) <= 2:
                return True
        return False

    def resolve_role_for_host(self, host_or_url: str, *, default_role: str = "entry") -> str:
        """Resolve canonical host role from current-gen host_roles without guessing unknown roles (WP-A2)."""
        raw = str(host_or_url or "").strip()
        if not raw:
            return default_role
        parsed = urlsplit(raw if "://" in raw else f"http://{raw}")
        host_norm = (parsed.hostname or raw.split(":", 1)[0]).strip().lower()
        if not host_norm:
            return default_role
        eff_gen = int(self.instance_generation or 0)
        for role_name, info in self.host_roles.items():
            if not isinstance(info, dict) or bool(info.get("stale", False)):
                continue
            info_gen = int(info.get("gen", 0) or 0)
            if eff_gen > 0 and info_gen > 0 and info_gen < eff_gen:
                continue
            ep = str(info.get("endpoint") or info.get("url") or info.get("ip") or "").strip()
            if not ep:
                continue
            ep_host = (urlsplit(ep if "://" in ep else f"http://{ep}").hostname or ep.split(":", 1)[0]).strip().lower()
            if ep_host == host_norm:
                return str(role_name).strip().lower() or default_role
        return default_role

    @staticmethod
    def _make_cred_attempt_key(cred_id: str, principal: str, service: str, host_role: str) -> str:
        c = str(cred_id or "").strip().lower().removeprefix("cred://")
        p = str(principal or "").strip().lower()
        s = str(service or "").strip().lower()
        r = str(host_role or "").strip().lower()
        return f"{c}|{p}|{s}|{r}"

    def record_credential_attempt(
        self,
        cred_id: str,
        *,
        principal: str = "",
        service: str = "",
        host_role: str = "",
        status: str = "failed",
        reason: str = "",
        gen: int | None = None,
        evidence_ref: str = "",
    ) -> dict[str, Any]:
        """Record verification attempt outcome per (cred_id, principal, service, host_role) (WP-A1)."""
        norm_cid = str(cred_id or "").strip().removeprefix("cred://")
        eff_gen = (
            max(1, int(gen))
            if (gen is not None and int(gen) > 0)
            else max(1, int(self.instance_generation or 1))
        )
        key = self._make_cred_attempt_key(norm_cid, principal, service, host_role)
        rec = {
            "attempt_key": key,
            "cred_id": norm_cid,
            "principal": str(principal or "").strip()[:120],
            "service": str(service or "").strip().lower()[:64],
            "host_role": str(host_role or "").strip().lower()[:64],
            "status": str(status or "failed").strip().lower()[:32],
            "reason": str(reason or "").strip()[:200],
            "gen": eff_gen,
            "evidence_ref": str(evidence_ref or "").strip()[:160],
        }
        self.credential_attempts[key] = rec
        cred_obj = self.credentials.get(norm_cid)
        if cred_obj is not None:
            st = rec["status"]
            if st in ("verified", "active"):
                cred_obj.scope_state = "verified"
            elif st in ("expired", "blocked", "not_applicable") and cred_obj.scope_state not in ("verified", "active"):
                cred_obj.scope_state = st  # type: ignore[assignment]
            elif st == "failed" and cred_obj.scope_state == "untested":
                cred_obj.scope_state = "failed"
        return rec

    def is_credential_attempt_ruled_out(
        self,
        cred_id: str,
        *,
        principal: str = "",
        service: str = "",
        host_role: str = "",
        current_gen: int | None = None,
    ) -> tuple[bool, str]:
        """Return (True, status) if this (cred_id, principal, service, host_role) already failed/blocked."""
        key = self._make_cred_attempt_key(cred_id, principal, service, host_role)
        rec = self.credential_attempts.get(key)
        if rec is None:
            return False, ""
        st = str(rec.get("status") or "").lower()
        if st not in ("failed", "blocked", "not_applicable", "expired"):
            return False, st
        eff_gen = (
            int(current_gen)
            if (current_gen is not None and int(current_gen) > 0)
            else max(1, int(self.instance_generation or 1))
        )
        rec_gen = int(rec.get("gen", 0) or 0)
        if rec_gen > 0 and eff_gen > 0 and rec_gen < eff_gen and st != "not_applicable":
            return False, "prior_gen_retry_allowed"
        return True, st

    def state_growth_snapshot(self) -> dict[str, int]:
        """Normalized program-owned high-value state counters (WP-A3).

        Excludes raw HTTP route/path spam, HTTP 200 counts, and generic exit_code=0 commands.
        """
        unique_services: set[str] = set()
        unique_hosts: set[str] = set()
        for a in self.assets:
            kind = str(a.get("kind") or "").strip().lower()
            val = str(a.get("value") or "").strip().lower()
            if not val:
                continue
            if kind == "port_service":
                unique_services.add(val)
                if ":" in val and "/" in val:
                    host_cand = val.split(":", 1)[0]
                    if "." in host_cand:
                        unique_hosts.add(host_cand)
            elif kind == "host":
                unique_hosts.add(val)
        for role_name, info in self.host_roles.items():
            if isinstance(info, dict) and not bool(info.get("stale", False)):
                ep = str(info.get("endpoint") or info.get("url") or role_name).strip().lower()
                if ep:
                    unique_hosts.add(ep)
        unique_dead_ends = {
            str(d.item or d.tried or "").strip().lower()
            for d in self.ruled_out
            if str(d.item or d.tried or "").strip()
        }
        return {
            "services": len(unique_services),
            "hosts": len(unique_hosts),
            "host_roles": len(self.host_roles),
            "credentials": len(self.credentials),
            "capabilities": sum(1 for c in self.capabilities.values() if c.verified),
            "dead_ends": len(unique_dead_ends),
            "verified_vulns": len(self.verified_only()),
            "accepted_flags": self.effective_correct_flags,
        }

    @staticmethod
    def compute_state_growth_delta(
        prev_snapshot: dict[str, int],
        curr_snapshot: dict[str, int],
    ) -> int:
        """Compute normalized positive state delta across high-value dimensions only (WP-A3)."""
        keys = (
            "services",
            "hosts",
            "host_roles",
            "credentials",
            "capabilities",
            "dead_ends",
            "verified_vulns",
            "accepted_flags",
        )
        delta = 0
        for k in keys:
            pv = int(prev_snapshot.get(k, 0) or 0)
            cv = int(curr_snapshot.get(k, 0) or 0)
            if cv > pv:
                delta += cv - pv
        return delta

    def add_frontier_item(self, item: FrontierItem) -> FrontierItem:
        """Register or update an explicit FrontierItem on the Blackboard."""
        self.frontiers[item.frontier_id] = item
        return item

    def _is_frontier_req_satisfied(self, req: str, eff_gen: int) -> bool:
        tok = str(req or "").strip()
        if not tok:
            return True
        if tok.startswith("cred://"):
            cid = tok[len("cred://"):]
            cred = self.credentials.get(cid)
            if cred is None:
                return False
            if cred.scope_state in ("expired", "invalid", "blocked", "not_applicable"):
                return False
            if cred.validity_scope == "current_gen" and int(cred.observed_gen) < eff_gen:
                return False
            return True
        if tok.startswith("role:"):
            want_role = tok[len("role:"):].strip().lower()
            return any(
                c.verified and c.role.lower() == want_role and (c.verified_gen == 0 or c.verified_gen >= eff_gen)
                for c in self.capabilities.values()
            )
        if tok.startswith("cap:"):
            cap_id = tok[len("cap:"):].strip()
            cap = self.capabilities.get(cap_id)
            return bool(cap is not None and cap.verified)
        if tok.startswith("ev:"):
            ev_ref = tok[len("ev:"):].strip()
            ok_ev, _ = self.validate_evidence_ref_for_gen(ev_ref, current_gen=eff_gen, require_registered=True)
            return ok_ev
        return True

    def next_executable_frontiers(
        self,
        top_k: int = 5,
        *,
        active_lease_ids: set[str] | list[str] | tuple[str, ...] | None = None,
    ) -> list[FrontierItem]:
        """Deterministically rank top-K executable frontiers without reverse-depending on LeaseManager (WP-B)."""
        limit = max(0, int(top_k))
        if limit == 0:
            return []
        eff_gen = max(1, int(self.instance_generation or 1))
        leased = {str(x).strip() for x in (active_lease_ids or ()) if str(x).strip()}
        ruled_out_low = {
            str(d.item or d.tried or "").strip().lower()
            for d in self.ruled_out
            if str(d.item or d.tried or "").strip()
        }
        stale_hosts: set[str] = set()
        for rname, info in self.host_roles.items():
            if isinstance(info, dict) and bool(info.get("stale", False)):
                stale_hosts.add(str(rname).strip().lower())
                ep = str(info.get("endpoint") or info.get("url") or "").strip().lower()
                if ep:
                    stale_hosts.add(ep)
                    ep_h = (urlsplit(ep if "://" in ep else f"http://{ep}").hostname or "").lower()
                    if ep_h:
                        stale_hosts.add(ep_h)

        accepted_slot_keys = {k for k, s in self.flag_slots.items() if s.accepted}
        accepted_flag_indices: set[int] = {
            int(idx) for idx in (self.accepted_flag_indices or ()) if idx is not None
        }
        for s in self.flag_slots.values():
            if s.accepted and s.flag_index is not None:
                accepted_flag_indices.add(int(s.flag_index))
        candidates: dict[str, FrontierItem] = {}

        # 1. Explicit frontiers registered on Blackboard
        for fid, item in self.frontiers.items():
            candidates[fid] = item.model_copy(deep=True)

        # 2. Synthesize from pending (unaccepted) FlagSlots
        for skey, slot in self.flag_slots.items():
            if slot.accepted:
                continue
            if slot.flag_index is not None and int(slot.flag_index) in accepted_flag_indices:
                continue
            fid = f"flag:{skey}"
            if fid not in candidates:
                candidates[fid] = FrontierItem(
                    frontier_id=fid,
                    kind="flag",
                    target=skey,
                    from_role=slot.origin_role or "entry",
                    to_role=slot.origin_role or "entry",
                    evidence_refs=[slot.evidence_ref] if slot.evidence_ref else [],
                    observed_gen=slot.observed_gen,
                    validity_scope="current_gen",
                    action_hint=f"Verify and submit pending flag slot {slot.origin_artifact} ({slot.stable_locator})",
                    oracle="platform_submit accepted=True",
                    stop_condition="flag_slot_already_accepted or rejected",
                    expected_gain=3.0,
                    confidence=0.9,
                    estimated_cost=0.5,
                    novelty=1.0,
                    unlocks=1.5,
                    flag_index=slot.flag_index,
                )

        # 3. Synthesize from untested/probing PivotEdgeRecords
        for edge in self.pivot_edge_records.values():
            if edge.status in ("verified", "failed", "stale"):
                continue
            fid = f"pivot:{edge.edge_id}"
            if fid not in candidates:
                reqs = [edge.cred_id] if edge.cred_id.startswith("cred://") else []
                gain = 2.2 if int(edge.priority) <= 2 else 1.4
                candidates[fid] = FrontierItem(
                    frontier_id=fid,
                    kind="pivot",
                    target=f"{edge.from_role}->{edge.to_role}:{edge.service}",
                    from_role=edge.from_role,
                    to_role=edge.to_role,
                    requires=reqs,
                    evidence_refs=list(edge.evidence_refs),
                    observed_gen=edge.observed_gen,
                    validity_scope="cross_gen_static" if edge.cred_id else "current_gen",
                    action_hint=f"Test {edge.service} pivot to {edge.to_role} using {edge.cred_id or 'discovered access'}",
                    oracle=edge.oracle or f"{edge.service} authenticated command/read succeeds",
                    stop_condition="auth rejected or service unreachable",
                    expected_gain=gain,
                    confidence=0.8 if edge.cred_id else 0.55,
                    estimated_cost=1.0,
                    novelty=1.0,
                    unlocks=1.6,
                )

        # 4. Synthesize from untested source credentials
        for cred in self.credentials.values():
            if cred.scope_state not in ("untested", "cross_gen_static"):
                continue
            fid = f"cred:{cred.cred_id}"
            if fid not in candidates:
                candidates[fid] = FrontierItem(
                    frontier_id=fid,
                    kind="credential",
                    target=f"{cred.cred_ref}({cred.principal or '?'}|{cred.kind})",
                    from_role="entry",
                    to_role="",
                    requires=[cred.cred_ref],
                    evidence_refs=[cred.source_evidence] if cred.source_evidence else [],
                    observed_gen=cred.observed_gen,
                    validity_scope=cred.validity_scope,
                    action_hint=f"Verify {cred.cred_ref} against discovered services",
                    oracle="authenticated response or shell/file access",
                    stop_condition="all target services return auth failure",
                    expected_gain=2.0 if cred.priority_role else 1.3,
                    confidence=0.8 if cred.priority_role else 0.65,
                    estimated_cost=0.8,
                    novelty=1.0,
                    unlocks=1.5,
                )

        # 5. Synthesize from unconsumed verified capabilities (privilege/loot follow-up)
        for cap in self.capabilities.values():
            if not cap.verified or cap.consumed:
                continue
            fid = f"priv:{cap.cap_id}"
            if fid not in candidates:
                candidates[fid] = FrontierItem(
                    frontier_id=fid,
                    kind="privilege",
                    target=f"{cap.role}:{cap.access_level}",
                    from_role=cap.role,
                    to_role=cap.role,
                    evidence_refs=[cap.evidence_ref] if cap.evidence_ref else [],
                    observed_gen=cap.verified_gen or cap.observed_gen,
                    validity_scope="current_gen",
                    action_hint=f"Harvest flags/loot/privesc via {cap.cap_id} on {cap.role}",
                    oracle="new flag, root/admin escalation, or internal loot",
                    stop_condition="host enumerated with zero new assets",
                    expected_gain=2.4,
                    confidence=0.85,
                    estimated_cost=0.9,
                    novelty=1.0,
                    unlocks=1.4,
                )

        # 6. Synthesize from open port_service & loot_file assets
        for a in self.assets:
            akind = str(a.get("kind") or "").strip().lower()
            aval = str(a.get("value") or "").strip()
            agen = int(a.get("gen", eff_gen) or eff_gen)
            arole = str(a.get("role") or "entry").strip()
            aev = str(a.get("evidence_ref") or "").strip()
            if not aval:
                continue
            if akind == "port_service":
                fid = f"svc:{aval.lower()}"
                if fid not in candidates:
                    candidates[fid] = FrontierItem(
                        frontier_id=fid,
                        kind="service",
                        target=aval,
                        from_role=arole,
                        to_role=arole,
                        evidence_refs=[aev] if aev else [],
                        observed_gen=agen,
                        validity_scope="current_gen",
                        action_hint=f"Enumerate/authenticate service {aval}",
                        oracle="service banner, accessible data, or auth response",
                        stop_condition="service closed or fully enumerated",
                        expected_gain=1.5,
                        confidence=0.75,
                        estimated_cost=1.0,
                        novelty=1.0,
                        unlocks=1.2,
                    )
            elif akind == "loot_file":
                fid = f"loot:{aval.lower()}"
                if fid not in candidates:
                    candidates[fid] = FrontierItem(
                        frontier_id=fid,
                        kind="loot",
                        target=aval,
                        from_role=arole,
                        to_role=arole,
                        evidence_refs=[aev] if aev else [],
                        observed_gen=agen,
                        validity_scope="current_gen",
                        action_hint=f"Inspect/extract loot artifact {aval}",
                        oracle="extracted credentials, keys, or flag",
                        stop_condition="artifact inspected with no credentials/flags",
                        expected_gain=1.8,
                        confidence=0.8,
                        estimated_cost=0.7,
                        novelty=1.0,
                        unlocks=1.4,
                    )

        # Filter & score deterministically
        executable: list[FrontierItem] = []
        for fid, item in candidates.items():
            if item.status in ("done", "dead", "stale", "blocked"):
                continue
            if fid in leased or item.target in leased:
                continue
            if item.kind == "flag":
                if item.target in accepted_slot_keys:
                    continue
                if item.flag_index is not None and int(item.flag_index) in accepted_flag_indices:
                    continue
                if item.target.startswith("flag_index:"):
                    try:
                        if int(item.target.split(":", 1)[1].strip()) in accepted_flag_indices:
                            continue
                    except ValueError:
                        pass
                slot_ref = self.flag_slots.get(item.target)
                if slot_ref is not None and (
                    slot_ref.accepted
                    or (slot_ref.flag_index is not None and int(slot_ref.flag_index) in accepted_flag_indices)
                ):
                    continue
            if item.validity_scope == "current_gen" and int(item.observed_gen) < eff_gen:
                continue
            tgt_low = item.target.strip().lower()
            if tgt_low in ruled_out_low or fid.lower() in ruled_out_low:
                continue
            # Check stale host targets
            if stale_hosts:
                to_low = item.to_role.strip().lower()
                if (to_low and to_low in stale_hosts) or any(sh in tgt_low for sh in stale_hosts):
                    continue
            # Check ruled-out credential attempts for pivot/cred items
            if item.kind == "pivot" and item.requires:
                cred_req = next((r for r in item.requires if r.startswith("cred://")), "")
                if cred_req:
                    svc_part = item.target.rsplit(":", 1)[-1] if ":" in item.target else ""
                    cobj = self.credentials.get(cred_req[len("cred://"):])
                    princ = cobj.principal if cobj is not None else ""
                    ruled, _ = self.is_credential_attempt_ruled_out(
                        cred_req, principal=princ, service=svc_part, host_role=item.to_role, current_gen=eff_gen
                    )
                    if ruled:
                        continue
            # Check all prerequisites satisfied
            if any(not self._is_frontier_req_satisfied(r, eff_gen) for r in item.requires):
                continue

            item.score = round(
                (float(item.expected_gain) * float(item.confidence) * float(item.novelty) * float(item.unlocks))
                / max(0.2, float(item.estimated_cost)),
                6,
            )
            executable.append(item)

        missing_flags_active = self.remaining_flags > 0
        executable.sort(
            key=lambda it: (
                0 if (missing_flags_active and it.kind == "flag") else 1,
                -float(it.score),
                str(it.frontier_id),
            )
        )
        return executable[:limit]

    @staticmethod
    def make_flag_slot_key(
        origin_role: str,
        origin_artifact: str,
        stable_locator: str,
    ) -> str:
        """Build normalized provenance key iff a fine-grained stable_locator is known (F-06).

        Requires non-empty `stable_locator` so multiple flags in the same file/table never
        collapse into a coarse `(origin_role, origin_artifact, '')` lock.
        """
        r = str(origin_role or "").strip().lower()
        a = str(origin_artifact or "").strip().lower()
        loc = str(stable_locator or "").strip().lower()
        if not loc:
            return ""
        return f"{r}|{a}|{loc}"

    def register_flag_candidate_provenance(
        self,
        candidate: str,
        *,
        origin_role: str = "",
        origin_artifact: str = "",
        stable_locator: str = "",
        evidence_ref: str = "",
        observed_gen: int | None = None,
    ) -> str | None:
        """Record candidate provenance and ensure a non-accepted FlagSlotRecord exists if keyed."""
        cand = str(candidate or "").strip()
        if not cand:
            return None
        eff_gen = (
            max(1, int(observed_gen))
            if (observed_gen is not None and int(observed_gen) > 0)
            else max(1, int(self.instance_generation or 1))
        )
        slot_key = self.make_flag_slot_key(origin_role, origin_artifact, stable_locator)
        self.candidate_provenance[cand] = {
            "origin_role": str(origin_role or "").strip()[:64],
            "origin_artifact": str(origin_artifact or "").strip()[:160],
            "stable_locator": str(stable_locator or "").strip()[:160],
            "evidence_ref": str(evidence_ref or "").strip()[:160],
            "observed_gen": eff_gen,
            "slot_key": slot_key,
        }
        if slot_key and slot_key not in self.flag_slots:
            self.flag_slots[slot_key] = FlagSlotRecord(
                slot_key=slot_key,
                origin_role=str(origin_role or "").strip()[:64],
                origin_artifact=str(origin_artifact or "").strip()[:160],
                stable_locator=str(stable_locator or "").strip()[:160],
                accepted=False,
                evidence_ref=str(evidence_ref or "").strip()[:160],
                observed_gen=eff_gen,
            )
        return slot_key or None

    def is_flag_slot_already_accepted(
        self,
        candidate: str,
        *,
        origin_role: str = "",
        origin_artifact: str = "",
        stable_locator: str = "",
    ) -> tuple[bool, FlagSlotRecord | None]:
        """Return (True, slot) only when provenance resolves to an already-accepted FlagSlotRecord."""
        cand = str(candidate or "").strip()
        prov = self.candidate_provenance.get(cand) if cand else None
        r = str(origin_role or (prov.get("origin_role", "") if isinstance(prov, dict) else "")).strip()
        a = str(origin_artifact or (prov.get("origin_artifact", "") if isinstance(prov, dict) else "")).strip()
        loc = str(stable_locator or (prov.get("stable_locator", "") if isinstance(prov, dict) else "")).strip()
        slot_key = self.make_flag_slot_key(r, a, loc)
        if not slot_key:
            return False, None
        slot = self.flag_slots.get(slot_key)
        if slot is not None and slot.accepted:
            return True, slot
        return False, slot

    def bind_accepted_flag_slot(
        self,
        candidate: str,
        *,
        flag_index: int | None = None,
        evidence_ref: str = "",
        origin_role: str = "",
        origin_artifact: str = "",
        stable_locator: str = "",
        accepted_gen: int | None = None,
    ) -> FlagSlotRecord | None:
        """Bind an accepted flag to its provenance-keyed FlagSlotRecord."""
        cand = str(candidate or "").strip()
        prov = self.candidate_provenance.get(cand) if cand else None
        r = str(origin_role or (prov.get("origin_role", "") if isinstance(prov, dict) else "")).strip()[:64]
        a = str(origin_artifact or (prov.get("origin_artifact", "") if isinstance(prov, dict) else "")).strip()[:160]
        loc = str(stable_locator or (prov.get("stable_locator", "") if isinstance(prov, dict) else "")).strip()[:160]
        ev = str(evidence_ref or (prov.get("evidence_ref", "") if isinstance(prov, dict) else "")).strip()[:160]
        slot_key = self.make_flag_slot_key(r, a, loc)
        if not slot_key:
            return None
        eff_gen = (
            max(1, int(accepted_gen))
            if (accepted_gen is not None and int(accepted_gen) > 0)
            else max(1, int(self.instance_generation or 1))
        )
        sha8 = hashlib.sha256(cand.encode("utf-8")).hexdigest()[:8] if cand else ""
        existing = self.flag_slots.get(slot_key)
        if existing is None:
            rec = FlagSlotRecord(
                slot_key=slot_key,
                flag_index=int(flag_index) if flag_index is not None else None,
                origin_role=r,
                origin_artifact=a,
                stable_locator=loc,
                accepted=True,
                evidence_ref=ev,
                observed_gen=eff_gen,
                accepted_gen=eff_gen,
                last_candidate_sha8=sha8,
            )
            self.flag_slots[slot_key] = rec
            return rec
        existing.accepted = True
        if flag_index is not None:
            existing.flag_index = int(flag_index)
        if ev:
            existing.evidence_ref = ev
        existing.accepted_gen = eff_gen
        if sha8:
            existing.last_candidate_sha8 = sha8
        return existing

    def add_pivot_edge(
        self,
        from_role: str,
        to_role: str,
        service: str,
        *,
        cred_id: str = "",
        status: PivotEdgeStatus = "untested",
        oracle: str = "",
        last_error: str = "",
        priority: int = 5,
        observed_gen: int | None = None,
        verified_gen: int = 0,
        auth_ref: str = "",
        gen: int | None = None,
        verified: bool = False,
        evidence_refs: list[str] | None = None,
        validate_evidence_registry: bool = False,
        current_gen: int | None = None,
    ) -> PivotEdgeRecord:
        """Add or update a structured PivotEdgeRecord and dual-sync legacy self.pivot_edges (closes G-04 / F-07)."""
        src = str(from_role or "").strip()[:64]
        dst = str(to_role or "").strip()[:64]
        svc = str(service or "").strip()[:64]
        eff_cred = str(cred_id or auth_ref or "").strip()[:120]
        eff_obs_gen = (
            max(1, int(observed_gen))
            if (observed_gen is not None and int(observed_gen) > 0)
            else (
                max(1, int(gen))
                if (gen is not None and int(gen) > 0)
                else max(1, int(self.instance_generation or 1))
            )
        )
        raw_refs = [str(r).strip() for r in (evidence_refs or []) if str(r).strip()]
        valid_refs: list[str] = []
        has_current_gen_ok_ref = False
        if validate_evidence_registry:
            for ref in raw_refs:
                ok_ref, ref_reason = self.validate_evidence_ref_for_gen(
                    ref,
                    current_gen=current_gen if current_gen is not None else eff_obs_gen,
                    require_registered=True,
                )
                if ok_ref:
                    if ref not in valid_refs:
                        valid_refs.append(ref)
                    if ref_reason == "ok":
                        has_current_gen_ok_ref = True
        else:
            valid_refs = list(dict.fromkeys(raw_refs))

        eff_status: PivotEdgeStatus = "verified" if (verified or status == "verified") else status
        if eff_status == "verified" and validate_evidence_registry and not has_current_gen_ok_ref:
            eff_status = "untested"
        eff_ver_gen = (
            int(verified_gen)
            if (int(verified_gen or 0) > 0 and eff_status == "verified")
            else (eff_obs_gen if eff_status == "verified" else 0)
        )
        edge_key = f"{src}|{dst}|{svc}|{eff_cred}"
        edge_id = f"edge_{hashlib.sha256(edge_key.encode('utf-8')).hexdigest()[:10]}"
        existing = self.pivot_edge_records.get(edge_id)
        if existing is not None:
            if eff_status == "verified" or existing.status != "verified":
                existing.status = eff_status
            if oracle:
                existing.oracle = str(oracle).strip()[:200]
            if last_error:
                existing.last_error = str(last_error).strip()[:200]
            existing.priority = min(int(existing.priority), int(priority))
            existing.observed_gen = max(int(existing.observed_gen), eff_obs_gen)
            if eff_ver_gen > int(existing.verified_gen):
                existing.verified_gen = eff_ver_gen
            for ref in valid_refs:
                if ref not in existing.evidence_refs:
                    existing.evidence_refs.append(ref)
            rec = existing
        else:
            rec = PivotEdgeRecord(
                edge_id=edge_id,
                from_role=src,
                to_role=dst,
                service=svc,
                cred_id=eff_cred,
                status=eff_status,
                oracle=str(oracle or "").strip()[:200],
                last_error=str(last_error or "").strip()[:200],
                priority=int(priority),
                observed_gen=eff_obs_gen,
                verified_gen=eff_ver_gen,
                evidence_refs=valid_refs,
            )
            if src and dst and svc:
                self.pivot_edge_records[edge_id] = rec

        # Dual-sync legacy self.pivot_edges list
        if src and dst and svc:
            is_verified = rec.status == "verified"
            synced = False
            for edge in self.pivot_edges:
                if (
                    str(edge.get("from_role", "")).strip() == src
                    and str(edge.get("to_role", "")).strip() == dst
                    and str(edge.get("service", "")).strip() == svc
                ):
                    if is_verified:
                        edge["verified"] = True
                    if eff_cred and str(edge.get("auth_ref", "")).strip() != eff_cred:
                        edge["auth_ref"] = eff_cred
                    if eff_obs_gen > int(edge.get("gen", 0) or 0):
                        edge["gen"] = eff_obs_gen
                    edge["status"] = rec.status
                    edge["priority"] = rec.priority
                    if rec.evidence_refs:
                        edge["evidence_refs"] = list(rec.evidence_refs)
                    synced = True
                    break
            if not synced:
                self.pivot_edges.append(
                    {
                        "from_role": src,
                        "to_role": dst,
                        "service": svc,
                        "auth_ref": eff_cred,
                        "gen": eff_obs_gen,
                        "verified": is_verified,
                        "status": rec.status,
                        "priority": rec.priority,
                        "evidence_refs": list(rec.evidence_refs),
                    }
                )
                if len(self.pivot_edges) > 40:
                    self.pivot_edges = self.pivot_edges[-40:]
        return rec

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
            ep_raw = str(role_info.get("endpoint") or role_info.get("url") or role_info.get("ip") or "").strip()
            hp = urlsplit(hk_raw if "://" in hk_raw else f"http://{hk_raw}")
            hk_host = (hp.hostname or hk_raw).strip().lower()
            ep_host = (
                (urlsplit(ep_raw if "://" in ep_raw else f"http://{ep_raw}").hostname or ep_raw).strip().lower()
                if ep_raw
                else ""
            )
            if hk_raw.lower() == "entry" and entry_host and ep_host == entry_host:
                continue
            if not hk_host or hk_host in benign_hosts or (entry_host and (hk_host == entry_host or ep_host == entry_host)):
                continue
            role_info["stale"] = True
            role_info["stale_generation"] = gen
            if host_key not in marked:
                marked.append(host_key)

        return marked

    def build_cross_gen_recovery_plan(
        self,
        *,
        new_entry_url: str,
        new_generation: int,
        old_urls: list[str] | None = None,
    ) -> dict[str, Any]:
        """Rebind logical entry role to new_generation, isolate old-gen IPs, and collect reusable static creds & accepted flag skips (WP-D3)."""
        gen = max(1, int(new_generation or self.instance_generation or 1))
        self.instance_generation = gen
        entry_u = str(new_entry_url or "").strip()
        entry_host = ""
        if entry_u:
            try:
                entry_host = (urlsplit(entry_u if "://" in entry_u else f"http://{entry_u}").hostname or "").strip().lower()
            except Exception:
                entry_host = ""

        ipv4_re = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
        benign_hosts = {"127.0.0.1", "0.0.0.0", "169.254.169.254", "localhost"}
        stale_ips: set[str] = set()

        for old_u in old_urls or ():
            for ip_m in ipv4_re.findall(str(old_u or "")):
                if ip_m not in benign_hosts and ip_m.lower() != entry_host:
                    stale_ips.add(ip_m)

        for rname, info in list(self.host_roles.items()):
            if not isinstance(info, dict):
                continue
            r_low = str(rname or "").strip().lower()
            ep = str(info.get("endpoint") or info.get("url") or info.get("ip") or "").strip()
            for ip_m in ipv4_re.findall(f"{rname} {ep}"):
                if ip_m not in benign_hosts and ip_m.lower() != entry_host:
                    stale_ips.add(ip_m)
            if r_low != "entry" and int(info.get("gen", 0) or 0) < gen:
                info["stale"] = True
                info["stale_generation"] = gen

        rebound_roles: dict[str, str] = {}
        if entry_u:
            self.host_roles["entry"] = {
                "role": "entry",
                "endpoint": entry_u,
                "url": entry_u,
                "ip": entry_host,
                "gen": gen,
                "stale": False,
            }
            rebound_roles["entry"] = entry_u

        # Mark older-gen dynamic capabilities unverified/stale while keeping cross_gen_static creds ready for re-auth
        reusable_static_creds: list[dict[str, Any]] = []
        for cred in self.credentials.values():
            if cred.validity_scope == "cross_gen_static" and cred.scope_state not in ("invalid", "blocked", "not_applicable"):
                if cred.scope_state in ("verified", "active") and int(cred.observed_gen) < gen:
                    cred.scope_state = "cross_gen_static"
                reusable_static_creds.append(
                    {
                        "cred_id": cred.cred_id,
                        "cred_ref": cred.cred_ref,
                        "principal": cred.principal,
                        "kind": cred.kind,
                        "observed_gen": cred.observed_gen,
                    }
                )

        # Accepted FlagSlots that MUST be skipped during cross-gen recovery
        skipped_accepted_slots: list[dict[str, Any]] = []
        skipped_flag_indices: set[int] = {
            int(i) for i in (self.accepted_flag_indices or ()) if i is not None
        }
        for skey, slot in self.flag_slots.items():
            if slot.accepted:
                if slot.flag_index is not None:
                    skipped_flag_indices.add(int(slot.flag_index))
                skipped_accepted_slots.append(
                    {
                        "slot_key": skey,
                        "flag_index": slot.flag_index,
                        "origin_role": slot.origin_role,
                        "origin_artifact": slot.origin_artifact,
                        "stable_locator": slot.stable_locator,
                    }
                )

        return {
            "generation": gen,
            "entry_url": entry_u,
            "rebound_roles": rebound_roles,
            "stale_ips": sorted(stale_ips),
            "reusable_static_creds": reusable_static_creds,
            "skipped_accepted_slots": skipped_accepted_slots,
            "skipped_flag_indices": sorted(skipped_flag_indices),
        }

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
