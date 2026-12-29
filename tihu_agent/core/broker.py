"""Internal typed broker encapsulating adapter access, dedup, leases, and verification gate (M8)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import re
import time
from typing import Any, Awaitable, Callable, Sequence

from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.intent_lease import IntentLease, IntentLeaseManager, LeaseState

_BROKER_LOGGER = logging.getLogger(__name__)

CRED_REF_UNAUTHORIZED_ERROR = "cred_ref_unauthorized"
CRED_REF_EXPIRED_ERROR = "cred_ref_expired"
CRED_REF_NOT_FOUND_ERROR = "cred_ref_not_found"
FLAG_SLOT_ALREADY_ACCEPTED_ERROR = "flag_slot_already_accepted"

_COMMON_LOW_ENTROPY_SECRETS: frozenset[str] = frozenset(
    {
        "user",
        "users",
        "root",
        "admin",
        "test",
        "pass",
        "password",
        "passwd",
        "ftp",
        "ssh",
        "http",
        "https",
        "true",
        "false",
        "null",
        "none",
        "host",
        "name",
        "code",
        "data",
        "login",
        "auth",
        "flag",
        "guest",
        "demo",
        "info",
        "file",
        "path",
        "port",
        "home",
        "work",
        "text",
        "list",
        "json",
        "html",
        "body",
        "head",
        "get",
        "post",
        "put",
        "delete",
        "mysql",
        "redis",
        "token",
        "secret",
        "key",
        "value",
        "default",
        "public",
        "local",
        "server",
        "client",
        "status",
    }
)
_SELF_REF_PLACEHOLDER_VALUES: frozenset[str] = frozenset(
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


_EMBEDDED_SELF_REF_RE = re.compile(
    r"(?i)(?:cred://|\[redacted|<redacted|\$\{?tihu_cred_[a-z0-9_]+\}?|\btihu_cred_[a-z0-9_]+\b)"
)


def is_self_ref_or_placeholder(value: str | None) -> bool:
    """Return True iff `value` is empty, a cred:// self-ref, a redaction marker, embedded wrapper, or placeholder."""
    if value is None:
        return True
    raw = str(value).strip().strip("'\"`")
    if not raw:
        return True
    low = raw.lower()
    if low.startswith(("cred://", "[redacted", "<redacted", "tihu_cred_")):
        return True
    if _EMBEDDED_SELF_REF_RE.search(raw):
        return True
    if low in _SELF_REF_PLACEHOLDER_VALUES:
        return True
    if raw.startswith("${") and raw.endswith("}"):
        return True
    return False


def _is_weak_or_common_secret(secret: str) -> bool:
    """Return True for short (<4), common English/tech words, or pure-alpha short (<8) secrets."""
    s = str(secret or "")
    if len(s) < 4:
        return True
    if s.lower() in _COMMON_LOW_ENTROPY_SECRETS:
        return True
    if len(s) < 8 and s.isalpha():
        return True
    return False


def _scrub_secret_in_credential_context(
    text: str,
    *,
    secret: str,
    user: str,
    replacement: str,
) -> str:
    """Redact a weak/short/common secret ONLY in explicit credential contexts (never in prose/identifiers)."""
    esc_s = re.escape(secret)
    out = text
    # 1. Explicit credential key=value / env / JSON / YAML contexts
    out = re.sub(
        rf"(?i)(\b[A-Za-z0-9_.\-]*(?:password|passwd|pass|pwd|secret|token|auth|key|"
        rf"sshpass|ftp_pass|mysql_pwd|pgpassword|tihu_cred_secret)[A-Za-z0-9_.\-]*\s*[:=]\s*['\"]?)"
        rf"{esc_s}(?=['\"\s,;\)\]\}}\r\n]|$)",
        lambda m: f"{m.group(1)}{replacement}",
        out,
    )
    # 2. CLI password flags: -p secret / -p=secret / --password secret / --password=secret / -p'secret'
    out = re.sub(
        rf"(?i)((?:^|[\s;|&])(?:--password(?:=|\s+)|-p(?:\s+|=))['\"]?){esc_s}(?=['\"\s,;\)\]\}}\r\n]|$)",
        lambda m: f"{m.group(1)}{replacement}",
        out,
    )
    # 2b. F-135: Attached -p<secret> in explicit auth CLI / non-numeric flag context (e.g. mysql -u root -puser, -p'user')
    if not secret.startswith("-") and not secret.isdigit():
        out = re.sub(
            rf"(?i)((?:^|[\s;|&])(?:/[^\s;|&]*/)?(?:mysql|mariadb|sshpass|ssh|scp|sftp|ftp|psql|redis-cli|"
            rf"smbclient|rpcclient|ldapsearch|evil-winrm|impacket[^\s;|&]*)\b[^\r\n;|&]{{0,120}}?\s+-p['\"]?)"
            rf"{esc_s}(?=['\"\s,;\)\]\}}\r\n]|$)",
            lambda m: f"{m.group(1)}{replacement}",
            out,
        )
        out = re.sub(
            rf"((?:^|[\s;|&])-p['\"]?){esc_s}(?=['\"\s,;\)\]\}}\r\n]|$)",
            lambda m: f"{m.group(1)}{replacement}",
            out,
        )
    # 2c. F-135: user=<secret> ONLY in explicit auth/login/password context (keeps username=user / mysql.user intact)
    out = re.sub(
        rf"(?i)(\b(?:login|auth|signin|credential|password|passwd)\b[^\r\n;]{{0,48}}?\buser\s*[:=]\s*['\"]?)"
        rf"{esc_s}(?=['\"\s,&;\)\]\}}\r\n]|$)",
        lambda m: f"{m.group(1)}{replacement}",
        out,
    )
    out = re.sub(
        rf"(?i)(\buser\s*[:=]\s*['\"]?){esc_s}(?=['\"]?(?:\s*[&;,]\s*(?:pass|passwd|password|pwd|token|secret)\b))",
        lambda m: f"{m.group(1)}{replacement}",
        out,
    )
    # 3. login/auth call or parameter context (e.g. login("u", "secret"), auth=("u", "secret"))
    out = re.sub(
        rf"(?i)(\b(?:login|auth)\b[^\r\n;]{{0,32}}?[:=,\(]\s*['\"]?){esc_s}(?=['\"\s,;\)\]\}}\r\n]|$)",
        lambda m: f"{m.group(1)}{replacement}",
        out,
    )
    # 4. URI userinfo scheme://user:secret@host
    out = re.sub(
        rf"(://[^:\s/@\"']+:){esc_s}(?=@)",
        lambda m: f"{m.group(1)}{replacement}",
        out,
    )
    # 5. Explicit user:secret pair when username is known
    if user:
        out = re.sub(
            rf"(?<![A-Za-z0-9_])({re.escape(user)}:){esc_s}(?=[@\s'\",;\)\]\}}\r\n]|$)",
            lambda m: f"{m.group(1)}{replacement}",
            out,
        )
    # 6. Authorization / Proxy-Authorization header values
    out = re.sub(
        rf"(?i)(\b(?:proxy-)?authorization\s*[:=]\s*(?:[A-Za-z0-9_.\-]+\s+)?){esc_s}(?=['\"\s,;\r\n]|$)",
        lambda m: f"{m.group(1)}{replacement}",
        out,
    )
    return out


def _is_high_entropy_secret(secret: str) -> bool:
    """Return True for strong/high-entropy secrets (len >= 12, or len >= 8 with >=2 char classes)."""
    s = str(secret or "")
    if len(s) >= 12:
        return True
    if len(s) >= 8:
        classes = sum(
            (
                any(ch.islower() for ch in s),
                any(ch.isupper() for ch in s),
                any(ch.isdigit() for ch in s),
                any(not ch.isalnum() for ch in s),
            )
        )
        if classes >= 2:
            return True
    return False


def _scrub_strong_secret_boundary_aware(text: str, secret: str, replacement: str) -> str:
    """Replace high-entropy secrets unconditionally and medium secrets with identifier boundaries."""
    if secret not in text:
        return text
    if _is_high_entropy_secret(secret):
        return text.replace(secret, replacement)
    left = r"(?<![A-Za-z0-9_])" if re.match(r"^[A-Za-z0-9_]", secret) else ""
    right = r"(?![A-Za-z0-9_])" if re.search(r"[A-Za-z0-9_]$", secret) else ""
    return re.sub(f"{left}{re.escape(secret)}{right}", lambda _m: replacement, text)

_BASIC_AUTH_HEADER_RE = re.compile(
    r"(?i)\b(?:proxy-)?authorization\s*[:=]\s*basic\s+[A-Za-z0-9+/=_\-]{4,}"
)
_SECRET_LEAK_RE = re.compile(
    r"(?i)(?:(?:proxy-)?authorization\s*[:=]\s*basic\s+[A-Za-z0-9+/=_\-]{4,}"
    r"|bearer\s+(?!\[REDACTED)[A-Za-z0-9._\-]{8,}"
    r"|(?:benchmark_token|auth_token|api_key|secret)\s*[:=]\s*(?!\[REDACTED)[^\s,;\"']+)"
)

_FORBIDDEN_EVIDENCE_SCHEMES: frozenset[str] = frozenset(
    {
        "search_docs",
        "update_blackboard",
        "submit_flag",
        "step",
        "read_context",
        "query_ledger",
        "advisor",
        "supervisor",
        "chap",
        "handoff",
        "llm",
        "prompt",
        "guess",
        "manual",
    }
)
_ALLOWED_EVIDENCE_SCHEMES: frozenset[str] = frozenset(
    {
        "log",
        "resp",
        "response",
        "http",
        "https",
        "tool",
        "tool_output",
        "cmd",
        "file",
        "artifact",
        "bash",
        "bash_exec",
        "python",
        "python_exec",
        "http_client",
        "batch_probe",
        "binary_inspect",
        "agent_prober",
        "platform_submit",
        "stdout",
        "stderr",
        "proc",
    }
)
_REF_GEN_RE = re.compile(r"(?:^|[:/;\s|,])gen=(\d+)\b", re.IGNORECASE)
_SELF_ECHO_PREFIX_RE = re.compile(
    r"(?i)(?:^|\s|[$>#;`|&])(?:echo|printf|print\s*\(|cat\s*<<|python[23]?\s+-c|bash\s+-c|sh\s+-c|"
    r"(?:curl|wget)\b[^\n]*[?&][^=\s]+=)[^\n]*$"
)
_SELF_ECHO_LINE_START_RE = re.compile(
    r"(?i)^\s*(?:\$\s+|\+\s+|>\s+|(?:cmd|command|input|user|prompt|args?|payload|request|query|stdin)\s*[:=])"
)
_SELF_ECHO_EXAMPLE_RE = re.compile(
    r"(?i)(?:example|placeholder|template|dummy|sample|format|e\.g\.|示例|占位|格式)\s*[:=]?\s*$"
)
_NOISE_TOOL_OUTPUT_RE = re.compile(
    r"(?i)(?:^|\b)(?:search_docs|update_blackboard|submit_flag)\b"
)


def parse_evidence_ref_generation(ref: str) -> int | None:
    """Extract an explicit `gen=<N>` marker from an evidence reference if present."""
    m = _REF_GEN_RE.search(str(ref or ""))
    if not m:
        return None
    try:
        val = int(m.group(1))
        return val if val > 0 else None
    except ValueError:
        return None


def is_valid_structured_evidence_ref(
    ref: str,
    *,
    current_gen: int | None = None,
    evidence_gen: int | None = None,
) -> bool:
    """Validate that an evidence reference has a real structured target/tool/log provenance."""
    raw = str(ref or "").strip()
    if len(raw) < 4 or ":" not in raw:
        return False
    low = raw.lower()
    scheme, _, rest = low.partition(":")
    scheme = scheme.strip()
    if not scheme or scheme in _FORBIDDEN_EVIDENCE_SCHEMES:
        return False
    if scheme not in _ALLOWED_EVIDENCE_SCHEMES:
        return False
    payload = rest[2:].strip() if rest.startswith("//") else rest.strip()
    if not payload:
        return False
    # Reject inner references pointing at forbidden pseudo-tools (e.g. tool_output:search_docs)
    payload_head = re.split(r"[:/\s#?]", payload, maxsplit=1)[0]
    if payload_head in _FORBIDDEN_EVIDENCE_SCHEMES:
        return False

    eff_curr_gen = int(current_gen) if (current_gen is not None and int(current_gen) > 0) else None
    eff_ev_gen = int(evidence_gen) if (evidence_gen is not None and int(evidence_gen) > 0) else None
    ref_gen = parse_evidence_ref_generation(raw)
    if eff_curr_gen is not None:
        if ref_gen is not None:
            if ref_gen != eff_curr_gen:
                return False
        elif eff_ev_gen is not None:
            if eff_ev_gen != eff_curr_gen:
                return False
        else:
            # Explicit current_gen check requires explicit generation provenance
            return False
    return True


def _has_genuine_target_observation(text: str, candidate: str) -> bool:
    """Return True iff `candidate` appears in `text` outside self-echo/command/input/docs noise.

    Fixes D-01: when a command/echo line contains `candidate`, the immediately following
    non-empty bare line echoing just `candidate` (optionally quote-wrapped) is rejected as
    self-echo transcript output.
    """
    raw = str(text or "")
    cand = str(candidate or "").strip()
    if not raw or not cand or cand not in raw:
        return False

    prev_was_self_echo_of_cand = False
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if cand not in line:
            prev_was_self_echo_of_cand = False
            continue

        # Check if this line is itself a command / self-echo line containing `candidate`
        is_echo_cmd_line = False
        for match in re.finditer(re.escape(cand), line):
            line_before = line[: match.start()]
            if (
                _SELF_ECHO_LINE_START_RE.search(line_before)
                or _SELF_ECHO_PREFIX_RE.search(line_before)
                or _SELF_ECHO_EXAMPLE_RE.search(line_before[-64:])
            ):
                is_echo_cmd_line = True
                break
        if is_echo_cmd_line:
            prev_was_self_echo_of_cand = True
            continue

        # Reject immediately following bare/quote-wrapped echoed candidate line (D-01)
        if prev_was_self_echo_of_cand:
            unwrapped = stripped.strip("'\"`")
            if unwrapped == cand:
                prev_was_self_echo_of_cand = False
                continue
            prev_was_self_echo_of_cand = False

        if _NOISE_TOOL_OUTPUT_RE.search(line[:48]):
            continue
        return True
    return False


def verify_exploit_claim_gate(
    candidate: str,
    *,
    evidence_refs: Sequence[str] | None = None,
    observed_outputs: Sequence[str] | None = None,
    current_gen: int | None = None,
    evidence_gen: int | None = None,
) -> tuple[bool, str]:
    """Mechanical 'No exploit, no report' verification gate (M6 / H-05).

    Requires:
    1. At least one structured, non-forbidden `evidence_ref` (rejecting arbitrary strings like
       "ok", `search_docs`, `update_blackboard`, `submit_flag`, or placeholder `step:*`),
       matching `current_gen` when provided.
    2. When `observed_outputs` are provided, `candidate` must appear as a genuine target
       observation (not solely inside echo/command/input/example self-echo lines).
    """
    cand = str(candidate or "").strip()
    if not cand:
        return False, "mechanical_gate_missing_evidence"

    refs = [str(r or "").strip() for r in (evidence_refs or ()) if str(r or "").strip()]
    if not refs:
        return False, "mechanical_gate_missing_evidence"

    eff_curr_gen = int(current_gen) if (current_gen is not None and int(current_gen) > 0) else None
    eff_ev_gen = int(evidence_gen) if (evidence_gen is not None and int(evidence_gen) > 0) else None
    if eff_curr_gen is not None and eff_ev_gen is not None and eff_ev_gen != eff_curr_gen:
        return False, "mechanical_gate_missing_evidence"

    valid_ref_found = any(
        is_valid_structured_evidence_ref(
            ref,
            current_gen=eff_curr_gen,
            evidence_gen=eff_ev_gen,
        )
        for ref in refs
    )
    if not valid_ref_found:
        return False, "mechanical_gate_missing_evidence"

    non_empty_outputs = [str(o) for o in (observed_outputs or ()) if str(o or "").strip()]
    if non_empty_outputs:
        if not any(_has_genuine_target_observation(out, cand) for out in non_empty_outputs):
            return False, "mechanical_gate_missing_evidence"

    return True, "ok"


def _sanitize_message(text: str) -> str:
    clean = str(text or "").strip()
    if not clean:
        return ""
    clean = _BASIC_AUTH_HEADER_RE.sub("[REDACTED_BASIC_AUTH]", clean)
    return _SECRET_LEAK_RE.sub("[REDACTED]", clean)[:400]


class InternalTypedBroker:
    """Typed boundary isolating raw adapters and tokens from workers and tool layers."""

    def __init__(
        self,
        adapter: Any,
        *,
        lease_manager: IntentLeaseManager | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] | None = None,
        clock_fn: Callable[[], float] | None = None,
        backoff_base_sec: float = 0.5,
        backoff_cap_sec: float = 8.0,
        on_event: Callable[[str, str, dict[str, Any]], None] | None = None,
    ) -> None:
        self._adapter = adapter
        self._blackboards: dict[str, Blackboard] = {}
        self._role_endpoints: dict[str, dict[str, dict[str, Any]]] = {}
        self._cred_vault: dict[str, dict[str, Any]] = {}
        self._lease_manager = lease_manager or IntentLeaseManager()
        self._wrong_submit_counts: dict[str, int] = {}
        self._last_wrong_submit_ts: dict[str, float] = {}
        self._sleep_fn = sleep_fn or asyncio.sleep
        self._clock_fn = clock_fn or time.monotonic
        self._backoff_base_sec = max(0.0, float(backoff_base_sec))
        self._backoff_cap_sec = max(0.0, float(backoff_cap_sec))
        self._on_event = on_event

    def set_event_callback(
        self, on_event: Callable[[str, str, dict[str, Any]], None] | None
    ) -> None:
        self._on_event = on_event

    def _emit_event(self, event_type: str, challenge_id: str, data: dict[str, Any]) -> None:
        _BROKER_LOGGER.warning("[%s] challenge=%s %s", event_type, challenge_id, data)
        if self._on_event is not None:
            try:
                self._on_event(event_type, challenge_id, data)
            except Exception:
                pass

    def __repr__(self) -> str:
        return f"<InternalTypedBroker challenges={len(self._blackboards)} vault_entries={len(self._cred_vault)}>"

    def _sync_async_job_scrubber(self, challenge_id: str) -> None:
        """Register this broker's scrubber on the shared AsyncJobRegistry for background jobs (F-03)."""
        cid = str(challenge_id or "").strip()
        if not cid:
            return
        try:
            from tihu_agent.tools.base import SHARED_ASYNC_JOB_REGISTRY

            SHARED_ASYNC_JOB_REGISTRY.register_scrubber(
                lambda txt, _cid=cid: self.scrub_secrets(txt, challenge_id=_cid),
                scope=cid,
            )
        except Exception:
            pass

    def bind_blackboard(self, challenge_id: str, blackboard: Blackboard) -> None:
        cid = str(challenge_id or "").strip()
        if cid:
            self._blackboards[cid] = blackboard
            self._sync_async_job_scrubber(cid)

    def register_role_endpoint(
        self,
        challenge_id: str,
        role: str,
        endpoint: str,
        *,
        gen: int = 1,
    ) -> None:
        cid = str(challenge_id or "").strip()
        norm_role = str(role or "").strip().lower()
        ep = str(endpoint or "").strip()
        if not cid or not norm_role or not ep:
            return
        eff_gen = max(0, int(gen))
        role_map = self._role_endpoints.setdefault(cid, {})
        role_map[norm_role] = {"endpoint": ep, "gen": eff_gen}
        bb = self._blackboards.get(cid)
        if bb is not None:
            if eff_gen > bb.instance_generation:
                bb.instance_generation = eff_gen
            bb.host_roles[norm_role] = {
                "endpoint": ep,
                "gen": eff_gen,
                "stale": False,
            }

    def resolve_role_endpoint(self, challenge_id: str, role: str = "entry") -> str | None:
        """Resolve an endpoint for role strictly from current-generation bindings."""
        cid = str(challenge_id or "").strip()
        norm_role = str(role or "entry").strip().lower()
        if not cid or not norm_role:
            return None

        bb = self._blackboards.get(cid)
        curr_gen = int(bb.instance_generation) if bb is not None else 0

        role_map = self._role_endpoints.get(cid) or {}
        rec = role_map.get(norm_role)
        if rec is not None:
            rec_gen = int(rec.get("gen", 0) or 0)
            if curr_gen <= 0 or rec_gen >= curr_gen:
                ep = str(rec.get("endpoint") or "").strip()
                if ep:
                    return ep

        if bb is not None:
            info = bb.host_roles.get(norm_role)
            if isinstance(info, dict) and not bool(info.get("stale", False)):
                info_gen = int(info.get("gen", 0) or 0)
                if curr_gen <= 0 or info_gen <= 0 or info_gen >= curr_gen:
                    ep = str(info.get("endpoint") or info.get("url") or "").strip()
                    if ep:
                        return ep
        return None

    def register_fact(
        self,
        challenge_id: str,
        statement: str,
        *,
        evidence: str = "",
        evidence_refs: list[str] | None = None,
        step: int = 0,
    ) -> bool:
        bb = self._blackboards.get(str(challenge_id or "").strip())
        if bb is None:
            return False
        return bb.add_fact(
            statement,
            evidence=evidence,
            evidence_refs=evidence_refs,
            step=step,
        )

    def register_cred(
        self,
        challenge_id: str,
        *,
        username: str = "",
        secret_ref: str = "",
        secret_value: str | None = None,
        service: str = "",
        host_role: str = "entry",
        kind: str = "password",
        source_evidence: str = "",
        evidence_ref: str = "",
        validity_scope: str = "cross_gen_static",
        observed_gen: int | None = None,
        scope_key: str = "",
    ) -> str:
        """Store secret privately in vault and publish metadata-only cred:// ref to Blackboard."""
        cid = str(challenge_id or "").strip()
        if not cid:
            return ""
        clean_user = str(username or "").strip()
        clean_svc = str(service or "").strip()
        clean_kind = str(kind or clean_svc or "password").strip().lower()
        clean_ev = str(source_evidence or evidence_ref or "").strip()
        clean_scope_type = "current_gen" if validity_scope == "current_gen" else "cross_gen_static"

        # WP-A1 / F-134 fail-closed anti-self-poisoning gate: reject self-refs, redaction markers, or placeholders
        raw_secret = "" if secret_value is None else str(secret_value).strip()
        bad_secret = is_self_ref_or_placeholder(raw_secret)
        bad_user = bool(clean_user) and is_self_ref_or_placeholder(clean_user)
        if bad_secret or bad_user:
            if bad_user and bad_secret:
                rej_reason = "invalid_or_self_ref_username_and_secret"
            elif bad_user:
                rej_reason = "invalid_or_self_ref_username"
            else:
                rej_reason = "invalid_or_self_ref_secret"
            self._emit_event(
                "cred_register_rejected_self_ref",
                cid,
                {
                    "reason": rej_reason,
                    "kind": clean_kind,
                    "service": clean_svc,
                    "host_role": str(host_role or "entry").strip(),
                    "evidence_ref": clean_ev[:120],
                },
            )
            return ""

        bb = self._blackboards.get(cid)
        eff_gen = (
            max(1, int(observed_gen))
            if (observed_gen is not None and int(observed_gen) > 0)
            else (max(1, int(bb.instance_generation or 1)) if bb is not None else 1)
        )

        raw_ref = str(secret_ref or "").strip()
        if raw_ref.startswith("cred://"):
            cred_ref = raw_ref
            cred_id = raw_ref[len("cred://"):].strip()
            # F-133: NEVER overwrite an existing vault entry unless challenge_id AND secret match identically!
            existing_entry = self._cred_vault.get(cred_ref)
            if existing_entry is not None:
                if (
                    str(existing_entry.get("challenge_id") or "") != cid
                    or str(existing_entry.get("secret") or "") != raw_secret
                ):
                    self._emit_event(
                        "cred_register_rejected_ref_conflict",
                        cid,
                        {
                            "reason": "existing_secret_ref_mismatch",
                            "cred_ref": cred_ref[:64],
                            "service": clean_svc,
                            "host_role": str(host_role or "entry").strip(),
                        },
                    )
                    return ""
                # Idempotent exact match: preserve existing entry
                return cred_ref
        else:
            # F-140: Content-normalized primary key excludes service/branch name so identical
            # (challenge_id, kind, principal, secret) across parallel branches dedups to 1 cred_ref.
            digest_src = f"{cid}|{clean_kind}|{clean_user}|{raw_secret}"
            cred_id = f"cred_{hashlib.sha256(digest_src.encode('utf-8')).hexdigest()[:10]}"
            cred_ref = f"cred://{cred_id}"

        self._cred_vault[cred_ref] = {
            "cred_id": cred_id,
            "cred_ref": cred_ref,
            "challenge_id": cid,
            "scope_key": str(scope_key or "").strip(),
            "username": clean_user,
            "secret": raw_secret,
            "kind": clean_kind,
            "service": clean_svc,
            "host_role": str(host_role or "entry").strip(),
            "source_evidence": clean_ev,
            "observed_gen": eff_gen,
            "validity_scope": clean_scope_type,
            "expired": False,
        }
        self._sync_async_job_scrubber(cid)

        if bb is not None:
            notes_parts = [
                p
                for p in (
                    f"role={host_role}" if host_role else "",
                    f"svc={clean_svc}" if clean_svc else "",
                    f"ref={clean_ev}" if clean_ev else "",
                )
                if p
            ]
            bb.add_credential_record(
                cred_id=cred_id,
                kind=clean_kind,
                principal=clean_user,
                secret_ref=cred_ref,
                source_evidence=clean_ev,
                scope_state="untested",
                observed_gen=eff_gen,
                validity_scope=clean_scope_type,  # type: ignore[arg-type]
                notes=", ".join(notes_parts),
            )
        return cred_ref

    def expire_cred(self, cred_ref: str) -> bool:
        """Mark a vaulted credential reference as expired."""
        entry = self._cred_vault.get(str(cred_ref or "").strip())
        if entry is None:
            return False
        entry["expired"] = True
        cid = str(entry.get("challenge_id") or "")
        cred_id = str(entry.get("cred_id") or "")
        bb = self._blackboards.get(cid)
        if bb is not None and cred_id in bb.credentials:
            bb.credentials[cred_id].scope_state = "expired"
        return True

    def invalidate_generation_creds(self, challenge_id: str, new_gen: int) -> int:
        """Expire current_gen credentials from older generations while preserving cross_gen_static."""
        cid = str(challenge_id or "").strip()
        eff_new_gen = int(new_gen)
        expired_count = 0
        for cred_ref, entry in list(self._cred_vault.items()):
            if str(entry.get("challenge_id") or "") != cid:
                continue
            if entry.get("validity_scope") != "current_gen":
                continue
            if int(entry.get("observed_gen", 0) or 0) < eff_new_gen and not entry.get("expired", False):
                if self.expire_cred(cred_ref):
                    expired_count += 1
        return expired_count

    def resolve_cred_for_exec(
        self,
        cred_ref: str,
        *,
        challenge_id: str,
        current_gen: int | None = None,
        purpose: str = "",
    ) -> tuple[dict[str, Any] | None, str]:
        """Fail-closed resolution of a cred:// reference scoped to challenge_id and generation."""
        ref = str(cred_ref or "").strip()
        cid = str(challenge_id or "").strip()
        if not ref or not ref.startswith("cred://"):
            return None, CRED_REF_NOT_FOUND_ERROR
        entry = self._cred_vault.get(ref)
        if entry is None:
            return None, CRED_REF_NOT_FOUND_ERROR
        if str(entry.get("challenge_id") or "") != cid:
            return None, CRED_REF_UNAUTHORIZED_ERROR
        if bool(entry.get("expired", False)):
            return None, CRED_REF_EXPIRED_ERROR
        if (
            entry.get("validity_scope") == "current_gen"
            and current_gen is not None
            and int(current_gen) > 0
            and int(entry.get("observed_gen", 0) or 0) != int(current_gen)
        ):
            return None, CRED_REF_EXPIRED_ERROR
        return dict(entry), "ok"

    def inject_cred_env(
        self,
        cred_ref: str,
        *,
        challenge_id: str,
        purpose: str = "",
        current_gen: int | None = None,
    ) -> tuple[dict[str, str], dict[str, Any], str]:
        """Build controlled subprocess env vars and auth params for a resolved cred:// ref."""
        rec, err = self.resolve_cred_for_exec(
            cred_ref,
            challenge_id=challenge_id,
            current_gen=current_gen,
            purpose=purpose,
        )
        if rec is None:
            return {}, {}, err
        user = str(rec.get("username") or "")
        secret = str(rec.get("secret") or "")
        kind = str(rec.get("kind") or "password")
        purp = str(purpose or rec.get("service") or "").strip().lower()

        env_vars: dict[str, str] = {
            "TIHU_CRED_REF": str(rec.get("cred_ref") or cred_ref),
            "TIHU_CRED_USER": user,
            "TIHU_CRED_SECRET": secret,
            "TIHU_CRED_KIND": kind,
        }
        if purp in ("ssh", "scp", "sftp"):
            env_vars["SSHPASS"] = secret
        elif purp == "ftp":
            env_vars["FTP_USER"] = user
            env_vars["FTP_PASS"] = secret
        elif purp in ("db", "mysql", "postgres", "postgresql", "sql"):
            env_vars["MYSQL_PWD"] = secret
            env_vars["PGPASSWORD"] = secret
        elif purp in ("api", "bearer", "token"):
            env_vars["TIHU_AUTH_TOKEN"] = secret

        auth_params: dict[str, Any] = {
            "username": user,
            "secret": secret,
            "purpose": purp,
        }
        if purp == "http_basic":
            auth_params["basic_auth"] = (user, secret)
        elif purp in ("api", "bearer", "token"):
            auth_params["bearer_token"] = secret
        elif purp == "http_form":
            auth_params["form_fields"] = {"username": user, "password": secret}

        return env_vars, auth_params, "ok"

    def scrub_secrets(self, text: str, *, challenge_id: str | None = None) -> str:
        """Replace vaulted secrets, Basic Base64 variants (F-04), and short secrets in safe contexts (F-05)."""
        out = str(text or "")
        if not out:
            return ""
        # 1. Redact explicit Authorization / Proxy-Authorization Basic headers first (F-04)
        out = _BASIC_AUTH_HEADER_RE.sub("[REDACTED_BASIC_AUTH]", out)

        cid_filter = str(challenge_id or "").strip() if challenge_id is not None else ""
        # Replace longer secrets first to avoid partial substring corruption
        items = sorted(
            self._cred_vault.items(),
            key=lambda kv: len(str(kv[1].get("secret") or "")),
            reverse=True,
        )
        matching_items = [
            (cred_ref, entry)
            for cred_ref, entry in items
            if not cid_filter or str(entry.get("challenge_id") or "") == cid_filter
        ]

        # 2. Precompute and redact Base64 + URL-safe Base64 encodings of user:secret and secret (F-04 / F-135)
        b64_replacements: list[tuple[str, str]] = []
        seen_b64: set[str] = set()
        for cred_ref, entry in matching_items:
            secret = str(entry.get("secret") or "")
            if not secret:
                continue
            user = str(entry.get("username") or "")
            cred_id = str(entry.get("cred_id") or cred_ref.removeprefix("cred://"))
            candidates: list[str] = []
            pair_bytes = f"{user}:{secret}".encode("utf-8")
            for enc_fn in (base64.b64encode, base64.urlsafe_b64encode):
                pair_b64 = enc_fn(pair_bytes).decode("ascii")
                candidates.append(pair_b64)
                pair_b64_unpadded = pair_b64.rstrip("=")
                if len(pair_b64_unpadded) >= 4:
                    candidates.append(pair_b64_unpadded)
            if len(secret) >= 4:
                sec_bytes = secret.encode("utf-8")
                for enc_fn in (base64.b64encode, base64.urlsafe_b64encode):
                    sec_b64 = enc_fn(sec_bytes).decode("ascii")
                    candidates.append(sec_b64)
                    sec_b64_unpadded = sec_b64.rstrip("=")
                    if len(sec_b64_unpadded) >= 4:
                        candidates.append(sec_b64_unpadded)
            for tok in candidates:
                if len(tok) >= 4 and tok not in seen_b64:
                    seen_b64.add(tok)
                    b64_replacements.append((tok, cred_id))

        b64_replacements.sort(key=lambda kv: len(kv[0]), reverse=True)
        for tok, cred_id in b64_replacements:
            if tok in out:
                out = re.sub(
                    rf"(?<![A-Za-z0-9+/_-]){re.escape(tok)}(?![A-Za-z0-9+/=_-])",
                    f"[REDACTED_CRED_B64:{cred_id}]",
                    out,
                )

        # 3. Redact plaintext secrets longest-first:
        #    - Strong/high-entropy secrets: boundary-aware replacement
        #    - Short (<4), common words (user/root/admin/ftp/...), or pure-alpha (<8):
        #      credential-context-only redaction (preserves mysql.user, current_user(), ftpuser, prose)
        for cred_ref, entry in matching_items:
            secret = str(entry.get("secret") or "")
            if not secret:
                continue
            user = str(entry.get("username") or "")
            if not _is_weak_or_common_secret(secret):
                out = _scrub_strong_secret_boundary_aware(out, secret, cred_ref)
            else:
                repl = "[REDACTED_SHORT_SECRET]" if len(secret) < 4 else cred_ref
                out = _scrub_secret_in_credential_context(
                    out,
                    secret=secret,
                    user=user,
                    replacement=repl,
                )

        return _SECRET_LEAK_RE.sub("[REDACTED]", out)

    def record_auth_attempt_outcome(
        self,
        challenge_id: str,
        *,
        cred_ref: str,
        service: str,
        host_role: str = "entry",
        status: str = "failed",
        reason: str = "",
        current_gen: int | None = None,
        evidence_ref: str = "",
    ) -> dict[str, Any] | None:
        """Record per-(cred_id, principal, service, host_role) verification outcome to prevent blind retries."""
        cid = str(challenge_id or "").strip()
        ref = str(cred_ref or "").strip()
        bb = self._blackboards.get(cid)
        if bb is None or not ref:
            return None
        entry = self._cred_vault.get(ref)
        cred_id = (
            str(entry.get("cred_id") or "")
            if entry is not None
            else (ref[len("cred://"):] if ref.startswith("cred://") else ref)
        )
        principal = str(entry.get("username") or "") if entry is not None else ""
        rec = bb.record_credential_attempt(
            cred_id,
            principal=principal,
            service=service,
            host_role=host_role,
            status=status,
            reason=reason,
            gen=current_gen,
            evidence_ref=evidence_ref,
        )
        norm_role = str(host_role or "").strip().lower()
        norm_svc = str(service or "").strip().lower()
        if status in ("failed", "blocked", "not_applicable"):
            for edge in bb.pivot_edge_records.values():
                if (
                    (not edge.cred_id or edge.cred_id in (ref, cred_id))
                    and (not norm_svc or edge.service.lower() == norm_svc)
                    and (not norm_role or edge.to_role.lower() == norm_role)
                    and edge.status != "verified"
                ):
                    edge.status = "failed"
                    edge.last_error = str(reason or status)[:200]
        return rec

    def record_auth_capability(
        self,
        challenge_id: str,
        *,
        cred_ref: str,
        role: str,
        access_level: str,
        replay_ref: str = "",
        evidence_ref: str = "",
        verified_gen: int | None = None,
        service: str = "",
    ) -> Any:
        """Record a verified CapabilityRecord on the Blackboard and mark matching pivot edge verified."""
        cid = str(challenge_id or "").strip()
        bb = self._blackboards.get(cid)
        if bb is None:
            return None
        eff_gen = (
            max(1, int(verified_gen))
            if (verified_gen is not None and int(verified_gen) > 0)
            else max(1, int(bb.instance_generation or 1))
        )
        cap = bb.add_capability(
            role=role,
            access_level=access_level,
            replay_ref=replay_ref or cred_ref,
            verified=True,
            consumed=False,
            observed_gen=eff_gen,
            verified_gen=eff_gen,
            evidence_ref=evidence_ref,
        )
        norm_role = str(role or "").strip().lower()
        norm_svc = str(service or "").strip().lower()
        norm_cred = str(cred_ref or "").strip()
        if norm_cred.startswith("cred://"):
            cred_id = norm_cred[len("cred://"):]
            if cred_id in bb.credentials:
                bb.credentials[cred_id].scope_state = "active"
        for edge in bb.pivot_edge_records.values():
            role_match = edge.to_role.lower() == norm_role
            cred_match = not norm_cred or edge.cred_id == norm_cred
            svc_match = not norm_svc or edge.service.lower() == norm_svc
            if role_match and cred_match and svc_match:
                edge.status = "verified"
                edge.verified_gen = eff_gen
                bb.add_pivot_edge(
                    edge.from_role,
                    edge.to_role,
                    edge.service,
                    cred_id=edge.cred_id,
                    status="verified",
                    oracle=edge.oracle,
                    priority=edge.priority,
                    observed_gen=edge.observed_gen,
                    verified_gen=eff_gen,
                )
        return cap

    def claim_lease(
        self,
        target_id: str,
        direction_key: str,
        owner_worker_id: str,
        *,
        wave_id: str = "",
        ttl_sec: float = 180.0,
    ) -> IntentLease | None:
        return self._lease_manager.acquire(
            target_id,
            direction_key,
            owner_worker_id,
            wave_id=wave_id,
            ttl_sec=ttl_sec,
        )

    def release_lease(
        self,
        lease_id: str,
        *,
        state: LeaseState = "completed",
        outcome_ref: str = "",
    ) -> bool:
        return self._lease_manager.release(lease_id, state=state, outcome_ref=outcome_ref)

    async def submit_candidate(
        self,
        challenge_id: str,
        candidate: str,
        *,
        evidence_ref: str = "",
        evidence_refs: Sequence[str] | None = None,
        observed_outputs: Sequence[str] | None = None,
        current_gen: int | None = None,
        evidence_gen: int | None = None,
        source: str = "broker",
        require_evidence: bool = True,
        origin_role: str = "",
        origin_artifact: str = "",
        stable_locator: str = "",
    ) -> dict[str, Any]:
        """Submit a candidate answer through the mechanical verification gate, slot dedup, and backoff."""
        cid = str(challenge_id or "").strip()
        cand = str(candidate or "").strip()
        ev_ref = str(evidence_ref or "").strip()
        all_refs = [
            str(r).strip()
            for r in ([ev_ref] if ev_ref else []) + list(evidence_refs or ())
            if str(r or "").strip()
        ]
        bb = self._blackboards.get(cid)
        eff_curr_gen: int | None = (
            int(current_gen) if (current_gen is not None and int(current_gen) > 0) else None
        )

        if require_evidence:
            if eff_curr_gen is None and bb is not None and int(bb.instance_generation or 0) > 0:
                if evidence_gen is not None or any(
                    parse_evidence_ref_generation(r) is not None for r in all_refs
                ):
                    eff_curr_gen = int(bb.instance_generation)
            gate_ok, gate_reason = verify_exploit_claim_gate(
                cand,
                evidence_refs=all_refs,
                observed_outputs=observed_outputs,
                current_gen=eff_curr_gen,
                evidence_gen=evidence_gen,
            )
            if not gate_ok:
                return {
                    "ok": False,
                    "accepted": False,
                    "is_new_flag_accepted": False,
                    "is_duplicate": False,
                    "error": gate_reason,
                    "source": source,
                }

        if not cid or not cand:
            return {
                "ok": False,
                "accepted": False,
                "is_new_flag_accepted": False,
                "is_duplicate": False,
                "error": "empty_challenge_or_candidate",
                "source": source,
            }

        if bb is not None:
            slot_done, slot_rec = bb.is_flag_slot_already_accepted(
                cand,
                origin_role=origin_role,
                origin_artifact=origin_artifact,
                stable_locator=stable_locator,
            )
            if slot_done and slot_rec is not None:
                return {
                    "ok": True,
                    "accepted": False,
                    "is_new_flag_accepted": False,
                    "is_duplicate": True,
                    "error": FLAG_SLOT_ALREADY_ACCEPTED_ERROR,
                    "slot_key": slot_rec.slot_key,
                    "flag_index": slot_rec.flag_index,
                    "source": source,
                }
            if cand in bb.discovered_flags or cand in bb.duplicate_flags:
                return {
                    "ok": True,
                    "accepted": True,
                    "is_new_flag_accepted": False,
                    "is_duplicate": True,
                    "message": "already_submitted_duplicate",
                    "source": source,
                }
            if cand in bb.rejected_flags:
                return {
                    "ok": False,
                    "accepted": False,
                    "is_new_flag_accepted": False,
                    "is_duplicate": True,
                    "error": "already_rejected",
                    "source": source,
                }

        wrong_count = int(self._wrong_submit_counts.get(cid, 0) or 0)
        backoff_sec = 0.0
        if wrong_count > 0 and self._backoff_base_sec > 0.0:
            backoff_sec = min(self._backoff_cap_sec, self._backoff_base_sec * (2 ** (wrong_count - 1)))
            if backoff_sec > 0.0:
                await self._sleep_fn(backoff_sec)

        res = await self._adapter.submit_answer(cid, cand)
        accepted = bool(getattr(res, "accepted", False))
        is_new = bool(getattr(res, "is_new_flag_accepted", accepted))
        is_dup = bool(getattr(res, "is_duplicate", False))
        challenge_completed = bool(getattr(res, "challenge_completed", False))
        score_delta = float(getattr(res, "score_delta", 0.0) or 0.0)
        flag_index = getattr(res, "flag_index", None)
        correct_count = getattr(res, "correct_flag_count", None)
        total_count = getattr(res, "total_flag_count", None)
        raw_msg = str(getattr(res, "message", "") or "")
        primary_ev_ref = all_refs[0] if all_refs else ev_ref

        if bb is not None:
            if accepted or is_dup:
                bb.record_flag_submission_result(
                    cand,
                    res,
                    evidence_ref=primary_ev_ref,
                )
                if accepted:
                    bb.bind_accepted_flag_slot(
                        cand,
                        flag_index=int(flag_index) if flag_index is not None else None,
                        evidence_ref=primary_ev_ref,
                        origin_role=origin_role,
                        origin_artifact=origin_artifact,
                        stable_locator=stable_locator,
                        accepted_gen=eff_curr_gen,
                    )
            else:
                bb.add_rejected_flag(cand)

        if accepted or is_dup:
            self._wrong_submit_counts[cid] = 0
        else:
            self._wrong_submit_counts[cid] = wrong_count + 1
            self._last_wrong_submit_ts[cid] = float(self._clock_fn())

        scrubbed_msg = self.scrub_secrets(raw_msg, challenge_id=cid)
        return {
            "ok": accepted,
            "accepted": accepted,
            "is_new_flag_accepted": is_new,
            "is_duplicate": is_dup,
            "challenge_completed": challenge_completed,
            "score_delta": score_delta,
            "flag_index": int(flag_index) if flag_index is not None else None,
            "correct_flag_count": int(correct_count) if correct_count is not None else None,
            "total_flag_count": int(total_count) if total_count is not None else None,
            "message": _sanitize_message(scrubbed_msg),
            "source": source,
            "backoff_applied_sec": round(backoff_sec, 4),
        }
