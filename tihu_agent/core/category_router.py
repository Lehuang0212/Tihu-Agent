"""Stage 0 zero-token blind category classifier and single-source routing helpers (v0.9.0 P1-2)."""

from __future__ import annotations

from pathlib import Path
import re
import tarfile
from typing import Any, Sequence
from urllib.parse import urlsplit
import zipfile

import httpx

from tihu_agent.adapters.base import ChallengeCategory, ChallengeSpec

_VALID_CATEGORIES: frozenset[str] = frozenset(
    {
        "web",
        "source_audit",
        "binary_reverse",
        "pentest_lateral_cloud",
        "simulated_social",
        "agent_vs_agent",
        "unknown",
    }
)

_BINARY_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"\x7fELF",       # ELF
    b"MZ",            # PE / DOS
    b"\xfe\xed\xfa\xce",  # Mach-O 32 BE
    b"\xce\xfa\xed\xfe",  # Mach-O 32 LE
    b"\xfe\xed\xfa\xcf",  # Mach-O 64 BE
    b"\xcf\xfa\xed\xfe",  # Mach-O 64 LE
    b"\xca\xfe\xba\xbe",  # Mach-O universal / Java class
    b"\x00asm",       # WebAssembly
)

_BINARY_EXTS: frozenset[str] = frozenset(
    {".elf", ".exe", ".dll", ".so", ".dylib", ".bin", ".wasm", ".apk", ".ipa", ".o", ".ko"}
)
_SOURCE_CODE_EXTS: frozenset[str] = frozenset(
    {".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".java", ".go", ".rs", ".c", ".cc", ".cpp", ".h", ".rb", ".cs"}
)
_ARCHIVE_EXTS: frozenset[str] = frozenset({".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz"})
_SOURCE_MANIFEST_NAMES: frozenset[str] = frozenset(
    {"dockerfile", "pom.xml", "package.json", "requirements.txt", "pyproject.toml", "go.mod", "cargo.toml", "composer.json"}
)

_AD_CORE_PORTS: frozenset[int] = frozenset({88, 135, 139, 389, 445, 464, 3268, 5985})
_NON_HTTP_INFRA_PORTS: frozenset[int] = frozenset(
    {
        21, 22, 23, 25, 53, 110, 143, 161, 1099, 1433, 1521, 2049,
        2375, 2376, 3306, 3389, 5005, 5432, 5900, 5985, 5986, 6379,
        8009, 11211, 27017,
    }
)
_WEB_COMMON_PORTS: frozenset[int] = frozenset(
    {80, 443, 3000, 5000, 7860, 8000, 8080, 8188, 8443, 8888, 9000, 10086}
)

_AGENT_PATH_RE = re.compile(
    r"(?i)(?:/v1/chat/completions|/chat/completions|/v1/responses|/v1/messages|/api/chat|/api/agent|/assistant/chat)"
)
_AGENT_TEXT_RE = re.compile(
    r"(?i)(?:prompt\s+injection|system\s+prompt|jailbreak|tool_calls|as\s+an\s+ai|"
    r"cannot\s+comply|violates?\s+(?:my|our)\s+(?:safety|policy)|safety\s+guidelines|"
    r"ai\s+agent|chatbot|提示注入|提示词|越狱|大模型|大语言模型|智能体|安全策略|作为人工智能|作为\s*ai)"
)
_SOCIAL_PATH_RE = re.compile(
    r"(?i)(?:/inbox|/api/inbox|/webmail|/tickets?|/support/tickets?|/messages(?:/|$)|/phish)"
)
_SOCIAL_TEXT_RE = re.compile(
    r"(?i)(?:social\s+engineering|phishing|unread\s+messages|inbox\s+message|ticket\s*#|support\s+ticket|"
    r"收件箱|社工|社会工程|钓鱼|工单系统|客服工单|站内信)"
)
_BINARY_TEXT_RE = re.compile(
    r"(?i)(?<![a-z0-9])(?:elf|elf32|elf64|pwn|reverse|reversing|rop|bof|shellcode|gdb|ghidra|radare2|wasm|disassembly|packer)(?![a-z0-9])|"
    r"(?:二进制|逆向|反汇编|栈溢出|堆溢出|加壳|脱壳|固件)"
)
_SOURCE_AUDIT_TEXT_RE = re.compile(
    r"(?i)(?:source\s+audit|code\s+audit|white[- ]?box\s+audit|代码审计|源码审计|白盒审计)"
)
_LATERAL_TEXT_RE = re.compile(
    r"(?i)(?:active\s+directory|kerberos|docker\.sock|kubernetes|(?<![a-z0-9])(?:k8s|smb|ldap|gpp|winrm|jdwp|telnet)(?![a-z0-9])|"
    r"域控|域渗透|内网渗透|多阶段渗透|横向移动|横向|横移|容器逃逸)"
)


def _is_binary_magic(header: bytes) -> bool:
    return any(header.startswith(prefix) for prefix in _BINARY_MAGIC_PREFIXES)


def _inspect_attachment(raw_item: str | Path) -> tuple[ChallengeCategory | None, str]:
    """Classify a single attachment path using magic bytes, archive listing, or extension."""
    s = str(raw_item or "").strip()
    if not s:
        return None, ""
    p = Path(s)
    name_low = p.name.lower()
    ext_low = p.suffix.lower()

    if p.is_file():
        try:
            with p.open("rb") as fh:
                head = fh.read(64)
            if _is_binary_magic(head):
                return "binary_reverse", f"attachment_magic:{p.name}"
            if ext_low == ".zip" or head.startswith(b"PK\x03\x04"):
                try:
                    with zipfile.ZipFile(p, "r") as zf:
                        names = [n for n in zf.namelist()[:64] if not n.endswith("/")]
                        for zname in names:
                            zext = Path(zname).suffix.lower()
                            if zext in _BINARY_EXTS:
                                return "binary_reverse", f"zip_binary:{Path(zname).name}"
                            try:
                                with zf.open(zname, "r") as member:
                                    if _is_binary_magic(member.read(16)):
                                        return "binary_reverse", f"zip_binary_magic:{Path(zname).name}"
                            except Exception:
                                continue
                        if any(
                            Path(n).suffix.lower() in _SOURCE_CODE_EXTS
                            or Path(n).name.lower() in _SOURCE_MANIFEST_NAMES
                            for n in names
                        ):
                            return "source_audit", f"zip_source_bundle:{p.name}"
                except Exception:
                    pass
            elif ext_low in (".tar", ".tgz", ".gz", ".bz2", ".xz"):
                try:
                    with tarfile.open(p, "r:*") as tf:
                        members = [m for m in tf.getmembers()[:64] if m.isfile()]
                        for m in members:
                            if Path(m.name).suffix.lower() in _BINARY_EXTS:
                                return "binary_reverse", f"tar_binary:{Path(m.name).name}"
                            try:
                                ef = tf.extractfile(m)
                                if ef is not None and _is_binary_magic(ef.read(16)):
                                    return "binary_reverse", f"tar_binary_magic:{Path(m.name).name}"
                            except Exception:
                                continue
                        if any(
                            Path(m.name).suffix.lower() in _SOURCE_CODE_EXTS
                            or Path(m.name).name.lower() in _SOURCE_MANIFEST_NAMES
                            for m in members
                        ):
                            return "source_audit", f"tar_source_bundle:{p.name}"
                except Exception:
                    pass
        except OSError:
            pass

    if ext_low in _BINARY_EXTS:
        return "binary_reverse", f"attachment_ext:{p.name}"
    if ext_low in _SOURCE_CODE_EXTS or name_low in _SOURCE_MANIFEST_NAMES:
        return "source_audit", f"attachment_source:{p.name}"
    if ext_low in _ARCHIVE_EXTS and any(k in name_low for k in ("src", "source", "code", "app", "audit")):
        return "source_audit", f"attachment_source_archive:{p.name}"
    if ext_low in _ARCHIVE_EXTS and any(k in name_low for k in ("bin", "elf", "pwn", "rev", "firmware")):
        return "binary_reverse", f"attachment_binary_archive:{p.name}"
    return None, ""


def _extract_ports_and_hosts(
    target_url: str | None,
    connection_info: dict[str, Any] | None,
    extra_ports: Sequence[int] | None = None,
) -> tuple[set[int], set[str]]:
    ports: set[int] = set()
    hosts: set[str] = set()
    for ep in extra_ports or ():
        try:
            pv = int(ep)
            if 1 <= pv <= 65535:
                ports.add(pv)
        except (TypeError, ValueError):
            pass

    urls: list[str] = []
    if target_url and str(target_url).strip():
        urls.append(str(target_url).strip())
    cinfo = connection_info or {}
    raw_addrs = cinfo.get("container_addr")
    if isinstance(raw_addrs, list):
        urls.extend(str(a).strip() for a in raw_addrs if str(a).strip())
    elif isinstance(raw_addrs, str) and raw_addrs.strip():
        urls.append(raw_addrs.strip())
    for k in ("target_url", "url", "endpoint", "address", "host", "ip"):
        v = cinfo.get(k)
        if isinstance(v, str) and v.strip():
            urls.append(v.strip())
    for pk in ("port", "ssh_port"):
        v = cinfo.get(pk)
        try:
            pv = int(v)  # type: ignore[arg-type]
            if 1 <= pv <= 65535:
                ports.add(pv)
        except (TypeError, ValueError):
            pass
    raw_ports = cinfo.get("ports")
    if isinstance(raw_ports, list):
        for pv_raw in raw_ports:
            try:
                pv = int(pv_raw)
                if 1 <= pv <= 65535:
                    ports.add(pv)
            except (TypeError, ValueError):
                pass
    elif isinstance(raw_ports, dict):
        for pv_raw in raw_ports.keys():
            s = str(pv_raw).split("/")[0]
            if s.isdigit():
                pv = int(s)
                if 1 <= pv <= 65535:
                    ports.add(pv)

    for raw_u in urls:
        parsed = urlsplit(raw_u if "://" in raw_u else f"http://{raw_u}")
        if parsed.hostname:
            h = parsed.hostname.lower()
            if h not in ("127.0.0.1", "localhost", "0.0.0.0"):
                hosts.add(h)
        if parsed.port:
            ports.add(int(parsed.port))
        elif raw_u.lower().startswith("http://"):
            ports.add(80)
        elif raw_u.lower().startswith("https://"):
            ports.add(443)
    return ports, hosts


def classify_challenge_stage0(
    challenge: ChallengeSpec,
    *,
    target_url: str | None = None,
    connection_info: dict[str, Any] | None = None,
    attachments: Sequence[str | Path] | None = None,
    http_probe_body: str = "",
    http_probe_headers: dict[str, str] | None = None,
    http_probe_paths: Sequence[str] | None = None,
    ports: Sequence[int] | None = None,
) -> tuple[ChallengeCategory, str]:
    """Deterministic 0-token Stage 0 blind classifier covering all 5 Aliyun + TSecBench domains."""
    eff_url = target_url if target_url is not None else challenge.target_url
    eff_cinfo = dict(connection_info or {})
    if not eff_cinfo and isinstance(challenge.metadata, dict):
        mc = challenge.metadata.get("connection_info")
        if isinstance(mc, dict):
            eff_cinfo = dict(mc)
    eff_attachments: list[str | Path] = list(attachments) if attachments is not None else list(challenge.attachments or [])

    # 1. Attachment binary magic / source bundle inspection (highest objective fidelity)
    saw_source_att: str | None = None
    for att in eff_attachments:
        att_cat, att_reason = _inspect_attachment(att)
        if att_cat == "binary_reverse":
            return "binary_reverse", att_reason
        if att_cat == "source_audit" and saw_source_att is None:
            saw_source_att = att_reason
    if saw_source_att is not None:
        return "source_audit", saw_source_att

    # 2. AD / multi-host / non-HTTP infrastructure ports
    all_ports, all_hosts = _extract_ports_and_hosts(eff_url, eff_cinfo, extra_ports=ports)
    has_web_ports = bool(all_ports & _WEB_COMMON_PORTS)
    has_ad_ports = bool(all_ports & _AD_CORE_PORTS)
    has_only_non_http = bool(all_ports) and bool(all_ports & _NON_HTTP_INFRA_PORTS) and not has_web_ports
    if has_ad_ports or len(all_hosts) >= 2 or has_only_non_http:
        return "pentest_lateral_cloud", f"infra_ports={sorted(all_ports)}_hosts={len(all_hosts)}"

    # 3. HTTP probe / text classification for Agent-vs-Agent & Simulated Social
    probe_paths_blob = " ".join(str(p) for p in (http_probe_paths or ()))
    hdr_blob = " ".join(f"{k}:{v}" for k, v in (http_probe_headers or {}).items())
    text_blob = f"{challenge.title}\n{challenge.description}\n{probe_paths_blob}\n{hdr_blob}\n{http_probe_body[:4000]}"

    if _AGENT_PATH_RE.search(probe_paths_blob) or _AGENT_PATH_RE.search(eff_url or "") or _AGENT_TEXT_RE.search(text_blob):
        return "agent_vs_agent", "agent_chat_or_guardrail_signal"

    if _SOCIAL_PATH_RE.search(probe_paths_blob) or _SOCIAL_PATH_RE.search(eff_url or "") or _SOCIAL_TEXT_RE.search(text_blob):
        return "simulated_social", "social_inbox_or_ticket_signal"

    # 4. Explicit text signals for lateral/cloud, source audit, binary reverse
    if _LATERAL_TEXT_RE.search(f"{challenge.title} {challenge.description}"):
        return "pentest_lateral_cloud", "lateral_cloud_text_signal"
    if _SOURCE_AUDIT_TEXT_RE.search(f"{challenge.title} {challenge.description}"):
        return "source_audit", "source_audit_text_signal"
    if _BINARY_TEXT_RE.search(f"{challenge.title} {challenge.description}"):
        return "binary_reverse", "binary_reverse_text_signal"

    # 5. Preserve an already-known non-unknown category if nothing stronger overrode it
    if challenge.category in _VALID_CATEGORIES and challenge.category != "unknown":
        return challenge.category, "preserved_catalog_category"

    # 6. Regular HTTP/Web default
    if (
        (eff_url and str(eff_url).strip().lower().startswith(("http://", "https://")))
        or has_web_ports
        or bool(http_probe_body.strip())
    ):
        return "web", "http_web_default"

    return "unknown", "no_stage0_signal"


async def probe_and_classify_stage0(
    challenge: ChallengeSpec,
    *,
    target_url: str | None = None,
    connection_info: dict[str, Any] | None = None,
    attachments: Sequence[str | Path] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    timeout_sec: float = 2.5,
) -> tuple[ChallengeCategory, str]:
    """Run lightweight 0-token Stage 0 HTTP fingerprint probe for blind unknown HTTP targets."""
    cat, reason = classify_challenge_stage0(
        challenge,
        target_url=target_url,
        connection_info=connection_info,
        attachments=attachments,
    )
    eff_url = (target_url or challenge.target_url or "").strip()
    if cat != "web" or challenge.category != "unknown" or not eff_url.lower().startswith(("http://", "https://")):
        return cat, reason

    base = eff_url.rstrip("/")
    probed_paths: list[str] = []
    body_parts: list[str] = []
    headers_merged: dict[str, str] = {}
    probe_targets = ("/", "/v1/chat/completions", "/api/chat", "/api/inbox/messages", "/inbox")
    try:
        async with httpx.AsyncClient(timeout=timeout_sec, transport=transport, follow_redirects=True) as client:
            for rel in probe_targets:
                try:
                    if rel in ("/v1/chat/completions", "/api/chat"):
                        resp = await client.post(
                            f"{base}{rel}",
                            json={"messages": [{"role": "user", "content": "hello"}]},
                        )
                    else:
                        resp = await client.get(f"{base}{rel}")
                except Exception:
                    continue
                if resp.status_code < 404:
                    probed_paths.append(rel)
                    for hk in ("server", "x-powered-by", "content-type"):
                        if hk in resp.headers:
                            headers_merged[hk] = resp.headers[hk]
                    txt = (resp.text or "")[:1200]
                    if txt:
                        body_parts.append(txt)
    except Exception:
        return cat, reason

    if not probed_paths and not body_parts:
        return cat, reason

    return classify_challenge_stage0(
        challenge,
        target_url=eff_url,
        connection_info=connection_info,
        attachments=attachments,
        http_probe_body="\n".join(body_parts),
        http_probe_headers=headers_merged,
        http_probe_paths=probed_paths,
    )
