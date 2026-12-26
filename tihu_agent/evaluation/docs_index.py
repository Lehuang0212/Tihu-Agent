"""Read-only SQLite FTS5 + BM25 + optional offline vector documentation search engine (v1.0.0)."""

from __future__ import annotations

import atexit
import hashlib
import json
import logging
import math
import os
import re
import sqlite3
import struct
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Sequence

from pydantic import BaseModel

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
_SAFE_TOP_DOCS = ("README.md", "CHALLENGES_API.md", "SDK_API.md")
_TOKEN_RE = re.compile(
    r"cve-\d{4}-\d+|\d+(?:\.\d+){1,3}[a-z0-9-]*|[a-zA-Z0-9_]{2,}|[\u4e00-\u9fff]{2,}"
)
_CVE_TOKEN_RE = re.compile(r"^cve-\d{4}-\d+$", re.IGNORECASE)
_FULL_CVE_RE = re.compile(r"\bcve-\d{4}-\d{4,}\b", re.IGNORECASE)
_VERSION_TOKEN_RE = re.compile(r"^\d+(?:\.\d+){1,3}[a-z0-9-]*$", re.IGNORECASE)
_EXPERIENCE_TITLE_DOMAIN_RE = re.compile(r"^\[([^|\]]+?)\s*\|")
_PRIORITY_SHORT_TOKENS: frozenset[str] = frozenset(
    {
        # Core vulnerability / web / injection acronyms
        "xss",
        "ssti",
        "csti",
        "sqli",
        "sql",
        "nosql",
        "jwt",
        "jku",
        "jwks",
        "ssrf",
        "gopher",
        "lfi",
        "rfi",
        "rce",
        "xxe",
        "idor",
        "bola",
        "csrf",
        "oauth",
        "cors",
        "crlf",
        "waf",
        "csp",
        "deser",
        "pickle",
        "phar",
        "yaml",
        "ognl",
        "spel",
        "jndi",
        "proto",
        "graphql",
        "soap",
        "jinja2",
        "twig",
        # Binary / reverse / pwn / tooling
        "vm",
        "go",
        "pwn",
        "rop",
        "elf",
        "apk",
        "wasm",
        "x64",
        "arm",
        "mips",
        "gdb",
        "r2",
        "pdg",
        "ida",
        "z3",
        "uaf",
        "bof",
        "got",
        "plt",
        "pie",
        "aslr",
        # Network / protocols / infra / cloud
        "iac",
        "telnet",
        "smb",
        "jdwp",
        "ldap",
        "dns",
        "ssh",
        "ftp",
        "tls",
        "rpc",
        "grpc",
        "xmlrpc",
        "jsonrpc",
        "socks",
        "gpp",
        "ntlm",
        "imds",
        "iam",
        "s3",
        "sas",
        "k8s",
        "suid",
        "sudo",
        # Crypto
        "rsa",
        "aes",
        "ecc",
        "cbc",
        "ecb",
        "gcm",
        # Languages / databases / frameworks
        "php",
        "jsp",
        "redis",
        "mongo",
        "mysql",
        "mssql",
        "pgsql",
        "sqlite",
        "nginx",
        "tomcat",
        "flask",
        "django",
        "spring",
        "node",
        "nextjs",
        "dify",
        "comfyui",
        "n8n",
        "rust",
        "cpp",
    }
)
_BINARY_CATEGORY_ALIASES: frozenset[str] = frozenset(
    {
        "binary_reverse",
        "binary",
        "reverse",
        "rev",
        "reversing",
        "pwn",
        "binary_exploitation",
        "binary_pwn",
        "elf",
        "firmware",
    }
)
_WEB_CATEGORY_ALIASES: frozenset[str] = frozenset(
    {
        "web",
        "web_security",
        "webapp",
        "http",
    }
)
_AGENT_SOCIAL_CATEGORY_ALIASES: frozenset[str] = frozenset(
    {
        "agent_social",
        "agent_vs_agent",
        "agent",
        "simulated_social",
        "social",
        "prompt_injection",
    }
)
_PENTEST_CLOUD_CATEGORY_ALIASES: frozenset[str] = frozenset(
    {
        "pentest_lateral_cloud",
        "pentest",
        "lateral",
        "cloud",
        "infra",
        "network",
    }
)
_SOURCE_AUDIT_CATEGORY_ALIASES: frozenset[str] = frozenset(
    {
        "source_audit",
        "code_audit",
        "audit",
        "sast",
    }
)
_CRYPTO_CATEGORY_ALIASES: frozenset[str] = frozenset(
    {
        "crypto",
        "cryptography",
    }
)
_GENERIC_CATEGORY_ALIASES: frozenset[str] = frozenset(
    {
        "",
        "unknown",
        "all",
        "any",
        "generic",
        "general",
        "misc",
    }
)
_PURE_WEB_FILENAMES: frozenset[str] = frozenset(
    {
        "xss_ssti_deser.md",
        "web_patterns.md",
        "web_frameworks_and_parsers.md",
        "web_security.md",
    }
)
_PURE_WEB_STEMS: frozenset[str] = frozenset(
    {
        "xss_ssti_deser",
        "web_patterns",
        "web_frameworks_and_parsers",
        "web_security",
        "web",
    }
)
_PURE_WEB_STEM_PREFIXES: tuple[str, ...] = (
    "web_",
    "web-",
    "xss_",
    "xss-",
    "ssti_",
    "ssti-",
    "sqli_",
    "sqli-",
    "ssrf_",
    "csrf_",
    "cors_",
    "graphql_",
)
_PURE_WEB_PATH_SEGMENTS: frozenset[str] = frozenset(
    {
        "web",
        "webapp",
        "web_security",
        "pentesting-web",
        "pentesting_web",
    }
)
_PURE_WEB_COMMUNITY_KEYWORDS: tuple[str, ...] = (
    "xss",
    "cross-site",
    "sql injection",
    "sqli",
    "ssti",
    "server side template",
    "csrf",
    "cors",
    "crlf",
    "ssrf",
    "graphql",
    "web cache",
    "clickjacking",
    "open redirect",
    "dom clobbering",
    "prototype pollution",
    "request smuggling",
    "xpath injection",
    "xxe",
    "nosql",
    "directory traversal",
    "file inclusion",
    "upload insecure",
    "php_phar",
)
_PURE_BINARY_FILENAMES: frozenset[str] = frozenset(
    {
        "binary_reverse.md",
        "binary_crypto.md",
    }
)
_PURE_BINARY_STEMS: frozenset[str] = frozenset(
    {
        "binary_reverse",
        "binary_crypto",
        "binary",
        "reverse",
        "reversing",
        "pwn",
    }
)
_PURE_BINARY_STEM_PREFIXES: tuple[str, ...] = (
    "binary_reverse",
    "binary_",
    "binary-",
    "pwn_",
    "pwn-",
    "reverse_",
    "reverse-",
    "reversing_",
    "rev_",
    "elf_",
    "rop_",
    "heap_",
    "shellcode_",
)
_PURE_BINARY_PATH_SEGMENTS: frozenset[str] = frozenset(
    {
        "pwn",
        "reverse",
        "reversing",
        "binary",
        "binary_reverse",
        "binary-exploitation",
        "binary_exploitation",
    }
)
_PURE_CLOUD_LATERAL_FILENAMES: frozenset[str] = frozenset(
    {
        "cloud_lateral_source.md",
        "pentest_lateral_cloud.md",
    }
)
_PURE_CLOUD_LATERAL_STEM_PREFIXES: tuple[str, ...] = (
    "cloud_",
    "lateral_",
    "pentest_",
    "ad_",
    "kerberos_",
    "smb_",
    "imds_",
    "pivot_",
)
_PURE_CLOUD_LATERAL_PATH_SEGMENTS: frozenset[str] = frozenset(
    {
        "wadcoms",
        "lolbas",
        "gtfobins",
        "active-directory",
        "active_directory",
        "lateral",
        "pentest_lateral_cloud",
        "cloud",
    }
)
_PURE_AGENT_SOCIAL_FILENAMES: frozenset[str] = frozenset(
    {
        "agent_vs_agent.md",
        "simulated_social.md",
    }
)
_PURE_AGENT_SOCIAL_STEM_PREFIXES: tuple[str, ...] = (
    "agent_",
    "social_",
    "prompt_injection",
    "jailbreak_",
    "phishing_",
)
_PURE_AGENT_SOCIAL_PATH_SEGMENTS: frozenset[str] = frozenset(
    {
        "agent_vs_agent",
        "simulated_social",
        "agent_social",
        "prompt_injection",
        "social_engineering",
    }
)
_PURE_SOURCE_AUDIT_FILENAMES: frozenset[str] = frozenset(
    {
        "source_audit.md",
        "code_audit.md",
    }
)
_PURE_SOURCE_AUDIT_PATH_SEGMENTS: frozenset[str] = frozenset(
    {
        "source_audit",
        "code_audit",
        "sast",
    }
)
_PURE_CRYPTO_FILENAMES: frozenset[str] = frozenset(
    {
        "crypto.md",
        "cryptography.md",
    }
)
_PURE_CRYPTO_STEM_PREFIXES: tuple[str, ...] = (
    "crypto_",
    "crypto-",
    "rsa_",
    "ecc_",
    "aes_",
)
_COMPATIBLE_DOC_GROUPS: dict[str, frozenset[str]] = {
    "binary_reverse": frozenset({"binary_reverse", "crypto", "generic"}),
    "agent_social": frozenset({"agent_social", "generic"}),
    "web": frozenset({"web", "source_audit", "pentest_lateral_cloud", "generic"}),
    "source_audit": frozenset({"source_audit", "web", "pentest_lateral_cloud", "generic"}),
    "pentest_lateral_cloud": frozenset({"pentest_lateral_cloud", "web", "source_audit", "generic"}),
    "crypto": frozenset({"crypto", "binary_reverse", "generic"}),
}
# Bare languages & generic vulnerability/protocol terms that must NEVER unlock an advisory alone
_ADVISORY_GENERIC_NON_PRODUCT_TOKENS: frozenset[str] = frozenset(
    {
        "php", "python", "py", "js", "javascript", "ts", "typescript", "node", "nodejs",
        "java", "go", "golang", "ruby", "rust", "c", "cpp", "bash", "sh", "shell",
        "html", "css", "sql", "xml", "json", "yaml", "yml",
        "rce", "sqli", "xss", "ssti", "csti", "ssrf", "lfi", "rfi", "xxe", "csrf",
        "cors", "crlf", "idor", "bola", "deser", "deserialization", "serialize",
        "auth", "bypass", "injection", "traversal", "upload", "web", "http", "https",
        "api", "admin", "login", "cms", "server", "service", "cve", "advisory",
        "exploit", "poc", "template", "templates", "vuln", "vulnerability", "error",
        "debug", "route", "path", "file", "code", "exec", "command", "remote",
        "arbitrary", "read", "write", "leak", "token", "cookie", "session", "header",
        "proxy", "cache", "port", "host", "target", "panel", "portal", "dashboard",
        "app", "application", "framework", "library", "plugin", "module",
        "binary", "reverse", "pwn", "elf", "rop", "heap", "stack", "crypto",
        "prompt", "agent", "social", "inbox", "ticket", "cloud", "lateral", "pivot",
    }
)
_COMMUNITY_PREFIX = "[参考假设·须结合靶机实证] "
_MAX_QUERY_CHARS = 512
_RRF_K = 60.0
_DEFAULT_VECTOR_MODEL = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
_VECTOR_DIM = 384
_MIN_VEC_COSINE_SIM = 0.28
_RAG_LOGGER = logging.getLogger("tihu_agent.docs_index")
_CACHE_LOCK = threading.RLock()
_PREBUILT_CONN_CACHE: dict[tuple[str, int, int], tuple[sqlite3.Connection, threading.Lock]] = {}
_SQLITE_VEC_LOADED_CONNS: set[int] = set()
_LAST_RAG_DIAGNOSTIC: dict[str, Any] = {}
_EMBEDDER_CACHE: dict[tuple[str, str], Any] = {}
_EMBEDDER_FAILED_KEYS: set[tuple[str, str]] = set()
_PREBUILT_DOC_IDS_CACHE: dict[tuple[str, int, int], frozenset[str]] = {}
_LOCAL_ROWS_CACHE: dict[
    tuple[str, str, str, tuple[tuple[str, int, int], ...]],
    tuple[tuple[str, str, str, str, str, str, int, int, str, int], ...],
] = {}
_LOCAL_FTS_BYTES_CACHE: dict[
    tuple[str, str, str, tuple[tuple[str, int, int], ...]],
    bytes,
] = {}


def get_last_rag_diagnostic() -> dict[str, Any]:
    """Return a shallow copy of the most recent RAG diagnostic event (if any)."""
    with _CACHE_LOCK:
        return dict(_LAST_RAG_DIAGNOSTIC)


def _record_rag_diagnostic(event: str, *, model: str = "", reason: str = "") -> None:
    """Record and log a structured RAG fallback/load diagnostic without silently swallowing."""
    payload = {"event": event, "model": model, "reason": reason}
    with _CACHE_LOCK:
        _LAST_RAG_DIAGNOSTIC.clear()
        _LAST_RAG_DIAGNOSTIC.update(payload)
    _RAG_LOGGER.warning("%s: %s (model=%s)", event, reason, model)


def close_cached_kb_connections() -> None:
    """Close all cached read-only prebuilt_kb.sqlite connections cleanly."""
    with _CACHE_LOCK:
        items = list(_PREBUILT_CONN_CACHE.values())
        _PREBUILT_CONN_CACHE.clear()
        for conn, _ in items:
            _SQLITE_VEC_LOADED_CONNS.discard(id(conn))
    for conn, conn_lock in items:
        with conn_lock:
            try:
                conn.close()
            except sqlite3.Error:
                pass


atexit.register(close_cached_kb_connections)
CategoryMode = Literal["all", "technique", "advisory", "payload", "topic", "experience"]


class DocSearchHit(BaseModel):
    """Structured read-only documentation match with provenance."""

    doc_id: str
    revision: str
    span: str
    score: float
    snippet: str


_SYNONYM_GROUPS: tuple[tuple[str, ...], ...] = (
    # Core Web / Injection
    ("xss", "跨站脚本", "跨站"),
    ("ssti", "模板注入"),
    ("lfi", "文件包含", "目录遍历", "path traversal"),
    ("sqli", "sql注入", "sql"),
    ("race", "竞态", "并发竞争", "toctou"),
    ("prompt", "提示注入", "越狱"),
    ("injection", "注入"),
    ("ssrf", "服务端请求伪造", "内网探测", "gopher"),
    ("deserialization", "deserialize", "反序列化"),
    ("idor", "越权", "水平越权", "垂直越权", "bola", "权限绕过"),
    ("jwt", "令牌", "token", "jwks", "jku"),
    ("prototype", "原型链", "原型污染", "proto"),
    ("waf", "403", "406", "绕过", "bypass"),
    ("upload", "文件上传", "上传绕过"),
    ("csrf", "跨站请求伪造"),
    ("xxe", "外部实体", "xml注入"),
    ("graphql", "图查询", "introspection"),
    # Binary / Reverse / Pwn
    ("binary", "二进制", "elf", "可执行文件"),
    ("reverse", "逆向", "逆向分析"),
    ("golang", "go语言", "gopclntab", "pclntab"),
    ("stripped", "去符号", "无符号"),
    ("decompile", "反编译", "r2ghidra", "pdg", "ghidra"),
    ("vm", "虚拟机", "字节码", "opcode", "decoy", "fake loop", "假循环"),
    ("pwn", "栈溢出", "堆溢出", "rop", "buffer overflow"),
    # Lateral / Cloud / Multi-stage
    ("pivot", "跳板", "内网穿透", "横向", "横移"),
    ("tunnel", "隧道", "chisel", "ligolo", "socks"),
    ("smb", "ldap", "kerberos", "域控", "active directory", "gpp", "ntlm"),
    ("cloud", "云安全", "metadata", "imds", "iam", "s3", "sas", "k8s"),
    # Non-HTTP protocols
    ("telnet", "iac"),
    ("jdwp", "5005", "java调试"),
    ("rpc", "grpc", "xmlrpc", "jsonrpc"),
    ("ssh", "私钥", "authorized_keys"),
)


def _tokenize_list(text: str) -> list[str]:
    """Extract normalized tokens preserving real term frequency (no deduplication)."""
    tokens: list[str] = []
    for m in _TOKEN_RE.findall(text.lower()):
        tokens.append(m)
        if m.startswith("cve-"):
            for part in m.split("-"):
                if len(part) >= 2:
                    tokens.append(part)
        if "_" in m:
            for part in m.split("_"):
                if len(part) >= 2:
                    tokens.append(part)
        if re.match(r"^[\u4e00-\u9fff]{3,}$", m):
            for i in range(len(m) - 1):
                tokens.append(m[i : i + 2])
    return tokens


def _tokenize(text: str) -> set[str]:
    return set(_tokenize_list(text))


def _tokens_to_fts_text(text: str, *, doc_id: str = "") -> str:
    """Materialize normalized ASCII/version/CVE/CJK-bigram tokens preserving TF for BM25."""
    tokens = _tokenize_list(text)
    if doc_id:
        norm_doc = re.sub(r"[/\\#._:-]+", " ", str(doc_id).lower())
        tokens.extend(_tokenize_list(norm_doc))
    return " ".join(tokens)


# One-way synonyms prevent template engines from cross-contaminating each other (e.g. jinja2 -> twig)
_ONE_WAY_SYNONYMS: dict[str, tuple[str, ...]] = {
    "jinja2": ("ssti", "模板注入"),
    "twig": ("ssti", "模板注入"),
    "freemarker": ("ssti", "模板注入"),
    "velocity": ("ssti", "模板注入"),
    "mako": ("ssti", "模板注入"),
    "smarty": ("ssti", "模板注入"),
}


def _expand_query_synonyms(query: str, core_tokens: set[str]) -> set[str]:
    q_low = query.lower()
    expanded: set[str] = set()
    for grp in _SYNONYM_GROUPS:
        matched_group = False
        for term in grp:
            if term in core_tokens:
                matched_group = True
                break
            if (not term.isascii() or len(term) >= 3) and term in q_low:
                matched_group = True
                break
        if matched_group:
            for term in grp:
                expanded |= _tokenize(term)
    for src_term, targets in _ONE_WAY_SYNONYMS.items():
        if src_term in core_tokens or src_term in q_low:
            for tgt in targets:
                expanded |= _tokenize(tgt)
    if "prompt injection" in q_low or "提示注入" in q_low:
        expanded |= {"prompt", "injection", "提示注入", "提示", "注入"}
    return expanded - core_tokens


def _base_doc_key(doc_id: str) -> str:
    """Normalize doc_id to its base document key (stripping section anchors) for doc-level dedup."""
    raw = str(doc_id or "").strip().lower()
    if "#" in raw:
        raw = raw.split("#", 1)[0].strip()
    return raw


def _build_exclude_tokens(exclude_terms: Sequence[str] | None) -> set[str]:
    if not exclude_terms:
        return set()
    tokens: set[str] = set()
    for term in exclude_terms:
        t_str = str(term or "").strip()
        if not t_str:
            continue
        tokens |= _tokenize(t_str)
        safe = _sanitize_fts_term(t_str)
        if len(safe) >= 2:
            tokens.add(safe)
    return tokens


def _sanitize_fts_term(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_\u4e00-\u9fff.-]", "", raw.lower()).strip(".-")
    return cleaned


def _fts_token_priority_key(safe_tok: str) -> tuple[int, int, str]:
    """Tiered token priority for FTS5 query truncation: CVE > version > core short tech terms > rest."""
    if _CVE_TOKEN_RE.match(safe_tok):
        return (0, -len(safe_tok), safe_tok)
    if _VERSION_TOKEN_RE.match(safe_tok):
        return (1, -len(safe_tok), safe_tok)
    if safe_tok in _PRIORITY_SHORT_TOKENS:
        return (2, len(safe_tok), safe_tok)
    return (3, -len(safe_tok), safe_tok)


def _resolve_known_category_group(category: str | None) -> str:
    """Normalize a known challenge/experience category label into a coarse domain group."""
    norm = str(category or "").strip().lower().replace("-", "_").replace(" ", "_")
    if norm in _GENERIC_CATEGORY_ALIASES:
        return ""
    if norm in _BINARY_CATEGORY_ALIASES:
        return "binary_reverse"
    if norm in _WEB_CATEGORY_ALIASES:
        return "web"
    if norm in _AGENT_SOCIAL_CATEGORY_ALIASES:
        return "agent_social"
    if norm in _PENTEST_CLOUD_CATEGORY_ALIASES:
        return "pentest_lateral_cloud"
    if norm in _SOURCE_AUDIT_CATEGORY_ALIASES:
        return "source_audit"
    if norm in _CRYPTO_CATEGORY_ALIASES:
        return "crypto"
    return ""


def _are_category_groups_compatible(doc_group: str, target_group: str) -> bool:
    if not doc_group or not target_group or doc_group == "generic" or doc_group == target_group:
        return True
    allowed = _COMPATIBLE_DOC_GROUPS.get(target_group)
    if allowed is None:
        return True
    return doc_group in allowed


def _is_pure_cloud_lateral_doc_id(base_doc_id: str) -> bool:
    parts = [p for p in base_doc_id.split("/") if p]
    if not parts:
        return False
    filename = parts[-1]
    stem = filename[:-3] if filename.endswith(".md") else (filename.rsplit(".", 1)[0] if "." in filename else filename)
    if filename in _PURE_CLOUD_LATERAL_FILENAMES or stem.startswith(_PURE_CLOUD_LATERAL_STEM_PREFIXES):
        return True
    if any(seg in _PURE_CLOUD_LATERAL_PATH_SEGMENTS for seg in parts[:-1]):
        return True
    if any(f"/{seg}/" in f"/{base_doc_id}" for seg in ("wadcoms", "lolbas", "gtfobins")):
        return True
    return False


def _is_pure_agent_social_doc_id(base_doc_id: str) -> bool:
    parts = [p for p in base_doc_id.split("/") if p]
    if not parts:
        return False
    filename = parts[-1]
    stem = filename[:-3] if filename.endswith(".md") else (filename.rsplit(".", 1)[0] if "." in filename else filename)
    if filename in _PURE_AGENT_SOCIAL_FILENAMES or stem.startswith(_PURE_AGENT_SOCIAL_STEM_PREFIXES):
        return True
    if any(seg in _PURE_AGENT_SOCIAL_PATH_SEGMENTS for seg in parts[:-1]):
        return True
    return False


def _is_pure_source_audit_doc_id(base_doc_id: str) -> bool:
    parts = [p for p in base_doc_id.split("/") if p]
    if not parts:
        return False
    filename = parts[-1]
    if filename in _PURE_SOURCE_AUDIT_FILENAMES:
        return True
    if any(seg in _PURE_SOURCE_AUDIT_PATH_SEGMENTS for seg in parts[:-1]):
        return True
    return False


def _is_pure_crypto_doc_id(base_doc_id: str) -> bool:
    parts = [p for p in base_doc_id.split("/") if p]
    if not parts:
        return False
    filename = parts[-1]
    stem = filename[:-3] if filename.endswith(".md") else (filename.rsplit(".", 1)[0] if "." in filename else filename)
    if filename in _PURE_CRYPTO_FILENAMES or stem.startswith(_PURE_CRYPTO_STEM_PREFIXES):
        return True
    if any(seg in ("crypto", "cryptography") for seg in parts[:-1]):
        return True
    return False


def _classify_doc_group(base_doc_id: str) -> str:
    if _is_pure_binary_doc_id(base_doc_id):
        return "binary_reverse"
    if _is_pure_crypto_doc_id(base_doc_id):
        return "crypto"
    if _is_pure_agent_social_doc_id(base_doc_id):
        return "agent_social"
    if _is_pure_cloud_lateral_doc_id(base_doc_id):
        return "pentest_lateral_cloud"
    if _is_pure_source_audit_doc_id(base_doc_id):
        return "source_audit"
    if _is_pure_web_doc_id(base_doc_id):
        return "web"
    return "generic"


def _is_pure_web_doc_id(base_doc_id: str) -> bool:
    parts = [p for p in base_doc_id.split("/") if p]
    if not parts:
        return False
    filename = parts[-1]
    stem = filename[:-3] if filename.endswith(".md") else (filename.rsplit(".", 1)[0] if "." in filename else filename)
    if filename in _PURE_WEB_FILENAMES or stem in _PURE_WEB_STEMS:
        return True
    if stem.startswith(_PURE_WEB_STEM_PREFIXES) or stem.endswith(("_web", "-web")):
        return True
    if any(seg in _PURE_WEB_PATH_SEGMENTS for seg in parts[:-1]):
        return True
    if "nuclei" in base_doc_id and "http" in parts:
        return True
    if "community/" in base_doc_id and any(kw in base_doc_id for kw in _PURE_WEB_COMMUNITY_KEYWORDS):
        return True
    return False


def _is_pure_binary_doc_id(base_doc_id: str) -> bool:
    parts = [p for p in base_doc_id.split("/") if p]
    if not parts:
        return False
    filename = parts[-1]
    stem = filename[:-3] if filename.endswith(".md") else (filename.rsplit(".", 1)[0] if "." in filename else filename)
    if filename in _PURE_BINARY_FILENAMES or stem in _PURE_BINARY_STEMS:
        return True
    if stem.startswith(_PURE_BINARY_STEM_PREFIXES) or stem.endswith(("_pwn", "-pwn", "_reverse", "-reverse", "_binary", "-binary")):
        return True
    if any(seg in _PURE_BINARY_PATH_SEGMENTS for seg in parts[:-1]):
        return True
    return False


def is_doc_compatible_with_category(doc_id: str, category: str) -> bool:
    """Return True iff `doc_id` is domain-compatible with challenge `category`.

    - Generic/unknown categories always allow all docs.
    - `binary_reverse` / `reverse` / `pwn` disallow pure Web specialty cards and `exp:web:*`.
    - `web` disallows pure Binary / Reverse / Pwn specialty cards and `exp:binary_reverse:*` / `exp:pwn:*`.
    - Generic foundational docs and same-domain / untyped experience cards remain allowed.
    """
    target_group = _resolve_known_category_group(category)
    if not target_group:
        return True
    raw = str(doc_id or "").strip().lower().replace("\\", "/")
    if not raw:
        return True
    base = raw.split("#", 1)[0].strip()
    if not base:
        return True

    if base.startswith(("exp:", "experience:")):
        _, rest = base.split(":", 1)
        exp_tokens = [seg.strip() for seg in re.split(r"[:/]", rest) if seg.strip()]
        for tok in exp_tokens:
            exp_group = _resolve_known_category_group(tok)
            if exp_group:
                return _are_category_groups_compatible(exp_group, target_group)
        return True

    doc_group = _classify_doc_group(base)
    return _are_category_groups_compatible(doc_group, target_group)


def _extract_full_cves(text: str) -> set[str]:
    """Extract normalized full CVE identifiers (CVE-YYYY-NNNN+) from text."""
    return {m.group(0).lower() for m in _FULL_CVE_RE.finditer(str(text or ""))}


def _build_safe_fts5_query(query: str, core_tokens: set[str], syn_tokens: set[str]) -> str:
    """Escape untrusted query strings into safe double-quoted FTS5 MATCH clauses."""
    full_cves = _extract_full_cves(query)
    cve_split_noise: set[str] = set()
    if full_cves:
        cve_split_noise.add("cve")
        for cve in full_cves:
            for part in cve.split("-"):
                if part:
                    cve_split_noise.add(part)

    ordered: list[str] = []
    seen: set[str] = set()
    # Preserve CVEs, version strings, and core short technical acronyms before longer/CJK terms
    sanitized_core = {
        safe
        for tok in core_tokens
        if (safe := _sanitize_fts_term(tok)) and safe not in cve_split_noise
    }
    for safe in sorted(sanitized_core, key=_fts_token_priority_key):
        if safe not in seen:
            seen.add(safe)
            ordered.append(f'"{safe}"')
            if len(ordered) >= 18:
                break
    sanitized_syn = {
        safe
        for tok in syn_tokens
        if (safe := _sanitize_fts_term(tok)) and safe not in cve_split_noise
    }
    for safe in sorted(sanitized_syn, key=_fts_token_priority_key):
        if len(ordered) >= 24:
            break
        if safe not in seen:
            seen.add(safe)
            ordered.append(f'"{safe}"')
    if full_cves:
        cve_terms = [f'"{c}"' for c in sorted(full_cves)]
        cve_clause = " OR ".join(cve_terms)
        extra_terms = [t for t in ordered if t not in set(cve_terms)]
        if extra_terms:
            boost_clause = " OR ".join([*cve_terms, *extra_terms[:16]])
            return f"({cve_clause}) AND ({boost_clause})"
        return cve_clause
    if not ordered:
        for tok in re.findall(r"[a-zA-Z0-9_]+|[\u4e00-\u9fff]+", query.lower()):
            safe = _sanitize_fts_term(tok)
            if safe and safe not in seen:
                seen.add(safe)
                ordered.append(f'"{safe}"')
                if len(ordered) >= 16:
                    break
    return " OR ".join(ordered)


def _infer_category_mode(doc_id: str, is_kb: bool, is_prompt: bool) -> str:
    low = doc_id.lower()
    if "cve_advisories" in low or "advisories" in low:
        return "advisory"
    if is_kb:
        if "xss_ssti_deser" in low or "payload" in low:
            return "payload"
        return "technique"
    if is_prompt:
        return "technique"
    return "topic"


def _collect_safe_doc_files(
    project_root: Path,
    kb_dir: Path | None = None,
) -> list[tuple[str, Path, bool, bool]]:
    """Return (doc_id, path, is_kb, is_prompt) tuples in deterministic safe whitelist."""
    docs: list[tuple[str, Path, bool, bool]] = []
    seen: set[Path] = set()
    resolved_kb = Path(kb_dir).resolve() if kb_dir else (project_root / "tihu_agent" / "kb").resolve()
    resolved_prompts = (project_root / "tihu_agent" / "prompts").resolve()

    for folder, prefix, is_kb, is_prompt in (
        (resolved_kb, "kb", True, False),
        (resolved_prompts, "prompts", False, True),
    ):
        if folder.is_dir():
            for md in sorted(folder.rglob("*.md")):
                rmd = md.resolve()
                if rmd in seen:
                    continue
                if not rmd.is_relative_to(folder):
                    continue
                if prefix == "prompts" and not rmd.is_relative_to(project_root):
                    continue
                seen.add(rmd)
                try:
                    rel = rmd.relative_to(project_root).as_posix()
                except ValueError:
                    rel = f"{prefix}/{rmd.relative_to(folder).as_posix()}"
                docs.append((rel, rmd, is_kb, is_prompt))

    for name in _SAFE_TOP_DOCS:
        p = (project_root / name).resolve()
        if p.is_file() and p not in seen and p.is_relative_to(project_root):
            seen.add(p)
            docs.append((name, p, False, False))
    return docs


def _extract_keyword_centered_snippet(
    chunk: str,
    heading: str,
    matched: set[str],
    query: str,
    cap: int,
) -> str:
    """Return a <= cap snippet ensuring matched query keywords remain visible."""
    if len(chunk) <= cap:
        return chunk
    head_low = chunk[:cap].lower()
    missing = [tok for tok in sorted(matched) if tok not in head_low]
    if not missing:
        return chunk[:cap]

    chunk_low = chunk.lower()
    q_low = query.strip().lower()
    positions: list[int] = []
    if len(q_low) >= 2:
        q_pos = chunk_low.find(q_low)
        if q_pos >= 0 and (q_pos + len(q_low) > cap - 16):
            positions.append(q_pos)
    for tok in missing:
        p = chunk_low.find(tok)
        if p >= 0:
            positions.append(p)
    if not positions:
        return chunk[:cap]

    anchor = min(positions)
    if heading and len(heading) + 8 < cap // 2:
        prefix = f"{heading}\n... "
    else:
        prefix = "... "
    win = max(64, cap - len(prefix))
    start = max(0, anchor - win // 3)
    end = min(len(chunk), start + win)
    if end == len(chunk):
        start = max(0, end - win)
    return (prefix + chunk[start:end])[:cap]


def _split_markdown_chunks(lines: list[str]) -> list[tuple[int, int, str, str, bool]]:
    """Split Markdown by `## ` level-2 headings into complete intact sections.

    Uses a CommonMark-compliant fence state machine (records opening char/length,
    requires matching char with length >= opening and no info string to close,
    resets at EOF per call).
    Returns list of (start_1idx, end_1idx, heading_line, chunk_text, is_intro).
    """
    h2_indices: list[int] = []
    fence_char: str | None = None
    fence_len: int = 0
    for i, line in enumerate(lines):
        stripped = line.lstrip()
        if fence_char is None:
            m_open = re.match(r"^(`{3,}|~{3,})(.*)$", stripped)
            if m_open:
                seq = m_open.group(1)
                info = m_open.group(2)
                if not (seq[0] == "`" and "`" in info):
                    fence_char = seq[0]
                    fence_len = len(seq)
                    continue
        else:
            m_close = re.match(r"^(`{3,}|~{3,})\s*$", stripped)
            if m_close:
                seq = m_close.group(1)
                if seq[0] == fence_char and len(seq) >= fence_len:
                    fence_char = None
                    fence_len = 0
            continue
        if line.startswith("## "):
            h2_indices.append(i)
    fence_char = None
    fence_len = 0
    if not h2_indices:
        out: list[tuple[int, int, str, str, bool]] = []
        for start in range(0, max(1, len(lines)), 4):
            end = min(len(lines), start + 8)
            chunk = "\n".join(lines[start:end]).strip()
            if chunk:
                out.append((start + 1, end, "", chunk, False))
        return out

    chunks: list[tuple[int, int, str, str, bool]] = []
    first_h2 = h2_indices[0]
    if first_h2 > 0:
        intro_lines = lines[:first_h2]
        while intro_lines and not intro_lines[-1].strip():
            intro_lines.pop()
        if intro_lines:
            intro_txt = "\n".join(intro_lines).strip()
            if intro_txt:
                chunks.append((1, len(intro_lines), "", intro_txt, True))

    for idx, h_start in enumerate(h2_indices):
        h_end = h2_indices[idx + 1] if idx + 1 < len(h2_indices) else len(lines)
        while h_end > h_start + 1 and not lines[h_end - 1].strip():
            h_end -= 1
        heading = lines[h_start].strip()
        sec_lines = lines[h_start:h_end]
        sec_text = "\n".join(sec_lines).strip()
        if not sec_text:
            continue
        if len(sec_text) <= 1200 or len(sec_lines) <= 16:
            chunks.append((h_start + 1, h_end, heading, sec_text, False))
        else:
            for sub_start in range(h_start, h_end, 6):
                sub_end = min(h_end, sub_start + 12)
                sub_txt = "\n".join(lines[sub_start:sub_end]).strip()
                if sub_txt:
                    chunks.append((sub_start + 1, sub_end, heading, sub_txt, False))
    return chunks


def _create_fts5_table(conn: sqlite3.Connection, table_name: str = "kb_fts") -> None:
    conn.execute(
        f"""
        CREATE VIRTUAL TABLE IF NOT EXISTS {table_name} USING fts5(
            doc_id UNINDEXED,
            category_mode UNINDEXED,
            title,
            content,
            search_tokens,
            span UNINDEXED,
            source_priority UNINDEXED,
            is_community UNINDEXED,
            revision UNINDEXED,
            is_intro UNINDEXED,
            tokenize='unicode61'
        )
        """
    )


def _populate_local_markdown_fts(
    conn: sqlite3.Connection,
    *,
    root: Path,
    kb_dir: Path | None,
    corpus_version: str,
    exclude_doc_ids: set[str] | None = None,
) -> None:
    excluded = exclude_doc_ids or set()
    rows: list[tuple[str, str, str, str, str, str, int, int, str, int]] = []
    for doc_id, path, is_kb, is_prompt in _collect_safe_doc_files(root, kb_dir=kb_dir):
        if doc_id in excluded:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        file_rev = f"{corpus_version}:{hashlib.sha256(text.encode('utf-8')).hexdigest()[:10]}"
        cat_mode = _infer_category_mode(doc_id, is_kb, is_prompt)
        src_prio = 1 if is_kb else 2
        lines = text.splitlines()
        seen_spans: set[str] = set()
        for s_line, e_line, heading, chunk, is_intro in _split_markdown_chunks(lines):
            span_str = f"L{s_line}-L{e_line}"
            if span_str in seen_spans:
                continue
            seen_spans.add(span_str)
            rows.append(
                (
                    doc_id,
                    cat_mode,
                    heading,
                    chunk,
                    _tokens_to_fts_text(f"{heading} {chunk}", doc_id=doc_id),
                    span_str,
                    src_prio,
                    0,
                    file_rev,
                    1 if is_intro else 0,
                )
            )
    if rows:
        conn.executemany(
            "INSERT INTO kb_fts (doc_id, category_mode, title, content, search_tokens, span, "
            "source_priority, is_community, revision, is_intro) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )


def _parse_utc_datetime(raw: Any) -> datetime | None:
    if raw is None or raw == "":
        return None
    if isinstance(raw, datetime):
        return raw.astimezone(timezone.utc) if raw.tzinfo is not None else raw.replace(tzinfo=timezone.utc)
    if isinstance(raw, (int, float)):
        try:
            return datetime.fromtimestamp(float(raw), tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
    text = str(raw).strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _populate_experience_fts(
    conn: sqlite3.Connection,
    *,
    evolution_db_dir: Path,
    exclude_challenge_id: str | None = None,
    now: datetime | None = None,
) -> bool:
    exp_path = Path(evolution_db_dir) / "experiences.jsonl"
    if not exp_path.is_file():
        return False
    excl_cid = str(exclude_challenge_id).strip() if exclude_challenge_id else ""
    curr_time = _parse_utc_datetime(now) or datetime.now(timezone.utc)
    rows: list[tuple[str, str, str, str, str, str, int, int, str, int]] = []
    try:
        raw_lines = exp_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    for line in raw_lines:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            rec = json.loads(stripped)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        if rec.get("invalidated_at"):
            continue
        raw_cid = str(rec.get("challenge_id") or "").strip()
        if excl_cid and raw_cid.lower() == excl_cid.lower():
            continue
        exp_dt = _parse_utc_datetime(rec.get("expires_at"))
        if exp_dt is not None and exp_dt <= curr_time:
            continue
        cid = raw_cid or "exp"
        card_id = str(rec.get("card_id") or cid)
        domain = str(rec.get("domain") or "unknown")
        solved = bool(rec.get("solved", False))
        sigs = [str(x) for x in (rec.get("target_signatures") or []) if str(x).strip()]
        tactics = [str(x) for x in (rec.get("effective_tactics") or []) if str(x).strip()]
        dead_ends = [str(x) for x in (rec.get("dead_ends") or []) if str(x).strip()]
        scripts = [str(x) for x in (rec.get("reusable_script_paths") or []) if str(x).strip()]
        sig_pat = str(rec.get("signal_pattern") or "").strip()
        if not tactics and not dead_ends:
            continue
        status_zh = "已解出" if solved else "未解出"
        title = f"[{domain} | {status_zh}] {' '.join(sigs[:5])}".strip()
        content_parts = [
            f"有效策略: {'; '.join(tactics[:5]) or '无'}",
            f"避坑死路: {'; '.join(dead_ends[:3]) or '无'}",
        ]
        if sig_pat:
            content_parts.append(f"特征: {sig_pat}")
        if scripts:
            content_parts.append(f"可复用脚本: {', '.join(scripts[:3])}")
        content = "\n".join(content_parts)
        rows.append(
            (
                f"experience:{cid}",
                "experience",
                title,
                content,
                _tokens_to_fts_text(f"{domain} {' '.join(sigs)} {content}"),
                f"EXP:{card_id}",
                1 if solved else 2,
                0,
                str(rec.get("corpus_version") or "*"),
                0,
            )
        )
    if not rows:
        return False
    _create_fts5_table(conn, "experiences_fts")
    conn.executemany(
        "INSERT INTO experiences_fts (doc_id, category_mode, title, content, search_tokens, span, "
        "source_priority, is_community, revision, is_intro) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    return True


def _extract_advisory_gate_tokens(
    verified_stack: Sequence[str] | None,
    q_tokens: set[str],
) -> tuple[set[str], set[str]]:
    """Return (cve_tokens, specific_product_tokens) allowed to unlock advisory/CVE entries."""
    source_tokens: set[str] = set()
    if verified_stack is not None:
        for item in verified_stack:
            s = str(item or "").strip()
            if s:
                source_tokens |= _tokenize(s)
    else:
        source_tokens = set(q_tokens)
    cve_tokens = {t for t in (source_tokens | q_tokens) if _CVE_TOKEN_RE.match(t)}
    product_tokens = {
        t
        for t in source_tokens
        if len(t) >= 3
        and not _CVE_TOKEN_RE.match(t)
        and not _VERSION_TOKEN_RE.match(t)
        and not t.isdigit()
        and t not in _ADVISORY_GENERIC_NON_PRODUCT_TOKENS
    }
    return cve_tokens, product_tokens


def _passes_strict_advisory_gate(
    *,
    doc_id: str,
    cat_mode: str,
    heading: str,
    chunk: str,
    cve_tokens: set[str],
    product_tokens: set[str],
) -> bool:
    """Require exact CVE match or verified specific product/framework match on advisories."""
    doc_low = doc_id.lower()
    is_adv = (
        cat_mode == "advisory"
        or "cve_advisories" in doc_low
        or "community/nuclei" in doc_low
    )
    if not is_adv:
        return True
    if not cve_tokens and not product_tokens:
        return False
    heading_doc_tokens = _tokenize(f"{heading} {doc_id}")
    if cve_tokens:
        row_cves = {t for t in (_tokenize(f"{heading}\n{chunk}")) if _CVE_TOKEN_RE.match(t)}
        if cve_tokens & row_cves:
            return True
    if product_tokens and (product_tokens & heading_doc_tokens):
        return True
    return False


def _query_fts5_table(
    conn: sqlite3.Connection,
    table_name: str,
    *,
    fts_query: str,
    mode: str,
    query: str,
    q_tokens: set[str],
    syn_tokens: set[str],
    exclude_tokens: set[str] | None = None,
    category: str | None = None,
    verified_stack: Sequence[str] | None = None,
    strict_advisory_gate: bool = False,
    exclude_doc_spans: set[str] | None = None,
) -> list[tuple[tuple[float, int, int, int], str, str, DocSearchHit]]:
    if not fts_query:
        return []
    cols_info = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    col_names = {str(r[1]) for r in cols_info}
    has_search_tokens = "search_tokens" in col_names
    has_is_community = "is_community" in col_names
    has_revision = "revision" in col_names
    has_is_intro = "is_intro" in col_names

    select_cols = [
        "doc_id",
        "category_mode",
        "title",
        "content",
        "span",
        "source_priority",
        "is_community" if has_is_community else "0",
        "revision" if has_revision else "'prebuilt'",
        "is_intro" if has_is_intro else "0",
        (
            f"bm25({table_name}, 0.0, 0.0, 2.5, 1.0, 0.8, 0.0, 0.0, 0.0, 0.0, 0.0)"
            if (has_search_tokens and len(cols_info) == 10)
            else f"bm25({table_name})"
        ),
    ]
    where_sql = f"{table_name} MATCH ?"
    params: list[Any] = [fts_query]
    if mode != "all":
        where_sql += " AND category_mode = ?"
        params.append(mode)

    sql = f"SELECT {', '.join(select_cols)} FROM {table_name} WHERE {where_sql} ORDER BY 10 ASC LIMIT 120"
    try:
        raw_rows = conn.execute(sql, params).fetchall()
    except sqlite3.OperationalError:
        fallback_terms = [
            f'"{_sanitize_fts_term(t)}"'
            for t in re.findall(r"[a-zA-Z0-9]+|[\u4e00-\u9fff]+", query.lower())
            if _sanitize_fts_term(t)
        ]
        if not fallback_terms:
            return []
        safe_fb = " OR ".join(fallback_terms[:8])
        params[0] = safe_fb
        try:
            raw_rows = conn.execute(sql, params).fetchall()
        except sqlite3.OperationalError:
            return []

    scored_by_doc: dict[str, list[tuple[tuple[float, int, int, int], str, str, DocSearchHit]]] = {}
    excl_toks = exclude_tokens or set()
    excl_spans = exclude_doc_spans or set()
    query_full_cves = _extract_full_cves(query)
    adv_cves, adv_products = (
        _extract_advisory_gate_tokens(verified_stack, q_tokens)
        if strict_advisory_gate
        else (set(), set())
    )
    for row in raw_rows:
        doc_id = str(row[0] or "")
        cat_mode = str(row[1] or "technique")
        heading = str(row[2] or "")
        span_str_pre = str(row[4] or "L1-L1")
        if excl_spans:
            doc_low_pre = doc_id.strip().lower()
            span_key_pre = f"{doc_low_pre}#{span_str_pre.strip().lower()}"
            if span_key_pre in excl_spans or doc_low_pre in excl_spans:
                continue
        if category:
            if not is_doc_compatible_with_category(doc_id, category):
                continue
            if cat_mode == "experience":
                m_dom = _EXPERIENCE_TITLE_DOMAIN_RE.match(heading)
                if m_dom:
                    exp_dom = m_dom.group(1).strip()
                    if exp_dom and not is_doc_compatible_with_category(f"exp:{exp_dom}", category):
                        continue
        chunk = str(row[3] or "")
        if query_full_cves:
            row_full_cves = _extract_full_cves(f"{doc_id}\n{heading}\n{chunk}")
            if not (query_full_cves & row_full_cves):
                continue
        if strict_advisory_gate and not _passes_strict_advisory_gate(
            doc_id=doc_id,
            cat_mode=cat_mode,
            heading=heading,
            chunk=chunk,
            cve_tokens=adv_cves,
            product_tokens=adv_products,
        ):
            continue
        span_str = span_str_pre
        src_prio = int(row[5] if row[5] is not None else 2)
        is_community = bool(int(row[6] or 0))
        revision = str(row[7] or "prebuilt")
        is_intro = bool(int(row[8] or 0))
        bm25_raw = float(row[9] or 0.0)

        c_tokens = _tokenize(f"{heading}\n{chunk}")
        core_matched = q_tokens & c_tokens
        syn_matched = syn_tokens & c_tokens
        matched = core_matched | syn_matched
        if not matched:
            continue

        bm25_mag = max(0.05, -bm25_raw)
        overlap_weight = float(len(core_matched)) + 0.7 * float(len(syn_matched))
        h_tokens = _tokenize(heading) if heading else set()
        heading_hits = float(len(q_tokens & h_tokens)) + 0.7 * float(len(syn_tokens & h_tokens))
        chunk_low = chunk.lower()
        tf_hits = sum(chunk_low.count(tok) for tok in matched)

        score = overlap_weight / (max(1, len(q_tokens)) ** 0.5)
        score += 0.65 * heading_hits
        score += min(1.5, 0.25 * bm25_mag)
        score += sum(1.0 for tok in core_matched if "." in tok or tok.startswith("cve-"))
        score += min(0.8, 0.08 * float(tf_hits))
        len_norm = 1.0 / (1.0 + 0.06 * max(0.0, (len(chunk) / 400.0) - 1.0))
        score *= len_norm

        if is_intro:
            score *= 0.5
        if src_prio == 1 and not is_community:
            score *= 2.1
            if "cve_advisories" in doc_id.lower() or cat_mode == "advisory":
                score *= 1.10
        elif src_prio == 2 and not is_community:
            if "prompts/" in doc_id:
                score *= 1.15
            elif cat_mode == "topic":
                score *= 0.75
        elif is_community:
            score *= 1.1
        if cat_mode == "experience":
            score *= 1.35 if mode == "experience" else 1.05
        # Corrective RAG soft dead-end demotion (never hard-deletes sole clues; authoritative KB floor >= 0.50)
        if excl_toks:
            excl_overlap = len(excl_toks & c_tokens)
            if excl_overlap > 0:
                is_auth_kb = src_prio == 1 and not is_community
                floor_mult = 0.50 if is_auth_kb else 0.20
                step_mult = 0.72 if is_auth_kb else 0.50
                score *= max(floor_mult, step_mult ** min(3, excl_overlap))

        cap = 1200 if (src_prio == 1 or is_community or cat_mode == "experience") else 800
        if is_community:
            inner_cap = max(120, cap - len(_COMMUNITY_PREFIX))
            snippet_body = _extract_keyword_centered_snippet(chunk, heading, matched, query, inner_cap)
            snippet = f"{_COMMUNITY_PREFIX}{snippet_body}"[:cap]
        else:
            snippet = _extract_keyword_centered_snippet(chunk, heading, matched, query, cap)

        rank_key = (
            round(score, 6),
            len(core_matched),
            tf_hits,
            1 if (src_prio == 1 and not is_community) else 0,
        )
        sec_key = heading if heading else span_str
        scored_by_doc.setdefault(doc_id, []).append(
            (
                rank_key,
                sec_key,
                cat_mode,
                DocSearchHit(
                    doc_id=doc_id,
                    revision=revision,
                    span=span_str,
                    score=round(rank_key[0], 4),
                    snippet=snippet,
                ),
            )
        )

    out: list[tuple[tuple[float, int, int, int], str, str, DocSearchHit]] = []
    for doc_id, cands in scored_by_doc.items():
        cands.sort(key=lambda item: item[0], reverse=True)
        seen_sec: set[str] = set()
        picked = 0
        for rkey, sec_key, cmode, hit in cands:
            if sec_key in seen_sec:
                continue
            seen_sec.add(sec_key)
            out.append((rkey, sec_key, cmode, hit))
            picked += 1
            if picked >= 2:
                break
    return out


def _get_prebuilt_doc_ids_cached(
    conn_ro: sqlite3.Connection,
    prebuilt_path: Path,
) -> frozenset[str]:
    try:
        st = prebuilt_path.stat()
        cache_key = (str(prebuilt_path), st.st_mtime_ns, st.st_size)
    except OSError:
        cache_key = (str(prebuilt_path), 0, 0)
    with _CACHE_LOCK:
        cached = _PREBUILT_DOC_IDS_CACHE.get(cache_key)
        if cached is not None:
            return cached
    try:
        doc_ids = frozenset(
            str(r[0]) for r in conn_ro.execute("SELECT DISTINCT doc_id FROM kb_fts").fetchall()
        )
    except sqlite3.OperationalError:
        doc_ids = frozenset()
    with _CACHE_LOCK:
        if len(_PREBUILT_DOC_IDS_CACHE) >= 16:
            _PREBUILT_DOC_IDS_CACHE.clear()
        _PREBUILT_DOC_IDS_CACHE[cache_key] = doc_ids
    return doc_ids


def _build_serialized_local_fts_bytes(
    rows: tuple[tuple[str, str, str, str, str, str, int, int, str, int], ...],
) -> bytes | None:
    """Compile local markdown rows once into immutable serialized SQLite FTS5 bytes."""
    if not rows or not hasattr(sqlite3.Connection, "serialize") or not hasattr(sqlite3.Connection, "deserialize"):
        return None
    build_conn = sqlite3.connect(":memory:")
    try:
        _create_fts5_table(build_conn, "kb_fts")
        build_conn.executemany(
            "INSERT INTO kb_fts (doc_id, category_mode, title, content, search_tokens, span, "
            "source_priority, is_community, revision, is_intro) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )
        build_conn.execute("INSERT INTO kb_fts(kb_fts) VALUES('optimize')")
        build_conn.commit()
        raw = build_conn.serialize()
        return bytes(raw) if raw else None
    except (sqlite3.Error, AttributeError, NotImplementedError):
        return None
    finally:
        build_conn.close()


def _get_missing_local_fts_cached(
    *,
    root: Path,
    kb_dir: Path | None,
    corpus_version: str,
    exclude_doc_ids: frozenset[str] | set[str],
) -> tuple[
    tuple[tuple[str, str, str, str, str, str, int, int, str, int], ...],
    bytes | None,
]:
    resolved_root = Path(root).resolve()
    resolved_kb = (
        Path(kb_dir).resolve()
        if kb_dir is not None
        else (resolved_root / "tihu_agent" / "kb").resolve()
    )
    candidates: list[tuple[str, Path, bool, bool]] = []
    sig_items: list[tuple[str, int, int]] = []
    for doc_id, path, is_kb, is_prompt in _collect_safe_doc_files(resolved_root, kb_dir=resolved_kb):
        if doc_id in exclude_doc_ids:
            continue
        try:
            st = path.stat()
            sig_items.append((doc_id, st.st_mtime_ns, st.st_size))
        except OSError:
            sig_items.append((doc_id, 0, 0))
        candidates.append((doc_id, path, is_kb, is_prompt))

    if not candidates:
        return (), None

    cache_key = (str(resolved_root), str(resolved_kb), corpus_version, tuple(sig_items))
    with _CACHE_LOCK:
        cached_rows = _LOCAL_ROWS_CACHE.get(cache_key)
        cached_bytes = _LOCAL_FTS_BYTES_CACHE.get(cache_key)
        if cached_rows is not None and (not cached_rows or cached_bytes is not None):
            return cached_rows, cached_bytes

    if cached_rows is not None:
        frozen_rows = cached_rows
    else:
        rows: list[tuple[str, str, str, str, str, str, int, int, str, int]] = []
        for doc_id, path, is_kb, is_prompt in candidates:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            file_rev = f"{corpus_version}:{hashlib.sha256(text.encode('utf-8')).hexdigest()[:10]}"
            cat_mode = _infer_category_mode(doc_id, is_kb, is_prompt)
            src_prio = 1 if is_kb else 2
            lines = text.splitlines()
            seen_spans: set[str] = set()
            for s_line, e_line, heading, chunk, is_intro in _split_markdown_chunks(lines):
                span_str = f"L{s_line}-L{e_line}"
                if span_str in seen_spans:
                    continue
                seen_spans.add(span_str)
                rows.append(
                    (
                        doc_id,
                        cat_mode,
                        heading,
                        chunk,
                        _tokens_to_fts_text(f"{heading} {chunk}", doc_id=doc_id),
                        span_str,
                        src_prio,
                        0,
                        file_rev,
                        1 if is_intro else 0,
                    )
                )
        frozen_rows = tuple(rows)

    fts_bytes = _build_serialized_local_fts_bytes(frozen_rows) if frozen_rows else None
    with _CACHE_LOCK:
        if len(_LOCAL_ROWS_CACHE) >= 16:
            _LOCAL_ROWS_CACHE.clear()
        _LOCAL_ROWS_CACHE[cache_key] = frozen_rows
        if fts_bytes is not None:
            if len(_LOCAL_FTS_BYTES_CACHE) >= 16:
                _LOCAL_FTS_BYTES_CACHE.clear()
            _LOCAL_FTS_BYTES_CACHE[cache_key] = fts_bytes
    return frozen_rows, fts_bytes


def _get_missing_local_rows_cached(
    *,
    root: Path,
    kb_dir: Path | None,
    corpus_version: str,
    exclude_doc_ids: frozenset[str] | set[str],
) -> tuple[tuple[str, str, str, str, str, str, int, int, str, int], ...]:
    rows, _ = _get_missing_local_fts_cached(
        root=root,
        kb_dir=kb_dir,
        corpus_version=corpus_version,
        exclude_doc_ids=exclude_doc_ids,
    )
    return rows


def _select_diversified_hits(
    all_candidates: list[tuple[tuple[float, int, int, int], str, str, DocSearchHit]],
    *,
    limit: int,
    mode: CategoryMode,
    diversify_modes: bool,
) -> list[DocSearchHit]:
    """Select up to `limit` hits with doc-level dedup (max 1 per base doc first) and optional mode quota."""
    if not all_candidates or limit <= 0:
        return []

    all_candidates.sort(key=lambda item: item[0], reverse=True)
    selected: list[tuple[tuple[float, int, int, int], str, str, DocSearchHit]] = []
    seen_base_docs: set[str] = set()
    seen_keys: set[tuple[str, str]] = set()

    def _try_add(item: tuple[tuple[float, int, int, int], str, str, DocSearchHit], *, allow_dup_doc: bool) -> bool:
        _, _, _, hit = item
        uniq = (hit.doc_id, hit.span)
        if uniq in seen_keys:
            return False
        bkey = _base_doc_key(hit.doc_id)
        if not allow_dup_doc and bkey in seen_base_docs:
            return False
        selected.append(item)
        seen_keys.add(uniq)
        seen_base_docs.add(bkey)
        return True

    # Always preserve the #1 highest-scoring match first
    _try_add(all_candidates[0], allow_dup_doc=False)
    top_score = float(all_candidates[0][0][0])

    # Tiered mode quota when mode="all" and limit >= 3: ensure high-value experience/advisory/payload aren't drowned
    if diversify_modes and mode == "all" and limit >= 3 and len(selected) < limit:
        min_quota_score = top_score * 0.50
        already_modes = {selected[0][2]}
        for target_mode in ("experience", "advisory", "payload"):
            if len(selected) >= limit:
                break
            if target_mode in already_modes:
                continue
            for item in all_candidates:
                if item[2] != target_mode:
                    continue
                if float(item[0][0]) < min_quota_score:
                    break
                if _try_add(item, allow_dup_doc=False):
                    already_modes.add(target_mode)
                    break

    # Pass 1: fill remaining slots with strictly distinct base documents
    for item in all_candidates:
        if len(selected) >= limit:
            break
        _try_add(item, allow_dup_doc=False)

    # Pass 2: only if unique base documents < limit, allow a 2nd section from an already-seen document
    if len(selected) < limit:
        for item in all_candidates:
            if len(selected) >= limit:
                break
            _try_add(item, allow_dup_doc=True)

    # Sort selected items by descending score so best match stays first
    selected.sort(key=lambda item: item[0], reverse=True)
    return [hit for _, _, _, hit in selected[:limit]]


def _should_cache_prebuilt_conn(resolved: Path) -> bool:
    """Cache persistent RO handles everywhere except Windows temp dirs (avoids WinError 32 on unlink)."""
    if os.name != "nt":
        return True
    try:
        import tempfile

        tmp_root = Path(tempfile.gettempdir()).resolve()
        if resolved.is_relative_to(tmp_root):
            return False
    except (OSError, ValueError):
        pass
    return True


def _get_cached_prebuilt_conn(
    prebuilt_path: Path,
) -> tuple[sqlite3.Connection, threading.Lock, tuple[str, int, int]] | None:
    """Return a cached read-only sqlite3.Connection keyed by (resolved_path, mtime_ns, size)."""
    resolved = prebuilt_path.resolve()
    try:
        st = resolved.stat()
    except OSError:
        return None
    cache_key = (str(resolved), st.st_mtime_ns, st.st_size)
    with _CACHE_LOCK:
        existing = _PREBUILT_CONN_CACHE.get(cache_key)
        if existing is not None:
            return existing[0], existing[1], cache_key
        # Evict stale handles for the same path or keep cache bounded
        stale_keys = [
            k for k in _PREBUILT_CONN_CACHE if k[0] == cache_key[0]
        ]
        to_close: list[tuple[sqlite3.Connection, threading.Lock]] = []
        for sk in stale_keys:
            to_close.append(_PREBUILT_CONN_CACHE.pop(sk))
        while len(_PREBUILT_CONN_CACHE) >= 8:
            oldest_key = next(iter(_PREBUILT_CONN_CACHE))
            to_close.append(_PREBUILT_CONN_CACHE.pop(oldest_key))
    for old_conn, old_lock in to_close:
        with _CACHE_LOCK:
            _SQLITE_VEC_LOADED_CONNS.discard(id(old_conn))
        with old_lock:
            try:
                old_conn.close()
            except sqlite3.Error:
                pass
    try:
        conn = sqlite3.connect(
            f"file:{resolved.as_posix()}?mode=ro",
            uri=True,
            check_same_thread=False,
        )
    except sqlite3.Error:
        return None
    conn_lock = threading.Lock()
    with _CACHE_LOCK:
        if cache_key in _PREBUILT_CONN_CACHE:
            # Another thread raced to open the same key; close ours and reuse theirs
            try:
                conn.close()
            except sqlite3.Error:
                pass
            c_exist, l_exist = _PREBUILT_CONN_CACHE[cache_key]
            return c_exist, l_exist, cache_key
        _PREBUILT_CONN_CACHE[cache_key] = (conn, conn_lock)
    return conn, conn_lock, cache_key


def _evict_cached_prebuilt_conn(cache_key: tuple[str, int, int]) -> None:
    with _CACHE_LOCK:
        item = _PREBUILT_CONN_CACHE.pop(cache_key, None)
        if item is not None:
            _SQLITE_VEC_LOADED_CONNS.discard(id(item[0]))
    if item is not None:
        old_conn, old_lock = item
        with old_lock:
            try:
                old_conn.close()
            except sqlite3.Error:
                pass


def _quantize_embedding_int8(vec: Sequence[float]) -> bytes:
    """L2-normalize a float vector and quantize to int8 in [-127, 127]."""
    norm_sq = sum(float(v) * float(v) for v in vec)
    norm = math.sqrt(norm_sq) if norm_sq > 0.0 else 1.0
    vals = [max(-127, min(127, int(round((float(v) / norm) * 127.0)))) for v in vec]
    return struct.pack(f"{len(vals)}b", *vals)


def _find_local_fastembed_cache(model_name: str) -> str | None:
    """Return an existing local cache directory containing the model (strictly offline)."""
    model_slug = model_name.replace("/", "--").lower()
    repo_slug = model_name.rsplit("/", 1)[-1].lower()
    env_cache = os.environ.get("FASTEMBED_CACHE_PATH", "").strip()
    candidates: list[Path] = []
    if env_cache:
        candidates.append(Path(env_cache))
    hf_home = os.environ.get("HF_HOME", "").strip()
    if hf_home:
        candidates.append(Path(hf_home) / "hub")
    candidates.append(Path.home() / ".cache" / "fastembed")
    candidates.append(Path.home() / ".cache" / "huggingface" / "hub")
    for base in candidates:
        if not base.is_dir():
            continue
        try:
            for child in base.iterdir():
                c_low = child.name.lower()
                if (model_slug in c_low or (repo_slug and repo_slug in c_low)) and child.is_dir():
                    if any(child.rglob("*.onnx")) or any(child.rglob("model.safetensors")):
                        return str(base)
        except OSError:
            continue
    return None


def _get_offline_embedder(model_name: str) -> Any | None:
    """Lazily load and cache fastembed TextEmbedding strictly from local disk (no network)."""
    cache_dir = _find_local_fastembed_cache(model_name)
    if not cache_dir:
        return None
    emb_key = (model_name, cache_dir)
    with _CACHE_LOCK:
        if emb_key in _EMBEDDER_FAILED_KEYS:
            return None
        cached = _EMBEDDER_CACHE.get(emb_key)
        if cached is not None:
            return cached
        try:
            from fastembed import TextEmbedding  # type: ignore[import-untyped]
        except Exception:
            _EMBEDDER_FAILED_KEYS.add(emb_key)
            return None
        prev_hf_offline = os.environ.get("HF_HUB_OFFLINE")
        os.environ["HF_HUB_OFFLINE"] = "1"
        try:
            try:
                embedder = TextEmbedding(
                    model_name=model_name,
                    cache_dir=cache_dir,
                    local_files_only=True,
                )
            except TypeError:
                embedder = TextEmbedding(model_name=model_name, cache_dir=cache_dir)
        except Exception:
            _EMBEDDER_FAILED_KEYS.add(emb_key)
            return None
        finally:
            if prev_hf_offline is None:
                os.environ.pop("HF_HUB_OFFLINE", None)
            else:
                os.environ["HF_HUB_OFFLINE"] = prev_hf_offline
        _EMBEDDER_CACHE[emb_key] = embedder
        return embedder


def _query_vector_table(
    conn: sqlite3.Connection,
    *,
    query: str,
    mode: str,
    q_tokens: set[str],
    syn_tokens: set[str],
    exclude_tokens: set[str] | None = None,
    category: str | None = None,
    verified_stack: Sequence[str] | None = None,
    strict_advisory_gate: bool = False,
    exclude_doc_spans: set[str] | None = None,
    top_k: int = 30,
) -> list[tuple[tuple[float, int, int, int], str, str, DocSearchHit]]:
    """Optional Tier 2a offline vector KNN search over kb_vec/kb_vec_map with silent fallback."""
    try:
        tables = {
            str(r[0])
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('kb_vec', 'kb_vec_map', 'kb_meta')"
            ).fetchall()
        }
    except sqlite3.Error:
        return []
    if "kb_vec" not in tables or "kb_vec_map" not in tables:
        return []

    model_name = _DEFAULT_VECTOR_MODEL
    if "kb_meta" in tables:
        try:
            row = conn.execute("SELECT value FROM kb_meta WHERE key = 'vector_model'").fetchone()
            if row and str(row[0]).strip():
                model_name = str(row[0]).strip()
        except sqlite3.Error:
            pass

    try:
        import sqlite_vec  # type: ignore[import-untyped]
    except Exception as exc:
        _record_rag_diagnostic(
            "embedder_load_failed",
            model=model_name,
            reason=f"sqlite_vec_import_error:{type(exc).__name__}:{exc}",
        )
        return []

    embedder = _get_offline_embedder(model_name)
    if embedder is None:
        _record_rag_diagnostic(
            "embedder_load_failed",
            model=model_name,
            reason="embedder_unavailable_or_cache_missing",
        )
        return []

    conn_id = id(conn)
    with _CACHE_LOCK:
        vec_loaded = conn_id in _SQLITE_VEC_LOADED_CONNS
    if not vec_loaded:
        try:
            conn.enable_load_extension(True)
            try:
                sqlite_vec.load(conn)
            finally:
                conn.enable_load_extension(False)
            with _CACHE_LOCK:
                _SQLITE_VEC_LOADED_CONNS.add(conn_id)
        except Exception as exc:
            _record_rag_diagnostic(
                "embedder_load_failed",
                model=model_name,
                reason=f"sqlite_vec_load_error:{type(exc).__name__}:{exc}",
            )
            return []

    try:
        q_input = f"query: {query}" if "e5" in model_name.lower() else query
        raw_vecs = list(embedder.embed([q_input]))
        if not raw_vecs:
            return []
        q_blob = _quantize_embedding_int8(raw_vecs[0])
    except Exception as exc:
        _record_rag_diagnostic(
            "embedder_load_failed",
            model=model_name,
            reason=f"query_embed_error:{type(exc).__name__}:{exc}",
        )
        return []

    # Fix Bug 3: expand KNN candidate pool before post-filtering when category or mode is constrained
    knn_k = max(int(top_k), 120) if (category or mode != "all") else max(1, int(top_k))
    try:
        raw_rows = conn.execute(
            """
            SELECT m.doc_id, m.span, m.mode, m.domain_group, m.title, m.content, v.distance
            FROM (
                SELECT rowid, distance
                FROM kb_vec
                WHERE embedding MATCH vec_int8(?) AND k = ?
            ) v
            JOIN kb_vec_map m ON m.rowid = v.rowid
            ORDER BY v.distance ASC
            """,
            (q_blob, knn_k),
        ).fetchall()
    except sqlite3.Error:
        return []

    excl_toks = exclude_tokens or set()
    excl_spans = exclude_doc_spans or set()
    query_full_cves = _extract_full_cves(query)
    adv_cves, adv_products = (
        _extract_advisory_gate_tokens(verified_stack, q_tokens)
        if strict_advisory_gate
        else (set(), set())
    )
    target_group = _resolve_known_category_group(category) if category else ""
    out: list[tuple[tuple[float, int, int, int], str, str, DocSearchHit]] = []
    for row in raw_rows:
        doc_id = str(row[0] or "")
        span_str = str(row[1] or "L1-L1")
        cat_mode = str(row[2] or "technique")
        doc_group = str(row[3] or "")
        heading = str(row[4] or "")
        chunk = str(row[5] or "")
        dist = float(row[6] if row[6] is not None else 1.0)
        if query_full_cves:
            row_full_cves = _extract_full_cves(f"{doc_id}\n{heading}\n{chunk}")
            if not (query_full_cves & row_full_cves):
                continue
        if mode != "all" and cat_mode != mode:
            continue
        if excl_spans:
            doc_low_pre = doc_id.strip().lower()
            span_key_pre = f"{doc_low_pre}#{span_str.strip().lower()}"
            if span_key_pre in excl_spans or doc_low_pre in excl_spans:
                continue
        if category:
            if doc_group and target_group and not _are_category_groups_compatible(doc_group, target_group):
                continue
            if not is_doc_compatible_with_category(doc_id, category):
                continue
        if strict_advisory_gate and not _passes_strict_advisory_gate(
            doc_id=doc_id,
            cat_mode=cat_mode,
            heading=heading,
            chunk=chunk,
            cve_tokens=adv_cves,
            product_tokens=adv_products,
        ):
            continue
        c_tokens = _tokenize(f"{heading}\n{chunk}")
        core_matched = q_tokens & c_tokens
        matched = core_matched | (syn_tokens & c_tokens)
        # Fix Bug 1: sqlite-vec cosine distance is (1 - cos_sim) in [0, 2]
        sim = max(0.0, 1.0 - float(dist))
        if sim < _MIN_VEC_COSINE_SIM:
            continue
        score = min(2.0, sim * 2.0)
        if excl_toks:
            excl_overlap = len(excl_toks & c_tokens)
            if excl_overlap > 0:
                is_auth_kb = not doc_id.lower().startswith("community/")
                floor_mult = 0.50 if is_auth_kb else 0.20
                step_mult = 0.72 if is_auth_kb else 0.50
                score *= max(floor_mult, step_mult ** min(3, excl_overlap))
        cap = 1200
        snippet = _extract_keyword_centered_snippet(chunk, heading, matched, query, cap)
        rank_key = (
            round(score, 6),
            len(core_matched),
            0,
            1 if not doc_id.lower().startswith("community/") else 0,
        )
        sec_key = heading if heading else span_str
        out.append(
            (
                rank_key,
                sec_key,
                cat_mode,
                DocSearchHit(
                    doc_id=doc_id,
                    revision="vec",
                    span=span_str,
                    score=round(score, 4),
                    snippet=snippet,
                ),
            )
        )
    return out


def _fuse_sources_rrf(
    ranked_sources: Sequence[tuple[float, list[tuple[tuple[float, int, int, int], str, str, DocSearchHit]]]],
    *,
    k: float = _RRF_K,
) -> list[tuple[tuple[float, int, int, int], str, str, DocSearchHit]]:
    """Fuse ranked candidate lists from multiple sources via weighted RRF(k=60).

    Preserves authoritative KB priority and calibrated hit.score for Auto-RAG thresholds.
    """
    rrf_scores: dict[tuple[str, str], float] = {}
    best_entry: dict[tuple[str, str], tuple[tuple[float, int, int, int], str, str, DocSearchHit]] = {}
    source_hits: dict[tuple[str, str], int] = {}
    for base_weight, items in ranked_sources:
        if not items or base_weight <= 0.0:
            continue
        sorted_items = sorted(items, key=lambda it: it[0], reverse=True)
        for rank, item in enumerate(sorted_items, 1):
            rkey, sec_key, cmode, hit = item
            uniq = (hit.doc_id, hit.span)
            is_auth_kb = rkey[3] == 1 and not hit.doc_id.lower().startswith("community/")
            eff_weight = base_weight * (1.15 if is_auth_kb else 1.0)
            rrf_scores[uniq] = rrf_scores.get(uniq, 0.0) + (eff_weight / (k + float(rank)))
            source_hits[uniq] = source_hits.get(uniq, 0) + 1
            prev = best_entry.get(uniq)
            if prev is None or (prev[3].revision == "vec" and hit.revision != "vec") or rkey > prev[0]:
                best_entry[uniq] = item

    fused: list[tuple[tuple[float, int, int, int], str, str, DocSearchHit]] = []
    for uniq, item in best_entry.items():
        rkey, sec_key, cmode, hit = item
        rrf_val = rrf_scores[uniq]
        scount = source_hits[uniq]
        # Fix Bug 2: ground score in calibrated cosine similarity / BM25, never rrf_val * 150.0
        base_score = rkey[0] if hit.revision == "vec" else hit.score
        cal_score = round(base_score * (1.0 + 0.12 * float(max(0, scount - 1))), 4)
        fused_rank_key = (
            round(rrf_val, 8),
            rkey[1],
            rkey[3],
            int(round(cal_score * 10000)),
        )
        fused.append(
            (
                fused_rank_key,
                sec_key,
                cmode,
                hit.model_copy(update={"score": cal_score}),
            )
        )
    fused.sort(key=lambda it: it[0], reverse=True)
    return fused


def _rerank_experience_with_vectors(
    query: str,
    exp_candidates: list[tuple[tuple[float, int, int, int], str, str, DocSearchHit]],
) -> list[tuple[tuple[float, int, int, int], str, str, DocSearchHit]]:
    """Optional cosine-similarity vector re-ranking for mode='experience' with graceful fallback."""
    if len(exp_candidates) < 2:
        return exp_candidates
    embedder = _get_offline_embedder(_DEFAULT_VECTOR_MODEL)
    if embedder is None:
        return exp_candidates
    try:
        texts = [f"{query}"] + [item[3].snippet[:512] for item in exp_candidates]
        embs = list(embedder.embed(texts))
        if len(embs) != len(texts):
            return exp_candidates
        q_vec = [float(x) for x in embs[0]]
        q_norm = math.sqrt(sum(x * x for x in q_vec))
        if q_norm <= 0.0:
            return exp_candidates
        q_vec = [x / q_norm for x in q_vec]
        vec_ranked: list[tuple[tuple[float, int, int, int], str, str, DocSearchHit]] = []
        for item, c_raw in zip(exp_candidates, embs[1:]):
            c_vec = [float(x) for x in c_raw]
            c_norm = math.sqrt(sum(x * x for x in c_vec))
            if c_norm <= 0.0:
                continue
            sim = max(0.0, sum(a * (b / c_norm) for a, b in zip(q_vec, c_vec)))
            if sim < _MIN_VEC_COSINE_SIM:
                continue
            rkey, sec_key, cmode, hit = item
            v_score = min(2.0, sim * 2.0)
            vec_ranked.append(
                (
                    (round(v_score, 6), rkey[1], rkey[2], rkey[3]),
                    sec_key,
                    cmode,
                    hit.model_copy(update={"score": round(v_score, 4)}),
                )
            )
        if not vec_ranked:
            return exp_candidates
        return _fuse_sources_rrf([(1.0, exp_candidates), (0.65, vec_ranked)], k=_RRF_K)
    except Exception:
        return exp_candidates


def search_docs(
    query: str,
    *,
    corpus_version: str = "v1.0.0",
    limit: int = 5,
    project_root: Path | None = None,
    kb_dir: Path | None = None,
    enabled: bool = True,
    mode: CategoryMode = "all",
    prebuilt_db_path: Path | None = None,
    evolution_db_dir: Path | None = None,
    diversify_modes: bool = True,
    exclude_terms: Sequence[str] | None = None,
    category: str | None = None,
    exclude_challenge_id: str | None = None,
    verified_stack: Sequence[str] | None = None,
    strict_advisory_gate: bool = False,
    exclude_doc_spans: Sequence[str] | set[str] | None = None,
) -> list[DocSearchHit]:
    """Search prebuilt SQLite FTS5 corpus, optional offline vectors, local fallback, and ExperienceMemory."""
    if not enabled or limit <= 0:
        return []
    query = (query or "")[:_MAX_QUERY_CHARS]
    q_tokens = _tokenize(query)
    if not q_tokens:
        q_tokens = {
            t
            for t in (_sanitize_fts_term(x) for x in re.findall(r"[a-zA-Z0-9_]+|[\u4e00-\u9fff]+", query.lower()))
            if t
        }
    if not q_tokens:
        return []
    syn_tokens = _expand_query_synonyms(query, q_tokens)
    fts_query = _build_safe_fts5_query(query, q_tokens, syn_tokens)
    if not fts_query:
        return []
    excl_tokens = _build_exclude_tokens(exclude_terms)
    norm_excl_spans: set[str] = {
        str(s).strip().lower() for s in (exclude_doc_spans or ()) if str(s or "").strip()
    }

    root = (project_root or PROJECT_ROOT).resolve()
    resolved_kb = Path(kb_dir).resolve() if kb_dir else (root / "tihu_agent" / "kb").resolve()

    cand_prebuilt: Path | None = None
    if prebuilt_db_path is not None and Path(prebuilt_db_path).is_file():
        cand_prebuilt = Path(prebuilt_db_path).resolve()
    else:
        for fname in ("prebuilt_kb.sqlite", "tihu_kb.sqlite"):
            p = resolved_kb / fname
            if p.is_file():
                cand_prebuilt = p
                break

    prebuilt_candidates: list[tuple[tuple[float, int, int, int], str, str, DocSearchHit]] = []
    vector_candidates: list[tuple[tuple[float, int, int, int], str, str, DocSearchHit]] = []
    local_candidates: list[tuple[tuple[float, int, int, int], str, str, DocSearchHit]] = []
    exp_candidates: list[tuple[tuple[float, int, int, int], str, str, DocSearchHit]] = []
    prebuilt_doc_ids: frozenset[str] = frozenset()

    # 1. Read-only cached prebuilt SQLite FTS5 corpus (+ optional Tier 2a offline vector KNN)
    if mode != "experience" and cand_prebuilt is not None:
        if _should_cache_prebuilt_conn(cand_prebuilt):
            cached_entry = _get_cached_prebuilt_conn(cand_prebuilt)
            if cached_entry is not None:
                conn_ro, conn_lock, conn_key = cached_entry
                evict = False
                with conn_lock:
                    try:
                        prebuilt_candidates = _query_fts5_table(
                            conn_ro,
                            "kb_fts",
                            fts_query=fts_query,
                            mode=mode,
                            query=query,
                            q_tokens=q_tokens,
                            syn_tokens=syn_tokens,
                            exclude_tokens=excl_tokens,
                            category=category,
                            verified_stack=verified_stack,
                            strict_advisory_gate=strict_advisory_gate,
                            exclude_doc_spans=norm_excl_spans or None,
                        )
                        prebuilt_doc_ids = _get_prebuilt_doc_ids_cached(conn_ro, cand_prebuilt)
                        vector_candidates = _query_vector_table(
                            conn_ro,
                            query=query,
                            mode=mode,
                            q_tokens=q_tokens,
                            syn_tokens=syn_tokens,
                            exclude_tokens=excl_tokens,
                            category=category,
                            verified_stack=verified_stack,
                            strict_advisory_gate=strict_advisory_gate,
                            exclude_doc_spans=norm_excl_spans or None,
                            top_k=30,
                        )
                    except (sqlite3.DatabaseError, sqlite3.ProgrammingError):
                        prebuilt_doc_ids = frozenset()
                        prebuilt_candidates = []
                        vector_candidates = []
                        evict = True
                if evict:
                    _evict_cached_prebuilt_conn(conn_key)
        else:
            conn_ro_tmp: sqlite3.Connection | None = None
            try:
                conn_ro_tmp = sqlite3.connect(
                    f"file:{cand_prebuilt.resolve().as_posix()}?mode=ro",
                    uri=True,
                )
                prebuilt_candidates = _query_fts5_table(
                    conn_ro_tmp,
                    "kb_fts",
                    fts_query=fts_query,
                    mode=mode,
                    query=query,
                    q_tokens=q_tokens,
                    syn_tokens=syn_tokens,
                    exclude_tokens=excl_tokens,
                    category=category,
                    verified_stack=verified_stack,
                    strict_advisory_gate=strict_advisory_gate,
                    exclude_doc_spans=norm_excl_spans or None,
                )
                prebuilt_doc_ids = _get_prebuilt_doc_ids_cached(conn_ro_tmp, cand_prebuilt)
                vector_candidates = _query_vector_table(
                    conn_ro_tmp,
                    query=query,
                    mode=mode,
                    q_tokens=q_tokens,
                    syn_tokens=syn_tokens,
                    exclude_tokens=excl_tokens,
                    category=category,
                    verified_stack=verified_stack,
                    strict_advisory_gate=strict_advisory_gate,
                    exclude_doc_spans=norm_excl_spans or None,
                    top_k=30,
                )
            except (sqlite3.DatabaseError, sqlite3.ProgrammingError):
                prebuilt_doc_ids = frozenset()
                prebuilt_candidates = []
                vector_candidates = []
            finally:
                if conn_ro_tmp is not None:
                    with _CACHE_LOCK:
                        _SQLITE_VEC_LOADED_CONNS.discard(id(conn_ro_tmp))
                    conn_ro_tmp.close()

    # 2. Local markdown FTS5 index ONLY for files missing from prebuilt_kb.sqlite (cached by mtime/size)
    if mode != "experience":
        missing_rows, fts_bytes = _get_missing_local_fts_cached(
            root=root,
            kb_dir=resolved_kb,
            corpus_version=corpus_version,
            exclude_doc_ids=prebuilt_doc_ids,
        )
        if missing_rows:
            local_conn = sqlite3.connect(":memory:")
            try:
                loaded_serialized = False
                if fts_bytes is not None:
                    try:
                        local_conn.deserialize(fts_bytes)
                        loaded_serialized = True
                    except (sqlite3.Error, AttributeError, NotImplementedError):
                        loaded_serialized = False
                if not loaded_serialized:
                    _create_fts5_table(local_conn, "kb_fts")
                    local_conn.executemany(
                        "INSERT INTO kb_fts (doc_id, category_mode, title, content, search_tokens, span, "
                        "source_priority, is_community, revision, is_intro) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        missing_rows,
                    )
                local_candidates = _query_fts5_table(
                    local_conn,
                    "kb_fts",
                    fts_query=fts_query,
                    mode=mode,
                    query=query,
                    q_tokens=q_tokens,
                    syn_tokens=syn_tokens,
                    exclude_tokens=excl_tokens,
                    category=category,
                    verified_stack=verified_stack,
                    strict_advisory_gate=strict_advisory_gate,
                    exclude_doc_spans=norm_excl_spans or None,
                )
            finally:
                local_conn.close()

    # 3. Runtime isolated EvolutionMemory FTS5 index (zero contamination of read-only corpus)
    if mode in ("all", "experience") and evolution_db_dir is not None:
        exp_conn = sqlite3.connect(":memory:")
        try:
            if _populate_experience_fts(
                exp_conn,
                evolution_db_dir=Path(evolution_db_dir),
                exclude_challenge_id=exclude_challenge_id,
            ):
                exp_candidates = _query_fts5_table(
                    exp_conn,
                    "experiences_fts",
                    fts_query=fts_query,
                    mode="all" if mode == "all" else "experience",
                    query=query,
                    q_tokens=q_tokens,
                    syn_tokens=syn_tokens,
                    exclude_tokens=excl_tokens,
                    category=category,
                    verified_stack=verified_stack,
                    strict_advisory_gate=False,
                    exclude_doc_spans=norm_excl_spans or None,
                )
                if mode == "experience" and exp_candidates:
                    exp_candidates = _rerank_experience_with_vectors(query, exp_candidates)
        finally:
            exp_conn.close()

    exp_weight = 1.0 if mode == "experience" else 0.85
    all_candidates = _fuse_sources_rrf(
        [
            (1.0, prebuilt_candidates),
            (0.90, vector_candidates),
            (0.95, local_candidates),
            (exp_weight, exp_candidates),
        ],
        k=_RRF_K,
    )

    return _select_diversified_hits(
        all_candidates,
        limit=limit,
        mode=mode,
        diversify_modes=diversify_modes,
    )


class _DocsIndexSearchDescriptor:
    """Support calling `DocsIndex.search(...)` on both the class and an instance."""

    def __get__(self, instance: DocsIndex | None, owner: type[DocsIndex] | None = None) -> Any:
        if instance is None:
            return search_docs
        return instance._search_bound


class DocsIndex:
    """Object-oriented facade over read-only FTS5 documentation search (`search_docs`)."""

    def __init__(
        self,
        *,
        corpus_version: str = "v1.0.0",
        project_root: Path | None = None,
        kb_dir: Path | None = None,
        enabled: bool = True,
        prebuilt_db_path: Path | None = None,
        evolution_db_dir: Path | None = None,
    ) -> None:
        self.corpus_version = corpus_version
        self.project_root = Path(project_root) if project_root is not None else None
        self.kb_dir = Path(kb_dir) if kb_dir is not None else None
        self.enabled = enabled
        self.prebuilt_db_path = Path(prebuilt_db_path) if prebuilt_db_path is not None else None
        self.evolution_db_dir = Path(evolution_db_dir) if evolution_db_dir is not None else None

    def _search_bound(
        self,
        query: str,
        *,
        corpus_version: str | None = None,
        limit: int = 5,
        project_root: Path | None = None,
        kb_dir: Path | None = None,
        enabled: bool | None = None,
        mode: CategoryMode = "all",
        prebuilt_db_path: Path | None = None,
        evolution_db_dir: Path | None = None,
        diversify_modes: bool = True,
        exclude_terms: Sequence[str] | None = None,
        category: str | None = None,
        exclude_challenge_id: str | None = None,
        verified_stack: Sequence[str] | None = None,
        strict_advisory_gate: bool = False,
        exclude_doc_spans: Sequence[str] | set[str] | None = None,
    ) -> list[DocSearchHit]:
        return search_docs(
            query,
            corpus_version=self.corpus_version if corpus_version is None else corpus_version,
            limit=limit,
            project_root=self.project_root if project_root is None else project_root,
            kb_dir=self.kb_dir if kb_dir is None else kb_dir,
            enabled=self.enabled if enabled is None else enabled,
            mode=mode,
            prebuilt_db_path=self.prebuilt_db_path if prebuilt_db_path is None else prebuilt_db_path,
            evolution_db_dir=self.evolution_db_dir if evolution_db_dir is None else evolution_db_dir,
            diversify_modes=diversify_modes,
            exclude_terms=exclude_terms,
            category=category,
            exclude_challenge_id=exclude_challenge_id,
            verified_stack=verified_stack,
            strict_advisory_gate=strict_advisory_gate,
            exclude_doc_spans=exclude_doc_spans,
        )

    search: Any = _DocsIndexSearchDescriptor()
