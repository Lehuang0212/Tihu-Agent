"""Read-only SQLite FTS5 + BM25 documentation, KB, and Experience search engine (v0.8.1)."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
from pathlib import Path
from typing import Any, Literal, Sequence

from pydantic import BaseModel

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
_SAFE_TOP_DOCS = ("README.md", "Global-Plan.md", "CHALLENGES_API.md", "SDK_API.md")
_TOKEN_RE = re.compile(
    r"cve-\d{4}-\d{4,7}|\d+(?:\.\d+){1,3}[a-z0-9-]*|[a-zA-Z0-9_]{2,}|[\u4e00-\u9fff]{2,}"
)
_COMMUNITY_PREFIX = "[参考假设·须结合靶机实证] "
_MAX_QUERY_CHARS = 512
_CACHE_LOCK = threading.RLock()
_PREBUILT_DOC_IDS_CACHE: dict[tuple[str, int, int], frozenset[str]] = {}
_LOCAL_ROWS_CACHE: dict[
    tuple[str, str, str, tuple[tuple[str, int, int], ...]],
    tuple[tuple[str, str, str, str, str, str, int, int, str, int], ...],
] = {}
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
    ("ssti", "模板注入", "jinja2", "twig"),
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
    ("nextjs", "dify", "comfyui", "n8n"),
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


def _tokenize(text: str) -> set[str]:
    tokens: set[str] = set()
    for m in _TOKEN_RE.findall(text.lower()):
        tokens.add(m)
        if m.startswith("cve-"):
            for part in m.split("-"):
                if len(part) >= 2:
                    tokens.add(part)
        if "_" in m:
            for part in m.split("_"):
                if len(part) >= 2:
                    tokens.add(part)
        if re.match(r"^[\u4e00-\u9fff]{3,}$", m):
            for i in range(len(m) - 1):
                tokens.add(m[i : i + 2])
    return tokens


def _tokens_to_fts_text(text: str) -> str:
    """Materialize normalized ASCII/version/CVE/CJK-bigram tokens for SQLite FTS5 indexing."""
    return " ".join(sorted(_tokenize(text)))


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


def _build_safe_fts5_query(query: str, core_tokens: set[str], syn_tokens: set[str]) -> str:
    """Escape untrusted query strings into safe double-quoted FTS5 MATCH clauses."""
    ordered: list[str] = []
    seen: set[str] = set()
    # Prefer longest/most specific core tokens first, then synonyms
    for tok in sorted(core_tokens, key=lambda t: (-len(t), t)):
        safe = _sanitize_fts_term(tok)
        if safe and safe not in seen:
            seen.add(safe)
            ordered.append(f'"{safe}"')
            if len(ordered) >= 18:
                break
    for tok in sorted(syn_tokens, key=lambda t: (-len(t), t)):
        if len(ordered) >= 24:
            break
        safe = _sanitize_fts_term(tok)
        if safe and safe not in seen:
            seen.add(safe)
            ordered.append(f'"{safe}"')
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
                    _tokens_to_fts_text(f"{heading} {chunk}"),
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


def _populate_experience_fts(
    conn: sqlite3.Connection,
    *,
    evolution_db_dir: Path,
) -> bool:
    exp_path = Path(evolution_db_dir) / "experiences.jsonl"
    if not exp_path.is_file():
        return False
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
        cid = str(rec.get("challenge_id") or "exp")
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
    for row in raw_rows:
        doc_id = str(row[0] or "")
        cat_mode = str(row[1] or "technique")
        heading = str(row[2] or "")
        chunk = str(row[3] or "")
        span_str = str(row[4] or "L1-L1")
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
                score *= 1.25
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


def _get_missing_local_rows_cached(
    *,
    root: Path,
    kb_dir: Path | None,
    corpus_version: str,
    exclude_doc_ids: frozenset[str] | set[str],
) -> tuple[tuple[str, str, str, str, str, str, int, int, str, int], ...]:
    candidates: list[tuple[str, Path, bool, bool]] = []
    sig_items: list[tuple[str, int, int]] = []
    for doc_id, path, is_kb, is_prompt in _collect_safe_doc_files(root, kb_dir=kb_dir):
        if doc_id in exclude_doc_ids:
            continue
        try:
            st = path.stat()
            sig_items.append((doc_id, st.st_mtime_ns, st.st_size))
        except OSError:
            sig_items.append((doc_id, 0, 0))
        candidates.append((doc_id, path, is_kb, is_prompt))

    if not candidates:
        return ()

    cache_key = (str(root), str(kb_dir or ""), corpus_version, tuple(sig_items))
    with _CACHE_LOCK:
        cached = _LOCAL_ROWS_CACHE.get(cache_key)
        if cached is not None:
            return cached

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
                    _tokens_to_fts_text(f"{heading} {chunk}"),
                    span_str,
                    src_prio,
                    0,
                    file_rev,
                    1 if is_intro else 0,
                )
            )
    frozen_rows = tuple(rows)
    with _CACHE_LOCK:
        if len(_LOCAL_ROWS_CACHE) >= 16:
            _LOCAL_ROWS_CACHE.clear()
        _LOCAL_ROWS_CACHE[cache_key] = frozen_rows
    return frozen_rows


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
        min_quota_score = top_score * 0.25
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


def search_docs(
    query: str,
    *,
    corpus_version: str = "v0.8.1",
    limit: int = 5,
    project_root: Path | None = None,
    kb_dir: Path | None = None,
    enabled: bool = True,
    mode: CategoryMode = "all",
    prebuilt_db_path: Path | None = None,
    evolution_db_dir: Path | None = None,
    diversify_modes: bool = True,
    exclude_terms: Sequence[str] | None = None,
) -> list[DocSearchHit]:
    """Search prebuilt SQLite FTS5 corpus, local KB/docs fallback, and isolated ExperienceMemory."""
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

    all_candidates: list[tuple[tuple[float, int, int, int], str, str, DocSearchHit]] = []
    prebuilt_doc_ids: frozenset[str] = frozenset()

    # 1. Read-only prebuilt SQLite FTS5 corpus (authoritative + distilled community packs)
    if mode != "experience" and cand_prebuilt is not None:
        conn_ro: sqlite3.Connection | None = None
        try:
            conn_ro = sqlite3.connect(f"file:{cand_prebuilt.as_posix()}?mode=ro", uri=True)
            all_candidates.extend(
                _query_fts5_table(
                    conn_ro,
                    "kb_fts",
                    fts_query=fts_query,
                    mode=mode,
                    query=query,
                    q_tokens=q_tokens,
                    syn_tokens=syn_tokens,
                    exclude_tokens=excl_tokens,
                )
            )
            prebuilt_doc_ids = _get_prebuilt_doc_ids_cached(conn_ro, cand_prebuilt)
        except sqlite3.Error:
            prebuilt_doc_ids = frozenset()
        finally:
            if conn_ro is not None:
                conn_ro.close()

    # 2. Local markdown FTS5 index ONLY for files missing from prebuilt_kb.sqlite (cached by mtime/size)
    if mode != "experience":
        missing_rows = _get_missing_local_rows_cached(
            root=root,
            kb_dir=kb_dir,
            corpus_version=corpus_version,
            exclude_doc_ids=prebuilt_doc_ids,
        )
        if missing_rows:
            local_conn = sqlite3.connect(":memory:")
            try:
                _create_fts5_table(local_conn, "kb_fts")
                local_conn.executemany(
                    "INSERT INTO kb_fts (doc_id, category_mode, title, content, search_tokens, span, "
                    "source_priority, is_community, revision, is_intro) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    missing_rows,
                )
                all_candidates.extend(
                    _query_fts5_table(
                        local_conn,
                        "kb_fts",
                        fts_query=fts_query,
                        mode=mode,
                        query=query,
                        q_tokens=q_tokens,
                        syn_tokens=syn_tokens,
                        exclude_tokens=excl_tokens,
                    )
                )
            finally:
                local_conn.close()

    # 3. Runtime isolated EvolutionMemory FTS5 index (zero contamination of read-only corpus)
    if mode in ("all", "experience") and evolution_db_dir is not None:
        exp_conn = sqlite3.connect(":memory:")
        try:
            if _populate_experience_fts(exp_conn, evolution_db_dir=Path(evolution_db_dir)):
                all_candidates.extend(
                    _query_fts5_table(
                        exp_conn,
                        "experiences_fts",
                        fts_query=fts_query,
                        mode="all" if mode == "all" else "experience",
                        query=query,
                        q_tokens=q_tokens,
                        syn_tokens=syn_tokens,
                        exclude_tokens=excl_tokens,
                    )
                )
        finally:
            exp_conn.close()

    return _select_diversified_hits(
        all_candidates,
        limit=limit,
        mode=mode,
        diversify_modes=diversify_modes,
    )
