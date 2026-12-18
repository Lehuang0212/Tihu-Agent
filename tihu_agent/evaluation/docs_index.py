"""Read-only project specification and skill guide search (strictly excludes secrets/traces/answers)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from pydantic import BaseModel

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
_SAFE_TOP_DOCS = ("README.md", "Global-Plan.md", "CHALLENGES_API.md", "SDK_API.md")
_TOKEN_RE = re.compile(
    r"cve-\d{4}-\d{4,7}|\d+(?:\.\d+){1,3}[a-z0-9-]*|[a-zA-Z0-9_]{2,}|[\u4e00-\u9fff]{2,}"
)


class DocSearchHit(BaseModel):
    """Structured read-only documentation match with provenance."""

    doc_id: str
    revision: str
    span: str
    score: float
    snippet: str


_SYNONYM_GROUPS: tuple[tuple[str, ...], ...] = (
    ("xss", "跨站脚本", "跨站"),
    ("ssti", "模板注入"),
    ("lfi", "文件包含"),
    ("sqli", "sql注入", "sql"),
    ("race", "竞态", "并发竞争"),
    ("prompt", "提示注入"),
    ("injection", "注入"),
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


def _expand_query_synonyms(query: str, core_tokens: set[str]) -> set[str]:
    q_low = query.lower()
    expanded: set[str] = set()
    for grp in _SYNONYM_GROUPS:
        if any(term in core_tokens or term in q_low for term in grp):
            for term in grp:
                expanded |= _tokenize(term)
    if "prompt injection" in q_low or "提示注入" in q_low:
        expanded |= {"prompt", "injection", "提示注入", "提示", "注入"}
    return expanded - core_tokens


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
    prefix = ""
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
        # Plain/unsectioned doc: sliding 8-line windows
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
            # Oversized section (e.g. README/Global-Plan): window within the section carrying heading context
            for sub_start in range(h_start, h_end, 6):
                sub_end = min(h_end, sub_start + 12)
                sub_txt = "\n".join(lines[sub_start:sub_end]).strip()
                if sub_txt:
                    chunks.append((sub_start + 1, sub_end, heading, sub_txt, False))
    return chunks


def search_docs(
    query: str,
    *,
    corpus_version: str = "v0.6.3",
    limit: int = 5,
    project_root: Path | None = None,
    kb_dir: Path | None = None,
    enabled: bool = True,
) -> list[DocSearchHit]:
    """Search ONLY whitelisted specs, KB guides, and prompt guides (read-only, zero secrets/traces)."""
    if not enabled or limit <= 0:
        return []
    q_tokens = _tokenize(query)
    if not q_tokens:
        return []
    syn_tokens = _expand_query_synonyms(query, q_tokens)

    root = (project_root or PROJECT_ROOT).resolve()
    scored_hits: list[tuple[tuple[float, int, int, int], DocSearchHit]] = []
    for doc_id, path, is_kb, is_prompt in _collect_safe_doc_files(root, kb_dir=kb_dir):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        file_rev = f"{corpus_version}:{hashlib.sha256(text.encode('utf-8')).hexdigest()[:10]}"
        lines = text.splitlines()

        doc_candidates: list[tuple[tuple[float, int, int, int], str, DocSearchHit]] = []
        seen_spans: set[str] = set()

        for s_line, e_line, heading, chunk, is_intro in _split_markdown_chunks(lines):
            c_tokens = _tokenize(chunk)
            core_matched = q_tokens & c_tokens
            syn_matched = syn_tokens & c_tokens
            matched = core_matched | syn_matched
            if not matched:
                continue

            overlap_weight = float(len(core_matched)) + 0.7 * float(len(syn_matched))
            h_tokens = _tokenize(heading) if heading else set()
            heading_hits = float(len(q_tokens & h_tokens)) + 0.7 * float(len(syn_tokens & h_tokens))
            chunk_low = chunk.lower()
            tf_hits = sum(chunk_low.count(tok) for tok in matched)

            score = overlap_weight / (len(q_tokens) ** 0.5)
            score += 0.6 * heading_hits
            score += sum(1.0 for tok in core_matched if "." in tok or tok.startswith("cve-"))
            score += min(0.8, 0.08 * float(tf_hits))
            # Mild length normalization so bloated chunks do not crowd out crisp KB blocks
            len_norm = 1.0 / (1.0 + 0.06 * max(0.0, (len(chunk) / 400.0) - 1.0))
            score *= len_norm
            if is_intro:
                score *= 0.5
            if is_kb:
                score *= 1.5
                if "cve_advisories" in doc_id.lower():
                    score *= 1.35
            elif is_prompt:
                score *= 1.1

            span_str = f"L{s_line}-L{e_line}"
            if span_str in seen_spans:
                continue
            seen_spans.add(span_str)
            cap = 1200 if is_kb else 800
            snippet = _extract_keyword_centered_snippet(
                chunk, heading, matched, query, cap
            )
            rank_key = (round(score, 6), len(core_matched), tf_hits, 1 if is_kb else 0)
            sec_key = heading if heading else span_str
            doc_candidates.append(
                (
                    rank_key,
                    sec_key,
                    DocSearchHit(
                        doc_id=doc_id,
                        revision=file_rev,
                        span=span_str,
                        score=round(rank_key[0], 4),
                        snippet=snippet,
                    ),
                )
            )

        doc_candidates.sort(key=lambda item: item[0], reverse=True)
        selected_doc_hits: list[tuple[tuple[float, int, int, int], DocSearchHit]] = []
        seen_section_keys: set[str] = set()
        for rkey, sec_key, hit in doc_candidates:
            if sec_key in seen_section_keys:
                continue
            seen_section_keys.add(sec_key)
            selected_doc_hits.append((rkey, hit))
            if len(selected_doc_hits) >= 2:
                break
        scored_hits.extend(selected_doc_hits)

    scored_hits.sort(key=lambda item: item[0], reverse=True)
    return [hit for _, hit in scored_hits[:limit]]
