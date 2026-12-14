"""Read-only project specification and skill guide search (strictly excludes secrets/traces/answers)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from pydantic import BaseModel

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
_SAFE_TOP_DOCS = ("README.md", "Global-Plan.md", "CHALLENGES_API.md", "SDK_API.md")
_TOKEN_RE = re.compile(r"[a-zA-Z0-9_]{2,}|[\u4e00-\u9fff]{2,}")


class DocSearchHit(BaseModel):
    """Structured read-only documentation match with provenance."""

    doc_id: str
    revision: str
    span: str
    score: float
    snippet: str


def _tokenize(text: str) -> set[str]:
    tokens: set[str] = set()
    for m in _TOKEN_RE.findall(text.lower()):
        tokens.add(m)
        if re.match(r"^[\u4e00-\u9fff]{3,}$", m):
            for i in range(len(m) - 1):
                tokens.add(m[i : i + 2])
    return tokens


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

    Ignores `## ` lines inside fenced code blocks (``` or ~~~).
    Returns list of (start_1idx, end_1idx, heading_line, chunk_text, is_intro).
    """
    h2_indices: list[int] = []
    fence_marker: str | None = None
    for i, line in enumerate(lines):
        stripped = line.lstrip()
        if fence_marker is None:
            if stripped.startswith("```"):
                fence_marker = "```"
                continue
            if stripped.startswith("~~~"):
                fence_marker = "~~~"
                continue
        else:
            if stripped.startswith(fence_marker):
                fence_marker = None
            continue
        if line.startswith("## "):
            h2_indices.append(i)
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
    corpus_version: str = "v0.5",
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

    root = (project_root or PROJECT_ROOT).resolve()
    scored_hits: list[tuple[tuple[float, int, int, int], DocSearchHit]] = []
    for doc_id, path, is_kb, is_prompt in _collect_safe_doc_files(root, kb_dir=kb_dir):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        file_rev = f"{corpus_version}:{hashlib.sha256(text.encode('utf-8')).hexdigest()[:10]}"
        lines = text.splitlines()

        best_key: tuple[float, int, int, int] | None = None
        best_span = "L1-L1"
        best_snippet = ""

        for s_line, e_line, heading, chunk, is_intro in _split_markdown_chunks(lines):
            c_tokens = _tokenize(chunk)
            matched = q_tokens & c_tokens
            overlap = len(matched)
            if overlap == 0:
                continue

            h_tokens = _tokenize(heading) if heading else set()
            heading_hits = len(q_tokens & h_tokens)
            chunk_low = chunk.lower()
            tf_hits = sum(chunk_low.count(tok) for tok in matched)

            score = float(overlap) / (len(q_tokens) ** 0.5)
            score += 1.5 * float(heading_hits)
            score += min(0.8, 0.08 * float(tf_hits))
            if is_intro:
                score *= 0.5
            if is_kb:
                score *= 1.5
            elif is_prompt:
                score *= 1.1

            rank_key = (round(score, 6), overlap, tf_hits, 1 if is_kb else 0)
            if best_key is None or rank_key > best_key:
                best_key = rank_key
                best_span = f"L{s_line}-L{e_line}"
                cap = 1200 if is_kb else 800
                best_snippet = _extract_keyword_centered_snippet(
                    chunk, heading, matched, query, cap
                )

        if best_key is not None:
            scored_hits.append(
                (
                    best_key,
                    DocSearchHit(
                        doc_id=doc_id,
                        revision=file_rev,
                        span=best_span,
                        score=round(best_key[0], 4),
                        snippet=best_snippet,
                    ),
                )
            )

    scored_hits.sort(key=lambda item: item[0], reverse=True)
    return [hit for _, hit in scored_hits[:limit]]
