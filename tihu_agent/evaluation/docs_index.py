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
) -> list[tuple[str, Path]]:
    docs: list[tuple[str, Path]] = []
    seen: set[Path] = set()
    for name in _SAFE_TOP_DOCS:
        p = (project_root / name).resolve()
        if p.is_file() and p not in seen:
            seen.add(p)
            docs.append((name, p))
    for folder, prefix in (
        (kb_dir or (project_root / "tihu_agent" / "kb"), "kb"),
        (project_root / "tihu_agent" / "prompts", "prompts"),
    ):
        resolved_folder = Path(folder).resolve()
        if resolved_folder.is_dir():
            for md in sorted(resolved_folder.rglob("*.md")):
                rmd = md.resolve()
                if rmd in seen:
                    continue
                seen.add(rmd)
                try:
                    rel = rmd.relative_to(project_root).as_posix()
                except ValueError:
                    rel = f"{prefix}/{rmd.relative_to(resolved_folder).as_posix()}"
                docs.append((rel, rmd))
    return docs


def search_docs(
    query: str,
    *,
    corpus_version: str = "v0.4",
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
    hits: list[DocSearchHit] = []
    for doc_id, path in _collect_safe_doc_files(root, kb_dir=kb_dir):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        file_rev = f"{corpus_version}:{hashlib.sha256(text.encode('utf-8')).hexdigest()[:10]}"
        lines = text.splitlines()
        best_score = 0.0
        best_span = "L1-L1"
        best_snippet = ""

        # Sliding 8-line paragraph window
        step = 4
        for start in range(0, max(1, len(lines)), step):
            end = min(len(lines), start + 8)
            chunk = "\n".join(lines[start:end])
            c_tokens = _tokenize(chunk)
            overlap = len(q_tokens & c_tokens)
            if overlap == 0:
                continue
            score = float(overlap) / (len(q_tokens) ** 0.5)
            if score > best_score:
                best_score = score
                best_span = f"L{start + 1}-L{end}"
                best_snippet = chunk[:400]

        if best_score > 0:
            hits.append(
                DocSearchHit(
                    doc_id=doc_id,
                    revision=file_rev,
                    span=best_span,
                    score=round(best_score, 4),
                    snippet=best_snippet,
                )
            )

    hits.sort(key=lambda h: h.score, reverse=True)
    return hits[:limit]
