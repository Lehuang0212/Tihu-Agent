"""Offline authoritative SQLite FTS5 knowledge-base compiler for Tihu-Agent (v1.0.0).

Strictly distills high-signal playbooks, advisories, payloads, and structured tool
commands into `prebuilt_kb.sqlite` while filtering out noisy historical CTF writeups.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sqlite3
import struct
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tihu_agent.evaluation.docs_index import (  # noqa: E402
    _SAFE_TOP_DOCS,
    _classify_doc_group,
    _create_fts5_table,
    _infer_category_mode,
    _quantize_embedding_int8,
    _split_markdown_chunks,
    _tokens_to_fts_text,
)

_DEFAULT_VECTOR_MODEL = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
_VECTOR_DIM = 384


def _validate_quantized_embedding(emb: Any, q_blob: bytes, expected_dim: int = _VECTOR_DIM) -> None:
    """Verify L2-normalized embedding has non-zero norm and int8 values in [-127, 127]."""
    norm_sq = sum(float(v) * float(v) for v in emb)
    if not math.isfinite(norm_sq) or norm_sq <= 0.0:
        raise ValueError(f"Embedding has invalid/zero L2 norm (norm_sq={norm_sq})")
    if len(q_blob) != expected_dim:
        raise ValueError(f"Quantized embedding length {len(q_blob)} != expected {expected_dim}")
    vals = struct.unpack(f"{expected_dim}b", q_blob)
    if any(v < -127 or v > 127 for v in vals):
        raise ValueError("Quantized embedding contains out-of-range int8 values outside [-127, 127]")
_INTRO_KEEP_KEYWORDS = (
    "fingerprint",
    "overview",
    "version",
    "cve-",
    "banner",
    "header",
    "endpoint",
    "default",
    "auth",
    "bypass",
    "port",
    "protocol",
    "指纹",
    "概览",
    "概述",
    "版本",
    "特征",
    "默认",
    "接口",
    "端口",
    "协议",
)

_MAX_ENTRY_CHARS = 1200
_NOISY_PATH_PARTS = (
    "writeup",
    "writeups",
    "write-up",
    "ctf大赛",
    "wp集合",
    "ctf_wp",
    "ctf-wp",
    "challenges_wp",
    "solutions",
)
_SKIP_SECTION_KEYWORDS = (
    "acknowledgement",
    "acknowledgment",
    "credit",
    "contributor",
    "reference",
    "sponsor",
    "table of contents",
    "installation",
    "setup",
    "changelog",
    "致谢",
    "参考资料",
    "目录",
    "环境安装",
)
_SANITIZE_RES = (
    re.compile(r"(?i)\b(?:flag|ctf|xben|tsec)\{[^}\r\n]{1,160}\}"),
    re.compile(
        r"\b(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?::\d{1,5})?\b"
    ),
)


def _clean_text(text: str, *, cap: int = _MAX_ENTRY_CHARS) -> str:
    cleaned = text.strip()
    for pat in _SANITIZE_RES:
        cleaned = pat.sub("[REDACTED]", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    if len(cleaned) > cap:
        cleaned = cleaned[: cap - 3].rstrip() + "..."
    return cleaned


def _is_noisy_path(rel_path: Path) -> bool:
    parts_low = [p.lower() for p in rel_path.parts]
    joined = "/".join(parts_low)
    for p in parts_low:
        if p in ("wp", "wps", "writeup", "writeups", "solutions"):
            return True
    if any(tok in joined for tok in _NOISY_PATH_PARTS):
        return True
    return False


def _parse_yaml_or_frontmatter(text: str) -> dict[str, Any] | None:
    stripped = text.lstrip()
    yaml_blob = text
    if stripped.startswith("---"):
        m = re.match(r"^---\s*\r?\n(.*?)\r?\n---", stripped, re.DOTALL)
        if m:
            yaml_blob = m.group(1)
    try:
        loaded = yaml.safe_load(yaml_blob)
        return loaded if isinstance(loaded, dict) else None
    except Exception:
        return None


def _extract_nuclei_entry(path: Path, rel_doc_id: str) -> tuple[str, str, str, str, str] | None:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None
    if not isinstance(data, dict) or "info" not in data:
        return None
    tpl_id = str(data.get("id") or path.stem).strip()
    info = data.get("info")
    if not isinstance(info, dict):
        return None
    name = str(info.get("name") or tpl_id).strip()
    severity = str(info.get("severity") or "unknown").strip().lower()
    tags_raw = info.get("tags") or []
    tags = (
        [t.strip() for t in tags_raw.split(",") if t.strip()]
        if isinstance(tags_raw, str)
        else [str(t).strip() for t in tags_raw if str(t).strip()]
    )
    classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
    cve_ids = classification.get("cve-id") or []
    if isinstance(cve_ids, str):
        cve_ids = [cve_ids]
    metadata = info.get("metadata") if isinstance(info.get("metadata"), dict) else {}
    product = str(metadata.get("product") or metadata.get("vendor") or "").strip()

    http_blocks = data.get("http") or data.get("requests") or []
    paths_collected: list[str] = []
    matcher_words: list[str] = []
    if isinstance(http_blocks, list):
        for blk in http_blocks[:4]:
            if not isinstance(blk, dict):
                continue
            for p_item in (blk.get("path") or [])[:4]:
                paths_collected.append(str(p_item).replace("{{BaseURL}}", "").strip() or "/")
            for raw_req in (blk.get("raw") or [])[:2]:
                first_ln = str(raw_req).splitlines()[0] if str(raw_req).splitlines() else ""
                if first_ln:
                    paths_collected.append(first_ln[:100])
            for mat in (blk.get("matchers") or [])[:4]:
                if isinstance(mat, dict):
                    for w in (mat.get("words") or mat.get("regex") or [])[:4]:
                        matcher_words.append(str(w)[:60])

    # Filter low-signal purely informational templates with neither CVE nor path/product fingerprint
    is_cve = tpl_id.lower().startswith("cve-") or bool(cve_ids)
    has_tech_tag = any(t.lower() in {"cve", "rce", "sqli", "ssrf", "lfi", "ssti", "xss", "auth-bypass", "panel"} for t in tags)
    if severity == "info" and not is_cve and not product and not has_tech_tag:
        return None

    parts = [f"[{tpl_id}] {name} (severity={severity})"]
    if product:
        parts.append(f"product={product}")
    if cve_ids:
        parts.append(f"cve={','.join(str(x) for x in cve_ids[:4])}")
    if tags:
        parts.append(f"tags={','.join(tags[:8])}")
    if paths_collected:
        parts.append(f"paths={'; '.join(dict.fromkeys(paths_collected[:5]))}")
    if matcher_words:
        parts.append(f"matchers={'; '.join(dict.fromkeys(matcher_words[:5]))}")

    summary = _clean_text(" | ".join(parts))
    return (rel_doc_id, "advisory", f"{tpl_id}: {name}", summary, "YAML")


def _extract_command_tool_entry(path: Path, rel_doc_id: str, source_tag: str) -> tuple[str, str, str, str, str] | None:
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    data = _parse_yaml_or_frontmatter(raw)
    if not isinstance(data, dict):
        return None

    tool_name = str(data.get("Name") or data.get("name") or path.stem).strip()
    desc = str(data.get("Description") or data.get("description") or "").strip()
    lines: list[str] = [f"[{source_tag}] {tool_name}" + (f": {desc}" if desc else "")]

    # GTFOBins: functions: {shell: [{code: ...}], suid: [{code: ...}]}
    functions = data.get("functions")
    if isinstance(functions, dict):
        for fn_name, entries in list(functions.items())[:8]:
            if isinstance(entries, list):
                for ent in entries[:2]:
                    if isinstance(ent, dict) and ent.get("code"):
                        code_line = " ".join(str(ent["code"]).splitlines())[:220]
                        lines.append(f"- {fn_name}: {code_line}")
    # WADComs: command / services
    if data.get("command"):
        lines.append(f"- command: {' '.join(str(data['command']).splitlines())[:300]}")
    if data.get("services"):
        lines.append(f"- services: {data['services']}")
    # LOLBAS: Commands list
    commands = data.get("Commands") or data.get("commands")
    if isinstance(commands, list):
        for cmd_obj in commands[:6]:
            if isinstance(cmd_obj, dict):
                c_txt = str(cmd_obj.get("Command") or cmd_obj.get("command") or "").strip()
                c_desc = str(cmd_obj.get("Description") or "").strip()
                c_use = str(cmd_obj.get("Usecase") or cmd_obj.get("Category") or "").strip()
                if c_txt:
                    lines.append(f"- [{c_use or 'exec'}] {c_txt[:220]}" + (f" ({c_desc[:100]})" if c_desc else ""))

    if len(lines) <= 1 and not desc:
        return None
    body = _clean_text("\n".join(lines))
    return (rel_doc_id, "payload", f"{source_tag}: {tool_name}", body, "YAML")


def _intro_has_high_signal(text: str) -> bool:
    low = text.lower()
    return any(kw in low for kw in _INTRO_KEEP_KEYWORDS)


def _extract_h1_heading(lines: list[str]) -> str:
    in_fence = False
    for line in lines:
        stripped = line.lstrip()
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if line.startswith("# ") and not line.startswith("## "):
            return line[2:].strip()
    return ""


def _derive_product_tags(doc_id: str, title: str = "", content: str = "") -> tuple[str, list[str]]:
    """Deterministically derive (domain_group, product_tags) from doc path and text."""
    base = doc_id.split("#", 1)[0].strip()
    domain_group = _classify_doc_group(base.lower())
    parts = [p for p in base.replace("\\", "/").split("/") if p]
    tags: list[str] = []
    if parts:
        if parts[0].lower() == "community" and len(parts) > 1:
            tags.append(parts[1])
        stem = Path(parts[-1]).stem
        if stem and stem.lower() not in ("readme", "index"):
            tags.append(stem)
        elif len(parts) >= 2:
            tags.append(parts[-2])
    # Extract CVE ids from title/doc_id
    for m in re.findall(r"(?i)cve-\d{4}-\d+", f"{doc_id} {title}"):
        tags.append(m.upper())
    # Extract explicit product=... from nuclei-style summary
    pm = re.search(r"\bproduct=([^|\n]+)", content)
    if pm:
        prod_val = pm.group(1).strip()
        if prod_val:
            tags.append(prod_val)
    deduped = list(dict.fromkeys(t.strip() for t in tags if t and t.strip()))[:8]
    return domain_group, deduped


def _format_breadcrumb_title(
    *,
    domain_group: str,
    product_label: str,
    h1: str,
    h2: str,
) -> str:
    """Build deterministic Contextual Retrieval breadcrumb title."""
    clean_h1 = h1.lstrip("#").strip()
    clean_h2 = h2.lstrip("#").strip()
    if clean_h2.startswith("[") and " | " in clean_h2 and "]" in clean_h2:
        return clean_h2
    heading_chain = ""
    if clean_h1 and clean_h2 and clean_h1.lower() not in clean_h2.lower():
        heading_chain = f"{clean_h1} > {clean_h2}"
    else:
        heading_chain = clean_h2 or clean_h1
    parts = [domain_group or "generic"]
    if product_label:
        parts.append(product_label)
    if heading_chain:
        parts.append(heading_chain)
    return f"[{' | '.join(parts)}]"


def _extract_markdown_sections(
    path: Path,
    rel_doc_id: str,
    *,
    category_mode: str,
) -> list[tuple[str, str, str, str, str]]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    lines = text.splitlines()
    # Split cleanly on ## or ### if doc lacks ## headings
    chunks = _split_markdown_chunks(lines)
    if len(chunks) <= 1 and any(ln.startswith("### ") for ln in lines):
        pseudo = [("## " + ln[4:]) if ln.startswith("### ") else ln for ln in lines]
        chunks = _split_markdown_chunks(pseudo)

    results: list[tuple[str, str, str, str, str]] = []
    seen_spans: set[str] = set()
    for s_line, e_line, heading, chunk, is_intro in chunks:
        if is_intro and len(chunks) > 1 and not _intro_has_high_signal(chunk):
            continue
        h_low = heading.lower()
        if any(skip in h_low for skip in _SKIP_SECTION_KEYWORDS):
            continue
        cleaned = _clean_text(chunk)
        if len(cleaned) < 24:
            continue
        span = f"L{s_line}-L{e_line}"
        if span in seen_spans:
            continue
        seen_spans.add(span)
        if path.stem.lower() == "readme":
            parent_name = path.parent.name.strip()
            if heading:
                title = (
                    heading
                    if (not parent_name or parent_name.lower() in heading.lower())
                    else f"{parent_name}: {heading}"
                )
            else:
                title = parent_name or path.stem
        else:
            title = heading or path.stem
        results.append((rel_doc_id, category_mode, title, cleaned, span))
    return results


def build_offline_kb(
    *,
    kb_dir: Path,
    output_path: Path,
    project_root: Path | None = None,
    prompts_dir: Path | None = None,
    sources_dir: Path | None = None,
    corpus_version: str = "v1.0.0",
    max_size_mb: float = 120.0,
    with_vectors: bool = False,
    vector_model: str = _DEFAULT_VECTOR_MODEL,
) -> dict[str, Any]:
    """Compile local KB + optional external authoritative repos into `prebuilt_kb.sqlite`."""
    root = (project_root or REPO_ROOT).resolve()
    resolved_kb = Path(kb_dir).resolve()
    resolved_prompts = (
        Path(prompts_dir).resolve() if prompts_dir is not None else (root / "tihu_agent" / "prompts").resolve()
    )
    out = Path(output_path).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = out.with_suffix(".sqlite.tmp")
    if tmp_out.exists():
        tmp_out.unlink()

    rows: list[tuple[str, str, str, str, str, str, int, int, str, int]] = []
    vec_meta_rows: list[tuple[str, str, str, str, str, str]] = []
    doc_meta_map: dict[str, tuple[str, list[str]]] = {}
    doc_headings_map: dict[str, list[str]] = {}
    mode_counts: Counter[str] = Counter()
    skipped_noisy = 0

    def _add_row(
        *,
        doc_id: str,
        category_mode: str,
        title: str,
        content: str,
        span: str,
        source_priority: int,
        is_community: int,
        revision: str,
        is_intro: int = 0,
        h1_heading: str = "",
    ) -> None:
        domain_group, tags = _derive_product_tags(doc_id, title, content)
        existing_meta = doc_meta_map.get(doc_id)
        if existing_meta is None:
            doc_meta_map[doc_id] = (domain_group, list(tags))
        else:
            merged_tags = list(dict.fromkeys([*existing_meta[1], *tags]))[:16]
            doc_meta_map[doc_id] = (existing_meta[0] or domain_group, merged_tags)
        clean_h2 = title.lstrip("#").strip()
        if clean_h2:
            hlist = doc_headings_map.setdefault(doc_id, [])
            if clean_h2 not in hlist and len(hlist) < 20:
                hlist.append(clean_h2)
        product_label = tags[0] if tags else Path(doc_id).stem
        breadcrumb_title = _format_breadcrumb_title(
            domain_group=domain_group,
            product_label=product_label,
            h1=h1_heading,
            h2=title,
        )
        rows.append(
            (
                doc_id,
                category_mode,
                breadcrumb_title,
                content,
                _tokens_to_fts_text(f"{breadcrumb_title} {content}", doc_id=doc_id),
                span,
                source_priority,
                is_community,
                revision,
                is_intro,
            )
        )
        if with_vectors:
            vec_meta_rows.append((doc_id, span, category_mode, domain_group, breadcrumb_title, content))
        mode_counts[category_mode] += 1

    # 1. Self-authored authoritative KB (`tihu_agent/kb/*.md`), Prompts, and top docs
    local_sources: list[tuple[str, Path, bool, bool]] = []
    seen_files: set[Path] = set()
    if resolved_kb.is_dir():
        for md in sorted(resolved_kb.rglob("*.md")):
            rmd = md.resolve()
            if rmd in seen_files or not rmd.is_relative_to(resolved_kb):
                continue
            seen_files.add(rmd)
            try:
                rel = rmd.relative_to(root).as_posix()
            except ValueError:
                rel = f"kb/{rmd.relative_to(resolved_kb).as_posix()}"
            local_sources.append((rel, rmd, True, False))
    if resolved_prompts.is_dir():
        for md in sorted(resolved_prompts.rglob("*.md")):
            rmd = md.resolve()
            if rmd in seen_files or not rmd.is_relative_to(resolved_prompts):
                continue
            seen_files.add(rmd)
            try:
                rel = rmd.relative_to(root).as_posix()
            except ValueError:
                rel = f"prompts/{rmd.relative_to(resolved_prompts).as_posix()}"
            local_sources.append((rel, rmd, False, True))
    for doc_name in _SAFE_TOP_DOCS:
        p = (root / doc_name).resolve()
        if p.is_file() and p not in seen_files and p.is_relative_to(root):
            seen_files.add(p)
            local_sources.append((doc_name, p, False, False))

    for doc_id, path, is_kb, is_prompt in local_sources:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        file_lines = text.splitlines()
        h1_heading = _extract_h1_heading(file_lines)
        file_rev = f"{corpus_version}:{hashlib.sha256(text.encode('utf-8')).hexdigest()[:10]}"
        cat_mode = _infer_category_mode(doc_id, is_kb, is_prompt)
        src_prio = 1 if is_kb else 2
        seen_spans: set[str] = set()
        for s_line, e_line, heading, chunk, is_intro in _split_markdown_chunks(file_lines):
            span_str = f"L{s_line}-L{e_line}"
            if span_str in seen_spans:
                continue
            seen_spans.add(span_str)
            _add_row(
                doc_id=doc_id,
                category_mode=cat_mode,
                title=heading,
                content=chunk,
                span=span_str,
                source_priority=src_prio,
                is_community=0,
                revision=file_rev,
                is_intro=1 if is_intro else 0,
                h1_heading=h1_heading,
            )

    # 2. Optional distilled external authoritative repositories
    if sources_dir is not None and Path(sources_dir).is_dir():
        sroot = Path(sources_dir).resolve()
        for fpath in sorted(sroot.rglob("*")):
            try:
                rfpath = fpath.resolve()
            except OSError:
                continue
            if not rfpath.is_relative_to(sroot):
                skipped_noisy += 1
                continue
            if not rfpath.is_file():
                continue
            rel = fpath.relative_to(sroot)
            rel_posix = rel.as_posix()
            rel_low = rel_posix.lower()
            parts_low = [p.lower() for p in rel.parts]
            top_repo = parts_low[0] if parts_low else ""

            if _is_noisy_path(rel):
                skipped_noisy += 1
                continue

            suffix = fpath.suffix.lower()
            if "nuclei" in top_repo:
                if suffix not in (".yml", ".yaml"):
                    continue
                entry = _extract_nuclei_entry(fpath, f"community/{rel_posix}")
                if entry is not None:
                    _add_row(
                        doc_id=entry[0],
                        category_mode=entry[1],
                        title=entry[2],
                        content=entry[3],
                        span=entry[4],
                        source_priority=3,
                        is_community=1,
                        revision=f"community:{corpus_version}",
                    )
                continue

            if any(k in top_repo for k in ("gtfobins", "wadcoms", "lolbas")):
                if suffix not in (".yml", ".yaml", ".md"):
                    continue
                tag = (
                    "GTFOBins"
                    if "gtfobins" in top_repo
                    else ("WADComs" if "wadcoms" in top_repo else "LOLBAS")
                )
                entry = _extract_command_tool_entry(fpath, f"community/{rel_posix}", tag)
                if entry is not None:
                    _add_row(
                        doc_id=entry[0],
                        category_mode=entry[1],
                        title=entry[2],
                        content=entry[3],
                        span=entry[4],
                        source_priority=3,
                        is_community=1,
                        revision=f"community:{corpus_version}",
                    )
                continue

            if "des-ctf-knowledge" in rel_low:
                # Strictly ingest ONLY the `techniques` cards; skip everything else (e.g., WPs)
                if "techniques" not in parts_low:
                    skipped_noisy += 1
                    continue
                if suffix == ".md":
                    for ent in _extract_markdown_sections(fpath, f"community/{rel_posix}", category_mode="technique"):
                        _add_row(
                            doc_id=ent[0],
                            category_mode=ent[1],
                            title=ent[2],
                            content=ent[3],
                            span=ent[4],
                            source_priority=3,
                            is_community=1,
                            revision=f"community:{corpus_version}",
                        )
                continue

            if any(k in top_repo for k in ("payloadsallthethings", "hacktricks", "ctf-wiki")):
                if suffix != ".md":
                    continue
                fname_low = fpath.name.lower()
                if fname_low in ("summary.md", "contributing.md") or (
                    fname_low == "readme.md" and len(rel.parts) <= 2
                ):
                    continue
                if "ctf-wiki" in top_repo and not any(
                    sec in parts_low for sec in ("pwn", "reverse", "crypto", "web", "misc", "docs")
                ):
                    continue
                c_mode = "payload" if "payloadsallthethings" in top_repo else "technique"
                for ent in _extract_markdown_sections(fpath, f"community/{rel_posix}", category_mode=c_mode):
                    _add_row(
                        doc_id=ent[0],
                        category_mode=ent[1],
                        title=ent[2],
                        content=ent[3],
                        span=ent[4],
                        source_priority=3,
                        is_community=1,
                        revision=f"community:{corpus_version}",
                    )

    vectors_built = False
    vector_norm_checked = False
    vector_warning: str | None = None
    vector_count = 0

    conn = sqlite3.connect(str(tmp_out))
    try:
        _create_fts5_table(conn, "kb_fts")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS kb_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS kb_doc_meta ("
            "doc_id TEXT PRIMARY KEY, domain_group TEXT, product_tags TEXT)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS kb_toc ("
            "doc_id TEXT PRIMARY KEY, domain_group TEXT, summary_headings TEXT)"
        )
        if rows:
            conn.executemany(
                "INSERT INTO kb_fts (doc_id, category_mode, title, content, search_tokens, span, "
                "source_priority, is_community, revision, is_intro) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
        if doc_meta_map:
            conn.executemany(
                "INSERT OR REPLACE INTO kb_doc_meta (doc_id, domain_group, product_tags) VALUES (?, ?, ?)",
                [
                    (d_id, d_grp, json.dumps(d_tags, ensure_ascii=False))
                    for d_id, (d_grp, d_tags) in sorted(doc_meta_map.items())
                ],
            )
            conn.executemany(
                "INSERT OR REPLACE INTO kb_toc (doc_id, domain_group, summary_headings) VALUES (?, ?, ?)",
                [
                    (
                        d_id,
                        d_grp,
                        json.dumps(doc_headings_map.get(d_id, []), ensure_ascii=False),
                    )
                    for d_id, (d_grp, _) in sorted(doc_meta_map.items())
                ],
            )

        if with_vectors and vec_meta_rows:
            try:
                import sqlite_vec  # type: ignore[import-untyped]
                from fastembed import TextEmbedding  # type: ignore[import-untyped]
            except ImportError as exc:
                vector_warning = (
                    f"Skipping vector index (--with-vectors): missing optional dependency ({exc}). "
                    "Tier 1 FTS5 KB build completed normally."
                )
                print(f"[build_offline_kb] WARNING: {vector_warning}", file=sys.stderr)
            else:
                try:
                    conn.enable_load_extension(True)
                    try:
                        sqlite_vec.load(conn)
                    finally:
                        conn.enable_load_extension(False)
                    conn.execute(
                        f"CREATE VIRTUAL TABLE IF NOT EXISTS kb_vec USING vec0(embedding int8[{_VECTOR_DIM}] distance_metric=cosine)"
                    )
                    conn.execute(
                        "CREATE TABLE IF NOT EXISTS kb_vec_map ("
                        "rowid INTEGER PRIMARY KEY, doc_id TEXT, span TEXT, mode TEXT, "
                        "domain_group TEXT, title TEXT, content TEXT, challenge_id TEXT)"
                    )
                    cache_dir = os.environ.get("FASTEMBED_CACHE_PATH", "").strip() or None
                    embed_kwargs: dict[str, Any] = {
                        "model_name": vector_model,
                        "threads": max(1, os.cpu_count() or 2),
                    }
                    if cache_dir:
                        embed_kwargs["cache_dir"] = cache_dir
                    if os.environ.get("HF_HUB_OFFLINE", "").strip().lower() in ("1", "true"):
                        embed_kwargs["local_files_only"] = True
                    try:
                        embedder = TextEmbedding(**embed_kwargs)
                    except TypeError:
                        embed_kwargs.pop("local_files_only", None)
                        embedder = TextEmbedding(**embed_kwargs)
                    use_e5_prefix = "e5" in vector_model.lower()
                    passages = [
                        (f"passage: {title}\n{content[:512]}" if use_e5_prefix else f"{title}\n{content[:512]}")
                        for _, _, _, _, title, content in vec_meta_rows
                    ]
                    batch_size = 128
                    rowid_seq = 1
                    total_inserted = 0
                    for start in range(0, len(passages), batch_size):
                        batch_texts = passages[start : start + batch_size]
                        batch_meta = vec_meta_rows[start : start + batch_size]
                        embs = list(embedder.embed(batch_texts, batch_size=batch_size))
                        vec_batch: list[tuple[int, bytes]] = []
                        map_batch: list[tuple[int, str, str, str, str, str, str, str]] = []
                        for emb, meta in zip(embs, batch_meta):
                            q_blob = _quantize_embedding_int8(emb)
                            _validate_quantized_embedding(emb, q_blob, expected_dim=_VECTOR_DIM)
                            d_id, sp, cm, dg, ttl, cnt = meta
                            vec_batch.append((rowid_seq, q_blob))
                            map_batch.append((rowid_seq, d_id, sp, cm, dg, ttl, cnt[:1600], ""))
                            rowid_seq += 1
                        conn.executemany(
                            "INSERT INTO kb_vec (rowid, embedding) VALUES (?, vec_int8(?))",
                            vec_batch,
                        )
                        conn.executemany(
                            "INSERT INTO kb_vec_map (rowid, doc_id, span, mode, domain_group, title, content, challenge_id) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            map_batch,
                        )
                        total_inserted += len(vec_batch)
                    vector_count = total_inserted
                    vector_norm_checked = True
                    vectors_built = True
                except Exception as exc:
                    vector_warning = (
                        f"Vector index build failed ({type(exc).__name__}: {exc}); "
                        "falling back to Tier 1 FTS5 DB."
                    )
                    print(f"[build_offline_kb] WARNING: {vector_warning}", file=sys.stderr)

        meta_items = [
            ("corpus_version", corpus_version),
            ("total_entries", str(len(rows))),
            ("mode_counts", json.dumps(dict(mode_counts), sort_keys=True)),
        ]
        if vectors_built:
            meta_items.extend(
                [
                    ("vector_model", vector_model),
                    ("vector_dim", str(_VECTOR_DIM)),
                    ("vector_count", str(vector_count)),
                    ("vector_metric", "cosine"),
                    ("vector_norm_checked", "true" if vector_norm_checked else "false"),
                ]
            )
        conn.executemany(
            "INSERT OR REPLACE INTO kb_meta (key, value) VALUES (?, ?)",
            meta_items,
        )
        conn.execute("INSERT INTO kb_fts(kb_fts) VALUES('optimize')")
        conn.commit()
    finally:
        conn.close()

    size_bytes = tmp_out.stat().st_size
    max_bytes = int(float(max_size_mb) * 1024 * 1024)
    if size_bytes > max_bytes:
        tmp_out.unlink(missing_ok=True)
        raise RuntimeError(
            f"Compiled KB exceeds size budget: {size_bytes} bytes > {max_bytes} bytes ({max_size_mb} MB)"
        )
    tmp_out.replace(out)

    result: dict[str, Any] = {
        "output": str(out),
        "corpus_version": corpus_version,
        "total_entries": len(rows),
        "size_bytes": size_bytes,
        "by_mode": dict(mode_counts),
        "skipped_noisy_files": skipped_noisy,
        "vectors_built": vectors_built,
        "vector_count": vector_count,
    }
    if vector_warning is not None:
        result["vector_warning"] = vector_warning
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compile offline FTS5 prebuilt_kb.sqlite for Tihu-Agent.")
    parser.add_argument("--kb-dir", default=str(REPO_ROOT / "tihu_agent" / "kb"))
    parser.add_argument("--prompts-dir", default=None)
    parser.add_argument("--project-root", default=str(REPO_ROOT))
    parser.add_argument("--sources-dir", default=None)
    parser.add_argument("--output", default=str(REPO_ROOT / "tihu_agent" / "kb" / "prebuilt_kb.sqlite"))
    parser.add_argument("--corpus-version", default="v1.0.0")
    parser.add_argument("--max-db-mb", "--max-size-mb", dest="max_db_mb", type=float, default=120.0)
    parser.add_argument("--with-vectors", action="store_true", default=False)
    parser.add_argument("--vector-model", default=_DEFAULT_VECTOR_MODEL)
    args = parser.parse_args(argv)

    stats = build_offline_kb(
        kb_dir=Path(args.kb_dir),
        output_path=Path(args.output),
        project_root=Path(args.project_root),
        prompts_dir=Path(args.prompts_dir) if args.prompts_dir else None,
        sources_dir=Path(args.sources_dir) if args.sources_dir else None,
        corpus_version=args.corpus_version,
        max_size_mb=args.max_db_mb,
        with_vectors=bool(args.with_vectors),
        vector_model=str(args.vector_model),
    )
    print(json.dumps(stats, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
