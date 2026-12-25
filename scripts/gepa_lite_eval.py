"""Standalone offline trajectory Pareto evaluator (dev/offline only).

Never imported by the Tihu-Agent runtime main loop. Evaluates trace JSONL files
across score, cost, token usage, latency, false submissions, and flags found.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from pydantic import BaseModel


class TrajectoryMetrics(BaseModel):
    """Summary metrics for a single evaluated run trajectory."""

    run_id: str
    score: float = 0.0
    cost_usd: float = 0.0
    tokens: int = 0
    duration_sec: float = 0.0
    false_submits: int = 0
    flags_found: int = 0


def is_pareto_dominated(a: TrajectoryMetrics, b: TrajectoryMetrics) -> bool:
    """Return True iff trajectory `a` is strictly dominated by `b`.

    Maximize: score, flags_found.
    Minimize: cost_usd, tokens, duration_sec, false_submits.
    """
    b_ge_all = (
        b.score >= a.score
        and b.flags_found >= a.flags_found
        and b.cost_usd <= a.cost_usd
        and b.tokens <= a.tokens
        and b.duration_sec <= a.duration_sec
        and b.false_submits <= a.false_submits
    )
    b_gt_any = (
        b.score > a.score
        or b.flags_found > a.flags_found
        or b.cost_usd < a.cost_usd
        or b.tokens < a.tokens
        or b.duration_sec < a.duration_sec
        or b.false_submits < a.false_submits
    )
    return b_ge_all and b_gt_any


def compute_pareto_frontier(items: list[TrajectoryMetrics]) -> list[TrajectoryMetrics]:
    """Return non-dominated trajectories sorted by descending score, ascending cost."""
    if not items:
        return []
    frontier: list[TrajectoryMetrics] = []
    for idx, cand in enumerate(items):
        dominated = any(
            idx != other_idx and is_pareto_dominated(cand, other)
            for other_idx, other in enumerate(items)
        )
        if not dominated:
            frontier.append(cand)
    frontier.sort(
        key=lambda m: (
            -m.score,
            -m.flags_found,
            m.cost_usd,
            m.tokens,
            m.duration_sec,
            m.false_submits,
            m.run_id,
        )
    )
    return frontier


def evaluate_trace_jsonl(path: Path) -> TrajectoryMetrics:
    """Aggregate a trace JSONL file into a `TrajectoryMetrics` record."""
    trace_path = Path(path)
    run_id = trace_path.stem
    score = 0.0
    cost_usd = 0.0
    tokens = 0
    duration_sec = 0.0
    false_submits = 0
    flags_found = 0
    seen_flags: set[str] = set()

    if not trace_path.is_file():
        return TrajectoryMetrics(run_id=run_id)

    for raw_line in trace_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue

        if rec.get("run_id"):
            run_id = str(rec["run_id"])

        if rec.get("score") is not None:
            try:
                score = max(score, float(rec["score"]))
            except (TypeError, ValueError):
                pass
        if rec.get("total_score") is not None:
            try:
                score = max(score, float(rec["total_score"]))
            except (TypeError, ValueError):
                pass

        for cost_key in ("cost_usd", "step_cost_usd"):
            if rec.get(cost_key) is not None:
                try:
                    cost_usd += float(rec[cost_key])
                except (TypeError, ValueError):
                    pass

        for tok_key in ("tokens", "total_tokens"):
            if rec.get(tok_key) is not None:
                try:
                    tokens += int(rec[tok_key])
                except (TypeError, ValueError):
                    pass
                break
        else:
            usage = rec.get("usage")
            if isinstance(usage, dict):
                try:
                    if usage.get("total_tokens") is not None:
                        tokens += int(usage["total_tokens"])
                    else:
                        tokens += int(usage.get("prompt_tokens") or 0) + int(
                            usage.get("completion_tokens") or 0
                        )
                except (TypeError, ValueError):
                    pass

        for dur_key in ("duration_sec", "elapsed_sec", "latency_sec"):
            if rec.get(dur_key) is not None:
                try:
                    duration_sec += float(rec[dur_key])
                except (TypeError, ValueError):
                    pass
                break

        event = str(rec.get("event") or rec.get("type") or "").lower()
        if rec.get("false_submit") is True or event in ("false_submit", "submit_rejected"):
            false_submits += 1
        if rec.get("false_submits") is not None:
            try:
                false_submits = max(false_submits, int(rec["false_submits"]))
            except (TypeError, ValueError):
                pass

        if rec.get("flags_found") is not None:
            try:
                flags_found = max(flags_found, int(rec["flags_found"]))
            except (TypeError, ValueError):
                pass
        flag_val = rec.get("flag") or rec.get("submitted_flag")
        if flag_val and rec.get("accepted", True):
            seen_flags.add(str(flag_val))

    if seen_flags:
        flags_found = max(flags_found, len(seen_flags))

    return TrajectoryMetrics(
        run_id=run_id,
        score=round(score, 6),
        cost_usd=round(cost_usd, 6),
        tokens=tokens,
        duration_sec=round(duration_sec, 4),
        false_submits=false_submits,
        flags_found=flags_found,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline Pareto frontier evaluator for Tihu-Agent trace JSONL files."
    )
    parser.add_argument(
        "traces",
        nargs="+",
        help="One or more trace JSONL paths to evaluate.",
    )
    parser.add_argument(
        "--frontier-only",
        action="store_true",
        default=False,
        help="Print only Pareto-optimal trajectories.",
    )
    args = parser.parse_args(argv)

    metrics = [evaluate_trace_jsonl(Path(p)) for p in args.traces]
    frontier = compute_pareto_frontier(metrics)
    payload = {
        "total_runs": len(metrics),
        "frontier_count": len(frontier),
        "frontier": [m.model_dump() for m in frontier],
    }
    if not args.frontier_only:
        payload["all_metrics"] = [m.model_dump() for m in metrics]
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
