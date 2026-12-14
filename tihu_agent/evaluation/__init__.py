"""Read-only evaluation, documentation search, and Advisor review modules (v0.3)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from tihu_agent.evaluation.docs_index import DocSearchHit, search_docs

if TYPE_CHECKING:
    from tihu_agent.evaluation.review import AdvisorReview, ReviewVerdict

__all__ = [
    "AdvisorReview",
    "DocSearchHit",
    "ReviewVerdict",
    "search_docs",
]


def __getattr__(name: str) -> Any:
    if name in ("AdvisorReview", "ReviewVerdict"):
        from tihu_agent.evaluation import review

        return getattr(review, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
