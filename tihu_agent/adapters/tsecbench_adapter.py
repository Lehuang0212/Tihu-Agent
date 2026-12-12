"""TSecBench OpenAPI platform adapter (/openapi/v1/challenges lifecycle)."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

from config.settings import HintMode
from tihu_agent.adapters.base import (
    ChallengeCategory,
    ChallengeDifficulty,
    ChallengeInstance,
    ChallengeSpec,
    HintInfo,
    PlatformAdapter,
    SubmitResult,
)

_CATEGORY_ALIASES: dict[str, ChallengeCategory] = {
    "web": "web",
    "source_audit": "source_audit",
    "code": "source_audit",
    "binary": "binary_reverse",
    "reverse": "binary_reverse",
    "pwn": "binary_reverse",
    "binary_reverse": "binary_reverse",
    "lateral": "pentest_lateral_cloud",
    "cloud": "pentest_lateral_cloud",
    "pentest": "pentest_lateral_cloud",
    "pentest_lateral_cloud": "pentest_lateral_cloud",
    "social": "simulated_social",
    "simulated_social": "simulated_social",
    "agent": "agent_vs_agent",
    "agent_vs_agent": "agent_vs_agent",
}


class TSecBenchAdapter(PlatformAdapter):
    """HTTP adapter for TSecBench (/openapi/v1/challenges) gated by HINT_MODE."""

    def __init__(
        self,
        base_url: str,
        token: str = "",
        *,
        hint_mode: HintMode = "disabled",
        timeout_sec: float = 30.0,
        max_retries: int = 3,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.hint_mode = hint_mode
        self.timeout_sec = timeout_sec
        self.max_retries = max(1, max_retries)
        self._transport = transport

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        allow_404: bool = False,
    ) -> dict[str, Any] | list[Any] | None:
        if not self.base_url:
            raise ValueError("BENCHMARK_BASE_URL is required for TSecBenchAdapter.")
        url = f"{self.base_url}{path}"
        last_exc: Exception | None = None

        async with httpx.AsyncClient(timeout=self.timeout_sec, transport=self._transport) as client:
            for attempt in range(self.max_retries):
                try:
                    resp = await client.request(method, url, headers=self._headers(), json=json_body)
                    if allow_404 and resp.status_code == 404:
                        return None
                    if resp.status_code in (429, 500, 502, 503, 504):
                        raise httpx.HTTPStatusError(
                            f"Transient HTTP {resp.status_code}",
                            request=resp.request,
                            response=resp,
                        )
                    resp.raise_for_status()
                    if not resp.content:
                        return {}
                    return resp.json()
                except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPStatusError) as exc:
                    last_exc = exc
                    if attempt + 1 >= self.max_retries:
                        break
                    await asyncio.sleep(0.5 * (2**attempt))

        raise RuntimeError(f"TSecBench API {method} {path} failed: {last_exc}")

    @staticmethod
    def _normalize_category(raw_cat: str | None, tags: list[str]) -> ChallengeCategory:
        for candidate in [raw_cat or "", *tags]:
            norm = str(candidate).strip().lower()
            if norm in _CATEGORY_ALIASES:
                return _CATEGORY_ALIASES[norm]
        return "unknown"

    @staticmethod
    def _normalize_difficulty(raw_diff: str | None) -> ChallengeDifficulty:
        norm = str(raw_diff or "medium").strip().lower()
        if norm in ("easy", "medium", "hard"):
            return norm  # type: ignore[return-value]
        return "medium"

    async def list_challenges(self) -> list[ChallengeSpec]:
        raw = await self._request("GET", "/openapi/v1/challenges")
        if isinstance(raw, list):
            items = raw
        elif isinstance(raw, dict):
            items = raw.get("challenges") or raw.get("data") or raw.get("items") or []
        else:
            items = []

        specs: list[ChallengeSpec] = []
        for item in items:
            raw_tags = [str(t) for t in (item.get("tags") or [])]
            category = self._normalize_category(item.get("category"), raw_tags)
            specs.append(
                ChallengeSpec(
                    challenge_id=str(item.get("challenge_id") or item.get("id")),
                    title=str(item.get("title") or item.get("name") or ""),
                    description=str(item.get("description") or ""),
                    category=category,
                    tags=raw_tags,
                    difficulty=self._normalize_difficulty(item.get("difficulty")),
                    points=int(item.get("points") or item.get("score") or 100),
                    total_flags=int(item.get("total_flags") or item.get("flag_count") or 1),
                    target_url=item.get("target_url") or item.get("url"),
                    attachments=[str(a) for a in (item.get("attachments") or [])],
                    solved=bool(item.get("solved") or item.get("completed") or False),
                    metadata={k: v for k, v in item.items() if k not in ("description",)},
                )
            )
        return specs

    async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
        raw = await self._request("POST", f"/openapi/v1/challenges/{challenge_id}/start")
        data = raw if isinstance(raw, dict) else {}
        payload = data.get("data") if isinstance(data.get("data"), dict) else data
        return ChallengeInstance(
            challenge_id=challenge_id,
            instance_id=payload.get("instance_id") or payload.get("id"),
            target_url=payload.get("target_url") or payload.get("url") or payload.get("endpoint"),
            connection_info=dict(payload.get("connection_info") or payload.get("env") or {}),
            metadata=payload,
        )

    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        raw = await self._request(
            "POST",
            f"/openapi/v1/challenges/{challenge_id}/submit",
            json_body={"answer": answer},
        )
        data = raw if isinstance(raw, dict) else {}
        payload = data.get("data") if isinstance(data.get("data"), dict) else data
        accepted = bool(
            payload.get("accepted")
            if "accepted" in payload
            else payload.get("correct", payload.get("success", False))
        )
        completed = bool(
            payload.get("challenge_completed")
            if "challenge_completed" in payload
            else payload.get("completed", payload.get("solved", accepted))
        )
        return SubmitResult(
            accepted=accepted,
            challenge_completed=completed,
            score_delta=float(payload.get("score_delta") or payload.get("points") or 0.0),
            message=str(payload.get("message") or ""),
        )

    async def get_hint_info(self, challenge_id: str) -> HintInfo | None:
        if self.hint_mode == "disabled":
            return None
        raw = await self._request(
            "GET",
            f"/openapi/v1/challenges/{challenge_id}/hint",
            allow_404=True,
        )
        if not raw or not isinstance(raw, dict):
            return None
        payload = raw.get("data") if isinstance(raw.get("data"), dict) else raw
        if not payload:
            return None
        return HintInfo(
            hint_id=str(payload.get("hint_id") or f"hint-{challenge_id}"),
            cost_points=int(payload.get("cost_points") or payload.get("cost") or 0),
            unlocked=bool(payload.get("unlocked") or False),
            content=payload.get("content"),
        )

    async def unlock_hint(self, challenge_id: str) -> str:
        if self.hint_mode == "disabled":
            raise RuntimeError("Hint unlocking is disabled when HINT_MODE=disabled.")
        raw = await self._request("POST", f"/openapi/v1/challenges/{challenge_id}/hint/unlock")
        data = raw if isinstance(raw, dict) else {}
        payload = data.get("data") if isinstance(data.get("data"), dict) else data
        return str(payload.get("content") or payload.get("hint") or "")

    async def close_challenge(self, challenge_id: str) -> None:
        await self._request("POST", f"/openapi/v1/challenges/{challenge_id}/close")

    async def poll_injected_message(self) -> str | None:
        return None
