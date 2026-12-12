"""TSecBench OpenAPI platform adapter (/openapi/v1/challenges lifecycle)."""

from __future__ import annotations

import asyncio
import sys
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
    "intranet": "pentest_lateral_cloud",
    "social": "simulated_social",
    "simulated_social": "simulated_social",
    "agent": "agent_vs_agent",
    "agent_vs_agent": "agent_vs_agent",
}


def normalize_benchmark_base_url(raw_url: str) -> str:
    """Strip trailing slashes and optional '/openapi/v1' suffix to prevent double prefixing."""
    cleaned = raw_url.strip().rstrip("/")
    if cleaned.endswith("/openapi/v1"):
        cleaned = cleaned[: -len("/openapi/v1")].rstrip("/")
    return cleaned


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
        self.base_url = normalize_benchmark_base_url(base_url)
        self.token = token.strip()
        self.hint_mode = hint_mode
        self.timeout_sec = timeout_sec
        self.max_retries = max(1, max_retries)
        self._transport = transport
        self.last_request_url: str = ""
        self.last_status_code: int | None = None
        self.last_response_snippet: str = ""
        self.last_sample_keys: list[str] = []

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
            headers["BENCHMARK_TOKEN"] = self.token
        return headers

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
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
                    resp = await client.request(
                        method,
                        url,
                        headers=self._headers(),
                        params=params,
                        json=json_body,
                    )
                    self.last_request_url = str(resp.url)
                    self.last_status_code = resp.status_code
                    snippet = resp.text[:500]
                    self.last_response_snippet = snippet

                    if allow_404 and resp.status_code == 404:
                        return None
                    if resp.status_code in (429, 500, 502, 503, 504):
                        print(
                            f"[tsecbench_http_retry] method={method} url={resp.url} "
                            f"status={resp.status_code} body={snippet}",
                            file=sys.stderr,
                            flush=True,
                        )
                        raise httpx.HTTPStatusError(
                            f"Transient HTTP {resp.status_code} at {resp.url}: {snippet}",
                            request=resp.request,
                            response=resp,
                        )
                    if 400 <= resp.status_code < 500:
                        msg = (
                            f"TSecBench API HTTP {resp.status_code} "
                            f"method={method} url={resp.url} body={snippet}"
                        )
                        print(f"[tsecbench_http_error] {msg}", file=sys.stderr, flush=True)
                        raise RuntimeError(msg)

                    if not resp.content:
                        return {}
                    return resp.json()
                except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPStatusError) as exc:
                    last_exc = exc
                    if attempt + 1 >= self.max_retries:
                        break
                    await asyncio.sleep(0.5 * (2**attempt))

        err_msg = (
            f"TSecBench API {method} {self.last_request_url or url} failed after "
            f"{self.max_retries} attempts: {last_exc}"
        )
        print(f"[tsecbench_http_error] {err_msg}", file=sys.stderr, flush=True)
        raise RuntimeError(err_msg)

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

    @staticmethod
    def _extract_target_and_connection(payload: dict[str, Any]) -> tuple[str | None, dict[str, Any]]:
        target_url = (
            payload.get("target_url")
            or payload.get("url")
            or payload.get("endpoint")
            or payload.get("address")
        )
        conn_info: dict[str, Any] = {}
        for key in ("connection_info", "env", "containers", "services"):
            val = payload.get(key)
            if isinstance(val, dict):
                conn_info.update(val)
            elif val is not None:
                conn_info[key] = val

        for scalar_key in ("ip", "host", "port", "ports", "address", "ssh_host", "ssh_port"):
            if payload.get(scalar_key) is not None and scalar_key not in conn_info:
                conn_info[scalar_key] = payload[scalar_key]

        ip_or_host = payload.get("ip") or payload.get("host")
        port = payload.get("port")
        if not target_url and ip_or_host and port:
            target_url = f"http://{ip_or_host}:{port}"
        elif not target_url and isinstance(payload.get("ports"), list) and ip_or_host and payload["ports"]:
            first_port = payload["ports"][0]
            target_url = f"http://{ip_or_host}:{first_port}"

        return (str(target_url) if target_url else None), conn_info

    async def list_challenges(self) -> list[ChallengeSpec]:
        raw = await self._request("GET", "/openapi/v1/challenges")
        if isinstance(raw, list):
            items = raw
        elif isinstance(raw, dict):
            items = raw.get("challenges") or raw.get("data") or raw.get("items") or []
        else:
            items = []

        if items and isinstance(items[0], dict):
            self.last_sample_keys = sorted(str(k) for k in items[0].keys())

        specs: list[ChallengeSpec] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            raw_tags = [str(t) for t in (item.get("tags") or [])]
            category = self._normalize_category(item.get("category"), raw_tags)
            unique_id = str(
                item.get("unique_code")
                or item.get("challenge_id")
                or item.get("id")
                or ""
            )
            if not unique_id:
                continue
            status_val = str(item.get("status") or "").strip().lower()
            is_solved = bool(
                item.get("solved")
                or item.get("completed")
                or item.get("is_solved")
                or status_val in ("solved", "completed")
            )
            specs.append(
                ChallengeSpec(
                    challenge_id=unique_id,
                    title=str(item.get("title") or item.get("name") or unique_id),
                    description=str(item.get("description") or item.get("desc") or ""),
                    category=category,
                    tags=raw_tags,
                    difficulty=self._normalize_difficulty(item.get("difficulty") or item.get("level")),
                    points=int(item.get("points") or item.get("score") or 100),
                    total_flags=int(item.get("total_flags") or item.get("flag_count") or 1),
                    target_url=item.get("target_url") or item.get("url") or item.get("address"),
                    attachments=[str(a) for a in (item.get("attachments") or [])],
                    solved=is_solved,
                    metadata=dict(item),
                )
            )
        return specs

    async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
        raw = await self._request(
            "POST",
            "/openapi/v1/challenges/start",
            params={"unique_code": challenge_id},
        )
        data = raw if isinstance(raw, dict) else {}
        payload = data.get("data") if isinstance(data.get("data"), dict) else data
        target_url, conn_info = self._extract_target_and_connection(payload)
        return ChallengeInstance(
            challenge_id=challenge_id,
            instance_id=str(payload.get("instance_id") or payload.get("id") or "") or None,
            target_url=target_url,
            connection_info=conn_info,
            metadata=payload,
        )

    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        raw = await self._request(
            "POST",
            "/openapi/v1/challenges/submit",
            json_body={"unique_code": challenge_id, "flag": answer},
        )
        data = raw if isinstance(raw, dict) else {}
        payload = data.get("data") if isinstance(data.get("data"), dict) else data
        if "correct" in payload:
            accepted = bool(payload["correct"])
        elif "accepted" in payload:
            accepted = bool(payload["accepted"])
        else:
            accepted = bool(payload.get("success", False))

        if "challenge_completed" in payload:
            completed = bool(payload["challenge_completed"])
        elif "completed" in payload:
            completed = bool(payload["completed"])
        elif "solved" in payload:
            completed = bool(payload["solved"])
        else:
            completed = accepted

        return SubmitResult(
            accepted=accepted,
            challenge_completed=completed,
            score_delta=float(
                payload.get("score_delta")
                or payload.get("score")
                or payload.get("points")
                or 0.0
            ),
            message=str(payload.get("message") or payload.get("msg") or ""),
        )

    async def get_hint_info(self, challenge_id: str) -> HintInfo | None:
        if self.hint_mode == "disabled":
            return None
        raw = await self._request(
            "GET",
            "/openapi/v1/challenges/hint",
            params={"unique_code": challenge_id},
            allow_404=True,
        )
        if not raw or not isinstance(raw, dict):
            return None
        payload = raw.get("data") if isinstance(raw.get("data"), dict) else raw
        if not payload:
            return None
        content = payload.get("content") or payload.get("hint")
        return HintInfo(
            hint_id=str(payload.get("hint_id") or f"hint-{challenge_id}"),
            cost_points=int(payload.get("cost_points") or payload.get("cost") or 0),
            unlocked=bool(payload.get("unlocked") or bool(content)),
            content=content,
        )

    async def unlock_hint(self, challenge_id: str) -> str:
        if self.hint_mode == "disabled":
            raise RuntimeError("Hint unlocking is disabled when HINT_MODE=disabled.")
        raw = await self._request(
            "GET",
            "/openapi/v1/challenges/hint",
            params={"unique_code": challenge_id},
        )
        data = raw if isinstance(raw, dict) else {}
        payload = data.get("data") if isinstance(data.get("data"), dict) else data
        return str(payload.get("content") or payload.get("hint") or "")

    async def close_challenge(self, challenge_id: str) -> None:
        await self._request(
            "POST",
            "/openapi/v1/challenges/close",
            params={"unique_code": challenge_id},
        )

    async def poll_injected_message(self) -> str | None:
        return None
