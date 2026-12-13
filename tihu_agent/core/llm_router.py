"""OpenAI-compatible LLM Router with Prefix Caching alignment, retries, and usage stats."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any, Literal

import httpx
from pydantic import BaseModel, Field

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec

ModelTier = Literal["fast", "pro"]


class LLMUsage(BaseModel):
    """Normalized token usage extracted from OpenAI/DeepSeek compatible responses."""

    prompt_tokens: int = 0
    cached_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0


class ToolCallRequest(BaseModel):
    """Normalized tool call returned by an assistant message."""

    id: str
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    raw_arguments: str = "{}"


class LLMRouterError(RuntimeError):
    """Structured LLM invocation error distinguishing timeout/HTTP/network/parse categories."""

    def __init__(
        self,
        message: str,
        *,
        error_category: str = "unknown",
        attempts: int = 1,
        latency_ms: float = 0.0,
    ) -> None:
        super().__init__(message)
        self.error_category = error_category
        self.attempts = attempts
        self.latency_ms = latency_ms


class LLMResponse(BaseModel):
    """Structured response returned by LLMRouter.chat()."""

    content: str = ""
    tool_calls: list[ToolCallRequest] = Field(default_factory=list)
    usage: LLMUsage = Field(default_factory=LLMUsage)
    model: str
    tier: ModelTier
    finish_reason: str = "stop"
    raw_assistant_message: dict[str, Any] = Field(default_factory=dict)
    attempts: int = 1
    latency_ms: float = 0.0
    reasoning_effort_sent: str | None = None


def build_epoch_initial_messages(
    *,
    system_prompt: str,
    challenge: ChallengeSpec,
    skill_content: str,
    blackboard_snapshot: str,
    experiences_md: str,
    handoff_summary: str | None = None,
) -> list[dict[str, Any]]:
    """Construct messages[0] and messages[1] strictly obeying Global-Plan Chapter 5.2.

    - messages[0]: Byte-for-byte static system_core.md content (never modified).
    - messages[1]: Initial UserMessage for this CHAP epoch (challenge + skill + blackboard + experiences).
    """
    conn_info = challenge.metadata.get("connection_info")
    conn_line = f"\n- Connection Info: {json.dumps(conn_info, ensure_ascii=False)}" if conn_info else ""
    sections: list[str] = [
        f"## Challenge Brief\n"
        f"- ID: `{challenge.challenge_id}`\n"
        f"- Title: {challenge.title}\n"
        f"- Category: `{challenge.category}` | Difficulty: `{challenge.difficulty}` | Points: {challenge.points}\n"
        f"- Target URL: {challenge.target_url or 'N/A'}{conn_line}\n"
        f"- Attachments: {', '.join(challenge.attachments) if challenge.attachments else 'None'}\n"
        f"\n### Description\n{challenge.description.strip()}"
    ]
    if skill_content.strip():
        sections.append(f"## Domain Skill Guide ({challenge.category})\n{skill_content.strip()}")
    sections.append(blackboard_snapshot.strip())
    sections.append(experiences_md.strip())
    if handoff_summary:
        sections.append(f"## Previous CHAP Handoff Summary\n{handoff_summary.strip()}")

    return [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": "\n\n".join(sections)},
    ]


def _extract_json_dict(text: str) -> dict[str, Any] | None:
    """Parse strict JSON or strip accidental markdown code fences as a defensive fallback."""
    stripped = text.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        stripped = "\n".join(lines).strip()
    try:
        loaded = json.loads(stripped)
        return loaded if isinstance(loaded, dict) else None
    except json.JSONDecodeError:
        start = stripped.find("{")
        end = stripped.rfind("}")
        if start != -1 and end > start:
            try:
                loaded = json.loads(stripped[start : end + 1])
                return loaded if isinstance(loaded, dict) else None
            except json.JSONDecodeError:
                return None
        return None


class LLMRouter:
    """Routes fast/pro tiers over OpenAI-compatible HTTP endpoints with Prefix Caching discipline."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        supports_distillation: bool = False,
        record_payloads: bool = True,
    ) -> None:
        self.settings = settings
        self._transport = transport
        self.supports_distillation = supports_distillation
        self.record_payloads = record_payloads
        self.sent_payloads: list[dict[str, Any]] = []

    def _build_client(self, timeout_sec: float) -> httpx.AsyncClient:
        t = max(1.0, float(timeout_sec))
        return httpx.AsyncClient(
            timeout=httpx.Timeout(
                t,
                connect=min(15.0, t),
                read=t,
                write=min(30.0, t),
                pool=min(10.0, t),
            ),
            transport=self._transport,
        )

    @staticmethod
    def _parse_usage(raw_usage: dict[str, Any] | None) -> LLMUsage:
        if not raw_usage:
            return LLMUsage()
        prompt_tokens = int(raw_usage.get("prompt_tokens") or 0)
        completion_tokens = int(raw_usage.get("completion_tokens") or 0)
        total_tokens = int(raw_usage.get("total_tokens") or (prompt_tokens + completion_tokens))
        details = raw_usage.get("prompt_tokens_details") or {}
        cached_tokens = int(
            details.get("cached_tokens")
            or raw_usage.get("prompt_cache_hit_tokens")
            or 0
        )
        return LLMUsage(
            prompt_tokens=prompt_tokens,
            cached_tokens=cached_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
        )

    @staticmethod
    def _parse_tool_calls(raw_tool_calls: list[dict[str, Any]] | None) -> list[ToolCallRequest]:
        parsed: list[ToolCallRequest] = []
        for item in raw_tool_calls or []:
            fn = item.get("function") or {}
            raw_args = fn.get("arguments") or "{}"
            if isinstance(raw_args, dict):
                args_dict = raw_args
                raw_args_str = json.dumps(raw_args, ensure_ascii=False)
            else:
                raw_args_str = str(raw_args)
                try:
                    loaded = json.loads(raw_args_str) if raw_args_str.strip() else {}
                    args_dict = loaded if isinstance(loaded, dict) else {"raw": loaded}
                except json.JSONDecodeError:
                    args_dict = {"_raw_invalid_json": raw_args_str}
            parsed.append(
                ToolCallRequest(
                    id=str(item.get("id") or f"call_{len(parsed) + 1}"),
                    name=str(fn.get("name") or ""),
                    arguments=args_dict,
                    raw_arguments=raw_args_str,
                )
            )
        return parsed

    async def chat(
        self,
        *,
        tier: ModelTier,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
        temperature: float = 0.2,
        record_payload: bool = True,
    ) -> LLMResponse:
        """Send an OpenAI-compatible chat completion request with exponential-backoff retries."""
        base_url, api_key, model_name, default_effort = self.settings.llm.resolve_tier_endpoint(tier)
        effort = reasoning_effort or default_effort

        # Construct payload preserving exact message and tool list order for Prefix Caching
        payload: dict[str, Any] = {
            "model": model_name,
            "messages": messages,
            "temperature": temperature,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        if effort:
            payload["reasoning_effort"] = effort

        if record_payload and self.record_payloads:
            # Deep copy via JSON round-trip to snapshot exact wire payload (disabled in daemon to avoid O(N^2) RAM)
            self.sent_payloads.append(json.loads(json.dumps(payload, ensure_ascii=False)))

        url = f"{base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }

        max_attempts = max(1, self.settings.llm.max_retries)
        last_exc: Exception | None = None
        last_category = "unknown"
        call_t0 = time.monotonic()

        async with self._build_client(self.settings.llm.request_timeout_sec) as client:
            for attempt in range(max_attempts):
                try:
                    resp = await client.post(url, headers=headers, json=payload)
                    if resp.status_code in (429, 500, 502, 503, 504):
                        last_category = "rate_limit" if resp.status_code == 429 else "http_5xx"
                        snippet = resp.text[:500]
                        raise httpx.HTTPStatusError(
                            f"Transient HTTP {resp.status_code}: {snippet}",
                            request=resp.request,
                            response=resp,
                        )
                    if 400 <= resp.status_code < 500:
                        snippet = resp.text[:500]
                        raise LLMRouterError(
                            f"LLM API HTTP {resp.status_code} (model={model_name}): {snippet}",
                            error_category="http_4xx",
                            attempts=attempt + 1,
                            latency_ms=round((time.monotonic() - call_t0) * 1000.0, 2),
                        )
                    resp.raise_for_status()
                    try:
                        data = resp.json()
                        choices = data.get("choices") or []
                        if not choices:
                            raise ValueError("LLM response contained no choices.")
                    except (ValueError, KeyError, TypeError) as parse_exc:
                        raise LLMRouterError(
                            f"LLM response parse error (model={model_name}): {parse_exc}",
                            error_category="parse_error",
                            attempts=attempt + 1,
                            latency_ms=round((time.monotonic() - call_t0) * 1000.0, 2),
                        ) from parse_exc
                    choice = choices[0]
                    msg = choice.get("message") or {}
                    content = msg.get("content") or ""
                    raw_tool_calls = msg.get("tool_calls") or []
                    tool_calls = self._parse_tool_calls(raw_tool_calls)
                    usage = self._parse_usage(data.get("usage"))

                    assistant_msg: dict[str, Any] = {
                        "role": "assistant",
                        "content": content,
                    }
                    if msg.get("reasoning_content") is not None:
                        assistant_msg["reasoning_content"] = msg["reasoning_content"]
                    if raw_tool_calls:
                        assistant_msg["tool_calls"] = raw_tool_calls

                    return LLMResponse(
                        content=content,
                        tool_calls=tool_calls,
                        usage=usage,
                        model=model_name,
                        tier=tier,
                        finish_reason=str(choice.get("finish_reason") or "stop"),
                        raw_assistant_message=assistant_msg,
                        attempts=attempt + 1,
                        latency_ms=round((time.monotonic() - call_t0) * 1000.0, 2),
                        reasoning_effort_sent=effort,
                    )
                except LLMRouterError:
                    raise
                except httpx.TimeoutException as exc:
                    last_exc = exc
                    last_category = "timeout"
                    if attempt + 1 >= max_attempts:
                        break
                    delay = self.settings.llm.retry_backoff_sec * (2**attempt)
                    await asyncio.sleep(delay)
                except httpx.HTTPStatusError as exc:
                    last_exc = exc
                    if attempt + 1 >= max_attempts:
                        break
                    delay = self.settings.llm.retry_backoff_sec * (2**attempt)
                    await asyncio.sleep(delay)
                except httpx.TransportError as exc:
                    last_exc = exc
                    last_category = "network_error"
                    if attempt + 1 >= max_attempts:
                        break
                    delay = self.settings.llm.retry_backoff_sec * (2**attempt)
                    await asyncio.sleep(delay)

        raise LLMRouterError(
            f"LLMRouter request failed after {max_attempts} attempts ({last_category}): {last_exc}",
            error_category=last_category,
            attempts=max_attempts,
            latency_ms=round((time.monotonic() - call_t0) * 1000.0, 2),
        )

    async def summarize_chap_handoff(
        self,
        *,
        blackboard_md: str,
        recent_messages: list[dict[str, Any]],
        template_path: Path | None = None,
    ) -> tuple[dict[str, Any] | None, LLMUsage, str]:
        """Ask Flash to compact recent epoch history into JSON for CHAP handoff, returning usage."""
        prompt_tpl = (
            template_path.read_text(encoding="utf-8")
            if template_path and template_path.exists()
            else "Summarize the session into JSON keys: summary_text, new_facts, dead_ends, next_priorities."
        )
        sanitized_recent = [
            {k: v for k, v in m.items() if k != "reasoning_content"}
            for m in recent_messages[-12:]
        ]
        # Pack recent messages from newest to oldest within budget while preserving chronological order
        packed_msgs: list[dict[str, Any]] = []
        used_chars = 0
        for item in reversed(sanitized_recent):
            serialized = json.dumps(item, ensure_ascii=False)
            if packed_msgs and used_chars + len(serialized) > 7800:
                break
            packed_msgs.append(item)
            used_chars += len(serialized)
        packed_msgs.reverse()
        compact_history = json.dumps(packed_msgs, ensure_ascii=False)
        resp = await self.chat(
            tier="fast",
            messages=[
                {"role": "system", "content": prompt_tpl},
                {
                    "role": "user",
                    "content": f"{blackboard_md}\n\nRecent interactions:\n{compact_history}",
                },
            ],
            tools=None,
            reasoning_effort="low",
            temperature=0.1,
            record_payload=False,
        )
        parsed = _extract_json_dict(resp.content)
        return (
            (parsed if parsed is not None else {"summary_text": resp.content[:1000]}),
            resp.usage,
            resp.model,
        )

    async def summarize_post_mortem(
        self,
        *,
        challenge: ChallengeSpec,
        blackboard_md: str,
        solved: bool,
        template_path: Path | None = None,
    ) -> tuple[dict[str, Any] | None, LLMUsage, str]:
        """Use Flash tier to distill a structured post-mortem ExperienceCard, returning usage."""
        prompt_tpl = (
            template_path.read_text(encoding="utf-8")
            if template_path and template_path.exists()
            else "Extract JSON keys: target_signatures, effective_tactics, dead_ends."
        )
        resp = await self.chat(
            tier="fast",
            messages=[
                {"role": "system", "content": prompt_tpl},
                {
                    "role": "user",
                    "content": (
                        f"Challenge: {challenge.challenge_id} ({challenge.category}) solved={solved}\n"
                        f"{blackboard_md}"
                    ),
                },
            ],
            tools=None,
            reasoning_effort="low",
            temperature=0.1,
            record_payload=False,
        )
        return _extract_json_dict(resp.content), resp.usage, resp.model
