"""OpenAI-compatible LLM Router with Prefix Caching alignment, retries, and usage stats."""

from __future__ import annotations

import asyncio
import json
import time
import weakref
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Literal
from uuid import uuid4

import httpx
from pydantic import BaseModel, Field

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.core.receipts import CostEstimateBasis, ReceiptStatus, UsageReceipt, UsageRole

if TYPE_CHECKING:
    from tihu_agent.core.budget import BudgetTracker

ModelTier = Literal["fast", "pro"]


class LLMUsage(BaseModel):
    """Normalized token usage extracted from OpenAI/DeepSeek compatible responses."""

    prompt_tokens: int = 0
    cached_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    input_known: bool = True
    output_known: bool = True
    usage_known: bool = True
    cache_known: bool = True
    cost_estimate_basis: CostEstimateBasis = "observed"
    receipts: list[UsageReceipt] = Field(default_factory=list)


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
        receipts: list[UsageReceipt] | None = None,
    ) -> None:
        super().__init__(message)
        self.error_category = error_category
        self.attempts = attempts
        self.latency_ms = latency_ms
        self.receipts = receipts or []


class LLMRouterParseError(LLMRouterError, ValueError):
    """Parse or malformed usage error preserving both LLMRouterError and ValueError semantics."""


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
    input_known: bool = True
    output_known: bool = True
    usage_known: bool = True
    cache_known: bool = True
    cost_estimate_basis: CostEstimateBasis = "observed"
    receipts: list[UsageReceipt] = Field(default_factory=list)


_CHINESE_LANGUAGE_DIRECTIVE = "【输出语言：精炼中文】"


def build_epoch_initial_messages(
    *,
    system_prompt: str,
    challenge: ChallengeSpec,
    skill_content: str,
    blackboard_snapshot: str,
    experiences_md: str,
    handoff_summary: str | None = None,
) -> list[dict[str, Any]]:
    """Construct messages[0] and messages[1] maximizing static Prefix Caching reuse.

    - messages[0]: Byte-for-byte static system_core.md content (never modified).
    - messages[1]: Reusable domain skill guide FIRST, followed by Chinese Brief/Snapshot/History.
    """
    sections: list[str] = []
    if skill_content.strip():
        sections.append(f"## 领域技能引导（{challenge.category}）\n{skill_content.strip()}")
    conn_info = challenge.metadata.get("connection_info")
    conn_line = f"\n- 连接信息: {json.dumps(conn_info, ensure_ascii=False)}" if conn_info else ""
    sections.append(
        f"## 题目简报\n"
        f"- 输出语言: 精炼中文\n"
        f"- ID: `{challenge.challenge_id}` | 标题: {challenge.title}\n"
        f"- 分类: `{challenge.category}` | 难度: `{challenge.difficulty}` | 分值: {challenge.points}\n"
        f"- 目标地址: {challenge.target_url or '暂无'}{conn_line}\n"
        f"- 附件: {', '.join(challenge.attachments) if challenge.attachments else '无'}\n"
        f"\n### 题目描述\n{challenge.description.strip()}"
    )
    sections.append(blackboard_snapshot.strip())
    sections.append(experiences_md.strip())
    if handoff_summary:
        sections.append(f"## 上轮交接摘要\n{handoff_summary.strip()}")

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
        on_receipt: Callable[[UsageReceipt], None] | None = None,
        budget: BudgetTracker | None = None,
    ) -> None:
        self.settings = settings
        self._transport = transport
        self.supports_distillation = supports_distillation
        self.record_payloads = record_payloads
        self.on_receipt = on_receipt
        self.budget = budget
        self.sent_payloads: list[dict[str, Any]] = []
        self._inflight_semaphores: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, asyncio.Semaphore
        ] = weakref.WeakKeyDictionary()

    def _resolve_max_inflight_limit(self) -> int:
        configured = int(getattr(self.settings.llm, "max_inflight_requests", 0) or 0)
        if configured > 0:
            return configured
        if getattr(self.settings.budget, "schedule_mode", "multi_slot_coverage") == "single_challenge_stream":
            return 4
        return 0

    @property
    def effective_max_inflight(self) -> int:
        """Resolved concurrent LLM request cap (0 = unlimited)."""
        return self._resolve_max_inflight_limit()

    def _get_inflight_semaphore(self) -> asyncio.Semaphore | None:
        limit = self._resolve_max_inflight_limit()
        if limit <= 0:
            return None
        loop = asyncio.get_running_loop()
        sem = self._inflight_semaphores.get(loop)
        if sem is None:
            sem = asyncio.Semaphore(limit)
            self._inflight_semaphores[loop] = sem
        return sem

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
    def _parse_usage_with_flags(raw_usage: dict[str, Any] | None) -> tuple[LLMUsage, bool, bool]:
        if not raw_usage or not isinstance(raw_usage, dict):
            return (
                LLMUsage(
                    input_known=False,
                    output_known=False,
                    usage_known=False,
                    cache_known=False,
                    cost_estimate_basis="unknown",
                ),
                False,
                False,
            )
        has_input = raw_usage.get("prompt_tokens") is not None
        has_output = raw_usage.get("completion_tokens") is not None
        if not has_input and not has_output:
            return (
                LLMUsage(
                    input_known=False,
                    output_known=False,
                    usage_known=False,
                    cache_known=False,
                    cost_estimate_basis="unknown",
                ),
                False,
                False,
            )
        prompt_tokens = int(raw_usage["prompt_tokens"]) if has_input else 0
        completion_tokens = int(raw_usage["completion_tokens"]) if has_output else 0
        total_tokens = int(raw_usage.get("total_tokens") or (prompt_tokens + completion_tokens))
        details = raw_usage.get("prompt_tokens_details")
        cache_known = (
            (isinstance(details, dict) and details.get("cached_tokens") is not None)
            or (raw_usage.get("prompt_cache_hit_tokens") is not None)
        )
        cached_tokens = int(
            (details.get("cached_tokens") if isinstance(details, dict) and details.get("cached_tokens") is not None else 0)
            or raw_usage.get("prompt_cache_hit_tokens")
            or 0
        )
        # usage_known is strictly True ONLY when both input & output are returned!
        usage_known = bool(has_input and has_output)
        if usage_known:
            basis: CostEstimateBasis = "observed" if cache_known else "upper_bound"
        else:
            basis = "partial"
        usage = LLMUsage(
            prompt_tokens=prompt_tokens,
            cached_tokens=cached_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
            input_known=has_input,
            output_known=has_output,
            usage_known=usage_known,
            cache_known=cache_known,
            cost_estimate_basis=basis,
        )
        return usage, usage_known, cache_known

    @classmethod
    def _parse_usage(cls, raw_usage: dict[str, Any] | None) -> LLMUsage:
        usage, _, _ = cls._parse_usage_with_flags(raw_usage)
        return usage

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
        scope_key: str = "default",
        role: UsageRole = "solver",
        logical_call_id: str | None = None,
        budget: BudgetTracker | None = None,
        challenge_id: str | None = None,
        estimated_cost_usd: float | None = None,
    ) -> LLMResponse:
        """Send an OpenAI-compatible chat completion request guarded by global inflight semaphore."""
        sem = self._get_inflight_semaphore()
        if sem is None:
            return await self._chat_impl(
                tier=tier,
                messages=messages,
                tools=tools,
                reasoning_effort=reasoning_effort,
                temperature=temperature,
                record_payload=record_payload,
                scope_key=scope_key,
                role=role,
                logical_call_id=logical_call_id,
                budget=budget,
                challenge_id=challenge_id,
                estimated_cost_usd=estimated_cost_usd,
            )
        await sem.acquire()
        try:
            return await self._chat_impl(
                tier=tier,
                messages=messages,
                tools=tools,
                reasoning_effort=reasoning_effort,
                temperature=temperature,
                record_payload=record_payload,
                scope_key=scope_key,
                role=role,
                logical_call_id=logical_call_id,
                budget=budget,
                challenge_id=challenge_id,
                estimated_cost_usd=estimated_cost_usd,
            )
        finally:
            sem.release()

    async def _chat_impl(
        self,
        *,
        tier: ModelTier,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
        temperature: float = 0.2,
        record_payload: bool = True,
        scope_key: str = "default",
        role: UsageRole = "solver",
        logical_call_id: str | None = None,
        budget: BudgetTracker | None = None,
        challenge_id: str | None = None,
        estimated_cost_usd: float | None = None,
    ) -> LLMResponse:
        """Inner OpenAI-compatible chat completion request with exponential-backoff retries."""
        base_url, api_key, model_name, default_effort = self.settings.llm.resolve_tier_endpoint(tier)
        effort = reasoning_effort or default_effort
        lcall_id = logical_call_id or f"lcall_{uuid4().hex[:12]}"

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
        attempt_receipts: list[UsageReceipt] = []
        active_budget = budget or self.budget
        inferred_cid = challenge_id
        if not inferred_cid and ":" in scope_key:
            part_cid = scope_key.split(":", 2)[1].split("::", 1)[0]
            if part_cid and part_cid not in ("default", "global", "unknown"):
                inferred_cid = part_cid
        settled_cid = inferred_cid or "global"
        effective_estimated_cost = estimated_cost_usd
        if effective_estimated_cost is None and active_budget is not None:
            est_prompt, est_out = self._estimate_prompt_and_output_tokens(messages, tools, effort)
            effective_estimated_cost = active_budget.estimate_reservation_usd(
                self.settings,
                tier,
                estimated_prompt_tokens=est_prompt,
                estimated_output_tokens=est_out,
            )

        def _compute_cost_usd(usage_obj: LLMUsage | None) -> float | None:
            if usage_obj is None or not (usage_obj.input_known and usage_obj.output_known):
                return None
            pricing, offpeak_discount = self.settings.get_tier_pricing(tier)
            c_tokens = usage_obj.cached_tokens if usage_obj.cache_known else 0
            uncached_prompt = max(0, usage_obj.prompt_tokens - c_tokens)
            cost = (
                (uncached_prompt / 1_000_000.0) * pricing.input
                + (c_tokens / 1_000_000.0) * pricing.cached_input
                + (usage_obj.completion_tokens / 1_000_000.0) * pricing.output
            )
            if self.settings.offpeak_mode:
                cost *= offpeak_discount
            return round(cost, 8)

        def _emit_receipt(
            *,
            attempt_num: int,
            attempt_started_at: datetime,
            att_t0: float,
            status: ReceiptStatus,
            usage_known: bool = False,
            cache_known: bool = False,
            usage_obj: LLMUsage | None = None,
        ) -> UsageReceipt:
            in_known = bool(usage_obj.input_known) if usage_obj else False
            out_known = bool(usage_obj.output_known) if usage_obj else False
            full_known = bool(in_known and out_known)
            basis: CostEstimateBasis = (
                usage_obj.cost_estimate_basis if usage_obj is not None else "unknown"
            )
            cost_val = _compute_cost_usd(usage_obj) if full_known else None
            rec = UsageReceipt(
                scope_key=scope_key,
                logical_call_id=lcall_id,
                attempt_id=f"{lcall_id}:a{attempt_num}",
                role=role,
                model=model_name,
                started_at=attempt_started_at,
                finished_at=datetime.now(timezone.utc),
                elapsed_ms=round((time.monotonic() - att_t0) * 1000.0, 2),
                input_tokens=usage_obj.prompt_tokens if (in_known and usage_obj) else None,
                cached_tokens=usage_obj.cached_tokens if (cache_known and usage_obj) else None,
                output_tokens=usage_obj.completion_tokens if (out_known and usage_obj) else None,
                input_known=in_known,
                output_known=out_known,
                usage_known=full_known,
                cache_known=cache_known,
                cost_estimate_basis=basis,
                cost_usd=cost_val,
                status=status,
            )
            attempt_receipts.append(rec)
            if active_budget is not None:
                active_budget.settle_reservation(
                    self.settings,
                    reservation_id=f"{lcall_id}:a{attempt_num}",
                    receipt=rec,
                    challenge_id=settled_cid,
                    tier=tier,
                )
            if self.on_receipt is not None:
                self.on_receipt(rec)
            return rec

        async with self._build_client(self.settings.llm.request_timeout_sec) as client:
            for attempt in range(max_attempts):
                res_id = f"{lcall_id}:a{attempt + 1}"
                if active_budget is not None:
                    allowed, res_reason, _ = await active_budget.reserve_call_budget(
                        self.settings,
                        reservation_id=res_id,
                        tier=tier,
                        challenge_id=inferred_cid,
                        estimated_cost_usd=effective_estimated_cost,
                    )
                    if not allowed:
                        raise LLMRouterError(
                            f"LLM budget reservation denied: {res_reason}",
                            error_category="budget_limit",
                            attempts=attempt,
                            latency_ms=round((time.monotonic() - call_t0) * 1000.0, 2),
                            receipts=attempt_receipts,
                        )
                attempt_started_at = datetime.now(timezone.utc)
                att_t0 = time.monotonic()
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
                        _emit_receipt(
                            attempt_num=attempt + 1,
                            attempt_started_at=attempt_started_at,
                            att_t0=att_t0,
                            status="http_4xx",
                        )
                        raise LLMRouterError(
                            f"LLM API HTTP {resp.status_code} (model={model_name}): {snippet}",
                            error_category="http_4xx",
                            attempts=attempt + 1,
                            latency_ms=round((time.monotonic() - call_t0) * 1000.0, 2),
                            receipts=attempt_receipts,
                        )
                    resp.raise_for_status()
                    try:
                        data = resp.json()
                        choices = data.get("choices") or []
                        if not choices:
                            raise ValueError("LLM response contained no choices.")
                        choice = choices[0]
                        msg = choice.get("message") or {}
                        content = msg.get("content") or ""
                        raw_tool_calls = msg.get("tool_calls") or []
                        tool_calls = self._parse_tool_calls(raw_tool_calls)
                        usage, usage_known, cache_known = self._parse_usage_with_flags(data.get("usage"))
                    except (ValueError, KeyError, TypeError, AttributeError, IndexError) as parse_exc:
                        _emit_receipt(
                            attempt_num=attempt + 1,
                            attempt_started_at=attempt_started_at,
                            att_t0=att_t0,
                            status="parse_error",
                        )
                        raise LLMRouterParseError(
                            f"LLM response parse error (model={model_name}): {parse_exc}",
                            error_category="parse_error",
                            attempts=attempt + 1,
                            latency_ms=round((time.monotonic() - call_t0) * 1000.0, 2),
                            receipts=attempt_receipts,
                        ) from parse_exc
                    _emit_receipt(
                        attempt_num=attempt + 1,
                        attempt_started_at=attempt_started_at,
                        att_t0=att_t0,
                        status="ok",
                        usage_known=usage_known,
                        cache_known=cache_known,
                        usage_obj=usage,
                    )
                    usage.receipts = list(attempt_receipts)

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
                        input_known=usage.input_known,
                        output_known=usage.output_known,
                        usage_known=usage_known,
                        cache_known=cache_known,
                        cost_estimate_basis=usage.cost_estimate_basis,
                        receipts=attempt_receipts,
                    )
                except asyncio.CancelledError:
                    _emit_receipt(
                        attempt_num=attempt + 1,
                        attempt_started_at=attempt_started_at,
                        att_t0=att_t0,
                        status="cancelled",
                    )
                    raise
                except LLMRouterError:
                    raise
                except httpx.TimeoutException as exc:
                    last_exc = exc
                    last_category = "timeout"
                    _emit_receipt(
                        attempt_num=attempt + 1,
                        attempt_started_at=attempt_started_at,
                        att_t0=att_t0,
                        status="timeout",
                    )
                    if attempt + 1 >= max_attempts:
                        break
                    delay = self.settings.llm.retry_backoff_sec * (2**attempt)
                    await asyncio.sleep(delay)
                except httpx.HTTPStatusError as exc:
                    last_exc = exc
                    status_lbl: ReceiptStatus = "rate_limit" if last_category == "rate_limit" else "http_5xx"
                    _emit_receipt(
                        attempt_num=attempt + 1,
                        attempt_started_at=attempt_started_at,
                        att_t0=att_t0,
                        status=status_lbl,
                    )
                    if attempt + 1 >= max_attempts:
                        break
                    delay = self.settings.llm.retry_backoff_sec * (2**attempt)
                    await asyncio.sleep(delay)
                except httpx.TransportError as exc:
                    last_exc = exc
                    last_category = "network_error"
                    _emit_receipt(
                        attempt_num=attempt + 1,
                        attempt_started_at=attempt_started_at,
                        att_t0=att_t0,
                        status="network_error",
                    )
                    if attempt + 1 >= max_attempts:
                        break
                    delay = self.settings.llm.retry_backoff_sec * (2**attempt)
                    await asyncio.sleep(delay)
                finally:
                    if active_budget is not None:
                        active_budget.release_call_budget(res_id)

        raise LLMRouterError(
            f"LLMRouter request failed after {max_attempts} attempts ({last_category}): {last_exc}",
            error_category=last_category,
            attempts=max_attempts,
            latency_ms=round((time.monotonic() - call_t0) * 1000.0, 2),
            receipts=attempt_receipts,
        )

    @staticmethod
    def _estimate_prompt_and_output_tokens(
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        effort: str | None,
    ) -> tuple[int, int]:
        """Estimate worst-case prompt + thinking-weighted output tokens before dispatch."""
        total_chars = 0
        try:
            total_chars += len(json.dumps(messages, ensure_ascii=False))
        except TypeError:
            total_chars += len(str(messages))
        if tools:
            try:
                total_chars += len(json.dumps(tools, ensure_ascii=False))
            except TypeError:
                total_chars += len(str(tools))
        est_prompt = max(256, total_chars // 3)
        eff_low = (effort or "").strip().lower()
        if eff_low == "max":
            est_out = 4000
        elif eff_low == "high":
            est_out = 2400
        elif eff_low == "medium":
            est_out = 1600
        else:
            est_out = 1000
        return est_prompt, est_out

    async def summarize_chap_handoff(
        self,
        *,
        blackboard_md: str,
        recent_messages: list[dict[str, Any]],
        template_path: Path | None = None,
        challenge_id: str | None = None,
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
            scope_key=f"chap:{challenge_id or 'unknown'}",
            role="chap",
            challenge_id=challenge_id,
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
            scope_key=f"post_mortem:{challenge.challenge_id}",
            role="post_mortem",
            challenge_id=challenge.challenge_id,
        )
        return _extract_json_dict(resp.content), resp.usage, resp.model
