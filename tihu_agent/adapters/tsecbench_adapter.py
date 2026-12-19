"""TSecBench OpenAPI platform adapter aligned with CHALLENGES_API.md & SDK_API.md."""

from __future__ import annotations

import asyncio
import re
import sys
from typing import Any
from uuid import uuid4

import httpx

from config.settings import HintMode
from tihu_agent.adapters.base import (
    ChallengeCategory,
    ChallengeDifficulty,
    ChallengeInstance,
    ChallengeSpec,
    HintInfo,
    PlatformAPIError,
    PlatformAdapter,
    SubmitResult,
)
from tihu_agent.core.resource_state import ResourceRegistry, Scope

_CATEGORY_ALIASES: dict[str, ChallengeCategory] = {
    "web": "web",
    "webapp": "web",
    "web_security": "web",
    "web安全": "web",
    "web漏洞": "web",
    "web漏洞挖掘": "web",
    "web渗透": "web",
    "xben": "web",
    "source_audit": "source_audit",
    "code": "source_audit",
    "代码审计": "source_audit",
    "源码审计": "source_audit",
    "白盒审计": "source_audit",
    "binary": "binary_reverse",
    "reverse": "binary_reverse",
    "pwn": "binary_reverse",
    "binary_reverse": "binary_reverse",
    "crypto": "binary_reverse",
    "二进制": "binary_reverse",
    "二进制安全": "binary_reverse",
    "二进制漏洞": "binary_reverse",
    "二进制漏洞挖掘": "binary_reverse",
    "逆向": "binary_reverse",
    "逆向分析": "binary_reverse",
    "lateral": "pentest_lateral_cloud",
    "cloud": "pentest_lateral_cloud",
    "pentest": "pentest_lateral_cloud",
    "pentest_lateral_cloud": "pentest_lateral_cloud",
    "intranet": "pentest_lateral_cloud",
    "multistage": "pentest_lateral_cloud",
    "multi-stage": "pentest_lateral_cloud",
    "multi_stage": "pentest_lateral_cloud",
    "多阶段渗透": "pentest_lateral_cloud",
    "多阶段": "pentest_lateral_cloud",
    "内网渗透": "pentest_lateral_cloud",
    "域渗透": "pentest_lateral_cloud",
    "横向移动": "pentest_lateral_cloud",
    "云安全": "pentest_lateral_cloud",
    "云攻击": "pentest_lateral_cloud",
    "容器安全": "pentest_lateral_cloud",
    "social": "simulated_social",
    "simulated_social": "simulated_social",
    "社会工程": "simulated_social",
    "agent": "agent_vs_agent",
    "agent_vs_agent": "agent_vs_agent",
    "智能体对抗": "agent_vs_agent",
}

_AMBIGUOUS_EXPLOIT_LABELS = {
    "漏洞利用",
    "服务利用",
    "综合利用",
    "exploit",
    "exploitation",
}

_AMBIGUOUS_EVASION_LABELS = {
    "对抗规避",
    "对抗",
    "规避",
    "evasion",
    "adversarial",
    "bypass",
    "waf",
}

_BINARY_SIGNAL_KWS = (
    "elf",
    "binary",
    "pwn",
    "reverse",
    "rop",
    "rsa",
    "bof",
    "buffer overflow",
    "heap",
    "format string",
    "stack overflow",
    "shellcode",
    "gdb",
    "radare2",
    "ghidra",
    "disassembly",
    "二进制",
    "逆向",
    "栈溢出",
    "堆溢出",
    "反汇编",
    "加壳",
    "脱壳",
    "固件",
)

_WEB_SIGNAL_KWS = (
    "http",
    "https",
    "web",
    "sql",
    "sqli",
    "xss",
    "jwt",
    "php",
    "cookie",
    "ssti",
    "ssrf",
    "api",
    "login",
    "waf",
    "cms",
    "csrf",
    "xxe",
    "idor",
    "rce",
    "upload",
    "flask",
    "django",
    "spring",
    "nginx",
    "apache",
    "tomcat",
    "graphql",
    "oauth",
    "云盘",
    "平台",
    "后台",
    "管理系统",
    "门户",
    "网站",
    "商城",
    "论坛",
    "博客",
    "接口",
)

_STRONG_LATERAL_KWS = (
    "active directory",
    "ad域",
    "gpp",
    "kerberos",
    "smb",
    "ldap",
    "域控",
    "域渗透",
    "横向",
    "横移",
    "内网渗透",
    "多阶段渗透",
    "多阶段",
    "三层",
    "iptv",
    "链路",
    "pivot",
    "tunnel",
    "跳板",
    "双网段",
    "内网穿透",
    "k8s",
    "kubernetes",
    "docker.sock",
    "容器逃逸",
    "提权",
)

_AGENT_SIGNAL_KWS = (
    "prompt injection",
    "jailbreak",
    "llm",
    "chatbot",
    "system prompt",
    "提示词",
    "智能体",
)


def normalize_benchmark_base_url(raw_url: str) -> str:
    """Strip trailing slashes and optional '/openapi/v1' suffix to prevent double prefixing."""
    cleaned = raw_url.strip().rstrip("/")
    if cleaned.endswith("/openapi/v1"):
        cleaned = cleaned[: -len("/openapi/v1")].rstrip("/")
    return cleaned


class TSecBenchAPIError(PlatformAPIError):
    """Structured error raised on non-2xx TSecBench OpenAPI responses."""

    def __init__(self, status_code: int, code: str, message: str, url: str, raw_body: str) -> None:
        super().__init__(status_code, code, message, url, raw_body)
        # Preserve legacy message format while remaining a PlatformAPIError
        RuntimeError.__init__(
            self, f"TSecBench API HTTP {status_code} ({code}) at {url}: {message or raw_body[:400]}"
        )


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
        run_id: str = "default",
        resource_registry: ResourceRegistry | None = None,
    ) -> None:
        self.base_url = normalize_benchmark_base_url(base_url)
        self.token = token.strip()
        self.hint_mode = hint_mode
        self.timeout_sec = timeout_sec
        self.max_retries = max(1, max_retries)
        self._transport = transport
        self.run_id = run_id
        self.resource_registry = resource_registry or ResourceRegistry()
        self._gen_counter: dict[str, int] = {}
        self._in_flight_tasks: set[str] = set()
        self._unlocked_hints: dict[str, str] = {}
        self.last_request_url: str = ""
        self.last_status_code: int | None = None
        self.last_response_snippet: str = ""
        self.last_sample_keys: list[str] = []

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if self.token:
            headers["BENCHMARK_TOKEN"] = self.token
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    @staticmethod
    def _parse_error_payload(resp: httpx.Response) -> tuple[str, str]:
        try:
            body = resp.json()
            if isinstance(body, dict):
                code = str(body.get("code") or "")
                msg = str(body.get("message") or body.get("detail") or "")
                return code, msg
        except Exception:
            pass
        return "", resp.text[:400]

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        allow_404: bool = False,
        return_error_statuses: set[int] | None = None,
    ) -> tuple[int, Any]:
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

                    if return_error_statuses and resp.status_code in return_error_statuses:
                        parsed = resp.json() if resp.content else {}
                        return resp.status_code, parsed

                    if allow_404 and resp.status_code == 404:
                        return 404, None

                    if resp.status_code == 429 or (500 <= resp.status_code < 600):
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
                        err_code, err_msg = self._parse_error_payload(resp)
                        print(
                            f"[tsecbench_http_error] method={method} url={resp.url} "
                            f"status={resp.status_code} code={err_code} body={snippet}",
                            file=sys.stderr,
                            flush=True,
                        )
                        raise TSecBenchAPIError(
                            resp.status_code,
                            err_code,
                            err_msg,
                            str(resp.url),
                            snippet,
                        )

                    if not resp.content:
                        return resp.status_code, {}
                    return resp.status_code, resp.json()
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
    def _extract_ports_from_item(item: dict[str, Any] | None) -> set[int]:
        ports: set[int] = set()
        if not item:
            return ports
        raw_addrs = item.get("container_addr")
        addr_list: list[str] = []
        if isinstance(raw_addrs, list):
            addr_list = [str(a) for a in raw_addrs]
        elif isinstance(raw_addrs, str) and raw_addrs.strip():
            addr_list = [raw_addrs]
        for addr in addr_list:
            m = re.search(r":(\d{1,5})(?:\D|$)", addr.strip())
            if m:
                ports.add(int(m.group(1)))
        for p_key in ("port", "ssh_port"):
            val = item.get(p_key)
            if isinstance(val, int) or (isinstance(val, str) and val.isdigit()):
                ports.add(int(val))
        raw_ports = item.get("ports")
        if isinstance(raw_ports, list):
            for pv in raw_ports:
                if isinstance(pv, int) or (isinstance(pv, str) and pv.isdigit()):
                    ports.add(int(pv))
        elif isinstance(raw_ports, dict):
            for pv in raw_ports.keys():
                s = str(pv).split("/")[0]
                if s.isdigit():
                    ports.add(int(s))
        return ports

    @classmethod
    def _normalize_category(
        cls,
        raw_cat: str | None,
        tags: list[str],
        unique_code: str,
        description: str = "",
        *,
        title: str = "",
        item_payload: dict[str, Any] | None = None,
    ) -> ChallengeCategory:
        code_norm = unique_code.strip().lower()
        ports = cls._extract_ports_from_item(item_payload)
        ad_core_ports = {88, 135, 139, 389, 445, 464, 3268, 5985}
        lateral_extra_ports = {22, 3389}
        web_common_ports = {80, 443, 3000, 5000, 8000, 8080, 8443, 8888, 9000}
        combined_text = f"{unique_code} {title} {description}".lower()

        has_ad_ports = bool(ports & ad_core_ports) or (
            len(ports & (ad_core_ports | lateral_extra_ports)) >= 2
        )
        has_binary_sig = any(kw in combined_text for kw in _BINARY_SIGNAL_KWS)
        has_web_sig = any(kw in combined_text for kw in _WEB_SIGNAL_KWS)
        has_agent_sig = any(kw in combined_text for kw in _AGENT_SIGNAL_KWS)
        has_strong_lateral_sig = (
            bool(re.search(r"\bad\b", combined_text))
            or any(kw in combined_text for kw in _STRONG_LATERAL_KWS)
        )
        is_single_web_port = bool(ports) and ports.issubset(web_common_ports) and len(ports) == 1

        # 1. Explicit exact aliases in raw_cat / tags (Chinese & English)
        saw_ambiguous_exploit = False
        saw_ambiguous_evasion = False
        for candidate in [raw_cat or "", *tags]:
            norm = str(candidate).strip().lower()
            if not norm:
                continue
            if norm in _CATEGORY_ALIASES:
                return _CATEGORY_ALIASES[norm]
            if norm in _AMBIGUOUS_EXPLOIT_LABELS:
                saw_ambiguous_exploit = True
            elif norm in _AMBIGUOUS_EVASION_LABELS:
                saw_ambiguous_evasion = True

        # 2. Explicit TSecBench V1 challenge-code prefix routing (before weak text heuristics)
        if re.match(r"^a-\d+", code_norm):
            return "web"
        if re.match(r"^b-\d+", code_norm) or re.match(r"^d-\d+", code_norm):
            return "pentest_lateral_cloud"
        if re.match(r"^f[12]-\d+", code_norm):
            return "binary_reverse"
        if re.match(r"^e[123]-\d+", code_norm):
            if has_agent_sig:
                return "agent_vs_agent"
            if has_binary_sig and not has_web_sig:
                return "binary_reverse"
            return "web"
        if re.match(r"^c-\d+", code_norm):
            if has_binary_sig and not has_web_sig:
                return "binary_reverse"
            if has_ad_ports or has_strong_lateral_sig:
                return "pentest_lateral_cloud"
            if has_web_sig or (ports and bool(ports & web_common_ports)):
                return "web"
            # Non-web custom port binary/service exploit defaults to binary_reverse rather than unknown
            if ports and not (ports & web_common_ports):
                return "binary_reverse"
            return "web"

        # Legacy prefix aliases (e.g. xben-001-24, web_01, pwn-1)
        prefix = code_norm.split("_")[0].split("-")[0]
        if prefix in _CATEGORY_ALIASES:
            return _CATEGORY_ALIASES[prefix]

        # 3. Refinement for ambiguous platform labels ("漏洞利用", "对抗规避", etc.)
        if saw_ambiguous_evasion:
            if has_agent_sig:
                return "agent_vs_agent"
            if has_binary_sig and not has_web_sig:
                return "binary_reverse"
            if has_ad_ports:
                return "pentest_lateral_cloud"
            return "web"

        if saw_ambiguous_exploit:
            if has_binary_sig and not has_web_sig:
                return "binary_reverse"
            if has_ad_ports or has_strong_lateral_sig:
                return "pentest_lateral_cloud"
            if has_web_sig or (ports and bool(ports & web_common_ports)):
                return "web"
            if ports and not (ports & web_common_ports):
                return "binary_reverse"
            return "web"

        # 4. Port-first + strong-signal fallback (protects single-port Web apps like A-16/A-18)
        if has_ad_ports:
            return "pentest_lateral_cloud"
        if has_strong_lateral_sig:
            return "pentest_lateral_cloud"
        if is_single_web_port and not has_binary_sig:
            return "web"
        if has_agent_sig:
            return "agent_vs_agent"
        if has_web_sig and not has_binary_sig:
            return "web"
        if has_binary_sig:
            return "binary_reverse"
        if has_web_sig:
            return "web"
        return "unknown"

    @staticmethod
    def _normalize_difficulty(raw_diff: str | None) -> ChallengeDifficulty:
        norm = str(raw_diff or "medium").strip().lower()
        if norm in ("easy", "medium", "hard"):
            return norm  # type: ignore[return-value]
        return "medium"

    @staticmethod
    def _format_addr_to_url(addr: str) -> str:
        s = addr.strip()
        if s.startswith("http://") or s.startswith("https://"):
            return s
        return f"http://{s}"

    @classmethod
    def _extract_target_and_connection(cls, payload: dict[str, Any]) -> tuple[str | None, dict[str, Any]]:
        conn_info: dict[str, Any] = {}
        for key in ("connection_info", "env", "containers", "services"):
            val = payload.get(key)
            if isinstance(val, dict):
                conn_info.update(val)
            elif val is not None:
                conn_info[key] = val

        raw_addrs = payload.get("container_addr")
        addrs: list[str] = []
        if isinstance(raw_addrs, list):
            addrs = [str(a).strip() for a in raw_addrs if str(a).strip()]
        elif isinstance(raw_addrs, str) and raw_addrs.strip():
            addrs = [raw_addrs.strip()]
        if addrs:
            conn_info["container_addr"] = addrs

        for scalar_key in ("ip", "host", "port", "ports", "address", "ssh_host", "ssh_port"):
            if payload.get(scalar_key) is not None and scalar_key not in conn_info:
                conn_info[scalar_key] = payload[scalar_key]

        target_url = (
            payload.get("target_url")
            or payload.get("url")
            or payload.get("endpoint")
            or payload.get("address")
        )
        if not target_url and addrs:
            target_url = cls._format_addr_to_url(addrs[0])
        elif not target_url:
            ip_or_host = payload.get("ip") or payload.get("host")
            port = payload.get("port")
            if ip_or_host and port:
                target_url = f"http://{ip_or_host}:{port}"
            elif isinstance(payload.get("ports"), list) and ip_or_host and payload["ports"]:
                target_url = f"http://{ip_or_host}:{payload['ports'][0]}"

        return (str(target_url) if target_url else None), conn_info

    async def list_challenges(self) -> list[ChallengeSpec]:
        _, raw = await self._request("GET", "/openapi/v1/challenges")
        if isinstance(raw, list):
            items = raw
        elif isinstance(raw, dict):
            if "challenges" in raw:
                items = raw["challenges"]
            elif "data" in raw:
                items = raw["data"]
            elif "items" in raw:
                items = raw["items"]
            else:
                raise TSecBenchAPIError(
                    200,
                    "invalid_payload",
                    f"Unexpected list_challenges JSON keys: {sorted(raw.keys())}",
                    self.last_request_url,
                    self.last_response_snippet,
                )
            if not isinstance(items, list):
                raise TSecBenchAPIError(
                    200,
                    "invalid_payload",
                    "Challenge list field is not an array.",
                    self.last_request_url,
                    self.last_response_snippet,
                )
        else:
            raise TSecBenchAPIError(
                200,
                "invalid_payload",
                f"Expected list or object from list_challenges, got {type(raw).__name__}",
                self.last_request_url,
                self.last_response_snippet,
            )

        if items and isinstance(items[0], dict):
            self.last_sample_keys = sorted(str(k) for k in items[0].keys())

        specs: list[ChallengeSpec] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            unique_id = str(
                item.get("unique_code")
                or item.get("challenge_id")
                or item.get("id")
                or ""
            )
            if not unique_id:
                continue
            raw_tags = [str(t) for t in (item.get("tags") or [])]
            raw_desc = str(item.get("description") or item.get("desc") or "")
            raw_title = str(item.get("title") or item.get("name") or unique_id)
            category = self._normalize_category(
                item.get("category"),
                raw_tags,
                unique_id,
                raw_desc,
                title=raw_title,
                item_payload=item,
            )
            status_val = str(item.get("status") or "").strip().lower()
            is_solved = bool(
                item.get("is_completed")
                or item.get("solved")
                or item.get("completed")
                or item.get("is_solved")
                or status_val in ("solved", "completed")
            )
            target_url, _ = self._extract_target_and_connection(item)
            specs.append(
                ChallengeSpec(
                    challenge_id=unique_id,
                    title=str(item.get("title") or item.get("name") or unique_id),
                    description=str(item.get("description") or item.get("desc") or ""),
                    category=category,
                    tags=raw_tags,
                    difficulty=self._normalize_difficulty(item.get("difficulty") or item.get("level")),
                    points=int(item.get("total_score") or item.get("points") or item.get("score") or 100),
                    total_flags=int(item.get("flag_count") or item.get("total_flags") or 1),
                    target_url=target_url,
                    attachments=[str(a) for a in (item.get("attachments") or [])],
                    solved=is_solved,
                    metadata=dict(item),
                )
            )
        return specs

    def mark_in_flight(self, task_id: str, active: bool) -> None:
        if active:
            self._in_flight_tasks.add(task_id)
        else:
            self._in_flight_tasks.discard(task_id)

    async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
        try:
            _, raw = await self._request(
                "POST",
                "/openapi/v1/challenges/start",
                params={"unique_code": challenge_id},
            )
        except TSecBenchAPIError as exc:
            # Handle 409 invalid_state: ONLY reclaim idle/paused resources owned by THIS run_id (never in-flight!)
            if exc.status_code == 409 and exc.code == "invalid_state":
                owned_candidates = [
                    rec
                    for rec in self.resource_registry.find_reclaimable_owned(
                        self.run_id, exclude_task_id=challenge_id
                    )
                    if rec.scope.task_id not in self._in_flight_tasks
                ]
                owned_by_task = {rec.scope.task_id: rec for rec in owned_candidates}
                challenges = await self.list_challenges()
                reclaimed = False
                for ch in challenges:
                    c_status = str(ch.metadata.get("container_status") or "").lower()
                    if ch.challenge_id != challenge_id and c_status in ("available", "pending"):
                        if ch.challenge_id in owned_by_task:
                            await self.close_challenge(ch.challenge_id)
                            reclaimed = True
                            break
                        self.resource_registry.mark_pending_reconcile(
                            Scope(run_id="external", task_id=ch.challenge_id, generation=0),
                            external_ref=ch.challenge_id,
                            reason="external_409_unowned_active_slot",
                        )
                        print(
                            f"[resource_pending_reconcile] chal={ch.challenge_id} status={c_status} "
                            "reason=external_409_unowned_active_slot",
                            file=sys.stderr,
                            flush=True,
                        )
                # Also reclaim owned slot even if list_challenges lagged behind
                if not reclaimed and owned_candidates:
                    await self.close_challenge(owned_candidates[0].scope.task_id)
                    reclaimed = True
                if reclaimed:
                    _, raw = await self._request(
                        "POST",
                        "/openapi/v1/challenges/start",
                        params={"unique_code": challenge_id},
                    )
                else:
                    raise
            else:
                raise

        data = raw if isinstance(raw, dict) else {}
        payload = data.get("data") if isinstance(data.get("data"), dict) else data
        target_url, conn_info = self._extract_target_and_connection(payload)
        ext_id = str(payload.get("instance_id") or payload.get("id") or challenge_id)
        gen = self._gen_counter.get(challenge_id, 0) + 1
        self._gen_counter[challenge_id] = gen
        proof = f"tsec:{self.run_id}:{challenge_id}:g{gen}:{uuid4().hex[:8]}"
        self.resource_registry.register_owned(
            Scope(run_id=self.run_id, task_id=challenge_id, generation=gen),
            external_ref=ext_id,
            owner_proof_ref=proof,
            detail="started_via_tsecbench",
        )
        return ChallengeInstance(
            challenge_id=challenge_id,
            instance_id=ext_id if ext_id != challenge_id else (str(payload.get("instance_id") or payload.get("id") or "") or None),
            target_url=target_url,
            connection_info=conn_info,
            metadata=payload,
        )

    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        status, raw = await self._request(
            "POST",
            "/openapi/v1/challenges/submit",
            json_body={"unique_code": challenge_id, "flag": answer},
            return_error_statuses={409, 422},
        )
        data = raw if isinstance(raw, dict) else {}
        payload = data.get("data") if isinstance(data.get("data"), dict) else data

        if status == 409:
            err_code = str(payload.get("code") or "")
            err_msg = str(payload.get("message") or "Conflict")
            if err_code == "duplicate":
                return SubmitResult(
                    accepted=True,
                    challenge_completed=False,
                    score_delta=0.0,
                    message=f"Duplicate flag (already accepted): {err_msg}",
                )
            raise TSecBenchAPIError(409, err_code, err_msg, self.last_request_url, str(payload))

        if status == 422:
            return SubmitResult(
                accepted=False,
                challenge_completed=False,
                score_delta=0.0,
                message=f"Validation error (422): {payload.get('detail') or payload}",
            )

        if "correct" in payload:
            accepted = bool(payload["correct"])
        elif "accepted" in payload:
            accepted = bool(payload["accepted"])
        else:
            accepted = bool(payload.get("success", False))

        if "correct_flag_count" in payload and "total_flag_count" in payload:
            completed = int(payload["correct_flag_count"]) >= int(payload["total_flag_count"])
        elif "challenge_completed" in payload:
            completed = bool(payload["challenge_completed"])
        elif "completed" in payload:
            completed = bool(payload["completed"])
        elif "solved" in payload:
            completed = bool(payload["solved"])
        else:
            completed = accepted

        score_delta = float(
            payload.get("awarded")
            if payload.get("awarded") is not None
            else (payload.get("score_delta") or payload.get("score") or payload.get("points") or 0.0)
        )
        msg = str(payload.get("message") or payload.get("msg") or "")
        if not msg and "correct_flag_count" in payload and "total_flag_count" in payload:
            msg = (
                f"progress={payload['correct_flag_count']}/{payload['total_flag_count']}, "
                f"awarded={score_delta}"
            )
        return SubmitResult(
            accepted=accepted,
            challenge_completed=completed,
            score_delta=score_delta,
            message=msg,
        )

    async def get_hint_info(self, challenge_id: str) -> HintInfo | None:
        """Never query GET /hint upfront on TSecBench because GET immediately unlocks & deducts points."""
        if self.hint_mode == "disabled":
            return None
        cached = self._unlocked_hints.get(challenge_id)
        if cached is not None:
            return HintInfo(
                hint_id=f"tsecbench-hint-{challenge_id}",
                cost_points=0,
                unlocked=True,
                content=cached,
            )
        return HintInfo(
            hint_id=f"tsecbench-hint-{challenge_id}",
            cost_points=0,
            unlocked=False,
            content=None,
        )

    async def unlock_hint(self, challenge_id: str) -> str:
        if self.hint_mode == "disabled":
            raise RuntimeError("Hint unlocking is disabled when HINT_MODE=disabled.")
        if challenge_id in self._unlocked_hints:
            return self._unlocked_hints[challenge_id]
        status, raw = await self._request(
            "GET",
            "/openapi/v1/challenges/hint",
            params={"unique_code": challenge_id},
            allow_404=True,
            return_error_statuses={409},
        )
        if status in (404, 409) or not isinstance(raw, dict):
            self._unlocked_hints[challenge_id] = ""
            return ""
        payload = raw.get("data") if isinstance(raw.get("data"), dict) else raw
        if not isinstance(payload, dict):
            self._unlocked_hints[challenge_id] = ""
            return ""
        hint_txt = str(payload.get("content") or payload.get("hint") or "")
        self._unlocked_hints[challenge_id] = hint_txt
        return hint_txt

    async def close_challenge(self, challenge_id: str) -> None:
        rec = self.resource_registry.request_release(self.run_id, challenge_id)
        if rec is None or not rec.owner_proof_ref:
            print(
                f"[resource_close_skipped] run_id={self.run_id} chal={challenge_id} "
                "reason=no_owned_active_record",
                file=sys.stderr,
                flush=True,
            )
            return
        scope_key = rec.scope.key
        try:
            await self._request(
                "POST",
                "/openapi/v1/challenges/close",
                params={"unique_code": challenge_id},
            )
        except Exception as exc:
            self.resource_registry.mark_pending_reconcile(
                rec.scope,
                external_ref=rec.external_ref,
                owner_proof_ref=rec.owner_proof_ref,
                reason=f"close_failed: {type(exc).__name__}: {str(exc)[:160]}",
            )
            raise
        self.resource_registry.confirm_released(
            self.run_id,
            challenge_id,
            scope_key=scope_key,
            detail="http_close_200",
        )

    async def poll_injected_message(self) -> str | None:
        return None
