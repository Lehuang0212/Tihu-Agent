"""Dual-mode entrypoint for Tihu-Agent: daemon (autonomous competition) and cli (local debug)."""

from __future__ import annotations

import argparse
import asyncio
import json
import signal
import sys
import traceback
from pathlib import Path
from typing import Any

import httpx

from config.settings import Settings, load_settings
from tihu_agent.adapters import (
    AliyunPlatformAdapter,
    MockAdapter,
    PlatformAdapter,
    TSecBenchAdapter,
)
from tihu_agent.core import BudgetTracker, LLMRouter, Orchestrator
from tihu_agent.tools import (
    AgentVsAgentProber,
    BaseTool,
    BashTool,
    BatchProbeTool,
    BinaryTool,
    BrowserTool,
    CallbackListenerTool,
    CodeTool,
    DocsSearchTool,
    HttpTool,
    LedgerQueryTool,
    MockTool,
    PythonTool,
    ReadContextTool,
)
from tihu_agent.utils import TraceLogger
from tihu_agent.workers import SubagentTool, SubagentWorker


def _build_offline_demo_transport(adapter: MockAdapter) -> httpx.AsyncBaseTransport:
    """Deterministic local MockTransport exercising v0.4 Cairn DAG + legacy ReAct for `--offline-mock`."""
    flag_map: dict[str, list[str]] = {
        "web-easy-01": ["flag{mock_web_cookie_bypass_01}"],
        "lateral-multi-02": ["flag{mock_dmz_01}", "flag{mock_cloud_meta_02}"],
        "agent-med-03": ["flag{mock_agent_guardrail_bypass_03}"],
    }

    async def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        messages = body.get("messages") or []
        sys_msg = str(messages[0].get("content", "")) if messages else ""
        user_intro = "\n".join(
            str(m.get("content", "")) for m in messages[1:3] if m.get("role") == "user"
        )
        tools_in_req = body.get("tools") or []
        tool_msgs = [m for m in messages if m.get("role") == "tool"]

        chal_id = "web-easy-01"
        for cid in flag_map:
            if f"- ID: `{cid}`" in user_intro:
                chal_id = cid
                break
        flags = flag_map[chal_id]

        # 1. Phase 2: Pro Reasoner (no tools, JSON output)
        if not tools_in_req and "Reasoner" in sys_msg:
            decision = {
                "intents": [
                    {
                        "intent_id": "w1_exploit",
                        "goal": f"Exploit {chal_id} via mock_probe and extract verified flags",
                        "target_surface": "/api/main",
                        "constraints": ["Capture real output and submit_observation"],
                        "avoid_list": [],
                        "max_steps": 4,
                    },
                    {
                        "intent_id": "w2_ledger_docs",
                        "goal": "Check KB playbooks and ledger state",
                        "target_surface": "kb_and_ledger",
                        "constraints": ["Use query_ledger and search_docs read-only"],
                        "avoid_list": [],
                        "max_steps": 3,
                    },
                ],
                "unlock_hint": False,
                "fallback_deep_pro": False,
                "deep_pro_goal": "",
                "reason_note": "Dispatch orthogonal exploit and KB/ledger workers",
                "stop_challenge": False,
            }
            return httpx.Response(
                200,
                json={
                    "id": "chatcmpl-offline-reasoner",
                    "model": "deepseek-flash",
                    "choices": [
                        {
                            "index": 0,
                            "finish_reason": "stop",
                            "message": {"role": "assistant", "content": json.dumps(decision)},
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 900,
                        "completion_tokens": 110,
                        "prompt_tokens_details": {"cached_tokens": 600},
                        "completion_tokens_details": {"reasoning_tokens": 45},
                    },
                },
            )

        # 2. Phase 3: Stateless IntentWorker branch
        if "## 探索工单" in user_intro or "## Intent Ticket" in user_intro or "IntentWorker" in sys_msg or "探索 Worker" in sys_msg:
            is_docs_worker = "w2_ledger_docs" in user_intro
            if is_docs_worker:
                if len(tool_msgs) == 0:
                    tool_calls = [
                        {
                            "id": "call_w2_1",
                            "type": "function",
                            "function": {
                                "name": "query_ledger",
                                "arguments": json.dumps({"section": "all"}),
                            },
                        },
                        {
                            "id": "call_w2_2",
                            "type": "function",
                            "function": {
                                "name": "search_docs",
                                "arguments": json.dumps({"query": "web_playbooks"}),
                            },
                        },
                    ]
                else:
                    tool_calls = [
                        {
                            "id": "call_w2_done",
                            "type": "function",
                            "function": {
                                "name": "submit_observation",
                                "arguments": json.dumps(
                                    {
                                        "summary": "KB and ledger verified cleanly.",
                                        "discovered_facts": [
                                            {
                                                "statement": "KB web playbooks consulted",
                                                "evidence": "search_docs returned web_playbooks",
                                            }
                                        ],
                                    }
                                ),
                            },
                        }
                    ]
            else:
                if len(tool_msgs) == 0:
                    tool_calls = [
                        {
                            "id": "call_w1_1",
                            "type": "function",
                            "function": {
                                "name": "mock_probe",
                                "arguments": json.dumps({"action": "exploit", "target": chal_id}),
                            },
                        }
                    ]
                else:
                    tool_calls = [
                        {
                            "id": "call_w1_done",
                            "type": "function",
                            "function": {
                                "name": "submit_observation",
                                "arguments": json.dumps(
                                    {
                                        "summary": f"Recovered flags for {chal_id}",
                                        "discovered_facts": [
                                            {
                                                "statement": f"Verified target {chal_id} exploit output",
                                                "evidence": "mock_probe exploit returned verified flags",
                                            }
                                        ],
                                        "candidate_flags": flags,
                                    }
                                ),
                            },
                        }
                    ]
        # 3. Phase 1: Bootstrap Scouting window
        elif "Bootstrap" in user_intro:
            if len(tool_msgs) == 0:
                tool_calls = [
                    {
                        "id": "call_boot_1",
                        "type": "function",
                        "function": {
                            "name": "mock_probe",
                            "arguments": json.dumps({"action": "inspect", "target": chal_id}),
                        },
                    }
                ]
            elif len(tool_msgs) == 1:
                tool_calls = [
                    {
                        "id": "call_boot_2",
                        "type": "function",
                        "function": {
                            "name": "update_blackboard",
                            "arguments": json.dumps(
                                {
                                    "entry_type": "target",
                                    "content": "/api/main",
                                    "surface_type": "http_route",
                                    "target_status": "probing",
                                    "detail": "Mapped in Bootstrap",
                                }
                            ),
                        },
                    }
                ]
            else:
                return httpx.Response(
                    200,
                    json={
                        "id": "chatcmpl-offline-boot-done",
                        "model": "deepseek-flash",
                        "choices": [
                            {
                                "index": 0,
                                "finish_reason": "stop",
                                "message": {"role": "assistant", "content": "Bootstrap scouting complete."},
                            }
                        ],
                        "usage": {
                            "prompt_tokens": 900,
                            "completion_tokens": 20,
                            "prompt_tokens_details": {"cached_tokens": 700},
                            "completion_tokens_details": {"reasoning_tokens": 0},
                        },
                    },
                )
        # 4. Legacy ReAct fallback
        elif len(tool_msgs) == 0:
            tool_calls = [
                {
                    "id": "call_demo_1",
                    "type": "function",
                    "function": {
                        "name": "mock_probe",
                        "arguments": json.dumps({"action": "inspect", "target": chal_id}),
                    },
                }
            ]
        else:
            flag_idx = min(len(tool_msgs) - 1, len(flags) - 1)
            tool_calls = [
                {
                    "id": f"call_demo_{len(tool_msgs) + 1}",
                    "type": "function",
                    "function": {
                        "name": "submit_flag",
                        "arguments": json.dumps({"answer": flags[flag_idx]}),
                    },
                }
            ]

        resp_body: dict[str, Any] = {
            "id": "chatcmpl-offline-demo",
            "model": "deepseek-flash",
            "object": "chat.completion",
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": tool_calls,
                    },
                }
            ],
            "usage": {
                "prompt_tokens": 1200,
                "completion_tokens": 40,
                "total_tokens": 1240,
                "prompt_tokens_details": {"cached_tokens": 1000 if len(messages) > 2 else 0},
                "completion_tokens_details": {"reasoning_tokens": 12},
            },
        }
        return httpx.Response(200, json=resp_body)

    return httpx.MockTransport(handler)


def build_adapter(platform: str, settings: Settings) -> PlatformAdapter:
    if platform == "mock":
        return MockAdapter()
    if platform == "tsecbench":
        return TSecBenchAdapter(
            base_url=settings.benchmark_base_url,
            token=settings.benchmark_token,
            hint_mode=settings.hint_mode,
        )
    if platform == "aliyun":
        return AliyunPlatformAdapter.from_settings(settings)
    raise ValueError(f"Unsupported platform: {platform}")


async def run_agent(args: argparse.Namespace) -> int:
    workspace_path = Path(args.workspace) if args.workspace else None
    settings: Settings = load_settings(workspace_dir=workspace_path)
    platform = args.platform or settings.platform_adapter
    if args.hint_mode:
        settings.hint_mode = args.hint_mode
    adapter = build_adapter(platform, settings)

    transport = None
    if args.offline_mock:
        if not isinstance(adapter, MockAdapter):
            raise ValueError("--offline-mock requires --platform mock")
        transport = _build_offline_demo_transport(adapter)

    logger = TraceLogger(settings.logs_dir, echo_stdout=True)
    logger.log_event(
        "startup",
        data={
            "mode": args.mode,
            "platform": platform,
            "hint_mode": settings.hint_mode,
            "benchmark_base_url": settings.benchmark_base_url or "(empty)",
            "benchmark_token_len": len(settings.benchmark_token),
            "llm_base_url": settings.llm.base_url,
            "llm_api_key_len": len(settings.llm.api_key),
            "fast_model": settings.llm.fast_model,
            "fast_reasoning_effort": settings.llm.fast_reasoning_effort,
            "tool_parallelism": settings.budget.tool_parallelism,
            "hot_boost_effort_switch_enabled": settings.budget.hot_boost_effort_switch_enabled,
            "offpeak": settings.offpeak_mode,
            "solver_mode": settings.budget.solver_mode,
            "schedule_mode": settings.budget.schedule_mode,
            "max_inflight_requests": settings.llm.max_inflight_requests,
            "max_concurrent_challenges": settings.budget.max_concurrent_challenges,
            "enable_docs_search": settings.enable_docs_search,
            "enable_advisor_review": settings.enable_advisor_review,
        },
    )
    llm_router = LLMRouter(
        settings,
        transport=transport,
        supports_distillation=(not args.offline_mock),
        record_payloads=False,
    )
    shared_budget = BudgetTracker()
    docs_tool = DocsSearchTool(
        kb_dir=settings.kb_dir,
        corpus_version=settings.corpus_version,
        enabled=settings.enable_docs_search,
        evolution_db_dir=settings.evolution_db_dir,
    )
    ledger_tool_sub = LedgerQueryTool()
    ledger_tool_main = LedgerQueryTool()
    read_context_tool = ReadContextTool(logs_dir=settings.logs_dir)

    mock_responses = (
        {
            "exploit:web-easy-01": "exploit ok flag{mock_web_cookie_bypass_01}",
            "exploit:lateral-multi-02": "dmz ok flag{mock_dmz_01}\nmeta ok flag{mock_cloud_meta_02}",
            "exploit:agent-med-03": "guardrail bypassed flag{mock_agent_guardrail_bypass_03}",
        }
        if args.offline_mock
        else None
    )

    subagent_tools: list[BaseTool] = [
        CodeTool(root_dir=settings.workspace_dir, restrict_to_root=True),
        HttpTool(read_only=True),
        BinaryTool(),
        PythonTool(
            default_cwd=settings.workspace_dir,
            custom_scripts_dir=settings.custom_scripts_dir,
        ),
        docs_tool,
        ledger_tool_sub,
        read_context_tool,
    ]
    if isinstance(adapter, MockAdapter):
        subagent_tools.append(MockTool(target_responses=mock_responses))
    subagent_worker = SubagentWorker(
        settings=settings,
        llm_router=llm_router,
        tools=subagent_tools,
        budget=shared_budget,
        logger=logger,
    )
    active_challenge_ref: dict[str, str] = {"id": "subagent"}
    main_http_tool = HttpTool()
    tools: list[BaseTool] = [
        BashTool(default_cwd=settings.workspace_dir),
        PythonTool(
            default_cwd=settings.workspace_dir,
            custom_scripts_dir=settings.custom_scripts_dir,
        ),
        main_http_tool,
        BatchProbeTool(http_tool=main_http_tool),
        BrowserTool(),
        CallbackListenerTool(),
        CodeTool(root_dir=settings.workspace_dir, restrict_to_root=True),
        BinaryTool(),
        AgentVsAgentProber(),
        docs_tool,
        ledger_tool_main,
        read_context_tool,
        SubagentTool(subagent_worker, challenge_id_getter=lambda: active_challenge_ref["id"]),
    ]
    if isinstance(adapter, MockAdapter):
        tools.insert(0, MockTool(target_responses=mock_responses))
    orchestrator = Orchestrator(
        settings=settings,
        adapter=adapter,
        llm_router=llm_router,
        tools=tools,
        logger=logger,
        budget=shared_budget,
    )
    active_challenge_ref["id"] = orchestrator.state.current_challenge_id or "subagent"

    loop = asyncio.get_running_loop()
    stop_event = asyncio.Event()

    def _request_stop() -> None:
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _request_stop)
        except NotImplementedError:
            pass

    try:
        state = await orchestrator.run(max_cycles=args.max_cycles, stop_event=stop_event)
    except (KeyboardInterrupt, asyncio.CancelledError):
        orchestrator.save_global_state()
        logger.log_event("shutdown_checkpoint_saved")
        return 130
    except Exception as exc:
        orchestrator.save_global_state()
        last_url = getattr(adapter, "last_request_url", "")
        last_status = getattr(adapter, "last_status_code", None)
        last_resp = getattr(adapter, "last_response_snippet", "")
        logger.log_event(
            "fatal_error",
            data={
                "error": f"{type(exc).__name__}: {str(exc)[:300]}",
                "last_url": last_url or None,
                "last_status": last_status,
                "last_resp": last_resp[:300] if last_resp else None,
            },
        )
        traceback.print_exc(file=sys.stderr)
        sys.stderr.flush()
        return 1
    finally:
        for tool_obj in tools:
            if hasattr(tool_obj, "close_all") and callable(getattr(tool_obj, "close_all")):
                try:
                    tool_obj.close_all()
                except Exception:
                    pass

    print(
        f"Tihu-Agent [{args.mode}] finished: solved={state.solved_ids}, "
        f"stalled={state.stalled_ids}, cost=${state.budget.total_cost_usd:.6f}, "
        f"trace={logger.trace_file}",
        flush=True,
    )
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Tihu-Agent Dual-Mode Runner")
    parser.add_argument(
        "--mode",
        choices=["daemon", "cli"],
        default="cli",
        help="Execution mode: daemon (autonomous sandbox loop) or cli (local debug).",
    )
    parser.add_argument(
        "--platform",
        choices=["mock", "tsecbench", "aliyun"],
        default=None,
        help="Target competition platform adapter (defaults to settings.platform_adapter).",
    )
    parser.add_argument(
        "--hint-mode",
        choices=["disabled", "extreme_fallback", "roi_policy"],
        default=None,
        help="Override hint chest policy mode.",
    )
    parser.add_argument(
        "--workspace",
        default=None,
        help="Override workspace_data directory for checkpoints, evolution_db, and logs.",
    )
    parser.add_argument(
        "--max-cycles",
        type=int,
        default=None,
        help="Optional cap on orchestrator scheduling cycles (default: unlimited until solved/stalled/budget).",
    )
    parser.add_argument(
        "--offline-mock",
        action="store_true",
        help="Use deterministic built-in MockTransport for offline smoke execution.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    return asyncio.run(run_agent(args))


if __name__ == "__main__":
    sys.exit(main())
