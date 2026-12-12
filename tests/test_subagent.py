"""Verify SubagentWorker context isolation, restricted tool subset, and concise output."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import httpx

from config.settings import Settings
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.tools.code_tool import CodeTool
from tihu_agent.workers.subagent import SubagentTool, SubagentWorker


class TestSubagentWorker(unittest.IsolatedAsyncioTestCase):
    async def test_subagent_runs_isolated_audit_and_blocks_unregistered_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            (ws / "app.py").write_text("ROUTE = '/internal/health'\n", encoding="utf-8")
            settings = Settings(workspace_dir=ws)
            settings.ensure_directories()

            step_num = 0

            async def handler(request: httpx.Request) -> httpx.Response:
                nonlocal step_num
                step_num += 1
                if step_num == 1:
                    # Attempt a tool not granted to this subagent
                    msg = {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "sub_1",
                                "type": "function",
                                "function": {"name": "bash_exec", "arguments": '{"command":"id"}'},
                            }
                        ],
                    }
                elif step_num == 2:
                    # Use allowed CodeTool
                    msg = {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "sub_2",
                                "type": "function",
                                "function": {
                                    "name": "code_inspect",
                                    "arguments": json.dumps(
                                        {"action": "search", "path": ".", "pattern": "ROUTE"}
                                    ),
                                },
                            }
                        ],
                    }
                else:
                    msg = {
                        "role": "assistant",
                        "content": "Concise audit finding: ROUTE = '/internal/health' in app.py.",
                    }

                return httpx.Response(
                    200,
                    json={
                        "id": f"sub_cmpl_{step_num}",
                        "choices": [{"index": 0, "finish_reason": "stop", "message": msg}],
                        "usage": {"prompt_tokens": 300, "completion_tokens": 20},
                    },
                )

            router = LLMRouter(settings, transport=httpx.MockTransport(handler))
            worker = SubagentWorker(
                settings=settings,
                llm_router=router,
                tools=[CodeTool(root_dir=ws)],
            )
            tool = SubagentTool(worker)
            res = await tool.safe_execute(
                log_dir=settings.logs_dir,
                task="Find ROUTE definitions in workspace",
                max_steps=5,
            )
            self.assertTrue(res.ok)
            self.assertIn("/internal/health", res.summary)
            self.assertIn("steps=3", res.summary)
            # Parent router.sent_payloads remains untouched because subagent uses record_payload=False
            self.assertEqual(len(router.sent_payloads), 0)


if __name__ == "__main__":
    unittest.main()
