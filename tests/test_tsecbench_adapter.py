"""Verify TSecBenchAdapter against a real local Mock HTTP Server (/openapi/v1/challenges)."""

from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from tihu_agent.adapters.tsecbench_adapter import TSecBenchAdapter


class _MockTSecBenchState:
    def __init__(self) -> None:
        self.expected_token = "tsec-secret-token"
        self.started: list[str] = []
        self.closed: list[str] = []
        self.submitted: list[str] = []
        self.hint_unlocked = False


def _make_handler(state: _MockTSecBenchState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _check_auth(self) -> bool:
            auth = self.headers.get("Authorization", "")
            if auth != f"Bearer {state.expected_token}":
                self._send_json(401, {"error": "unauthorized"})
                return False
            return True

        def do_GET(self) -> None:
            if not self._check_auth():
                return
            if self.path == "/openapi/v1/challenges":
                self._send_json(
                    200,
                    {
                        "challenges": [
                            {
                                "id": "tvul-01",
                                "title": "Multi-Flag Pivot",
                                "description": "Find 2 flags",
                                "category": "pentest",
                                "tags": ["web", "lateral"],
                                "difficulty": "medium",
                                "points": 200,
                                "total_flags": 2,
                                "solved": False,
                            }
                        ]
                    },
                )
            elif self.path == "/openapi/v1/challenges/tvul-01/hint":
                self._send_json(
                    200,
                    {
                        "hint_id": "h1",
                        "cost_points": 50,
                        "unlocked": state.hint_unlocked,
                        "content": "Check /internal" if state.hint_unlocked else None,
                    },
                )
            else:
                self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            if not self._check_auth():
                return
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}

            if self.path == "/openapi/v1/challenges/tvul-01/start":
                state.started.append("tvul-01")
                self._send_json(
                    200,
                    {
                        "instance_id": "inst-99",
                        "target_url": "http://127.0.0.1:9999",
                        "connection_info": {"ssh_port": 2222},
                    },
                )
            elif self.path == "/openapi/v1/challenges/tvul-01/submit":
                ans = str(body.get("answer", ""))
                if ans in ("flag{p1}", "flag{p2}"):
                    if ans not in state.submitted:
                        state.submitted.append(ans)
                    completed = len(state.submitted) == 2
                    self._send_json(
                        200,
                        {
                            "accepted": True,
                            "challenge_completed": completed,
                            "score_delta": 100.0,
                            "message": "ok",
                        },
                    )
                else:
                    self._send_json(
                        200,
                        {
                            "accepted": False,
                            "challenge_completed": False,
                            "score_delta": 0.0,
                            "message": "wrong",
                        },
                    )
            elif self.path == "/openapi/v1/challenges/tvul-01/hint/unlock":
                state.hint_unlocked = True
                self._send_json(200, {"content": "Check /internal"})
            elif self.path == "/openapi/v1/challenges/tvul-01/close":
                state.closed.append("tvul-01")
                self._send_json(200, {"closed": True})
            else:
                self._send_json(404, {"error": "not found"})

    return Handler


class TestTSecBenchAdapter(unittest.IsolatedAsyncioTestCase):
    async def test_tsecbench_full_lifecycle_and_hint_mode_switch(self) -> None:
        state = _MockTSecBenchState()
        server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            base_url = f"http://127.0.0.1:{port}"
            # 1. Default TSecBench HINT_MODE=disabled
            adapter = TSecBenchAdapter(
                base_url=base_url,
                token="tsec-secret-token",
                hint_mode="disabled",
            )
            chals = await adapter.list_challenges()
            self.assertEqual(len(chals), 1)
            self.assertEqual(chals[0].category, "pentest_lateral_cloud")
            self.assertEqual(chals[0].total_flags, 2)

            inst = await adapter.start_challenge("tvul-01")
            self.assertEqual(inst.instance_id, "inst-99")
            self.assertEqual(inst.target_url, "http://127.0.0.1:9999")

            # Disabled mode blocks hint inspection & unlocking
            self.assertIsNone(await adapter.get_hint_info("tvul-01"))
            with self.assertRaises(RuntimeError):
                await adapter.unlock_hint("tvul-01")

            # Partial flag -> accepted=True, challenge_completed=False
            r1 = await adapter.submit_answer("tvul-01", "flag{p1}")
            self.assertTrue(r1.accepted)
            self.assertFalse(r1.challenge_completed)

            # Final flag -> accepted=True, challenge_completed=True
            r2 = await adapter.submit_answer("tvul-01", "flag{p2}")
            self.assertTrue(r2.accepted)
            self.assertTrue(r2.challenge_completed)

            await adapter.close_challenge("tvul-01")
            self.assertEqual(state.started, ["tvul-01"])
            self.assertEqual(state.closed, ["tvul-01"])
            self.assertIsNone(await adapter.poll_injected_message())

            # 2. HINT_MODE=roi_policy allows hint retrieval/unlock
            roi_adapter = TSecBenchAdapter(
                base_url=base_url,
                token="tsec-secret-token",
                hint_mode="roi_policy",
            )
            h_info = await roi_adapter.get_hint_info("tvul-01")
            self.assertIsNotNone(h_info)
            assert h_info is not None
            self.assertEqual(h_info.cost_points, 50)
            hint_txt = await roi_adapter.unlock_hint("tvul-01")
            self.assertEqual(hint_txt, "Check /internal")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
