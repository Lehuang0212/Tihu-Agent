"""Offline v0.9.0 blueprint tests for qwen-sec-tooling domain tools.

Covers: docs_tool runtime bindings, http_tool/batch_probe TargetHealthMonitor duck-typing
+ overload abort/throttle, binary_tool r2 metadata LRU cache / lightweight path / status
contract / r2pipe hang -> CLI switch, python_tool/bash_tool per-challenge CWD and
solve_scripts manifest atomic write. Zero real network; subprocesses use sys.executable.
"""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx

from tihu_agent.tools import binary_tool
from tihu_agent.tools.batch_probe import BatchProbeTool
from tihu_agent.tools.base import PollStreakGuard, ToolResult
from tihu_agent.tools.binary_tool import BinaryTool, _clear_r2_metadata_cache, _r2_cache_put
from tihu_agent.tools.bash_tool import BashTool
from tihu_agent.tools.docs_tool import DocsSearchTool
from tihu_agent.tools.http_tool import HttpTool
from tihu_agent.tools.python_tool import PythonTool


# ---------------------------------------------------------------------------
# Shared fakes
# ---------------------------------------------------------------------------
class _FakeHealthMonitor:
    """Duck-typed TargetHealthMonitor stand-in."""

    def __init__(self, degraded: bool = False) -> None:
        self.degraded = degraded
        self.records: list[dict[str, Any]] = []

    def record_outcome(self, *, ok: bool, status_code: int | None = None, error: str | None = None) -> str:
        self.records.append({"ok": ok, "status_code": status_code, "error": error})
        return "degraded" if self.degraded else "healthy"

    def is_degraded(self) -> bool:
        return self.degraded

    def backoff_sec(self) -> float:
        return 0.25  # tiny for tests; tool clamps to >=8s


def _elf_bytes() -> bytes:
    return b"\x7fELF\x02\x01\x00" + b"\x00" * 64


# ---------------------------------------------------------------------------
# 1. docs_tool runtime bindings
# ---------------------------------------------------------------------------
class TestDocsToolBindings(unittest.IsolatedAsyncioTestCase):
    async def test_bound_getters_auto_pass_through(self) -> None:
        captured: list[dict[str, Any]] = []

        def fake_search(
            query: str,
            *,
            category: str | None = None,
            exclude_challenge_id: str | None = None,
            **kw: Any,
        ) -> list[Any]:
            captured.append({"category": category, "exclude_challenge_id": exclude_challenge_id})
            return []

        tool = DocsSearchTool()
        tool.bind_challenge_getter(lambda: "chal_abc")
        tool.bind_category_getter(lambda: "web")
        with patch("tihu_agent.tools.docs_tool.search_docs", new=fake_search):
            await tool.execute(query="sqli", limit=2)
        self.assertEqual(captured[0]["exclude_challenge_id"], "chal_abc")
        self.assertEqual(captured[0]["category"], "web")

    async def test_unbound_behaviour_unchanged(self) -> None:
        captured: list[dict[str, Any]] = []

        def fake_search(
            query: str,
            *,
            category: str | None = None,
            exclude_challenge_id: str | None = None,
            **kw: Any,
        ) -> list[Any]:
            captured.append({"category": category, "exclude_challenge_id": exclude_challenge_id})
            return []

        tool = DocsSearchTool()
        with patch("tihu_agent.tools.docs_tool.search_docs", new=fake_search):
            await tool.execute(query="sqli")
        self.assertIsNone(captured[0]["exclude_challenge_id"])
        self.assertIsNone(captured[0]["category"])

    async def test_direct_params_still_win_over_getters(self) -> None:
        captured: list[dict[str, Any]] = []

        def fake_search(
            query: str,
            *,
            category: str | None = None,
            exclude_challenge_id: str | None = None,
            **kw: Any,
        ) -> list[Any]:
            captured.append({"category": category, "exclude_challenge_id": exclude_challenge_id})
            return []

        tool = DocsSearchTool()
        tool.bind_challenge_getter(lambda: "getter_id")
        tool.bind_category_getter(lambda: "getter_cat")
        with patch("tihu_agent.tools.docs_tool.search_docs", new=fake_search):
            await tool.execute(query="sqli", category="pwn", exclude_challenge_id="direct_id")
        self.assertEqual(captured[0]["category"], "pwn")
        self.assertEqual(captured[0]["exclude_challenge_id"], "direct_id")


class TestDocsToolVerifiedStackGetter(unittest.IsolatedAsyncioTestCase):
    """F-4: bind_verified_stack_getter injection / raising-getter fallback / direct-param override."""

    @staticmethod
    def _capturing_search(captured: list[dict[str, Any]]) -> Any:
        def fake_search(
            query: str,
            *,
            verified_stack: list[str] | None = None,
            **kw: Any,
        ) -> list[Any]:
            captured.append({"verified_stack": verified_stack})
            return []

        return fake_search

    async def test_getter_injected_when_param_unset(self) -> None:
        captured: list[dict[str, Any]] = []
        tool = DocsSearchTool()
        tool.bind_verified_stack_getter(lambda: ["nginx", " Spring ", ""])
        with patch("tihu_agent.tools.docs_tool.search_docs", new=self._capturing_search(captured)):
            res = await tool.execute(query="CVE-2024-38816")
        self.assertTrue(res.ok)
        self.assertEqual(captured[0]["verified_stack"], ["nginx", "Spring"])

    async def test_raising_getter_falls_back_to_none(self) -> None:
        captured: list[dict[str, Any]] = []

        def boom() -> list[str]:
            raise RuntimeError("getter exploded")

        tool = DocsSearchTool()
        tool.bind_verified_stack_getter(boom)
        with patch("tihu_agent.tools.docs_tool.search_docs", new=self._capturing_search(captured)):
            res = await tool.execute(query="sqli")
        self.assertTrue(res.ok)
        self.assertIsNone(captured[0]["verified_stack"])

    async def test_direct_param_overrides_getter(self) -> None:
        captured: list[dict[str, Any]] = []
        getter_calls: list[int] = []

        def getter() -> list[str]:
            getter_calls.append(1)
            return ["from_getter"]

        tool = DocsSearchTool()
        tool.bind_verified_stack_getter(getter)
        with patch("tihu_agent.tools.docs_tool.search_docs", new=self._capturing_search(captured)):
            res = await tool.execute(query="sqli", verified_stack=["direct_stack"])
        self.assertTrue(res.ok)
        self.assertEqual(captured[0]["verified_stack"], ["direct_stack"])
        self.assertEqual(getter_calls, [])  # direct param wins without consulting the getter


# ---------------------------------------------------------------------------
# 2. http_tool + batch_probe target health
# ---------------------------------------------------------------------------
class TestHttpToolHealth(unittest.IsolatedAsyncioTestCase):
    def _handler(self, counter: list[int], status: int = 200) -> Any:
        def handler(request: httpx.Request) -> httpx.Response:
            counter.append(1)
            return httpx.Response(status, text="ok")

        return handler

    async def test_success_records_health_when_mounted(self) -> None:
        mon = _FakeHealthMonitor()
        counter: list[int] = []
        real_tool = HttpTool(transport=httpx.MockTransport(self._handler(counter)))
        real_tool.bind_target_health(mon)
        res = await real_tool.execute(url="http://target.local/x")
        self.assertTrue(res.ok)
        self.assertEqual(len(mon.records), 1)
        self.assertEqual(mon.records[0]["status_code"], 200)
        self.assertTrue(mon.records[0]["ok"])

    async def test_connect_error_records_failure_and_unmounted_is_inert(self) -> None:
        mon = _FakeHealthMonitor()
        tool = HttpTool(transport=httpx.MockTransport(
            lambda request: (_ for _ in ()).throw(httpx.ConnectError("boom"))
        ))
        tool.bind_target_health(mon)
        res = await tool.execute(url="http://target.local/x")
        self.assertFalse(res.ok)
        self.assertEqual(mon.records[0]["error"], "ConnectError")
        self.assertFalse(mon.records[0]["ok"])

        plain = HttpTool(transport=httpx.MockTransport(
            lambda request: (_ for _ in ()).throw(httpx.ConnectError("boom"))
        ))
        res2 = await plain.execute(url="http://target.local/x")
        self.assertFalse(res2.ok)  # unchanged behaviour, no monitor


class TestBatchProbeHealth(unittest.IsolatedAsyncioTestCase):
    def _transport_503_then_200(self, counter: list[int], fail_first: int) -> httpx.MockTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            idx = counter[0]
            counter[0] += 1
            await asyncio.sleep(0.005)  # real yield so the consumer can throttle mid-run
            return httpx.Response(503 if idx < fail_first else 200, text="resp")

        return httpx.MockTransport(handler)

    async def test_fuzz_aborts_after_four_consecutive_transient_failures(self) -> None:
        counter = [0]
        mon = _FakeHealthMonitor()
        tool = BatchProbeTool(transport=self._transport_503_then_200(counter, 12))
        tool.bind_target_health(mon)
        payloads = [f"p{i}" for i in range(12)]
        res = await tool.execute(
            action="fuzz_payloads",
            url="http://target.local/f?x={FUZZ}",
            payloads=payloads,
            concurrency=1,
        )
        self.assertTrue(res.ok)
        self.assertIn("[status=target_throttled]", res.summary)
        self.assertIn("[诊断]", res.summary)
        self.assertIn("502 重启退避 8-10 秒", res.summary)
        # Aborted before firing all payloads
        self.assertLess(counter[0], 12)
        # Concurrency dropped to 1 with a backoff window armed
        self.assertEqual(tool._next_fuzz_concurrency, 1)
        self.assertGreater(tool._throttle_until, time.monotonic())
        # Health was recorded
        self.assertGreaterEqual(len(mon.records), 4)

    async def test_repeated_identical_403_gets_structured_diagnostic(self) -> None:
        tool = BatchProbeTool(transport=httpx.MockTransport(
            lambda request: httpx.Response(403, text="denied")
        ))
        res = await tool.execute(
            action="fuzz_payloads",
            url="http://target.local/f?x={FUZZ}",
            payloads=["a", "b", "c"],
            concurrency=1,
        )
        self.assertTrue(res.ok)
        self.assertIn("连续 3 次相同 HTTP 403", res.summary)
        self.assertIn("OpenAPI", res.summary)
        self.assertIn("[诊断]", res.summary)

    async def test_race_burst_zero_http_when_monitor_degraded(self) -> None:
        counter = [0]
        mon = _FakeHealthMonitor(degraded=True)
        tool = BatchProbeTool(transport=self._transport_503_then_200(counter, 0))
        tool.bind_target_health(mon)
        res = await tool.execute(action="race_burst", url="http://target.local/race", burst=5)
        self.assertFalse(res.ok)
        self.assertEqual(res.error, "target_throttled")
        self.assertIn("0 个 HTTP", res.summary)
        self.assertEqual(counter[0], 0)  # zero HTTP requests issued

    async def test_race_burst_records_health_when_healthy(self) -> None:
        mon = _FakeHealthMonitor()
        tool = BatchProbeTool(transport=httpx.MockTransport(
            lambda request: httpx.Response(200, text="win")
        ))
        tool.bind_target_health(mon)
        res = await tool.execute(action="race_burst", url="http://target.local/race", burst=3)
        self.assertTrue(res.ok)
        self.assertEqual(len(mon.records), 3)

    async def test_unmounted_monitor_behaviour_unchanged(self) -> None:
        counter = [0]
        tool = BatchProbeTool(transport=self._transport_503_then_200(counter, 0))
        res = await tool.execute(action="race_burst", url="http://target.local/race", burst=3)
        self.assertTrue(res.ok)
        self.assertEqual(counter[0], 3)


# ---------------------------------------------------------------------------
# 3. binary_tool: cache / lightweight path / contract / hang->CLI
# ---------------------------------------------------------------------------
class _FakeR2:
    def __init__(self, *, pdg_ok: bool = True) -> None:
        self.pdg_ok = pdg_ok
        self.quit_called = False
        self.cmds: list[str] = []

    def cmd(self, command: str) -> str:
        self.cmds.append(command)
        if command == "aaa":
            return ""
        if command == "afl":
            return "0x00401000 1 42 sym.main"
        if command == "ie":
            return "vaddr=0x00401000"
        if command == "iM":
            return "elf"
        if command.startswith("pdg @") or command == "pdg?":
            if not self.pdg_ok and command.startswith("pdg @"):
                return "Invalid command 'pdg'"
            return "Usage: pdg [addr]" if command == "pdg?" else "0x00401000 decompiled_body_marker"
        if command.startswith("pdf @") or command.startswith("pd 64"):
            return "0x00401000 disasm_body_marker"
        return ""

    def quit(self) -> None:
        self.quit_called = True


class _FakeR2PipeMod:
    def __init__(self, r2: _FakeR2 | None = None, hang: bool = False, pdg_ok: bool = True) -> None:
        self.r2 = r2 or _FakeR2(pdg_ok=pdg_ok)
        self.hang = hang
        self.open_flags: list[list[str]] = []
        self.open_calls = 0

    def open(self, target: str, flags: list[str] | None = None) -> _FakeR2:
        self.open_calls += 1
        self.open_flags.append(list(flags or []))
        if self.hang:
            time.sleep(0.6)
        return self.r2


class TestBinaryToolR2Upgrades(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        _clear_r2_metadata_cache()

    def tearDown(self) -> None:
        _clear_r2_metadata_cache()
        binary_tool._R2PIPE_BROKEN_IDS.clear()

    async def test_metadata_cache_and_lightweight_known_address_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "sample.elf"
            bin_path.write_bytes(_elf_bytes())
            fake_mod = _FakeR2PipeMod(pdg_ok=True)
            tool = BinaryTool()

            with patch.object(binary_tool, "r2pipe", fake_mod):
                # First call: full aaa path, populates the LRU cache.
                res1 = await tool.execute(
                    action="decompile_func", binary_path=str(bin_path), function_name="main"
                )
                self.assertTrue(res1.ok)
                first_cmds = list(fake_mod.r2.cmds)
                self.assertIn("aaa", first_cmds)
                self.assertIn("[status=decompiled_ok]", res1.summary)
                # Exact contract: happy branch must not contain function_not_found marker.
                self.assertNotIn("function_not_found", res1.summary)

                # Second call on a known hex address: lightweight path (no aaa, uses s/af).
                fake_mod.r2.cmds.clear()
                res2 = await tool.execute(
                    action="disasm_func", binary_path=str(bin_path), function_name="0x401000"
                )
                self.assertTrue(res2.ok)
                self.assertIn("[status=decompiled_ok]", res2.summary)
                second_cmds = fake_mod.r2.cmds
                self.assertNotIn("aaa", second_cmds)
                self.assertIn("s 0x401000", second_cmds)
                self.assertIn("af", second_cmds)
                self.assertIn("pdf @ 0x401000", second_cmds)
                self.assertIn("e anal.timeout=15", second_cmds)

                # Third call on a known cached symbol: lightweight again.
                fake_mod.r2.cmds.clear()
                res3 = await tool.execute(
                    action="decompile_func", binary_path=str(bin_path), function_name="sym.main"
                )
                self.assertTrue(res3.ok)
                self.assertNotIn("aaa", fake_mod.r2.cmds)
                self.assertIn("pdg @ sym.main", fake_mod.r2.cmds)

    async def test_lightweight_miss_falls_back_to_full_aaa(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "sample.elf"
            bin_path.write_bytes(_elf_bytes())
            fake_mod = _FakeR2PipeMod(pdg_ok=True)
            tool = BinaryTool()
            with patch.object(binary_tool, "r2pipe", fake_mod):
                # Seed cache, then break lightweight answers (pdg/pdf return garbage marker).
                await tool.execute(action="decompile_func", binary_path=str(bin_path), function_name="main")
                fake_mod.r2.pdg_ok = False
                fake_mod.r2.cmds.clear()
                res = await tool.execute(
                    action="decompile_func", binary_path=str(bin_path), function_name="sym.main"
                )
                # Lightweight failed -> invalidated cache -> full aaa path re-ran.
                self.assertIn("aaa", fake_mod.r2.cmds)
                self.assertIn("[status=plugin_unavailable]", res.summary)

    async def test_lru16_eviction(self) -> None:
        for i in range(20):
            _r2_cache_put(f"k{i}", {"analyzed": True})
        keys = list(binary_tool._R2_METADATA_CACHE)
        self.assertEqual(len(keys), 16)
        self.assertNotIn("k0", binary_tool._R2_METADATA_CACHE)
        self.assertIn("k19", binary_tool._R2_METADATA_CACHE)
        self.assertEqual(len(binary_tool._R2_METADATA_CACHE), 16)

    async def test_r2pipe_open_flags_never_q(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "sample.elf"
            bin_path.write_bytes(_elf_bytes())
            fake_mod = _FakeR2PipeMod()
            tool = BinaryTool()
            with patch.object(binary_tool, "r2pipe", fake_mod):
                await tool.execute(action="decompile_func", binary_path=str(bin_path), function_name="main")
            self.assertGreaterEqual(len(fake_mod.open_flags), 1)
            for flags in fake_mod.open_flags:
                self.assertEqual(flags, ["-N"])
                self.assertNotIn("-q", flags)

    async def test_status_contract_lookup_miss_and_plugin_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "sample.elf"
            bin_path.write_bytes(_elf_bytes())
            tool = BinaryTool()

            # function_not_found (plugin available, symbol missing) keeps its marker.
            fake_miss = _FakeR2PipeMod(pdg_ok=True)
            with patch.object(binary_tool, "r2pipe", fake_miss):
                fake_miss.r2.cmds.clear()
                # make pdg return lookup-miss text while pdf still works
                orig_cmd = fake_miss.r2.cmd

                def miss_cmd(command: str) -> str:
                    if command.startswith("pdg @"):
                        return "cannot find symbol f"
                    if command == "pdg?":
                        return "Usage: pdg [addr]"
                    return orig_cmd(command)

                fake_miss.r2.cmd = miss_cmd  # type: ignore[method-assign]
                res_miss = await tool.execute(
                    action="decompile_func", binary_path=str(bin_path), function_name="bogus"
                )
                self.assertTrue(res_miss.ok)
                self.assertIn("[status=function_not_found", res_miss.summary)

            # plugin_unavailable marker + pdf fallback.
            fake_bad = _FakeR2PipeMod(pdg_ok=False)
            with patch.object(binary_tool, "r2pipe", fake_bad):
                _clear_r2_metadata_cache()
                res_bad = await tool.execute(
                    action="decompile_func", binary_path=str(bin_path), function_name="sym.main"
                )
                self.assertTrue(res_bad.ok)
                self.assertIn("[status=plugin_unavailable]", res_bad.summary)
                self.assertIn("disasm_body_marker", res_bad.summary)

    async def test_hang_once_switches_to_direct_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "sample.elf"
            bin_path.write_bytes(_elf_bytes())
            fake_mod = _FakeR2PipeMod(hang=True)
            cli_mock = AsyncMock(return_value=ToolResult(ok=True, summary="cli-direct-out"))
            tool = BinaryTool()
            with (
                patch.object(binary_tool, "r2pipe", fake_mod),
                patch.object(binary_tool.shutil, "which", return_value="/usr/bin/r2"),
                patch.object(binary_tool, "run_subprocess_safe", cli_mock),
            ):
                res1 = await tool.execute(
                    action="decompile_func",
                    binary_path=str(bin_path),
                    function_name="main",
                    timeout_sec=0.2,
                )
                self.assertTrue(res1.ok)
                self.assertIn("cli-direct-out", res1.summary)
                self.assertEqual(cli_mock.await_count, 1)
                self.assertEqual(len(binary_tool._R2PIPE_BROKEN_IDS), 1)
                # r2pipe must have been killed/opened once only.
                self.assertEqual(fake_mod.open_calls, 1)

                # Subsequent call with the same (broken) r2pipe module: straight to CLI, no r2pipe.open.
                res2 = await tool.execute(
                    action="decompile_func", binary_path=str(bin_path), function_name="main"
                )
                self.assertTrue(res2.ok)
                self.assertEqual(fake_mod.open_calls, 1)
                self.assertEqual(cli_mock.await_count, 2)
            # Direct CLI args keep -q as CLI arg (never passed to r2pipe.open).
            first_call_args = cli_mock.call_args_list[0].args[0]
            self.assertIn("-q", first_call_args)
            self.assertIn("-N", first_call_args)


# ---------------------------------------------------------------------------
# 4. python_tool / bash_tool per-challenge CWD + solve_scripts manifest
# ---------------------------------------------------------------------------
class TestPerChallengeCwdAndManifest(unittest.IsolatedAsyncioTestCase):
    async def test_python_tool_bare_challenge_id_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tool = PythonTool(default_cwd=Path(tmp))
            tool.bind_cwd_getter(lambda: "challenge ID 1")
            res = await tool.execute(code='import os; print("CWD::" + os.getcwd())')
            expected = Path(tmp) / "workspace_data" / "challenges" / "challenge_ID_1"
            self.assertTrue(expected.is_dir())
            self.assertIn(f"CWD::{expected}", res.summary)

    async def test_python_tool_path_getter_used_verbatim(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            per_dir = Path(tmp) / "ws" / "c42"
            tool = PythonTool(default_cwd=Path(tmp))
            tool.bind_cwd_getter(lambda: per_dir)
            res = await tool.execute(code='import os; print("CWD::" + os.getcwd())')
            self.assertTrue(per_dir.is_dir())
            self.assertIn(f"CWD::{per_dir}", res.summary)

    async def test_manifest_atomic_write_and_contents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            scripts_dir = Path(tmp) / "solve_scripts"
            tool = PythonTool(scripts_dir_getter=lambda: scripts_dir)
            tool.bind_challenge_getter(lambda: "c_manifest")
            (scripts_dir / "solve_a.py").parent.mkdir(parents=True, exist_ok=True)
            (scripts_dir / "solve_a.py").write_text("print('a')", encoding="utf-8")
            (scripts_dir / "run.sh").write_text("echo hi", encoding="utf-8")
            (scripts_dir / "notes.txt").write_text("ignored", encoding="utf-8")
            res = await tool.execute(code="print('x')", save_name="solve_b.py")
            self.assertTrue(res.ok)
            manifest_path = scripts_dir / "manifest.json"
            self.assertTrue(manifest_path.is_file())
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(sorted(data["scripts"]), ["run.sh", "solve_a.py", "solve_b.py"])
            self.assertEqual(data["challenge_id"], "c_manifest")
            # Atomic: no temp leftovers.
            leftovers = [p.name for p in scripts_dir.iterdir() if p.name.endswith(".tmp")]
            self.assertEqual(leftovers, [])

    async def test_unbound_python_tool_legacy_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tool = PythonTool(default_cwd=Path(tmp))
            res = await tool.execute(code='import os; print("CWD::" + os.getcwd())')
            self.assertIn(f"CWD::{Path(tmp)}", res.summary)

    async def test_bash_tool_bare_challenge_id_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tool = BashTool(default_cwd=Path(tmp))
            tool.bind_cwd_getter(lambda: "chalB")
            # F-9: cross-platform CWD oracle via sys.executable (no OS-divergent cd/pwd).
            command = f'"{sys.executable}" -c "import os;print(os.getcwd())"'
            res = await tool.execute(command=command)
            self.assertTrue(res.ok, res.summary)
            self.assertIn("chalB", res.summary)
            self.assertTrue(
                (Path(tmp) / "workspace_data" / "challenges" / "chalB").is_dir()
            )

    async def test_unbound_bash_tool_legacy_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tool = BashTool(default_cwd=Path(tmp))
            # F-9: cross-platform CWD oracle via sys.executable (no OS-divergent cd/pwd).
            res = await tool.execute(
                command=f'"{sys.executable}" -c "import os;print(os.getcwd())"'
            )
            self.assertIn(str(Path(tmp)), res.summary)

    async def test_explicit_cwd_param_wins_over_getter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            explicit = Path(tmp) / "explicit_dir"
            explicit.mkdir()
            tool = PythonTool(default_cwd=Path(tmp))
            tool.bind_cwd_getter(lambda: "ignored_id")
            res = await tool.execute(code='import os; print("CWD::" + os.getcwd())', cwd=str(explicit))
            self.assertIn(f"CWD::{explicit}", res.summary)

    async def test_python_poll_outcome_uses_active_custom_guard(self) -> None:
        guard = PollStreakGuard()
        tool = PythonTool(poll_guard=guard)
        completed = ToolResult(ok=True, summary="unchanged poll output")
        with patch("tihu_agent.tools.python_tool.run_subprocess_safe", new=AsyncMock(return_value=completed)):
            res = await tool.execute(code="import time\ntime.sleep(20)\nprint('unchanged poll output')")
        self.assertTrue(res.ok)
        bucket = guard._get_bucket("__default__")
        self.assertEqual(bucket["no_progress_streak"], 1)
        self.assertTrue(bucket["last_output_sig"])


if __name__ == "__main__":
    unittest.main()
