"""v0.8.2.x guardrails acceptance probe: introspection blocking, no-misfire, saved_script, match-string parity."""

from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

from tihu_agent.tools.base import run_subprocess_safe
from tihu_agent.tools.bash_tool import (
    BashTool,
    detect_harness_introspection,
    is_blocked_harness_path,
)
from tihu_agent.tools.python_tool import PythonTool

PY = sys.executable
_REPO_ROOT = Path(__file__).resolve().parents[1]


class TestHarnessIntrospectionGuardrail(unittest.IsolatedAsyncioTestCase):
    """Guardrail block surface must catch framework self-introspection attempts."""

    async def test_blocked_surface(self) -> None:
        blocked_cmds = [
            "cat trace_001.jsonl",
            "sqlite3 tihu_state.db",
            "strings tihu_state.db-wal",
            "ls /usr/local/lib/python3.14/site-packages/tihu_agent/",
            'find / -iname "*PayloadsAllTheThings*"',
            "cat /app/tihu_agent/*.py",
            "grep -rn tihu_agent /app",
            "grep -r tihu_state .",
        ]
        for cmd in blocked_cmds:
            self.assertTrue(detect_harness_introspection(cmd), msg=f"should block: {cmd}")
            res = await BashTool().execute(command=cmd)
            self.assertFalse(res.ok, msg=f"bash_exec should reject: {cmd}")
            self.assertEqual(res.error, "harness_introspection_blocked")
        for path in (
            "/app/tihu_agent/*.py",
            "/usr/local/lib/python3.14/site-packages/tihu_agent/tools/bash_tool.py",
            "/tmp/x/trace_001.jsonl",
            "/tmp/x/PayloadsAllTheThings/web",
        ):
            self.assertTrue(is_blocked_harness_path(path), msg=f"path should block: {path}")

    async def test_no_misfire_surface(self) -> None:
        allowed_cmds = [
            "cat solve_scripts/exp.py",
            "cat /tmp/downloads/challenge.bin",
            "ls workspace_data/chal1/",
            "ps aux",
            "nmap -sV -Pn 10.0.0.1",
            "curl -s http://10.0.0.1:8000/api/v1/users",
            "grep -r flag ./challenge_files/",
        ]
        for cmd in allowed_cmds:
            self.assertFalse(detect_harness_introspection(cmd), msg=f"misfire on: {cmd}")
        for path in ("solve_scripts/exp.py", "/tmp/out.bin"):
            self.assertFalse(is_blocked_harness_path(path), msg=f"misfire path: {path}")
        res = await BashTool().execute(command=f'"{PY}" -c "print(40+2)"')
        self.assertTrue(res.ok)
        self.assertIn("42", res.summary)


class TestRunSubprocessSafety(unittest.IsolatedAsyncioTestCase):
    async def test_invalid_and_negative_timeout_handled(self) -> None:
        res = await run_subprocess_safe([PY, "-c", "print(1)"], shell=False, timeout_sec="not-a-number")
        self.assertFalse(res.ok)
        self.assertEqual(res.error, "invalid_timeout")
        self.assertIn("invalid timeout_sec", res.summary)
        res_neg = await run_subprocess_safe([PY, "-c", "print(1)"], shell=False, timeout_sec=-5)
        self.assertNotEqual(res_neg.error, "invalid_timeout")
        self.assertTrue(
            res_neg.ok or res_neg.error == "timeout",
            msg=f"negative timeout should clamp to 0.1s cleanly, got ok={res_neg.ok} err={res_neg.error}",
        )
        res_bash_bad = await BashTool().execute(command=f'"{PY}" -c "print(1)"', timeout_sec="not-a-number")
        self.assertFalse(res_bash_bad.ok)
        self.assertEqual(res_bash_bad.error, "invalid_timeout")
        res_py_bad = await PythonTool().execute(code="print(1)", timeout_sec="not-a-number")
        self.assertFalse(res_py_bad.ok)
        self.assertEqual(res_py_bad.error, "invalid_timeout")

    async def test_stdin_devnull_no_hang(self) -> None:
        """A program reading stdin must get immediate EOF instead of hanging forever."""
        t0 = time.monotonic()
        res = await run_subprocess_safe([PY, "-c", "input()"], shell=False, timeout_sec=8)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 4.0, msg="stdin=DEVNULL must prevent interactive hang")
        self.assertFalse(res.ok)  # input() raises EOFError immediately on DEVNULL (Windows & Linux)
        self.assertIn("EOFError", res.summary)


class TestPythonToolSavedScript(unittest.IsolatedAsyncioTestCase):
    async def test_saved_script_tag_survives_truncation(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory(prefix="tihu_probe_scripts_") as td:
            tool = PythonTool(custom_scripts_dir=Path(td))
            res = await tool.execute(code="print('X' * 120000)\nprint('END')", save_name="long_probe.py")
            self.assertTrue(res.ok)
            self.assertTrue(res.truncated)
            self.assertLessEqual(len(res.summary), 3000)
            self.assertIn("[saved_script=", res.summary)
            saved = Path(res.summary.split("[saved_script=", 1)[1].split("]", 1)[0])
            self.assertTrue(saved.exists())
            self.assertIn("print('X'", saved.read_text(encoding="utf-8"))


class TestBatchProbeSolverLoopMatchString(unittest.TestCase):
    def test_soft404_marker_byte_identical(self) -> None:
        """The diagnostic marker batch_probe emits must byte-match solver_loop's de-escalation matcher."""
        marker = "疑似统一模板/软404基线响应"
        bp_src = (_REPO_ROOT / "tihu_agent" / "tools" / "batch_probe.py").read_text(encoding="utf-8")
        sl_src = (_REPO_ROOT / "tihu_agent" / "core" / "solver_loop.py").read_text(encoding="utf-8")
        self.assertIn(marker, bp_src)
        self.assertIn(marker, sl_src)
        self.assertEqual(bp_src.count(marker), 1)
        self.assertEqual(sl_src.count(marker), 1)


if __name__ == "__main__":
    unittest.main()
