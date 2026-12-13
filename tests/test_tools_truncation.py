"""Verify ToolResult 3000-char truncation, timeouts, and all Milestone 2 tools."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from pydantic import ValidationError

from tihu_agent.tools.base import MAX_TOOL_SUMMARY_CHARS, ToolResult
from tihu_agent.tools.bash_tool import BashTool
from tihu_agent.tools.binary_tool import BinaryTool
from tihu_agent.tools.code_tool import CodeTool
from tihu_agent.tools.http_tool import HttpTool
from tihu_agent.tools.mock_tool import MockTool
from tihu_agent.tools.python_tool import PythonTool

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class TestToolsTruncation(unittest.IsolatedAsyncioTestCase):
    def test_tool_result_rejects_summary_over_3000_chars(self) -> None:
        with self.assertRaises(ValidationError):
            ToolResult(ok=True, summary="A" * (MAX_TOOL_SUMMARY_CHARS + 1))

    async def test_mock_tool_huge_output_truncates_and_writes_full_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_dir = Path(tmpdir)
            tool = MockTool()
            res = await tool.safe_execute(log_dir=log_dir, action="huge_output", target="/dump")
            self.assertTrue(res.ok)
            self.assertTrue(res.truncated)
            self.assertLessEqual(len(res.summary), MAX_TOOL_SUMMARY_CHARS)
            self.assertIsNotNone(res.full_log_path)
            assert res.full_log_path is not None
            full_path = Path(res.full_log_path)
            self.assertTrue(full_path.exists())
            self.assertGreater(len(full_path.read_text(encoding="utf-8")), 8000)

    async def test_bash_tool_truncates_large_stdout_and_kills_timed_out_process(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=(sys.platform == "win32")) as tmpdir:
            log_dir = Path(tmpdir)
            bash = BashTool(default_cwd=log_dir)

            py_exe = f'"{sys.executable}"'
            res_big = await bash.safe_execute(
                log_dir=log_dir,
                command=f"{py_exe} -c \"print('X' * 6000)\"",
                timeout_sec=10,
            )
            self.assertTrue(res_big.ok)
            self.assertTrue(res_big.truncated)
            self.assertLessEqual(len(res_big.summary), MAX_TOOL_SUMMARY_CHARS)
            self.assertIsNotNone(res_big.full_log_path)
            assert res_big.full_log_path is not None
            self.assertTrue(Path(res_big.full_log_path).exists())

            res_timeout = await bash.safe_execute(
                log_dir=log_dir,
                command=f"{py_exe} -c \"import time; time.sleep(10)\"",
                timeout_sec=0.5,
            )
            self.assertFalse(res_timeout.ok)
            self.assertEqual(res_timeout.error, "timeout")

    async def test_python_tool_execution_truncation_save_and_timeout(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=(sys.platform == "win32")) as tmpdir:
            ws = Path(tmpdir)
            log_dir = ws / "logs"
            scripts_dir = ws / "custom_scripts"
            py_tool = PythonTool(default_cwd=ws, custom_scripts_dir=scripts_dir)

            res_ok = await py_tool.safe_execute(
                log_dir=log_dir,
                code="import sys; print('ARG=' + ','.join(sys.argv[1:])); print('Z' * 5000)",
                args=["one", "two"],
                save_name="decoder_helper.py",
                timeout_sec=10,
            )
            self.assertTrue(res_ok.ok)
            self.assertTrue(res_ok.truncated)
            self.assertLessEqual(len(res_ok.summary), MAX_TOOL_SUMMARY_CHARS)
            self.assertIsNotNone(res_ok.full_log_path)
            self.assertTrue((scripts_dir / "decoder_helper.py").exists())

            res_to = await py_tool.safe_execute(
                log_dir=log_dir,
                code="import time; time.sleep(10)",
                timeout_sec=0.5,
            )
            self.assertFalse(res_to.ok)
            self.assertEqual(res_to.error, "timeout")

    async def test_http_tool_headers_cookies_redirect_and_truncation_with_code_tool_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            log_dir = ws / "logs"

            async def handler(request: httpx.Request) -> httpx.Response:
                if request.url.path == "/redirect":
                    return httpx.Response(302, headers={"Location": "/final", "Set-Cookie": "sid=abc"})
                if request.url.path == "/large":
                    lines = "\n".join(f"line_{i:04d}=PAYLOAD_DATA" for i in range(400))
                    return httpx.Response(
                        200,
                        headers={"X-Echo-Cookie": request.headers.get("cookie", "")},
                        text=lines,
                    )
                return httpx.Response(404, text="not found")

            http_tool = HttpTool(transport=httpx.MockTransport(handler))

            # Verify follow_redirects=False preserves 302 and Set-Cookie
            r_redir = await http_tool.safe_execute(
                log_dir=log_dir,
                url="http://mock.local/redirect",
                follow_redirects=False,
            )
            self.assertTrue(r_redir.ok)
            self.assertIn("HTTP 302", r_redir.summary)
            self.assertIn("/final", r_redir.summary)

            # Verify >3000 char body truncates and CodeTool can read exact lines from full_log_path
            r_large = await http_tool.safe_execute(
                log_dir=log_dir,
                method="POST",
                url="http://mock.local/large",
                cookies={"session": "xyz"},
                json_body={"probe": 1},
            )
            self.assertTrue(r_large.ok)
            self.assertTrue(r_large.truncated)
            self.assertLessEqual(len(r_large.summary), MAX_TOOL_SUMMARY_CHARS)
            self.assertIsNotNone(r_large.full_log_path)
            assert r_large.full_log_path is not None

            code_tool = CodeTool(root_dir=ws)
            r_lines = await code_tool.safe_execute(
                log_dir=log_dir,
                action="read_lines",
                path=r_large.full_log_path,
                start_line=150,
                end_line=165,
            )
            self.assertTrue(r_lines.ok)
            self.assertIn("line_0150=PAYLOAD_DATA", r_lines.summary)

            # Verify tree & search
            (ws / "sample.py").write_text("def target_func():\n    return 'MATCH_HERE'\n", encoding="utf-8")
            r_tree = await code_tool.safe_execute(log_dir=log_dir, action="tree", path=".")
            self.assertTrue(r_tree.ok)
            self.assertIn("sample.py", r_tree.summary)

            r_search = await code_tool.safe_execute(
                log_dir=log_dir, action="search", path=".", pattern="MATCH_HERE"
            )
            self.assertTrue(r_search.ok)
            self.assertIn("MATCH_HERE", r_search.summary)

    async def test_binary_tool_fallbacks_and_graceful_degradation(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            log_dir = ws / "logs"
            sample_bin = ws / "sample.elf"
            # Minimal ELF64 header + printable strings (> 3000 chars for truncation check)
            elf_bytes = (
                b"\x7fELF\x02\x01\x01"
                + b"\x00" * 9
                + b"\x02\x00"
                + b"\x00" * 46
                + b"hello_static_symbol\x00"
                + (b"STR_ENTRY_0123456789ABCDEF\x00" * 200)
            )
            sample_bin.write_bytes(elf_bytes)

            bin_tool = BinaryTool()
            with patch("tihu_agent.tools.binary_tool.shutil.which", return_value=None):
                r_file = await bin_tool.safe_execute(
                    log_dir=log_dir, action="file", binary_path=str(sample_bin)
                )
                self.assertTrue(r_file.ok)
                self.assertIn("ELF 64-bit LSB executable", r_file.summary)

                r_strings = await bin_tool.safe_execute(
                    log_dir=log_dir, action="strings", binary_path=str(sample_bin)
                )
                self.assertTrue(r_strings.ok)
                self.assertTrue(r_strings.truncated)
                self.assertLessEqual(len(r_strings.summary), MAX_TOOL_SUMMARY_CHARS)
                self.assertIn("hello_static_symbol", r_strings.summary)

                r_objdump = await bin_tool.safe_execute(
                    log_dir=log_dir, action="objdump", binary_path=str(sample_bin)
                )
                self.assertFalse(r_objdump.ok)
                self.assertEqual(r_objdump.error, "tool_not_found:objdump")

    def test_dockerfile_meets_amd64_and_non_root_spec(self) -> None:
        dockerfile = PROJECT_ROOT / "Dockerfile"
        self.assertTrue(dockerfile.exists())
        text = dockerfile.read_text(encoding="utf-8")
        self.assertIn("--platform=linux/amd64", text)
        self.assertIn("USER tihu", text)
        self.assertIn("tihu_agent.main", text)


if __name__ == "__main__":
    unittest.main()
