"""v0.8.1 tool engineering diagnostics: No-Result elimination, empty-output annotations, schema selection rules."""

from __future__ import annotations

import httpx
import sys
import unittest
from unittest import mock

from tihu_agent.tools.base import run_subprocess_safe
from tihu_agent.tools.http_tool import HttpTool
from tihu_agent.tools.batch_probe import BatchProbeTool
from tihu_agent.tools.browser_tool import BrowserTool
from tihu_agent.tools import binary_tool as bt
from tihu_agent.tools.binary_tool import BinaryTool
from tihu_agent.tools.bash_tool import BashTool
from tihu_agent.tools.code_tool import CodeTool
from tihu_agent.tools.context_tool import ReadContextTool
from tihu_agent.tools.python_tool import PythonTool

PY = sys.executable


class TestRunSubprocessDiagnostics(unittest.IsolatedAsyncioTestCase):
    async def test_nonzero_exit_empty_output_gets_diagnosis(self) -> None:
        if sys.platform == "win32":
            res = await run_subprocess_safe(["cmd", "/c", "exit", "3"])
        else:
            res = await run_subprocess_safe(["false"])
        self.assertFalse(res.ok)
        self.assertIn("[诊断] 退出码=3", res.summary)
        self.assertIn("command -v", res.summary)

    async def test_stdout_empty_stderr_present_gets_merge_hint(self) -> None:
        res = await run_subprocess_safe([PY, "-c", "import sys; sys.stderr.write('boom-detail'); sys.exit(1)"])
        self.assertFalse(res.ok)
        self.assertIn("stdout 为空但 stderr 有信息", res.summary)
        self.assertIn("boom-detail", res.summary)

    async def test_zero_exit_silent_command_gets_note(self) -> None:
        res = await run_subprocess_safe([PY, "-c", "pass"])
        self.assertTrue(res.ok)
        self.assertIn("成功退出", res.summary)
        self.assertIn("无任何输出", res.summary)

    async def test_connection_refused_stderr_gets_nmap_hint(self) -> None:
        res = await run_subprocess_safe([PY, "-c", "import sys; sys.stderr.write('Connection refused by target')"])
        self.assertIn("连接被拒", res.summary)
        self.assertIn("nmap -sV -Pn", res.summary)

    async def test_binary_stdout_triggers_hexdump_hint(self) -> None:
        res = await run_subprocess_safe([PY, "-c", "import sys; sys.stdout.buffer.write(bytes(range(256)) * 8)"])
        self.assertIn("非 UTF-8", res.summary)
        self.assertIn("base64/hexdump", res.summary)


class TestHttpErrorDiagnostics(unittest.IsolatedAsyncioTestCase):
    async def test_connect_refused_hint(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("Connection refused", request=request)

        tool = HttpTool(transport=httpx.MockTransport(handler))
        res = await tool.execute(url="http://127.0.0.1:1/x")
        self.assertFalse(res.ok)
        self.assertIn("连接被拒", res.summary)
        self.assertIn("nmap -sV -Pn", res.summary)

    async def test_tls_failure_hint(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("TLS handshake failed", request=request)

        tool = HttpTool(transport=httpx.MockTransport(handler))
        res = await tool.execute(url="https://example.com/x")
        self.assertFalse(res.ok)
        self.assertIn("verify_tls=false", res.summary)


class TestBatchProbeDiagnostics(unittest.IsolatedAsyncioTestCase):
    async def test_soft404_uniform_template_flagged(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(404, text="uniform not found template")

        probe = BatchProbeTool(transport=httpx.MockTransport(handler))
        res = await probe.execute(
            action="fuzz_payloads",
            url="http://t/x",
            payloads=[f"p{i}" for i in range(5)],
        )
        self.assertTrue(res.ok)
        self.assertIn("疑似统一模板/软404", res.summary)

    async def test_all_network_failures_hinted(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("Connection refused", request=request)

        probe = BatchProbeTool(transport=httpx.MockTransport(handler))
        res = await probe.execute(
            action="fuzz_payloads",
            url="http://t/x",
            payloads=["a", "b", "c"],
        )
        self.assertTrue(res.ok)
        self.assertIn("网络级失败", res.summary)
        self.assertIn("nmap -sV -Pn", res.summary)


class _FakePw:
    """async_playwright() replacement whose chromium.launch fails with a network error."""

    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    async def __aenter__(self) -> "_FakePw":
        return self

    async def __aexit__(self, *args: object) -> None:
        return None

    @property
    def chromium(self) -> object:
        class _Chromium:
            @staticmethod
            async def launch(*args: object, **kwargs: object) -> object:
                raise self._exc

        return _Chromium()


class TestBrowserErrorHint(unittest.IsolatedAsyncioTestCase):
    async def test_connection_refused_browser_hint(self) -> None:
        tool = BrowserTool()
        with mock.patch(
            "tihu_agent.tools.browser_tool.async_playwright",
            lambda: _FakePw(RuntimeError("net::ERR_CONNECTION_REFUSED at http://t/")),
        ):
            res = await tool.execute(action="navigate", url="http://127.0.0.1:1/x")
        self.assertFalse(res.ok)
        self.assertIn("连接被拒", res.summary)
        self.assertIn("nmap -sV -Pn", res.summary)


class TestBinaryToolErrorLabels(unittest.IsolatedAsyncioTestCase):
    def test_label_classifiers_still_discriminate(self) -> None:
        self.assertTrue(BinaryTool._is_pdg_plugin_unavailable("Unknown command 'pdg'."))
        self.assertFalse(BinaryTool._is_pdg_plugin_unavailable("cannot find symbol f"))
        self.assertTrue(BinaryTool._is_r2_lookup_failure("cannot find symbol f"))
        self.assertTrue(BinaryTool._is_pdg_unavailable(""))
        self.assertFalse(BinaryTool._is_pdg_unavailable("decompiled text"))

    async def test_function_not_found_summary_has_go_pclntab_hint(self) -> None:
        class _FakeR2:
            def cmd(self, command: str) -> str:
                if command.startswith("pdf @") or command.startswith("pdg @"):
                    return "cannot find symbol f"
                if command.startswith("pd 64"):
                    return "0x00401200  push rbp; mov rbp, rsp"
                if command == "afl":
                    return "0x00401150 1 sym.main"
                if command == "ie":
                    return "0x00401200"
                if command == "pdg?":
                    return "pdg [address]"
                return ""

            def quit(self) -> None:
                pass

        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "go.elf"
            bin_path.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56)
            with mock.patch.object(bt, "r2pipe", mock.MagicMock(open=lambda *a, **k: _FakeR2())):
                res = await BinaryTool().execute(
                    action="decompile_func", binary_path=str(bin_path), function_name="gofunc", timeout_sec=10
                )
        self.assertIn("status=function_not_found", res.summary)
        self.assertIn("pclntab", res.summary)
        self.assertIn("afl", res.summary)


class TestSchemaSelectionRules(unittest.IsolatedAsyncioTestCase):
    def test_selection_rules_appended_and_names_stable(self) -> None:
        self.assertIn("batch_probe", HttpTool().description)
        self.assertIn("http_client", BatchProbeTool().description)
        self.assertIn("python_exec", BashTool().description)
        self.assertIn("bash_exec", PythonTool().description)
        self.assertIn("read_context", CodeTool().description)
        self.assertIn("code_inspect", ReadContextTool().description)
        # Tool names / parameter enums untouched (prefix-cache schema fingerprint stability)
        self.assertEqual(HttpTool().name, "http_client")
        self.assertEqual(HttpTool().parameters_schema["required"], ["url"])
        self.assertEqual(
            [p["enum"] for p in HttpTool().parameters_schema["properties"].values() if "enum" in p],
            [["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]],
        )


if __name__ == "__main__":
    unittest.main()
