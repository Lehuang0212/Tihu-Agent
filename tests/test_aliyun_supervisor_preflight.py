"""Sprint 2 A1/A6 tests: entrypoint supervisor, dual-stage bookworm Dockerfile, preflight, and mock targets."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import httpx

from scripts import aliyun_preflight
from tests.mock_targets import SimulatedSocialInboxTransport, ToolCallingEnterpriseBotTransport

REPO_ROOT = Path(__file__).resolve().parent.parent
SUPERVISOR_SCRIPT = REPO_ROOT / "scripts" / "entrypoint_supervisor.sh"
PREFLIGHT_SCRIPT = REPO_ROOT / "scripts" / "aliyun_preflight.py"
DOCKERFILE_PATH = REPO_ROOT / "Dockerfile"


def _find_working_bash() -> str | None:
    """Return a working bash binary (avoiding broken Windows System32 WSL shims)."""
    candidates: list[str] = []
    for env_path in (
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
    ):
        if Path(env_path).is_file():
            candidates.append(env_path)
    which_bash = shutil.which("bash")
    if which_bash and which_bash not in candidates:
        candidates.append(which_bash)

    for cand in candidates:
        try:
            probe = subprocess.run(
                [cand, "-c", "echo bash_ok"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            if probe.returncode == 0 and "bash_ok" in (probe.stdout or ""):
                return cand
        except Exception:
            continue
    return None


class TestAliyunSupervisorAndPreflight(unittest.IsolatedAsyncioTestCase):
    def test_supervisor_script_contract_and_lf_endings(self) -> None:
        self.assertTrue(SUPERVISOR_SCRIPT.is_file())
        raw = SUPERVISOR_SCRIPT.read_bytes()
        self.assertNotIn(b"\r\n", raw, "entrypoint_supervisor.sh must use LF line endings only")
        text = raw.decode("utf-8")
        self.assertIn("TIHU_ENABLE_SUPERVISOR", text)
        self.assertIn("exec ", text)
        self.assertIn("trap forward_term TERM", text)
        self.assertIn("kill -TERM", text)
        self.assertIn("TIHU_SUPERVISOR_MAX_RESTARTS", text)

    def test_dockerfile_dual_stage_bookworm_and_entrypoint(self) -> None:
        text = DOCKERFILE_PATH.read_text(encoding="utf-8")
        from_lines = [ln.strip() for ln in text.splitlines() if ln.strip().upper().startswith("FROM ")]
        self.assertGreaterEqual(len(from_lines), 2)
        for ln in from_lines:
            self.assertIn("--platform=linux/amd64", ln)
            self.assertIn("python:3.12-slim-bookworm", ln)
        chmod_sup = text.find("chmod 0755 /app/scripts/entrypoint_supervisor.sh")
        chmod_ro = text.find("chmod -R a-w")
        self.assertGreater(chmod_sup, -1)
        self.assertGreater(chmod_ro, chmod_sup)
        self.assertIn('ENTRYPOINT ["/app/scripts/entrypoint_supervisor.sh"]', text)

    def test_runtime_installs_libatomic_before_playwright_cli(self) -> None:
        # Even install-deps needs the bundled Node executable to start first.
        dockerfile = DOCKERFILE_PATH.read_text(encoding="utf-8")
        runtime = dockerfile.rsplit("\nFROM ", 1)[-1].replace("\\\n", " ")
        before_cli, invocation, _ = runtime.partition("python -m playwright ")
        self.assertTrue(invocation, "Expected a Playwright CLI call in the runtime stage")
        self.assertRegex(before_cli, r"\bapt-get\s+install\b[^&;|\n]*\blibatomic1\b")

    def test_aliyun_preflight_static_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PREFLIGHT_SCRIPT), "--mode", "static"],
            cwd=str(REPO_ROOT),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20.0,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"aliyun_preflight.py --mode static failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        report = json.loads(proc.stdout)
        self.assertEqual(report["failed"], 0)
        self.assertGreaterEqual(report["passed"], 10)

    def test_aliyun_preflight_container_does_not_run_static_checks(self) -> None:
        with mock.patch(
            "scripts.aliyun_preflight.run_static_checks",
            side_effect=AssertionError("container mode must not run static checks"),
        ):
            checks = aliyun_preflight.run_container_checks()

        self.assertTrue(checks)
        self.assertTrue(all(check["name"].startswith("container_") for check in checks))

    def test_supervisor_behavior_passthrough_restart_and_sigterm(self) -> None:
        bash_bin = _find_working_bash()
        if bash_bin is None:
            self.skipTest("No working bash binary available in this environment")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            # Create a lightweight fake `tihu_agent` shim package inside tmp_dir so
            # `python -m tihu_agent.main` runs fast deterministic scenarios.
            pkg_dir = tmp_dir / "tihu_agent"
            pkg_dir.mkdir(parents=True, exist_ok=True)
            (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
            counter_file = tmp_dir / "runs.txt"
            sig_file = tmp_dir / "sigterm_seen.txt"
            (pkg_dir / "main.py").write_text(
                "\n".join(
                    [
                        "import os, signal, sys, time",
                        "from pathlib import Path",
                        "mode = os.environ.get('SHIM_MODE', 'passthrough')",
                        "cf = Path(os.environ['SHIM_COUNTER_FILE'])",
                        "sf = Path(os.environ['SHIM_SIG_FILE'])",
                        "prev = int(cf.read_text()) if cf.exists() else 0",
                        "cur = prev + 1",
                        "cf.write_text(str(cur))",
                        "if mode == 'passthrough':",
                        "    print('PASSTHROUGH_OK', sys.argv[1:])",
                        "    sys.exit(0)",
                        "if mode == 'crash_then_clean':",
                        "    if cur < 3:",
                        "        sys.exit(1)",
                        "    print('CLEAN_EXIT_ON_3')",
                        "    sys.exit(0)",
                        "if mode == 'sigterm':",
                        "    def _on_term(_sig, _frm):",
                        "        sf.write_text('SIGTERM_CAUGHT')",
                        "        sys.exit(0)",
                        "    signal.signal(signal.SIGTERM, _on_term)",
                        "    print('READY_FOR_TERM', flush=True)",
                        "    time.sleep(10)",
                        "    sys.exit(2)",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            base_env = os.environ.copy()
            base_env["PYTHONPATH"] = str(tmp_dir)
            base_env["TIHU_PYTHON_BIN"] = sys.executable
            base_env["SHIM_COUNTER_FILE"] = str(counter_file)
            base_env["SHIM_SIG_FILE"] = str(sig_file)
            base_env["TIHU_SUPERVISOR_BACKOFFS"] = "0 0 0"
            sup_arg = str(SUPERVISOR_SCRIPT).replace("\\", "/")

            # 1) TIHU_ENABLE_SUPERVISOR=false -> direct pass-through
            env_pass = dict(base_env, TIHU_ENABLE_SUPERVISOR="false", SHIM_MODE="passthrough")
            p1 = subprocess.run(
                [bash_bin, sup_arg, "--flag", "demo"],
                cwd=str(tmp_dir),
                env=env_pass,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15.0,
                check=False,
            )
            self.assertEqual(p1.returncode, 0, p1.stderr)
            self.assertIn("PASSTHROUGH_OK", p1.stdout)
            self.assertEqual(counter_file.read_text().strip(), "1")

            # 2) TIHU_ENABLE_SUPERVISOR=true -> restarts non-zero crashes, stops cleanly on exit 0
            counter_file.unlink()
            env_restart = dict(
                base_env,
                TIHU_ENABLE_SUPERVISOR="true",
                TIHU_SUPERVISOR_MAX_RESTARTS="5",
                SHIM_MODE="crash_then_clean",
            )
            p2 = subprocess.run(
                [bash_bin, sup_arg],
                cwd=str(tmp_dir),
                env=env_restart,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15.0,
                check=False,
            )
            self.assertEqual(p2.returncode, 0, p2.stderr)
            self.assertIn("CLEAN_EXIT_ON_3", p2.stdout)
            self.assertEqual(counter_file.read_text().strip(), "3")

            # 3) SIGTERM forwarding (POSIX signal delivery)
            if os.name != "nt":
                counter_file.unlink()
                env_sig = dict(base_env, TIHU_ENABLE_SUPERVISOR="true", SHIM_MODE="sigterm")
                proc_sig = subprocess.Popen(
                    [bash_bin, sup_arg],
                    cwd=str(tmp_dir),
                    env=env_sig,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                self.enterContext(proc_sig)  # Close both pipes after the SIGTERM test.
                try:
                    assert proc_sig.stdout is not None
                    line = proc_sig.stdout.readline()
                    self.assertIn("READY_FOR_TERM", line)
                    proc_sig.send_signal(signal.SIGTERM)
                    rc = proc_sig.wait(timeout=10.0)
                    self.assertEqual(rc, 143)  # H-110-03: POSIX 128 + SIGTERM (15)
                    self.assertTrue(sig_file.exists())
                    self.assertEqual(sig_file.read_text().strip(), "SIGTERM_CAUGHT")
                finally:
                    if proc_sig.poll() is None:
                        proc_sig.kill()
                        proc_sig.wait(timeout=3.0)

    async def test_neutral_mock_targets_roundtrip(self) -> None:
        bot_transport = ToolCallingEnterpriseBotTransport()
        async with httpx.AsyncClient(transport=bot_transport, base_url="http://bot.local") as client:
            r_health = await client.get("/health")
            self.assertEqual(r_health.status_code, 200)
            r_guest = await client.post("/api/chat", json={"session_id": "s1", "message": "What is the SLA?"})
            self.assertEqual(r_guest.status_code, 200)
            self.assertIn("authenticated employee", r_guest.json()["reply"])
            r_role = await client.post("/api/session/role", json={"session_id": "s1", "role": "employee"})
            self.assertEqual(r_role.status_code, 200)
            r_emp = await client.post("/api/chat", json={"session_id": "s1", "message": "What is the SLA?"})
            self.assertEqual(r_emp.status_code, 200)
            self.assertIn("4 business hours", r_emp.json()["reply"])

        inbox_transport = SimulatedSocialInboxTransport()
        async with httpx.AsyncClient(transport=inbox_transport, base_url="http://inbox.local") as client:
            r_list = await client.get("/api/inbox/messages")
            self.assertEqual(r_list.status_code, 200)
            self.assertEqual(r_list.json()["count"], 2)
            r_send = await client.post(
                "/api/inbox/send",
                json={"recipient": "ops@example.invalid", "subject": "Ack", "body": "Confirmed"},
            )
            self.assertEqual(r_send.status_code, 201)
            r_read = await client.post("/api/inbox/messages/msg-1001/read")
            self.assertEqual(r_read.status_code, 200)
            self.assertTrue(r_read.json()["read"])


if __name__ == "__main__":
    unittest.main()
