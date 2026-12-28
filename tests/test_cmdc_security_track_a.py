"""Track A credential, Capability, redaction, and DAG regression tests.

All secrets and targets are synthetic. Explicit auth_oracle markers validate only the
offline tool wiring; they are not claims of successful authentication against a real host.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any

import httpx

from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.broker import InternalTypedBroker
from tihu_agent.tools.base import scoped_tool_context
from tihu_agent.tools.bash_tool import BashTool
from tihu_agent.tools.batch_probe import BatchProbeTool
from tihu_agent.tools.http_tool import HttpTool
from tihu_agent.tools.python_tool import PythonTool, topological_sort_manifest_entries


class _Adapter:
    async def submit_answer(self, challenge_id: str, answer: str) -> Any:
        raise AssertionError("not used")


def _fixture(cid: str = "track-a-cred", *, scope: str = "cross_gen_static") -> tuple[Any, Blackboard, str, str]:
    secret = "SyntheticSecret!A42"
    broker = InternalTypedBroker(_Adapter())
    bb = Blackboard(challenge_id=cid, category="web", instance_generation=1)
    broker.bind_blackboard(cid, bb)
    ref = broker.register_cred(
        cid,
        username="synthetic_user",
        secret_value=secret,
        service="ssh",
        validity_scope=scope,
        observed_gen=1,
    )
    return broker, bb, ref, secret


def _bind(tool: Any, broker: Any, cid: str = "track-a-cred") -> Any:
    tool.bind_broker(broker)
    tool.bind_challenge_getter(lambda: cid)
    return tool


def _caps(bb: Blackboard) -> list[Any]:
    return list(bb.capabilities.values())


async def test_exec_zero_and_wrapper_failure_without_oracle_are_not_capabilities(tmp_path: Path) -> None:
    broker, bb, ref, _secret = _fixture()
    bash = _bind(BashTool(default_cwd=tmp_path), broker)
    py = _bind(PythonTool(default_cwd=tmp_path), broker)
    with scoped_tool_context("track-a-cred::gen=1"):
        bres = await bash.execute(command=f'"{sys.executable}" -c "print(0)"', cred_ref=ref, cred_purpose="ssh")
        pres = await py.execute(code="print('SSH_AUTH_FAILED')", cred_ref=ref, cred_purpose="ssh")
        assert bres.ok and pres.ok
        wrapper = await bash.execute(
            command=f'"{sys.executable}" -c "print(\'SSH authentication failed\')"',
            cred_ref=ref,
            cred_purpose="ssh",
            auth_oracle="AUTH_SUCCESS",
        )
        assert wrapper.ok
        assert _caps(bb) == []


async def test_explicit_exec_oracle_creates_capability_and_rejects_bad_purpose(tmp_path: Path) -> None:
    broker, bb, ref, _secret = _fixture()
    bash = _bind(BashTool(default_cwd=tmp_path), broker)
    py = _bind(PythonTool(default_cwd=tmp_path), broker)
    with scoped_tool_context("track-a-cred::gen=1"):
        await bash.execute(
            command=f'"{sys.executable}" -c "print(\'TARGET_SSH_AUTH_OK\')"',
            cred_ref=ref,
            cred_purpose="ssh",
            auth_oracle="TARGET_SSH_AUTH_OK",
        )
        await py.execute(
            code="print('TARGET_FTP_AUTH_OK')",
            cred_ref=ref,
            cred_purpose="ftp",
            auth_oracle="TARGET_FTP_AUTH_OK",
        )
        assert len(_caps(bb)) == 2
        await py.execute(
            code="print('TARGET_FTP_AUTH_OK')",
            cred_ref=ref,
            cred_purpose="http_form",
            auth_oracle="TARGET_FTP_AUTH_OK",
        )
        await py.execute(code="print('TARGET_FTP_AUTH_OK')", cred_ref=ref, auth_oracle="TARGET_FTP_AUTH_OK")
        assert len(_caps(bb)) == 2


async def test_http_200_login_public_and_401_403_are_not_capabilities(tmp_path: Path) -> None:
    broker, bb, ref, secret = _fixture()
    calls: list[tuple[int, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        if "wrong" in auth:
            calls.append((200, "wrong"))
            return httpx.Response(200, text="Login form: username password")
        if "public" in str(request.url):
            calls.append((200, "public"))
            return httpx.Response(200, text="public documentation")
        calls.append((403, "denied"))
        return httpx.Response(403, text="AUTH_OK but access denied")

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context("track-a-cred::gen=1"):
        await tool.execute(url="http://target.local/login", cred_ref=ref, cred_purpose="api")
        await tool.execute(url="http://target.local/public", cred_ref=ref, cred_purpose="api", auth_oracle="AUTH_OK")
        await tool.execute(url="http://target.local/private", cred_ref=ref, cred_purpose="api", auth_oracle="AUTH_OK")
    assert len(calls) == 3
    assert _caps(bb) == []


async def test_http_explicit_oracle_success_and_cross_gen_reverification(tmp_path: Path) -> None:
    broker, bb, ref, secret = _fixture()
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("authorization", ""))
        return httpx.Response(200, text="ACCOUNT_VERIFIED user=synthetic_user")

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context("track-a-cred::gen=1"):
        await tool.execute(url="http://target.local/me", cred_ref=ref, cred_purpose="api")
        assert _caps(bb) == []
        await tool.execute(
            url="http://target.local/me",
            cred_ref=ref,
            cred_purpose="api",
            auth_oracle="ACCOUNT_VERIFIED",
        )
    assert len(_caps(bb)) == 1 and _caps(bb)[0].verified_gen == 1
    with scoped_tool_context("track-a-cred::gen=2"):
        await tool.execute(
            url="http://target.local/me",
            cred_ref=ref,
            cred_purpose="api",
            auth_oracle="ACCOUNT_VERIFIED",
        )
    latest = _caps(bb)[-1]
    assert latest.verified and latest.verified_gen == 2
    assert seen == [f"Bearer {secret}"] * 3


async def test_cred_scope_unknown_cross_expired_old_gen_and_unbound(tmp_path: Path) -> None:
    broker, bb, ref, _secret = _fixture()
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, text="ACCOUNT_VERIFIED")

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context("track-a-cred::gen=1"):
        unknown = await tool.execute(url="http://target.local", cred_ref="cred://unknown", cred_purpose="api")
        assert unknown.error == "cred_ref_not_found"
    with scoped_tool_context("other-challenge::gen=1"):
        tool.bind_challenge_getter(lambda: "other-challenge")
        cross = await tool.execute(url="http://target.local", cred_ref=ref, cred_purpose="api")
        assert cross.error == "cred_ref_unauthorized"
    tool.bind_challenge_getter(lambda: "track-a-cred")
    broker.expire_cred(ref)
    with scoped_tool_context("track-a-cred::gen=1"):
        expired = await tool.execute(url="http://target.local", cred_ref=ref, cred_purpose="api")
        assert expired.error == "cred_ref_expired"

    _current_broker, _bb, current_ref, _ = _fixture(cid="track-a-current", scope="current_gen")
    current_tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), _current_broker, cid="track-a-current")
    with scoped_tool_context("track-a-current::gen=2"):
        old = await current_tool.execute(url="http://target.local", cred_ref=current_ref, cred_purpose="api")
        assert old.error == "cred_ref_expired"
    unbound = HttpTool(transport=httpx.MockTransport(handler))
    with scoped_tool_context("track-a-cred::gen=1"):
        denied = await unbound.execute(url="http://target.local", cred_ref=ref, cred_purpose="api")
        assert denied.error == "cred_ref_unauthorized"
    assert calls == [] and _caps(bb) == []


async def test_subprocess_stdout_stderr_and_full_log_are_scrubbed(tmp_path: Path) -> None:
    broker, bb, ref, secret = _fixture()
    bash = _bind(BashTool(default_cwd=tmp_path), broker)
    py = _bind(PythonTool(default_cwd=tmp_path), broker)
    with scoped_tool_context("track-a-cred::gen=1"):
        bres = await bash.execute(
            command=f'"{sys.executable}" -c "import os; print((os.environ[\'TIHU_CRED_SECRET\'] + \'\\n\') * 400)"',
            cred_ref=ref,
            cred_purpose="ssh",
            log_dir=tmp_path,
        )
        assert bres.ok and bres.full_log_path
        assert secret not in bres.summary
        assert secret not in Path(bres.full_log_path).read_text(encoding="utf-8")
        pres = await py.execute(
            code=(
                "import os,sys\n"
                "s=os.environ['TIHU_CRED_SECRET']\n"
                "print(s); print('stderr='+s,file=sys.stderr)\n"
                "raise RuntimeError('exception='+s)\n"
            ),
            cred_ref=ref,
            cred_purpose="ssh",
            log_dir=tmp_path,
        )
        assert not pres.ok
        assert secret not in pres.summary
        if pres.full_log_path:
            assert secret not in Path(pres.full_log_path).read_text(encoding="utf-8")
    assert _caps(bb) == []


async def test_http_basic_bearer_form_placeholders_and_full_log_scrubbing(tmp_path: Path) -> None:
    broker, bb, ref, secret = _fixture()
    seen_auth: list[str] = []
    seen_json: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append(request.headers.get("authorization", ""))
        if request.content:
            seen_json.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, text="AUTHENTICATED " + secret + "X" * 4000)

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context("track-a-cred::gen=1"):
        for purpose in ("http_basic", "api"):
            res = await tool.execute(
                url="http://target.local/me",
                cred_ref=ref,
                cred_purpose=purpose,
                auth_oracle="AUTHENTICATED",
                log_dir=tmp_path,
            )
            assert res.ok and res.full_log_path
            assert secret not in res.summary
            assert secret not in Path(res.full_log_path).read_text(encoding="utf-8")
        form = await tool.execute(
            url="http://target.local/login",
            method="POST",
            json_body={"custom_user": "{{CRED_USER}}", "custom_pass": "{{CRED_SECRET}}"},
            cred_ref=ref,
            cred_purpose="http_form",
            auth_oracle="AUTHENTICATED",
            log_dir=tmp_path,
        )
        assert form.ok
    assert seen_auth[0] == "Basic " + base64.b64encode(f"synthetic_user:{secret}".encode()).decode()
    assert seen_auth[1] == f"Bearer {secret}"
    assert seen_json == [{"custom_user": "synthetic_user", "custom_pass": secret}]
    assert len(_caps(bb)) == 3


async def test_batch_form_placeholder_and_full_log_scrubbing_without_capability(tmp_path: Path) -> None:
    broker, bb, ref, secret = _fixture()

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["custom_user"] == "synthetic_user"
        assert body["custom_pass"] == secret
        return httpx.Response(200, text="public " + secret + "Z" * 4000)

    tool = _bind(BatchProbeTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context("track-a-cred::gen=1"):
        res = await tool.execute(
            action="fuzz_payloads",
            url="http://target.local/search",
            method="POST",
            payloads=["probe"],
            param_name="q",
            json_body={"custom_user": "{{CRED_USER}}", "custom_pass": "{{CRED_SECRET}}"},
            cred_ref=ref,
            cred_purpose="http_form",
            log_dir=tmp_path,
        )
        assert res.ok
        assert secret not in res.summary
        if res.full_log_path:
            assert secret not in Path(res.full_log_path).read_text(encoding="utf-8")
    assert _caps(bb) == []


def test_dag_dependencies_determinism_and_diagnostics() -> None:
    valid = topological_sort_manifest_entries(
        [
            {"name": "flag.py", "stage": "flag", "requires": ["shell"], "produces": ["flag_done"]},
            {"name": "recon.py", "stage": "recon", "requires": [], "produces": ["creds"]},
            {"name": "pivot.py", "stage": "pivot", "requires": ["recon.py", "creds"], "produces": ["shell"]},
        ]
    )
    assert [e["name"] for e in valid] == ["recon.py", "pivot.py", "flag.py"]
    assert all(e["dag_valid"] and e["dag_issues"] == [] for e in valid)
    assert valid == topological_sort_manifest_entries(list(reversed(valid)))

    invalid = topological_sort_manifest_entries(
        [
            {"name": "missing.py", "requires": ["absent.py"], "produces": []},
            {"name": "cycle_a.py", "requires": ["cycle_b.py"], "produces": []},
            {"name": "cycle_b.py", "requires": ["cycle_a.py"], "produces": []},
            {"name": "self.py", "requires": ["self.py"], "produces": []},
            {"name": "dup.py", "requires": [], "produces": ["shared"]},
            {"name": "dup.py", "requires": [], "produces": ["shared"]},
        ]
    )
    by_name = {e["name"]: e for e in invalid}
    assert "missing_dependency:absent.py" in by_name["missing.py"]["dag_issues"]
    assert "cycle_or_unresolved_dependency" in by_name["cycle_a.py"]["dag_issues"]
    assert "self_dependency:self.py" in by_name["self.py"]["dag_issues"]
    assert "duplicate_node:dup.py" in by_name["dup.py"]["dag_issues"]
    assert "ambiguous_producer:shared" in by_name["dup.py"]["dag_issues"]
    assert all(not e["dag_valid"] for e in invalid)
    assert invalid == topological_sort_manifest_entries(invalid)

    legacy = topological_sort_manifest_entries(
        [{"name": "legacy.py", "last_verified_gen": "invalid"}, {"name": "old.py"}]
    )
    assert [e["last_verified_gen"] for e in legacy] == [0, 0]
    assert all(e["dag_valid"] for e in legacy)
