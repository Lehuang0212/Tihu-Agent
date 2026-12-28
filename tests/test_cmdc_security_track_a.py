"""Track A credential, Capability, redaction, and DAG regression tests.

All secrets and targets are synthetic. Free bash/python subprocess output never
auto-verifies a Capability; HTTP verification additionally requires bounded,
non-secret Oracle semantics plus an unauthenticated control request. Protocol
positive controls record via the Broker only after real loopback auth succeeds.
"""

from __future__ import annotations

import asyncio
import base64
import ftplib
import json
import socket
import socketserver
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import pytest

from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.broker import InternalTypedBroker
from tihu_agent.core.solver_loop import UpdateBlackboardTool, _SolverRuntimeContext
from tihu_agent.tools.base import scoped_tool_context
from tihu_agent.tools.bash_tool import BashTool
from tihu_agent.tools.batch_probe import BatchProbeTool
from tihu_agent.tools.http_tool import HttpTool
from tihu_agent.tools.python_tool import PythonTool, topological_sort_manifest_entries

_CID = "track-a-cred"
_USER = "synthetic_user"
_SECRET = "SyntheticSecret!A42"
_BEARER = f"Bearer {_SECRET}"


class _Adapter:
    async def submit_answer(self, challenge_id: str, answer: str) -> Any:
        raise AssertionError("not used")


def _fixture(cid: str = _CID, *, scope: str = "cross_gen_static") -> tuple[Any, Blackboard, str, str]:
    broker = InternalTypedBroker(_Adapter())
    bb = Blackboard(challenge_id=cid, category="web", instance_generation=1)
    broker.bind_blackboard(cid, bb)
    ref = broker.register_cred(
        cid,
        username=_USER,
        secret_value=_SECRET,
        service="ssh",
        validity_scope=scope,
        observed_gen=1,
    )
    return broker, bb, ref, _SECRET


def _bind(tool: Any, broker: Any, cid: str = _CID) -> Any:
    tool.bind_broker(broker)
    tool.bind_challenge_getter(lambda: cid)
    return tool


def _caps(bb: Blackboard) -> list[Any]:
    return list(bb.capabilities.values())


def _spy_record_auth(monkeypatch: pytest.MonkeyPatch, broker: Any) -> list[Any]:
    calls: list[Any] = []
    orig = broker.record_auth_capability

    def _spy(*args: Any, **kwargs: Any) -> Any:
        calls.append((args, kwargs))
        return orig(*args, **kwargs)

    monkeypatch.setattr(broker, "record_auth_capability", _spy)
    return calls


def _add_edge(bb: Blackboard, ref: str, *, role: str, service: str) -> str:
    edge = bb.add_pivot_edge(
        "entry",
        role,
        service,
        cred_id=ref,
        status="untested",
        priority=1,
        observed_gen=1,
    )
    return edge.edge_id


def _assert_rejected(
    bb: Blackboard,
    ref: str,
    record_calls: list[Any],
    edge_ids: list[str] | tuple[str, ...],
) -> None:
    assert [c for c in _caps(bb) if c.verified] == []
    assert record_calls == []
    for edge_id in edge_ids:
        edge = bb.pivot_edge_records[edge_id]
        assert edge.cred_id == ref
        assert edge.status == "untested"
        assert edge.verified_gen == 0


def _is_http_authed(request: httpx.Request) -> bool:
    auth = request.headers.get("authorization", "")
    expected_basic = "Basic " + base64.b64encode(f"{_USER}:{_SECRET}".encode()).decode()
    if auth in (expected_basic, _BEARER):
        return True
    if request.content:
        try:
            body = json.loads(request.content.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return False
        if isinstance(body, dict):
            return body.get("password") == _SECRET or body.get("custom_pass") == _SECRET
    return False


async def test_exec_zero_and_wrapper_failure_without_oracle_are_not_capabilities(tmp_path: Path) -> None:
    broker, bb, ref, _secret = _fixture()
    bash = _bind(BashTool(default_cwd=tmp_path), broker)
    py = _bind(PythonTool(default_cwd=tmp_path), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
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


@pytest.mark.parametrize(
    ("oracle", "body_text"),
    [
        ("a", "plain a ordinary text"),
        ("OK", "BROKEN"),
        ("id", "validated"),
        ("   ABC   ", "body ABC here"),
        ("AUTH_OK", "prefix_XAUTH_OK_suffix"),
        ("AUTH_OK", "XAUTH_OKX"),
        ("AUTH.OK+Z", "note AUTHxOKZZ note"),
    ],
)
async def test_http_short_or_boundary_collision_oracles_are_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    oracle: str,
    body_text: str,
) -> None:
    broker, bb, ref, _secret = _fixture()
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_id = _add_edge(bb, ref, role="api", service="api")
    requests_seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests_seen.append(request)
        if _is_http_authed(request):
            return httpx.Response(200, text=body_text)
        return httpx.Response(200, text="login form without marker")

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
        res = await tool.execute(
            url="http://target.local/page",
            cred_ref=ref,
            cred_purpose="api",
            auth_oracle=oracle,
            log_dir=tmp_path,
        )
    assert res.ok
    _assert_rejected(bb, ref, record_calls, [edge_id])


@pytest.mark.parametrize(
    ("kind", "oracle", "script"),
    [
        ("bash", "a", None),
        ("bash", "OK", None),
        ("bash", "TARGET_SSH_AUTH_OK", None),
        ("python", "id", "print('validated')"),
        ("python", "TARGET_SSH_AUTH_OK", "print('TARGET_SSH_AUTH_OK')"),
        ("bash_x_stderr", "BASH_TRACE_OK", None),
        ("bash_stderr", "STDERR_ONLY_ORACLE_99", None),
        ("python_stderr", "PURE_STDERR_ORACLE_77", "import sys; print('PURE_STDERR_ORACLE_77', file=sys.stderr)"),
    ],
)
async def test_free_exec_oracle_echo_and_stderr_never_auto_verify(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    oracle: str,
    script: str | None,
) -> None:
    broker, bb, ref, _secret = _fixture()
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_id = _add_edge(bb, ref, role="ssh", service="ssh")
    bash = _bind(BashTool(default_cwd=tmp_path), broker)
    py = _bind(PythonTool(default_cwd=tmp_path), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
        if kind == "bash":
            echo_text = "a ordinary text" if oracle == "a" else ("BROKEN" if oracle == "OK" else oracle)
            res = await bash.execute(
                command=f"echo {echo_text}",
                cred_ref=ref,
                cred_purpose="ssh",
                auth_oracle=oracle,
            )
        elif kind == "python":
            res = await py.execute(code=str(script), cred_ref=ref, cred_purpose="ssh", auth_oracle=oracle)
        elif kind == "bash_x_stderr":
            res = await bash.execute(
                command=f'bash -x -c "echo {oracle} >/dev/null"',
                cred_ref=ref,
                cred_purpose="ssh",
                auth_oracle=oracle,
            )
        elif kind == "bash_stderr":
            res = await bash.execute(
                command=f'"{sys.executable}" -c "import sys; print(\'{oracle}\', file=sys.stderr)"',
                cred_ref=ref,
                cred_purpose="ssh",
                auth_oracle=oracle,
            )
        else:
            res = await py.execute(code=str(script), cred_ref=ref, cred_purpose="ssh", auth_oracle=oracle)
    assert res.ok
    assert oracle in res.summary
    _assert_rejected(bb, ref, record_calls, [edge_id])


@pytest.mark.parametrize("tool_kind", ["bash", "python"])
async def test_cross_gen_static_new_gen_local_echo_does_not_verify(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tool_kind: str,
) -> None:
    broker, bb, ref, _secret = _fixture(scope="cross_gen_static")
    oracle = "CROSS_GEN_LOCAL_ECHO_OK"
    bb.instance_generation = 2
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_id = _add_edge(bb, ref, role="ssh", service="ssh")
    bash = _bind(BashTool(default_cwd=tmp_path), broker)
    py = _bind(PythonTool(default_cwd=tmp_path), broker)
    with scoped_tool_context(f"{_CID}::gen=2"):
        if tool_kind == "bash":
            res = await bash.execute(
                command=f'"{sys.executable}" -c "print(\'{oracle}\')"',
                cred_ref=ref,
                cred_purpose="ssh",
                auth_oracle=oracle,
            )
        else:
            res = await py.execute(
                code=f"print('{oracle}')",
                cred_ref=ref,
                cred_purpose="ssh",
                auth_oracle=oracle,
            )
    assert res.ok and oracle in res.summary
    _assert_rejected(bb, ref, record_calls, [edge_id])
    assert bb.credentials[ref.removeprefix("cred://")].scope_state == "untested"


@pytest.mark.parametrize("tool_kind", ["bash", "python", "http"])
async def test_oracle_only_in_truncated_middle_or_full_log_is_not_verified(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tool_kind: str,
) -> None:
    broker, bb, ref, _secret = _fixture()
    oracle = "ZXQW_MID_ORACLE_5511"
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_id = _add_edge(bb, ref, role="ssh" if tool_kind != "http" else "api", service="ssh" if tool_kind != "http" else "api")
    bash = _bind(BashTool(default_cwd=tmp_path), broker)
    py = _bind(PythonTool(default_cwd=tmp_path), broker)

    def handler(request: httpx.Request) -> httpx.Response:
        if _is_http_authed(request):
            return httpx.Response(200, text="H" * 4000 + "\n" + oracle + "\n" + "T" * 7000)
        return httpx.Response(200, text="login form")
    http = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)

    with scoped_tool_context(f"{_CID}::gen=1"):
        if tool_kind == "bash":
            res = await bash.execute(
                command=f'"{sys.executable}" -c "print(\'H\'*4000 + chr(10) + \'{oracle}\' + chr(10) + \'T\'*7000)"',
                cred_ref=ref,
                cred_purpose="ssh",
                auth_oracle=oracle,
                log_dir=tmp_path,
            )
        elif tool_kind == "python":
            res = await py.execute(
                code=f"print('H'*4000 + chr(10) + '{oracle}' + chr(10) + 'T'*7000)",
                cred_ref=ref,
                cred_purpose="ssh",
                auth_oracle=oracle,
                log_dir=tmp_path,
            )
        else:
            res = await http.execute(
                url="http://target.local/large",
                cred_ref=ref,
                cred_purpose="api",
                auth_oracle=oracle,
                log_dir=tmp_path,
            )
    assert res.ok and res.truncated and res.full_log_path
    assert oracle not in res.summary
    assert oracle in Path(res.full_log_path).read_text(encoding="utf-8")
    _assert_rejected(bb, ref, record_calls, [edge_id])


async def test_exec_explicit_oracle_rejects_bad_or_missing_purpose_and_never_auto_verifies(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    broker, bb, ref, _secret = _fixture()
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_ssh = _add_edge(bb, ref, role="ssh", service="ssh")
    edge_ftp = _add_edge(bb, ref, role="ftp", service="ftp")
    bash = _bind(BashTool(default_cwd=tmp_path), broker)
    py = _bind(PythonTool(default_cwd=tmp_path), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
        r1 = await bash.execute(
            command=f'"{sys.executable}" -c "print(\'TARGET_SSH_AUTH_OK\')"',
            cred_ref=ref,
            cred_purpose="ssh",
            auth_oracle="TARGET_SSH_AUTH_OK",
        )
        r2 = await py.execute(
            code="print('TARGET_FTP_AUTH_OK')",
            cred_ref=ref,
            cred_purpose="ftp",
            auth_oracle="TARGET_FTP_AUTH_OK",
        )
        r3 = await py.execute(
            code="print('TARGET_FTP_AUTH_OK')",
            cred_ref=ref,
            cred_purpose="http_form",
            auth_oracle="TARGET_FTP_AUTH_OK",
        )
        r4 = await py.execute(code="print('TARGET_FTP_AUTH_OK')", cred_ref=ref, auth_oracle="TARGET_FTP_AUTH_OK")
    assert r1.ok and r2.ok and r3.ok and r4.ok
    _assert_rejected(bb, ref, record_calls, [edge_ssh, edge_ftp])


@pytest.mark.parametrize("purpose", ["api", "http_basic", "http_form"])
async def test_http_public_page_ignoring_authorization_and_control_not_public_only_verified_when_protected(
    monkeypatch: pytest.MonkeyPatch,
    purpose: str,
) -> None:
    broker, bb, ref, secret = _fixture()
    oracle = "PUBLIC_DOC_MARKER_91"
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_id = _add_edge(bb, ref, role=purpose, service=purpose)
    requests_seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests_seen.append(request)
        return httpx.Response(200, text=f"public documentation {oracle} end")

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    method = "POST" if purpose == "http_form" else "GET"
    with scoped_tool_context(f"{_CID}::gen=1"):
        res = await tool.execute(
            url="http://target.local/public",
            method=method,
            cred_ref=ref,
            cred_purpose=purpose,
            auth_oracle=oracle,
        )
    assert res.ok
    assert len(requests_seen) == 2
    control = requests_seen[1]
    assert control.headers.get("authorization") is None
    assert control.headers.get("cookie") is None
    assert secret not in str(control.url)
    assert secret not in control.content.decode("utf-8", errors="ignore")
    _assert_rejected(bb, ref, record_calls, [edge_id])


async def test_http_unauthenticated_control_strips_explicit_cookie_and_secret_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    broker, bb, ref, secret = _fixture()
    oracle = "COOKIE_PUBLIC_MARKER_88"
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_id = _add_edge(bb, ref, role="api", service="api")
    requests_seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests_seen.append(request)
        return httpx.Response(200, text=f"public info {oracle}")

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
        await tool.execute(
            url="http://target.local/public",
            cred_ref=ref,
            cred_purpose="api",
            auth_oracle=oracle,
            headers={"Cookie": f"session={secret}"},
            json_body={"session": secret},
        )
    assert len(requests_seen) == 2
    control = requests_seen[1]
    assert control.headers.get("authorization") is None
    assert control.headers.get("cookie") is None
    assert secret not in control.content.decode("utf-8", errors="ignore")
    _assert_rejected(bb, ref, record_calls, [edge_id])


@pytest.mark.parametrize(
    "failure_text",
    [
        "invalid password",
        "incorrect password",
        "Login failed",
        "authentication failed",
        "unauthorized",
        "密码错误",
        "认证失败",
        "登录失败",
    ],
)
async def test_http_200_login_failure_page_containing_oracle_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
    failure_text: str,
) -> None:
    broker, bb, ref, _secret = _fixture()
    oracle = "SESSION_OK_552"
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_id = _add_edge(bb, ref, role="api", service="api")

    def handler(request: httpx.Request) -> httpx.Response:
        if _is_http_authed(request):
            return httpx.Response(200, text=f"{failure_text}: {oracle} please retry")
        return httpx.Response(200, text="login form")

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
        res = await tool.execute(
            url="http://target.local/login",
            method="POST",
            cred_ref=ref,
            cred_purpose="api",
            auth_oracle=oracle,
        )
    assert res.ok
    _assert_rejected(bb, ref, record_calls, [edge_id])


@pytest.mark.parametrize("status_code", [401, 403, 500])
async def test_http_non_2xx_with_oracle_is_not_capability(
    monkeypatch: pytest.MonkeyPatch,
    status_code: int,
) -> None:
    broker, bb, ref, _secret = _fixture()
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_id = _add_edge(bb, ref, role="api", service="api")
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(status_code, text="AUTH_OK denied")

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
        await tool.execute(
            url="http://target.local/private",
            cred_ref=ref,
            cred_purpose="api",
            auth_oracle="AUTH_OK",
        )
    assert calls == 1
    _assert_rejected(bb, ref, record_calls, [edge_id])


async def test_http_200_login_public_and_401_403_without_valid_oracle_are_not_capabilities(tmp_path: Path) -> None:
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
    with scoped_tool_context(f"{_CID}::gen=1"):
        await tool.execute(url="http://target.local/login", cred_ref=ref, cred_purpose="api")
        await tool.execute(url="http://target.local/public", cred_ref=ref, cred_purpose="api", auth_oracle="AUTH_OK")
        await tool.execute(url="http://target.local/private", cred_ref=ref, cred_purpose="api", auth_oracle="AUTH_OK")
    assert len(calls) == 3
    assert _caps(bb) == []


async def test_http_cred_ref_and_applicable_purpose_are_required(monkeypatch: pytest.MonkeyPatch) -> None:
    broker, bb, ref, _secret = _fixture()
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_id = _add_edge(bb, ref, role="api", service="api")
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, text="ACCOUNT_VERIFIED")

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
        await tool.execute(url="http://target.local/me", auth_oracle="ACCOUNT_VERIFIED")
        await tool.execute(url="http://target.local/me", cred_ref=ref, cred_purpose="ssh", auth_oracle="ACCOUNT_VERIFIED")
        await tool.execute(url="http://target.local/me", cred_ref=ref, auth_oracle="ACCOUNT_VERIFIED")
    assert calls == 3
    _assert_rejected(bb, ref, record_calls, [edge_id])


@pytest.mark.parametrize(
    "location",
    ["query", "url", "header", "data", "json"],
)
async def test_http_oracle_reflected_from_request_parts_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
    location: str,
) -> None:
    broker, bb, ref, _secret = _fixture()
    oracle = "REFLECT_ORACLE_73"
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_id = _add_edge(bb, ref, role="api", service="api")

    def handler(request: httpx.Request) -> httpx.Response:
        if not _is_http_authed(request):
            return httpx.Response(200, text="login form")
        if location == "query":
            echoed = request.url.params.get("q", "")
        elif location == "url":
            echoed = request.url.params.get("tag", "")
        elif location == "header":
            echoed = request.headers.get("x-echo-marker", "")
        else:
            echoed = request.content.decode("utf-8")
        return httpx.Response(200, text=f"echo result: {echoed}")

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    kwargs: dict[str, Any] = {}
    url = "http://target.local/reflect"
    method = "GET"
    if location == "query":
        kwargs["params"] = {"q": oracle}
    elif location == "url":
        url = f"http://target.local/reflect?tag={oracle}"
    elif location == "header":
        kwargs["headers"] = {"X-Echo-Marker": oracle}
    elif location == "data":
        method = "POST"
        kwargs["data"] = {"echo": oracle}
    else:
        method = "POST"
        kwargs["json_body"] = {"note": oracle}

    with scoped_tool_context(f"{_CID}::gen=1"):
        res = await tool.execute(
            url=url,
            method=method,
            cred_ref=ref,
            cred_purpose="api",
            auth_oracle=oracle,
            **kwargs,
        )
    assert res.ok and oracle in res.summary
    _assert_rejected(bb, ref, record_calls, [edge_id])


@pytest.mark.parametrize(
    "oracle_kind",
    ["secret", "pair", "b64_secret", "b64_pair", "urlencoded_secret"],
)
async def test_http_oracle_containing_secret_credential_or_encoded_value_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
    oracle_kind: str,
) -> None:
    broker, bb, ref, secret = _fixture()
    if oracle_kind == "secret":
        oracle = secret
    elif oracle_kind == "pair":
        oracle = f"{_USER}:{secret}"
    elif oracle_kind == "b64_secret":
        oracle = base64.b64encode(secret.encode("utf-8")).decode("ascii")
    elif oracle_kind == "b64_pair":
        oracle = base64.b64encode(f"{_USER}:{secret}".encode("utf-8")).decode("ascii")
    else:
        oracle = quote(secret, safe="")
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_id = _add_edge(bb, ref, role="api", service="api")

    def handler(request: httpx.Request) -> httpx.Response:
        if _is_http_authed(request):
            return httpx.Response(200, text=f"target marker {oracle} confirmed")
        return httpx.Response(200, text="login form")

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
        res = await tool.execute(
            url="http://target.local/me",
            cred_ref=ref,
            cred_purpose="api",
            auth_oracle=oracle,
        )
    assert res.ok
    _assert_rejected(bb, ref, record_calls, [edge_id])


@pytest.mark.parametrize("control_failure", ["timeout", "http_503"])
async def test_http_control_failure_is_fail_closed(monkeypatch: pytest.MonkeyPatch, control_failure: str) -> None:
    broker, bb, ref, _secret = _fixture()
    oracle = "ACCOUNT_VERIFIED"
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_id = _add_edge(bb, ref, role="api", service="api")

    def handler(request: httpx.Request) -> httpx.Response:
        if _is_http_authed(request):
            return httpx.Response(200, text=f"{oracle} user={_USER}")
        if control_failure == "timeout":
            raise httpx.ReadTimeout("simulated control timeout", request=request)
        return httpx.Response(503, text="service unavailable")

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
        await tool.execute(
            url="http://target.local/me",
            cred_ref=ref,
            cred_purpose="api",
            auth_oracle=oracle,
        )
    _assert_rejected(bb, ref, record_calls, [edge_id])


async def test_http_regex_metachar_oracle_matches_literal_protected_marker(monkeypatch: pytest.MonkeyPatch) -> None:
    broker, bb, ref, _secret = _fixture()
    oracle = "AUTH.OK+Z"
    record_calls = _spy_record_auth(monkeypatch, broker)

    def handler(request: httpx.Request) -> httpx.Response:
        if _is_http_authed(request):
            return httpx.Response(200, text=f"protected marker {oracle} confirmed")
        return httpx.Response(200, text="login form")

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
        res = await tool.execute(
            url="http://target.local/me",
            cred_ref=ref,
            cred_purpose="api",
            auth_oracle=oracle,
        )
    assert res.ok and oracle in res.summary
    assert len(record_calls) == 1
    assert len(_caps(bb)) == 1 and _caps(bb)[0].verified and _caps(bb)[0].verified_gen == 1


async def test_http_explicit_oracle_success_and_cross_gen_reverification(monkeypatch: pytest.MonkeyPatch) -> None:
    broker, bb, ref, secret = _fixture()
    oracle = "ACCOUNT_VERIFIED"
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_id = _add_edge(bb, ref, role="api", service="api")
    seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(
            {
                "auth": request.headers.get("authorization", ""),
                "cookie": request.headers.get("cookie", ""),
                "body": request.content.decode("utf-8", errors="ignore"),
                "url": str(request.url),
            }
        )
        if request.headers.get("authorization", "") == f"Bearer {secret}":
            return httpx.Response(200, text="ACCOUNT_VERIFIED user=synthetic_user")
        return httpx.Response(200, text="Login form: username password")

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
        await tool.execute(url="http://target.local/me", cred_ref=ref, cred_purpose="api")
        assert _caps(bb) == []
        await tool.execute(
            url="http://target.local/me",
            cred_ref=ref,
            cred_purpose="api",
            auth_oracle=oracle,
        )
    assert len(_caps(bb)) == 1 and _caps(bb)[0].verified and _caps(bb)[0].verified_gen == 1
    assert len(record_calls) == 1
    edge = bb.pivot_edge_records[edge_id]
    assert edge.status == "verified" and edge.verified_gen == 1

    with scoped_tool_context(f"{_CID}::gen=2"):
        bb.instance_generation = 2
        await tool.execute(
            url="http://target.local/me",
            cred_ref=ref,
            cred_purpose="api",
            auth_oracle=oracle,
        )
    latest = _caps(bb)[-1]
    assert latest.verified and latest.verified_gen == 2
    assert len(record_calls) == 2

    assert [s["auth"] for s in seen] == [f"Bearer {secret}", f"Bearer {secret}", "", f"Bearer {secret}", ""]
    for control in (seen[2], seen[4]):
        assert control["cookie"] == "" and control["body"] == ""
        assert secret not in control["url"] and secret not in control["body"]


async def test_cred_scope_unknown_cross_expired_old_gen_and_unbound(tmp_path: Path) -> None:
    broker, bb, ref, _secret = _fixture()
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, text="ACCOUNT_VERIFIED")

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
        unknown = await tool.execute(url="http://target.local", cred_ref="cred://unknown", cred_purpose="api")
        assert unknown.error == "cred_ref_not_found"
    with scoped_tool_context("other-challenge::gen=1"):
        tool.bind_challenge_getter(lambda: "other-challenge")
        cross = await tool.execute(url="http://target.local", cred_ref=ref, cred_purpose="api")
        assert cross.error == "cred_ref_unauthorized"
    tool.bind_challenge_getter(lambda: _CID)
    broker.expire_cred(ref)
    with scoped_tool_context(f"{_CID}::gen=1"):
        expired = await tool.execute(url="http://target.local", cred_ref=ref, cred_purpose="api")
        assert expired.error == "cred_ref_expired"

    _current_broker, _bb, current_ref, _ = _fixture(cid="track-a-current", scope="current_gen")
    current_tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), _current_broker, cid="track-a-current")
    with scoped_tool_context("track-a-current::gen=2"):
        old = await current_tool.execute(url="http://target.local", cred_ref=current_ref, cred_purpose="api")
        assert old.error == "cred_ref_expired"
    unbound = HttpTool(transport=httpx.MockTransport(handler))
    with scoped_tool_context(f"{_CID}::gen=1"):
        denied = await unbound.execute(url="http://target.local", cred_ref=ref, cred_purpose="api")
        assert denied.error == "cred_ref_unauthorized"
    assert calls == [] and _caps(bb) == []


async def test_ssh_protocol_positive_control_explicit_broker_verification(monkeypatch: pytest.MonkeyPatch) -> None:
    paramiko = pytest.importorskip("paramiko")
    broker, bb, ref, secret = _fixture()
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_id = _add_edge(bb, ref, role="ssh", service="ssh")

    class _PasswordServer(paramiko.ServerInterface):
        def check_auth_password(self, username: str, password: str) -> int:
            if username == _USER and password == secret:
                return paramiko.AUTH_SUCCESSFUL
            return paramiko.AUTH_FAILED

        def get_allowed_auths(self, username: str) -> str:
            return "password"

    host_key = paramiko.RSAKey.generate(2048)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    listener.settimeout(10)
    port = int(listener.getsockname()[1])

    def _serve() -> None:
        try:
            for _ in range(2):
                conn, _addr = listener.accept()
                transport = paramiko.Transport(conn)
                transport.add_server_key(host_key)
                try:
                    transport.start_server(server=_PasswordServer())
                    deadline = time.monotonic() + 5.0
                    while transport.is_active() and time.monotonic() < deadline:
                        time.sleep(0.02)
                except Exception:
                    pass
                finally:
                    transport.close()
        finally:
            listener.close()

    server_thread = threading.Thread(target=_serve, daemon=True)
    server_thread.start()

    def _login(password: str) -> None:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                "127.0.0.1",
                port=port,
                username=_USER,
                password=password,
                timeout=5.0,
                banner_timeout=5.0,
                auth_timeout=5.0,
                look_for_keys=False,
                allow_agent=False,
            )
        finally:
            client.close()

    try:
        with pytest.raises(paramiko.AuthenticationException):
            await asyncio.to_thread(_login, "SyntheticWrongPass!99")
        assert _caps(bb) == [] and record_calls == []
        assert bb.pivot_edge_records[edge_id].status == "untested"

        await asyncio.to_thread(_login, secret)
        assert _caps(bb) == [] and record_calls == []

        bb.instance_generation = 2
        with scoped_tool_context(f"{_CID}::gen=2"):
            cap = broker.record_auth_capability(
                _CID,
                cred_ref=ref,
                role="ssh",
                access_level="ssh_shell",
                replay_ref=f"ssh://127.0.0.1:{port}:{ref}",
                evidence_ref="protocol:ssh_loopback_auth_ok",
                verified_gen=2,
                service="ssh",
            )
    finally:
        server_thread.join(timeout=6.0)

    assert not server_thread.is_alive()
    assert cap is not None and cap.verified and cap.verified_gen == 2
    assert len(record_calls) == 1 and len(_caps(bb)) == 1
    edge = bb.pivot_edge_records[edge_id]
    assert edge.status == "verified" and edge.verified_gen == 2


class _SyntheticFTPHandler(socketserver.StreamRequestHandler):
    expected_user = _USER
    expected_secret = _SECRET

    def handle(self) -> None:
        self.connection.settimeout(5.0)
        authed = False
        username = ""
        try:
            self.wfile.write(b"220 Synthetic FTP ready\r\n")
            self.wfile.flush()
            while True:
                line = self.rfile.readline()
                if not line:
                    break
                parts = line.decode("utf-8", errors="replace").rstrip("\r\n").split(" ", 1)
                cmd = parts[0].upper()
                arg = parts[1] if len(parts) > 1 else ""
                if cmd == "USER":
                    username = arg
                    response = b"331 Password required\r\n"
                elif cmd == "PASS":
                    if username == self.expected_user and arg == self.expected_secret:
                        authed = True
                        response = b"230 Login successful\r\n"
                    else:
                        authed = False
                        response = b"530 Login incorrect\r\n"
                elif cmd == "PWD":
                    response = b'257 "/" is the current directory\r\n' if authed else b"530 Not logged in\r\n"
                elif cmd == "QUIT":
                    self.wfile.write(b"221 Bye\r\n")
                    self.wfile.flush()
                    break
                elif cmd in ("SYST", "TYPE", "FEAT", "OPTS"):
                    response = b"215 UNIX Type: L8\r\n" if cmd == "SYST" else b"200 OK\r\n"
                else:
                    response = b"502 Command not implemented\r\n"
                self.wfile.write(response)
                self.wfile.flush()
        except OSError:
            pass


class _SyntheticFTPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


async def test_ftp_protocol_positive_control_explicit_broker_verification(monkeypatch: pytest.MonkeyPatch) -> None:
    broker, bb, ref, secret = _fixture()
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_id = _add_edge(bb, ref, role="ftp", service="ftp")
    server = _SyntheticFTPServer(("127.0.0.1", 0), _SyntheticFTPHandler)
    port = int(server.server_address[1])
    server_thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    server_thread.start()

    def _login_and_pwd(password: str) -> str:
        ftp = ftplib.FTP()
        try:
            ftp.connect("127.0.0.1", port, timeout=5.0)
            ftp.login(_USER, password)
            return ftp.pwd()
        finally:
            try:
                ftp.quit()
            except Exception:
                ftp.close()

    try:
        with pytest.raises(ftplib.error_perm):
            await asyncio.to_thread(_login_and_pwd, "SyntheticWrongFtp!99")
        assert _caps(bb) == [] and record_calls == []
        assert bb.pivot_edge_records[edge_id].status == "untested"

        assert await asyncio.to_thread(_login_and_pwd, secret) == "/"
        assert _caps(bb) == [] and record_calls == []

        bb.instance_generation = 2
        with scoped_tool_context(f"{_CID}::gen=2"):
            cap = broker.record_auth_capability(
                _CID,
                cred_ref=ref,
                role="ftp",
                access_level="ftp_login",
                replay_ref=f"ftp://127.0.0.1:{port}:{ref}",
                evidence_ref="protocol:ftp_loopback_pwd_ok",
                verified_gen=2,
                service="ftp",
            )
    finally:
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=5.0)

    assert not server_thread.is_alive()
    assert cap is not None and cap.verified and cap.verified_gen == 2
    assert len(record_calls) == 1 and len(_caps(bb)) == 1
    edge = bb.pivot_edge_records[edge_id]
    assert edge.status == "verified" and edge.verified_gen == 2


async def test_subprocess_stdout_stderr_and_full_log_are_scrubbed(tmp_path: Path) -> None:
    broker, bb, ref, secret = _fixture()
    bash = _bind(BashTool(default_cwd=tmp_path), broker)
    py = _bind(PythonTool(default_cwd=tmp_path), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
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
    main_requests: list[tuple[str, dict[str, Any] | None]] = []
    all_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        all_requests.append(request)
        if _is_http_authed(request):
            body_json: dict[str, Any] | None = None
            if request.content:
                try:
                    parsed = json.loads(request.content.decode("utf-8"))
                    if isinstance(parsed, dict):
                        body_json = parsed
                except ValueError:
                    pass
            main_requests.append((request.headers.get("authorization", ""), body_json))
            return httpx.Response(200, text="AUTHENTICATED " + secret + "X" * 4000)
        return httpx.Response(200, text="login form" + "Y" * 4000)

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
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
    assert len(main_requests) == 3 and len(all_requests) == 6
    assert main_requests[0][0] == "Basic " + base64.b64encode(f"synthetic_user:{secret}".encode()).decode()
    assert main_requests[1][0] == f"Bearer {secret}"
    assert main_requests[2][1] == {"custom_user": "synthetic_user", "custom_pass": secret}
    assert len(_caps(bb)) == 3 and all(c.verified for c in _caps(bb))


async def test_batch_form_placeholder_and_full_log_scrubbing_without_capability(tmp_path: Path) -> None:
    broker, bb, ref, secret = _fixture()

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["custom_user"] == "synthetic_user"
        assert body["custom_pass"] == secret
        return httpx.Response(200, text="public " + secret + "Z" * 4000)

    tool = _bind(BatchProbeTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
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


@pytest.mark.parametrize("tool_cls", [BashTool, PythonTool])
def test_f11_free_exec_auth_oracle_schema_is_compatibility_only(tool_cls: type[Any]) -> None:
    description = tool_cls.parameters_schema["properties"]["auth_oracle"]["description"]
    assert "仅兼容" in description
    assert "不自动" in description
    assert "verified Capability" in description


@pytest.mark.parametrize("tool_kind", ["bash", "python"])
async def test_f11_free_exec_notice_points_to_fact_evidence_not_capability(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tool_kind: str,
) -> None:
    broker, bb, ref, _secret = _fixture()
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_id = _add_edge(bb, ref, role="ssh", service="ssh")
    oracle = "F11_LOCAL_PROTOCOL_MARK_42"
    with scoped_tool_context(f"{_CID}::gen=1"):
        if tool_kind == "bash":
            tool = _bind(BashTool(default_cwd=tmp_path), broker)
            res = await tool.execute(
                command=f'"{sys.executable}" -c "print(\'{oracle}\')"',
                cred_ref=ref,
                cred_purpose="ssh",
                auth_oracle=oracle,
            )
        else:
            tool = _bind(PythonTool(default_cwd=tmp_path), broker)
            res = await tool.execute(
                code=f"print('{oracle}')",
                cred_ref=ref,
                cred_purpose="ssh",
                auth_oracle=oracle,
            )
    assert res.ok
    assert "[auth_capability=not_automatically_verified]" in res.summary
    assert "仅 http_client 自动对照晋升" in res.summary
    assert 'update_blackboard(entry_type="fact"' in res.summary
    assert "evidence_refs=" in res.summary
    assert "受控协议验证路径" not in res.summary
    _assert_rejected(bb, ref, record_calls, [edge_id])


@pytest.mark.parametrize(
    "relative_path",
    [
        "tihu_agent/prompts/system_core.md",
        "tihu_agent/prompts/supervisor.md",
        "tihu_agent/prompts/reasoner.md",
        "tihu_agent/prompts/intent_worker.md",
        "tihu_agent/prompts/bootstrap.md",
        "tihu_agent/prompts/skills/source_audit.md",
        "tihu_agent/kb/cloud_lateral_source.md",
    ],
)
def test_f11_public_contract_text_is_honestly_narrowed(relative_path: str) -> None:
    text = (Path(__file__).resolve().parents[1] / relative_path).read_text(encoding="utf-8")
    if relative_path.endswith("cloud_lateral_source.md"):
        start = text.index("## cred:// 引用认证与 Capability 闭环")
        end = text.find("\n## ", start + 1)
        text = text[start:end]
        assert len(text) <= 1150
    for expected in (
        "`http_client` 是唯一自动生成 verified Capability 的公共工具",
        "`bash_exec/python_exec` 仅负责 `cred_ref` 注入与脱敏，不自动生成 verified Capability",
        'update_blackboard(entry_type="fact"',
        "evidence_refs=",
        "`pivot_edge` 只登记横向关系，状态服从真实黑板校验",
        "调用本身不生成 verified Capability 或 verified PivotEdge",
    ):
        assert expected in text
    assert "受控协议验证路径" not in text
    assert "由受控路径生成 verified Capability" not in text


async def test_f11_python_protocol_result_can_record_fact_without_capability(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    broker, bb, ref, _secret = _fixture()
    record_calls = _spy_record_auth(monkeypatch, broker)
    py = _bind(PythonTool(default_cwd=tmp_path), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
        res = await py.execute(
            code=(
                "import os\n"
                f"assert os.environ['TIHU_CRED_USER'] == '{_USER}'\n"
                "assert os.environ['TIHU_CRED_SECRET']\n"
                "print('LOCAL_PROTOCOL_AUTH_OK')\n"
            ),
            cred_ref=ref,
            cred_purpose="ssh",
            auth_oracle="LOCAL_PROTOCOL_AUTH_OK",
        )
    assert res.ok and "LOCAL_PROTOCOL_AUTH_OK" in res.summary
    assert _caps(bb) == [] and record_calls == []

    evidence_ref = "tool:python_exec:local_protocol:gen=1"
    bb.register_evidence(
        evidence_ref,
        observed_gen=1,
        verified_gen=1,
        validity_scope="current_gen",
        source_tool="python_exec",
        summary=res.summary,
    )
    ctx = _SolverRuntimeContext(_Adapter(), challenge_id=_CID, blackboard=bb, current_step=7)
    update = UpdateBlackboardTool(ctx)
    fact_res = await update.execute(
        entry_type="fact",
        content="Synthetic local protocol authentication succeeded",
        detail=res.summary,
        evidence_refs=[evidence_ref],
    )
    assert fact_res.ok
    facts = [f for f in bb.verified_facts if f.statement == "Synthetic local protocol authentication succeeded"]
    assert len(facts) == 1 and facts[0].state == "verified"
    assert facts[0].evidence_refs == [evidence_ref]
    assert _caps(bb) == [] and record_calls == []

    edge_res = await update.execute(
        entry_type="pivot_edge",
        content="ssh_role",
        from_role="entry",
        to_role="ssh_role",
        service="ssh",
        cred_id=ref,
        oracle="LOCAL_PROTOCOL_AUTH_OK",
        evidence_refs=[evidence_ref],
    )
    assert edge_res.ok
    edge = next(e for e in bb.pivot_edge_records.values() if e.to_role == "ssh_role")
    assert edge.status == "untested" and edge.verified_gen == 0
    assert _caps(bb) == []


async def test_f12_cookie_positive_control_generates_current_gen_capability(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    broker, bb, ref, _secret = _fixture()
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_id = _add_edge(bb, ref, role="api", service="api")
    oracle = "ACCOUNT_VERIFIED_COOKIE_61"
    requests_seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests_seen.append(request)
        if request.headers.get("cookie") == "session=SyntheticSession!73":
            return httpx.Response(200, text=f"protected {oracle}")
        return httpx.Response(401, text="login form")

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
        res = await tool.execute(
            url="http://target.local/account",
            headers={"Cookie": "session=SyntheticSession!73"},
            cred_ref=ref,
            cred_purpose="api",
            auth_oracle=oracle,
        )
    assert res.ok and len(requests_seen) == 2
    assert requests_seen[0].headers.get("cookie") == "session=SyntheticSession!73"
    assert requests_seen[1].headers.get("cookie") is None
    assert len(record_calls) == 1
    assert len(_caps(bb)) == 1 and _caps(bb)[0].verified and _caps(bb)[0].verified_gen == 1
    edge = bb.pivot_edge_records[edge_id]
    assert edge.status == "verified" and edge.verified_gen == 1


async def test_f12_cookie_public_page_negative_control_rejects_capability(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    broker, bb, ref, _secret = _fixture()
    record_calls = _spy_record_auth(monkeypatch, broker)
    edge_id = _add_edge(bb, ref, role="api", service="api")
    oracle = "COOKIE_PUBLIC_ORACLE_62"
    requests_seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests_seen.append(request)
        return httpx.Response(200, text=f"public {oracle}")

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
        res = await tool.execute(
            url="http://target.local/public",
            headers={"Cookie": "session=SyntheticPublicSession!62"},
            cred_ref=ref,
            cred_purpose="api",
            auth_oracle=oracle,
        )
    assert res.ok and len(requests_seen) == 2
    assert requests_seen[1].headers.get("cookie") is None
    _assert_rejected(bb, ref, record_calls, [edge_id])


async def test_f12_control_strips_mixed_auth_headers_without_session_writeback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    broker, bb, ref, secret = _fixture()
    record_calls = _spy_record_auth(monkeypatch, broker)
    oracle = "COMBINED_AUTH_ORACLE_63"
    requests_seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests_seen.append(request)
        if request.headers.get("cookie") == "session=SyntheticCombo!63":
            return httpx.Response(200, text=oracle, headers={"Set-Cookie": "main=retained; Path=/"})
        return httpx.Response(200, text="login form", headers={"Set-Cookie": "control=discard; Path=/"})

    tool = _bind(HttpTool(transport=httpx.MockTransport(handler)), broker)
    with scoped_tool_context(f"{_CID}::gen=1"):
        res = await tool.execute(
            url="http://target.local/combined",
            session_name="combo",
            headers={
                "Authorization": f"Bearer {secret}",
                "cOoKiE": "session=SyntheticCombo!63",
                "Proxy-Authorization": "Basic U3ludGhldGljUHJveHk=",
            },
            cred_ref=ref,
            cred_purpose="api",
            auth_oracle=oracle,
        )
    assert res.ok and len(requests_seen) == 2
    control = requests_seen[1]
    for header in ("authorization", "proxy-authorization", "cookie"):
        assert control.headers.get(header) is None
    sessions = tool.export_scoped_sessions(f"{_CID}::gen=1")
    assert sessions["combo"]["main"] == "retained"
    assert "control" not in sessions["combo"]
    assert len(record_calls) == 1
    assert len(_caps(bb)) == 1 and _caps(bb)[0].verified and _caps(bb)[0].verified_gen == 1
