"""Aliyun Agent Challenge Appendix A/B/C static & container preflight verifier (v1.0.0)."""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import sys
from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from tihu_agent.adapters.aliyun_gateway_spec import (
    APPENDIX_B_ENDPOINT_COUNT,
    APPENDIX_B_VENDOR_COUNT,
    APPENDIX_B_VENDOR_ENDPOINTS,
    APPENDIX_C_ERROR_COUNT,
)

FORBIDDEN_ONLINE_SEARCH_TOOL_NAMES = frozenset(
    {
        "web_search",
        "google_search",
        "bing_search",
        "tavily_search",
        "serpapi",
        "duckduckgo_search",
        "online_search",
    }
)

FORBIDDEN_SHELL_MARKERS = (
    "autogpt",
    "metagpt",
    "crewai",
    "pentestgpt",
    "cai-framework",
)


def _check(name: str, passed: bool, detail: str) -> dict[str, Any]:
    return {"name": name, "passed": bool(passed), "detail": detail}


def run_static_checks(project_root: Path = PROJECT_ROOT) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []

    dockerfile = project_root / "Dockerfile"
    df_text = dockerfile.read_text(encoding="utf-8") if dockerfile.is_file() else ""
    from_lines = [ln.strip() for ln in df_text.splitlines() if ln.strip().upper().startswith("FROM ")]
    bookworm_ok = (
        len(from_lines) >= 2
        and all("linux/amd64" in ln and "python:3.12-slim-bookworm" in ln for ln in from_lines)
    )
    results.append(
        _check(
            "dockerfile_dual_stage_bookworm_amd64",
            bookworm_ok,
            f"FROM stages={from_lines}",
        )
    )

    uid_bash_ok = ("useradd -m -u 10001 -s /bin/bash tihu" in df_text) and ("USER tihu" in df_text)
    results.append(_check("dockerfile_non_root_tihu_10001_bash", uid_bash_ok, "tihu(10001) + /bin/bash"))

    sleigh_ok = "SLEIGHHOME=/usr/local/share/radare2/r2ghidra_sleigh" in df_text
    results.append(_check("dockerfile_sleighhome", sleigh_ok, "SLEIGHHOME env present"))

    # Offline RAG cache & pure-wheel deps declared in Dockerfile
    fastembed_env_ok = "FASTEMBED_CACHE_PATH=/opt/fastembed_cache" in df_text
    hf_offline_ok = "HF_HUB_OFFLINE=1" in df_text
    with_vectors_ok = "--with-vectors" in df_text
    results.append(
        _check(
            "dockerfile_offline_rag_env_and_vectors",
            fastembed_env_ok and hf_offline_ok and with_vectors_ok,
            (
                f"FASTEMBED_CACHE_PATH={fastembed_env_ok}, "
                f"HF_HUB_OFFLINE={hf_offline_ok}, --with-vectors={with_vectors_ok}"
            ),
        )
    )

    expected_pure_wheel_deps = (
        "sqlite-vec",
        "fastembed",
        "pymysql",
        "psycopg2-binary",
        "redis",
        "paramiko",
        "boto3",
        "lxml",
        "sympy",
    )
    missing_deps = [dep for dep in expected_pure_wheel_deps if f'"{dep}"' not in df_text]
    results.append(
        _check(
            "dockerfile_v1_pure_wheel_deps",
            not missing_deps,
            f"checked={len(expected_pure_wheel_deps)}, missing={missing_deps}",
        )
    )

    # CI image size gates (< 8 GiB uncompressed, < 3.6 GiB compressed)
    ci_workflow = project_root / ".github" / "workflows" / "build-image.yml"
    ci_text = ci_workflow.read_text(encoding="utf-8") if ci_workflow.is_file() else ""
    uncompressed_gate_ok = "8589934592" in ci_text
    compressed_gate_ok = "3865470566" in ci_text
    results.append(
        _check(
            "ci_image_size_gates_v1",
            uncompressed_gate_ok and compressed_gate_ok,
            f"uncompressed_8gib={uncompressed_gate_ok}, compressed_3_6gib={compressed_gate_ok}",
        )
    )

    chmod_idx = df_text.find("chmod 0755 /app/scripts/entrypoint_supervisor.sh")
    ro_idx = df_text.find("chmod -R a-w")
    ep_ok = (
        chmod_idx != -1
        and ro_idx != -1
        and chmod_idx < ro_idx
        and 'ENTRYPOINT ["/app/scripts/entrypoint_supervisor.sh"]' in df_text
    )
    results.append(
        _check(
            "dockerfile_supervisor_entrypoint_chmod_order",
            ep_ok,
            f"chmod_idx={chmod_idx}, ro_idx={ro_idx}",
        )
    )

    sup_script = project_root / "scripts" / "entrypoint_supervisor.sh"
    sup_raw = sup_script.read_bytes() if sup_script.is_file() else b""
    has_crlf = b"\r\n" in sup_raw
    sup_lf_ok = bool(sup_raw) and not has_crlf and sup_raw.startswith(b"#!/usr/bin/env bash\n")
    results.append(
        _check(
            "supervisor_script_exists_and_lf",
            sup_lf_ok,
            f"exists={sup_script.is_file()}, crlf={has_crlf}",
        )
    )

    # r2pipe flags=["-N"] without "-q" across binary_tool.py, Dockerfile, build-image.yml
    r2_targets = [
        project_root / "tihu_agent" / "tools" / "binary_tool.py",
        dockerfile,
        project_root / ".github" / "workflows" / "build-image.yml",
    ]
    r2_bad: list[str] = []
    r2_found = 0
    for path in r2_targets:
        if not path.is_file():
            r2_bad.append(f"missing:{path.name}")
            continue
        txt = path.read_text(encoding="utf-8")
        for m in re.finditer(r"(?:r2pipe|r2p)\.open\(([^\n;]+)\)", txt):
            r2_found += 1
            args_str = m.group(1)
            if "-N" not in args_str or "-q" in args_str:
                r2_bad.append(f"{path.name}:{args_str}")
    results.append(
        _check(
            "r2pipe_flags_dash_N_no_dash_q",
            r2_found >= 3 and not r2_bad,
            f"checked={r2_found}, violations={r2_bad}",
        )
    )

    # Appendix B/C whitelist completeness
    expected_official_vendors = {
        "aliyun_bailian",
        "deepseek",
        "volcengine_ark",
        "zhipu_bigmodel",
        "moonshot_kimi",
        "siliconflow",
        "minimax",
        "stepfun",
        "jdcloud_joymaas",
        "xiaomi_mimo",
    }
    forbidden_unofficial_vendors = {"openai", "anthropic", "google", "baichuan"}
    actual_vendors = set(APPENDIX_B_VENDOR_ENDPOINTS.keys())
    all_endpoints = [ep for eps in APPENDIX_B_VENDOR_ENDPOINTS.values() for ep in eps]
    non_https_endpoints = [ep for ep in all_endpoints if not str(ep).startswith("https://")]
    missing_vendors = sorted(expected_official_vendors - actual_vendors)
    bad_vendors = sorted(actual_vendors & forbidden_unofficial_vendors)
    spec_ok = (
        APPENDIX_B_VENDOR_COUNT == 10
        and APPENDIX_B_ENDPOINT_COUNT == 34
        and APPENDIX_C_ERROR_COUNT == 14
        and actual_vendors == expected_official_vendors
        and not bad_vendors
        and not non_https_endpoints
    )
    results.append(
        _check(
            "appendix_b_c_spec_complete",
            spec_ok,
            (
                f"vendors={APPENDIX_B_VENDOR_COUNT}, endpoints={APPENDIX_B_ENDPOINT_COUNT}, "
                f"errors={APPENDIX_C_ERROR_COUNT}, missing={missing_vendors}, "
                f"forbidden={bad_vendors}, non_https={non_https_endpoints}"
            ),
        )
    )

    # Protocol YAML validity
    proto_path = project_root / "config" / "aliyun_protocol.yaml"
    proto_ok = False
    proto_detail = "missing"
    if proto_path.is_file():
        loaded = yaml.safe_load(proto_path.read_text(encoding="utf-8"))
        proto_ok = isinstance(loaded, dict) and "endpoints" in loaded and "field_mappings" in loaded
        proto_detail = f"endpoints={len((loaded or {}).get('endpoints', {}))}"
    results.append(_check("aliyun_protocol_yaml_valid", proto_ok, proto_detail))

    # ToolRegistry zero online web-search tools
    from tihu_agent.tools import (
        AgentVsAgentProber,
        BashTool,
        BatchProbeTool,
        BinaryTool,
        BrowserTool,
        CallbackListenerTool,
        CodeTool,
        DocsSearchTool,
        HttpTool,
        LedgerQueryTool,
        PythonTool,
        ReadContextTool,
        ToolRegistry,
    )

    reg = ToolRegistry(
        [
            BashTool(),
            PythonTool(),
            HttpTool(),
            BatchProbeTool(),
            BrowserTool(),
            CallbackListenerTool(),
            CodeTool(),
            BinaryTool(),
            AgentVsAgentProber(),
            DocsSearchTool(),
            LedgerQueryTool(),
            ReadContextTool(),
        ]
    )
    bad_tools = [n for n in reg.list_names() if n.lower() in FORBIDDEN_ONLINE_SEARCH_TOOL_NAMES]
    results.append(
        _check(
            "tool_registry_zero_online_search_tools",
            not bad_tools,
            f"registered={reg.list_names()}, forbidden_hits={bad_tools}",
        )
    )

    # Zero unmodified open-source framework shells in pyproject.toml
    pyproj = (project_root / "pyproject.toml").read_text(encoding="utf-8").lower()
    shell_hits = [m for m in FORBIDDEN_SHELL_MARKERS if m in pyproj]
    results.append(_check("zero_open_source_shell_wrappers", not shell_hits, f"hits={shell_hits}"))

    return results


def run_container_checks(project_root: Path = PROJECT_ROOT) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []

    arch = platform.machine().lower()
    results.append(_check("container_arch_x86_64", arch in ("x86_64", "amd64"), f"machine={arch}"))

    os_rel = Path("/etc/os-release")
    os_txt = os_rel.read_text(encoding="utf-8", errors="replace").lower() if os_rel.is_file() else ""
    debian12_ok = ("debian" in os_txt) and ("bookworm" in os_txt or 'version_id="12"' in os_txt)
    results.append(_check("container_debian_12_bookworm", debian12_ok, os_txt.splitlines()[0] if os_txt else "missing"))

    bash_ok = Path("/bin/bash").is_file() and os.access("/bin/bash", os.X_OK)
    results.append(_check("container_bin_bash_executable", bash_ok, "/bin/bash"))

    passwd_ok = Path("/etc/passwd").is_file() and os.access("/etc/passwd", os.R_OK)
    group_ok = Path("/etc/group").is_file() and os.access("/etc/group", os.R_OK)
    passwd_txt = Path("/etc/passwd").read_text(encoding="utf-8", errors="replace") if passwd_ok else ""
    tihu_uid_ok = "tihu:x:10001:" in passwd_txt
    results.append(
        _check(
            "container_etc_passwd_group_tihu_10001",
            passwd_ok and group_ok and tihu_uid_ok,
            f"passwd={passwd_ok}, group={group_ok}, tihu_10001={tihu_uid_ok}",
        )
    )

    ws_dir = Path(os.environ.get("TIHU_WORKSPACE_DIR", "/app/workspace_data"))
    ws_writable = False
    if ws_dir.is_dir():
        probe = ws_dir / ".preflight_write_probe"
        try:
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
            ws_writable = True
        except OSError:
            ws_writable = False
    results.append(_check("container_workspace_writable", ws_writable, str(ws_dir)))

    sup_bin = Path("/app/scripts/entrypoint_supervisor.sh")
    sup_exec_ok = sup_bin.is_file() and os.access(sup_bin, os.X_OK)
    results.append(_check("container_supervisor_executable", sup_exec_ok, str(sup_bin)))

    fastembed_dir = Path(os.environ.get("FASTEMBED_CACHE_PATH", "/opt/fastembed_cache"))
    fastembed_readable = fastembed_dir.is_dir() and os.access(fastembed_dir, os.R_OK)
    hf_offline = os.environ.get("HF_HUB_OFFLINE", "")
    results.append(
        _check(
            "container_offline_fastembed_cache",
            fastembed_readable and hf_offline == "1",
            f"cache_dir={fastembed_dir}, readable={fastembed_readable}, HF_HUB_OFFLINE={hf_offline!r}",
        )
    )

    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Aliyun Agent Challenge Preflight Checker")
    parser.add_argument("--mode", choices=["static", "container"], default="static")
    parser.add_argument("--json", action="store_true", help="Emit JSON output only")
    args = parser.parse_args(argv)

    checks = run_container_checks() if args.mode == "container" else run_static_checks()
    failed = [c for c in checks if not c["passed"]]
    summary = {
        "mode": args.mode,
        "total": len(checks),
        "passed": len(checks) - len(failed),
        "failed": len(failed),
        "checks": checks,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
