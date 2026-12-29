"""Lightweight context-isolated Subagent worker (CyberStrike / Shannon inspired)."""

from __future__ import annotations

import ast
import asyncio
import contextvars
import hashlib
import json
import re
import secrets
import shlex
import time
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

import config.settings as _settings_mod
from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.core.blackboard import shorten_evidence_ref
import tihu_agent.core.budget as _budget_mod
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.llm_router import (
    _CHINESE_LANGUAGE_DIRECTIVE,
    LLMRouter,
    ModelTier,
    _extract_json_dict,
    build_usage_log_payload,
)
import tihu_agent.tools.base as _tools_base_mod
from tihu_agent.tools.base import (
    MAX_TOOL_SUMMARY_CHARS,
    BaseTool,
    ToolRegistry,
    ToolResult,
    execute_tool_calls_two_phase,
    scoped_tool_context,
    terminate_scope_subprocesses,
    truncate_output,
)
from tihu_agent.tools.context_tool import (
    archive_overflow_messages,
    estimate_messages_tokens,
    mask_old_tool_observations,
)
from tihu_agent.utils.logger import TraceLogger

_WORKER_SNIPPET_EXCLUDED_TOOLS: frozenset[str] = frozenset(
    ("submit_observation", "query_ledger", "search_docs", "read_context", "update_blackboard", "submit_flag")
)

_TUNNEL_DAEMON_BINS: frozenset[str] = frozenset(
    {
        "chisel",
        "frpc",
        "frps",
        "gost",
        "ligolo",
        "ligolo-ng",
        "sshuttle",
        "socat",
        "ngrok",
        "cloudflared",
        "bore",
        "rathole",
        "wstunnel",
        "iox",
        "ew",
        "ssf",
    }
)

_SHELL_WRAPPER_BINS: frozenset[str] = frozenset(
    {"sudo", "env", "nohup", "nice", "setsid", "command", "exec", "stdbuf", "timeout", "time", "strace"}
)
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SSH_FORWARD_OPT_KEYWORDS: tuple[str, ...] = (
    "dynamicforward",
    "localforward",
    "remoteforward",
    "tunnel",
    "tunneldevice",
)
_SSH_OPT_TAKES_ARG: frozenset[str] = frozenset("bcDEeFIiJLlmOopQRSWw")
_IP_MUTATE_SUBCMDS: frozenset[str] = frozenset(
    {"add", "del", "delete", "replace", "change", "chg", "flush", "append", "prepend", "set", "up", "down"}
)
_IP_READONLY_SUBCMDS: frozenset[str] = frozenset({"show", "list", "ls", "get", "help"})
_IPTABLES_MUTATE_FLAGS: frozenset[str] = frozenset(
    {
        "-A",
        "--append",
        "-I",
        "--insert",
        "-D",
        "--delete",
        "-R",
        "--replace",
        "-F",
        "--flush",
        "-X",
        "--delete-chain",
        "-N",
        "--new-chain",
        "-P",
        "--policy",
        "-Z",
        "--zero",
        "-E",
        "--rename-chain",
    }
)
_NFT_MUTATE_SUBCMDS: frozenset[str] = frozenset(
    {"add", "insert", "replace", "delete", "destroy", "flush", "create", "reset", "rename"}
)
_PROXYCHAINS_CONF_RE = re.compile(r"(?i)proxychains(?:4)?\.conf\b")
_PROXYCHAINS_WRITE_BINS: frozenset[str] = frozenset(
    {"tee", "cp", "mv", "rm", "truncate", "install", "dd"}
)
_TUNNEL_FAIL_CLOSED_HINT_RE = re.compile(
    r"(?i)\b(?:chisel|frpc|frps|gost|ligolo|sshuttle|socat|ngrok|iptables-restore|ip6tables-restore)\b"
    r"|proxychains(?:4)?\.conf\b"
    r"|\bssh\b[^\n]{0,80}-(?:[A-Za-z]*[DLRwW])"
    r"|\bnft\s+(?:add|insert|replace|delete|destroy|flush|create)\b"
    r"|\bip\s+(?:r|route|rule|tunnel)\s+(?:add|del|delete|replace|change|flush|append)\b"
    r"|\biptables\b[^\n]{0,80}(?:-[AIDRFXNPZE]\b|--(?:append|insert|delete|replace|flush|policy)\b)"
)
_DYNAMIC_CMD_TOKEN_RE = re.compile(
    r"\$\(|`|\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*[^}]*\})"
)
_SHELL_VAR_ASSIGN_OP_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(\+?=)(.*)$", re.DOTALL)
_DYNAMIC_TARGET_BINS: frozenset[str] = frozenset(
    {
        "ssh",
        "ip",
        "route",
        "iptables",
        "ip6tables",
        "iptables-legacy",
        "iptables-nft",
        "ip6tables-legacy",
        "ip6tables-nft",
        "iptables-restore",
        "ip6tables-restore",
        "nft",
        "nft-restore",
        "pkill",
        "killall",
        "sh",
        "bash",
        "dash",
        "zsh",
        "python",
        "python3",
        "sed",
        "perl",
        "vim",
        "vi",
        "nano",
        "ed",
        "ex",
        *_TUNNEL_DAEMON_BINS,
        *_PROXYCHAINS_WRITE_BINS,
    }
)
_DYNAMIC_ARGS_TUNNEL_HINT_RE = re.compile(
    r"(?i)(?:dynamicforward|localforward|remoteforward|proxychains(?:4)?\.conf"
    r"|\b(?:chisel|frpc|frps|gost|ligolo|sshuttle|socat|ngrok)\b)"
)


def _strip_shell_wrappers(tokens: list[str]) -> list[str]:
    """Skip leading env assignments and wrapper prefixes (sudo/env/nohup/timeout/etc.) to reach the real command."""
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if _ENV_ASSIGN_RE.match(tok):
            i += 1
            continue
        base = Path(tok).name.lower()
        if base not in _SHELL_WRAPPER_BINS:
            break
        i += 1
        # Consume wrapper options (and duration arg for timeout / -u user for sudo)
        if base == "timeout":
            while i < n and tokens[i].startswith("-"):
                opt = tokens[i]
                i += 1
                if opt in ("-k", "-s", "--kill-after", "--signal") and i < n:
                    i += 1
            if i < n and not _ENV_ASSIGN_RE.match(tokens[i]):
                i += 1  # duration
        elif base == "sudo":
            while i < n and tokens[i].startswith("-"):
                opt = tokens[i]
                i += 1
                if opt in ("-u", "-g", "-C", "-h", "-p", "-r", "-t") and i < n:
                    i += 1
        elif base in ("env", "nice", "stdbuf"):
            while i < n and (tokens[i].startswith("-") or _ENV_ASSIGN_RE.match(tokens[i])):
                opt = tokens[i]
                i += 1
                if opt in ("-u", "-C", "-n", "-i", "-o", "-e") and i < n and not opt.startswith("--"):
                    if opt in ("-u", "-C", "-n") or base == "stdbuf":
                        i += 1
        else:
            while i < n and tokens[i].startswith("-"):
                i += 1
    return tokens[i:]


def _check_ssh_argv(args: list[str]) -> tuple[bool, str]:
    """Case-sensitive OpenSSH flag inspection: block -D/-L/-R/-w/-W & forward -o, allow -l/-p/-i."""
    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        if tok == "--":
            break
        if not tok.startswith("-") or tok == "-":
            # First non-option token is destination host; everything after is remote command
            break
        if tok.startswith("--"):
            low_opt = tok.lower()
            if any(kw in low_opt for kw in _SSH_FORWARD_OPT_KEYWORDS):
                return True, f"ssh_forward_option:{tok}"
            i += 1
            continue
        flags = tok[1:]
        j = 0
        consumed_next = False
        while j < len(flags):
            ch = flags[j]
            if ch in ("D", "L", "R", "w", "W"):
                return True, f"ssh_forward_flag:-{ch}"
            if ch == "o":
                val = flags[j + 1 :] if (j + 1) < len(flags) else (args[i + 1] if i + 1 < n else "")
                if j + 1 >= len(flags) and i + 1 < n:
                    consumed_next = True
                low_val = val.strip().lower().replace(" ", "")
                if any(low_val.startswith(kw) or f"{kw}=" in low_val for kw in _SSH_FORWARD_OPT_KEYWORDS):
                    return True, f"ssh_forward_o_option:{val[:48]}"
                break
            if ch in _SSH_OPT_TAKES_ARG:
                # Rest of token is its value (e.g. -p2222, -lops), or next token if at end
                if j + 1 >= len(flags) and i + 1 < n:
                    consumed_next = True
                break
            j += 1
        i += 2 if consumed_next else 1
    return False, ""


def _expand_shell_vars_in_token(token: str, shell_vars: dict[str, str] | None) -> str:
    """Substitute known simple shell variables ($VAR / ${VAR}) inside a command-position token."""
    if not shell_vars or "$" not in token:
        return token

    def _repl(m: re.Match[str]) -> str:
        name = m.group(1) or m.group(2) or ""
        return shell_vars.get(name, m.group(0))

    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", _repl, token)


def _extract_candidate_bins_from_dynamic_cmd(cmd_token: str, _depth: int = 0) -> list[str]:
    """Extract candidate target binary names referenced inside a dynamic command token ($(...) / `...`)."""
    if not cmd_token or _depth > 4:
        return []
    found: list[str] = []
    seen: set[str] = set()

    def _add(name: str) -> None:
        base = Path(name).name.lower()
        if base in _DYNAMIC_TARGET_BINS and base not in seen:
            seen.add(base)
            found.append(base)

    subs = _extract_cmd_substitutions(cmd_token)
    for sub in subs:
        # Recurse on nested substitutions (e.g. $(echo $(which ssh)))
        for nested_bin in _extract_candidate_bins_from_dynamic_cmd(sub, _depth=_depth + 1):
            _add(nested_bin)
        try:
            sub_tokens = _tokenize_shell_statement(sub)
        except ValueError:
            sub_tokens = sub.replace("\\", "").replace('"', "").replace("'", "").split()
        for tok in sub_tokens:
            if not tok or tok.startswith("-"):
                continue
            _add(tok)
            if "/" in tok:
                _add(Path(tok).name)
        # Also match target binary names at token boundaries in normalized inner text
        norm_sub = sub.replace("\\", "").replace('"', "").replace("'", "")
        for part in re.split(r"[\s;|&`()]+", norm_sub):
            if part and not part.startswith("-"):
                _add(part)
    return found


def _check_argv_shared_tunnel_mutation(
    argv: list[str],
    *,
    shell_vars: dict[str, str] | None = None,
    _depth: int = 0,
) -> tuple[bool, str]:
    """Deterministic command-level check on normalized argv tokens (shared by bash & python guards)."""
    if not argv or _depth > 5:
        return False, ""
    norm = [str(t) for t in argv if str(t) != ""]
    eff = _strip_shell_wrappers(norm)
    if not eff:
        return False, ""
    cmd_tok = eff[0]
    args = eff[1:]

    # 0. Dynamic command position: $(...) / `...` / $VAR / ${VAR} (F-142)
    if _DYNAMIC_CMD_TOKEN_RE.search(cmd_tok):
        expanded_tok = _expand_shell_vars_in_token(cmd_tok, shell_vars)
        if expanded_tok != cmd_tok:
            if not _DYNAMIC_CMD_TOKEN_RE.search(expanded_tok):
                return _check_argv_shared_tunnel_mutation(
                    [expanded_tok, *args], shell_vars=shell_vars, _depth=_depth + 1
                )
            cmd_tok = expanded_tok
        # (a) Recursively resolve target binary names inside $(...) / `...` and re-run argv guard
        for cand_bin in _extract_candidate_bins_from_dynamic_cmd(cmd_tok):
            blocked_c, why_c = _check_argv_shared_tunnel_mutation(
                [cand_bin, *args], shell_vars=shell_vars, _depth=_depth + 1
            )
            if blocked_c:
                return True, f"dynamic_cmd_subst:{cand_bin}:{why_c}"
        # (b) Generic dynamic command position fail-closed on forwarding flags or tunnel hints in args
        blocked_fwd, why_fwd = _check_ssh_argv(args)
        if blocked_fwd:
            return True, f"dynamic_cmd_tunnel_args:{why_fwd}"
        joined_args = " ".join(args)
        if _DYNAMIC_ARGS_TUNNEL_HINT_RE.search(joined_args):
            return True, "dynamic_cmd_tunnel_hint_args"
        # Check unambiguous route/nft mutation patterns when command position itself is dynamic
        pos_lower = [a.lower() for a in args if not a.startswith("-")]
        if len(pos_lower) >= 2 and pos_lower[0] in ("route", "rule", "tunnel") and pos_lower[1] in _IP_MUTATE_SUBCMDS:
            return True, f"dynamic_cmd_route_mutation:{pos_lower[0]}_{pos_lower[1]}"
        if pos_lower and pos_lower[0] in _NFT_MUTATE_SUBCMDS and any(
            kw in pos_lower[1:4] for kw in ("ruleset", "table", "chain", "rule")
        ):
            return True, f"dynamic_cmd_nft_mutation:{pos_lower[0]}"
        return False, ""

    cmd_base = Path(cmd_tok).name.lower()

    # 1. Inline shell invocation: sh/bash/dash/zsh -c <script> or eval <script>
    if cmd_base == "eval" and args:
        return _check_bash_shared_tunnel_mutation(" ".join(args), _depth=_depth + 1)
    if cmd_base in ("sh", "bash", "dash", "zsh"):
        for idx, tok in enumerate(args):
            if tok in ("-c", "-lc", "-ec", "-xc") or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]):
                if idx + 1 < len(args):
                    return _check_bash_shared_tunnel_mutation(args[idx + 1], _depth=_depth + 1)
        return False, ""

    # 2. Inline python invocation: python/python3 -c <code>
    if cmd_base in ("python", "python3") or re.match(r"^python3\.\d+$", cmd_base):
        for idx, tok in enumerate(args):
            if tok == "-c" and idx + 1 < len(args):
                return _check_python_shared_tunnel_mutation(args[idx + 1])
        return False, ""

    # 3. OpenSSH forwarding / tunnel flags (case-sensitive: allows -l user, blocks -D/-L/-R/-w/-W)
    if cmd_base == "ssh":
        return _check_ssh_argv(args)

    # 4. Dedicated tunnel daemon binaries in command position
    if cmd_base in _TUNNEL_DAEMON_BINS:
        return True, f"tunnel_daemon_binary:{cmd_base}"

    # 5. ip route/rule/tunnel mutations (allow read-only show/list/get)
    if cmd_base == "ip":
        pos = [a.lower() for a in args if not a.startswith("-")]
        if len(pos) >= 2 and pos[0] in ("r", "ro", "rou", "rout", "route", "rule", "ru", "tunnel", "tun", "xfrm"):
            sub = pos[1]
            if sub in _IP_MUTATE_SUBCMDS:
                return True, f"ip_route_mutation:{pos[0]}_{sub}"
            if sub in _IP_READONLY_SUBCMDS:
                return False, ""
        return False, ""

    # 6. Legacy `route` command (block add/del/change/flush, allow read-only `route -n`)
    if cmd_base == "route":
        pos = [a.lower() for a in args if not a.startswith("-")]
        if pos and pos[0] in ("add", "del", "delete", "change", "flush"):
            return True, f"route_mutation:{pos[0]}"
        return False, ""

    # 7. iptables / ip6tables (block mutations & restore, allow -L / -S / -C)
    if cmd_base in ("iptables-restore", "ip6tables-restore", "nft-restore"):
        return True, f"firewall_restore:{cmd_base}"
    if cmd_base in ("iptables", "ip6tables", "iptables-legacy", "iptables-nft", "ip6tables-legacy", "ip6tables-nft"):
        for tok in args:
            if tok in _IPTABLES_MUTATE_FLAGS:
                return True, f"iptables_mutation:{tok}"
            if tok.startswith("-") and not tok.startswith("--") and len(tok) > 2:
                if any(f"-{ch}" in _IPTABLES_MUTATE_FLAGS for ch in tok[1:]):
                    return True, f"iptables_mutation:{tok}"
        return False, ""

    # 8. nftables (block add/insert/replace/delete/flush/create/-f, allow list)
    if cmd_base == "nft":
        for tok in args:
            if tok in ("-f", "--file"):
                return True, f"nft_file_mutation:{tok}"
        pos = [a.lower() for a in args if not a.startswith("-")]
        if pos and pos[0] in _NFT_MUTATE_SUBCMDS:
            return True, f"nft_mutation:{pos[0]}"
        if pos and pos[0] == "list":
            return False, ""
        if any(a.lower() in _NFT_MUTATE_SUBCMDS for a in pos[:3]):
            return True, f"nft_mutation:{' '.join(pos[:3])}"
        return False, ""

    # 9. pkill / killall targeting tunnel daemons
    if cmd_base in ("pkill", "killall"):
        joined_args = " ".join(args).lower()
        for tbin in ("ssh", *_TUNNEL_DAEMON_BINS):
            if re.search(rf"(?<![a-z0-9_]){re.escape(tbin)}(?![a-z0-9_])", joined_args):
                return True, f"kill_tunnel_daemon:{cmd_base}:{tbin}"
        return False, ""

    # 10. Modifying proxychains*.conf (allow read-only cat/grep/head/tail/less/ls/stat)
    has_pc_conf = any(_PROXYCHAINS_CONF_RE.search(a) for a in args)
    if has_pc_conf:
        if cmd_base in _PROXYCHAINS_WRITE_BINS:
            return True, f"proxychains_conf_write:{cmd_base}"
        if cmd_base in ("sed", "perl"):
            if any(a == "-i" or a.startswith("-i") or a == "--in-place" for a in args):
                return True, f"proxychains_conf_inplace_edit:{cmd_base}"
        if cmd_base in ("vim", "vi", "nano", "ed", "ex"):
            return True, f"proxychains_conf_editor:{cmd_base}"

    return False, ""


def _split_shell_statements(script: str) -> list[str]:
    """Split shell text into unquoted statements while stripping comments and preserving command substitutions."""
    stmts: list[str] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    escaped = False
    i = 0
    n = len(script)
    while i < n:
        ch = script[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_sq:
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
            i += 1
            continue
        if not in_sq:
            # Consume balanced $(...) atomically (works both unquoted and inside double quotes)
            if ch == "$" and i + 1 < n and script[i + 1] == "(":
                buf.append("$(")
                i += 2
                depth = 1
                sub_sq = False
                sub_dq = False
                while i < n and depth > 0:
                    sc = script[i]
                    if sc == "\\" and not sub_sq and i + 1 < n:
                        buf.append(script[i : i + 2])
                        i += 2
                        continue
                    if sc == "'" and not sub_dq:
                        sub_sq = not sub_sq
                    elif sc == '"' and not sub_sq:
                        sub_dq = not sub_dq
                    elif not sub_sq and not sub_dq:
                        if sc == "(":
                            depth += 1
                        elif sc == ")":
                            depth -= 1
                    buf.append(sc)
                    i += 1
                continue
            # Consume backtick substitution `...` atomically
            if ch == "`":
                buf.append("`")
                i += 1
                while i < n:
                    sc = script[i]
                    if sc == "\\" and i + 1 < n:
                        buf.append(script[i : i + 2])
                        i += 2
                        continue
                    buf.append(sc)
                    i += 1
                    if sc == "`":
                        break
                continue
        if not in_sq and not in_dq:
            if ch == "#" and (not buf or buf[-1].isspace()):
                # Skip shell comment to end of line
                while i < n and script[i] != "\n":
                    i += 1
                continue
            if ch in (";", "\n"):
                s = "".join(buf).strip()
                if s:
                    stmts.append(s)
                buf.clear()
                i += 1
                continue
            if ch in ("&", "|"):
                if i + 1 < n and script[i + 1] == ch:
                    s = "".join(buf).strip()
                    if s:
                        stmts.append(s)
                    buf.clear()
                    i += 2
                    continue
                if ch == "|" or (ch == "&" and (i == 0 or script[i - 1] not in (">", "<"))):
                    s = "".join(buf).strip()
                    if s:
                        stmts.append(s)
                    buf.clear()
                    i += 1
                    continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        stmts.append(tail)
    return stmts


def _tokenize_shell_statement(stmt: str) -> list[str]:
    """POSIX-style shell tokenizer that keeps complete $(...) and `...` as atomic tokens (F-142)."""
    tokens: list[str] = []
    buf: list[str] = []
    has_token = False
    in_sq = False
    in_dq = False
    i = 0
    n = len(stmt)
    while i < n:
        ch = stmt[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            else:
                buf.append(ch)
            i += 1
            continue
        if in_dq:
            if ch == '"':
                in_dq = False
                i += 1
                continue
            if ch == "\\" and i + 1 < n:
                nxt = stmt[i + 1]
                if nxt in ('"', "\\", "$", "`", "\n"):
                    buf.append(nxt)
                else:
                    buf.append("\\")
                    buf.append(nxt)
                i += 2
                continue
            if ch == "$" and i + 1 < n and stmt[i + 1] == "(":
                buf.append("$(")
                i += 2
                depth = 1
                sub_sq = False
                sub_dq = False
                while i < n and depth > 0:
                    sc = stmt[i]
                    if sc == "\\" and not sub_sq and i + 1 < n:
                        buf.append(stmt[i : i + 2])
                        i += 2
                        continue
                    if sc == "'" and not sub_dq:
                        sub_sq = not sub_sq
                    elif sc == '"' and not sub_sq:
                        sub_dq = not sub_dq
                    elif not sub_sq and not sub_dq:
                        if sc == "(":
                            depth += 1
                        elif sc == ")":
                            depth -= 1
                    buf.append(sc)
                    i += 1
                if depth != 0:
                    raise ValueError("unclosed command substitution inside double quotes")
                continue
            if ch == "`":
                buf.append("`")
                i += 1
                closed = False
                while i < n:
                    sc = stmt[i]
                    if sc == "\\" and i + 1 < n:
                        buf.append(stmt[i : i + 2])
                        i += 2
                        continue
                    buf.append(sc)
                    i += 1
                    if sc == "`":
                        closed = True
                        break
                if not closed:
                    raise ValueError("unclosed backtick substitution inside double quotes")
                continue
            buf.append(ch)
            i += 1
            continue

        # Unquoted state
        if ch.isspace():
            if has_token:
                tokens.append("".join(buf))
                buf.clear()
                has_token = False
            i += 1
            continue
        has_token = True
        if ch == "\\":
            if i + 1 < n:
                buf.append(stmt[i + 1])
                i += 2
            else:
                buf.append("\\")
                i += 1
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch == "$" and i + 1 < n and stmt[i + 1] == "(":
            buf.append("$(")
            i += 2
            depth = 1
            sub_sq = False
            sub_dq = False
            while i < n and depth > 0:
                sc = stmt[i]
                if sc == "\\" and not sub_sq and i + 1 < n:
                    buf.append(stmt[i : i + 2])
                    i += 2
                    continue
                if sc == "'" and not sub_dq:
                    sub_sq = not sub_sq
                elif sc == '"' and not sub_sq:
                    sub_dq = not sub_dq
                elif not sub_sq and not sub_dq:
                    if sc == "(":
                        depth += 1
                    elif sc == ")":
                        depth -= 1
                buf.append(sc)
                i += 1
            if depth != 0:
                raise ValueError("unclosed command substitution")
            continue
        if ch == "`":
            buf.append("`")
            i += 1
            closed = False
            while i < n:
                sc = stmt[i]
                if sc == "\\" and i + 1 < n:
                    buf.append(stmt[i : i + 2])
                    i += 2
                    continue
                buf.append(sc)
                i += 1
                if sc == "`":
                    closed = True
                    break
            if not closed:
                raise ValueError("unclosed backtick substitution")
            continue
        buf.append(ch)
        i += 1

    if in_sq or in_dq:
        raise ValueError("unbalanced shell quote")
    if has_token:
        tokens.append("".join(buf))
    return tokens


def _extract_cmd_substitutions(script: str) -> list[str]:
    """Extract inner texts of $(...) and `...` outside single quotes."""
    found: list[str] = []
    in_sq = False
    escaped = False
    i = 0
    n = len(script)
    while i < n:
        ch = script[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_sq:
            escaped = True
            i += 1
            continue
        if ch == "'":
            in_sq = not in_sq
            i += 1
            continue
        if not in_sq:
            if ch == "$" and i + 1 < n and script[i + 1] == "(":
                depth = 1
                j = i + 2
                while j < n and depth > 0:
                    if script[j] == "(" and script[j - 1] != "\\":
                        depth += 1
                    elif script[j] == ")" and script[j - 1] != "\\":
                        depth -= 1
                    j += 1
                inner = script[i + 2 : j - 1].strip()
                if inner:
                    found.append(inner)
                i = j
                continue
            if ch == "`":
                j = i + 1
                while j < n and script[j] != "`":
                    if script[j] == "\\" and j + 1 < n:
                        j += 2
                    else:
                        j += 1
                inner = script[i + 1 : j].strip()
                if inner:
                    found.append(inner)
                i = j + 1
                continue
        i += 1
    return found


_HEREDOC_PYTHON_RE = re.compile(
    r"(?ms)^[ \t]*(?:[^\n;|&]*\b)?python3?(?:\.\d+)?\b[^\n]*<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?[ \t]*\n(.*?)\n[ \t]*\1[ \t]*$"
)
_REDIR_PROXYCHAINS_RE = re.compile(r"(?i)(?:>>?|>\|)\s*['\"]?[^\s;|&'\"]*proxychains(?:4)?\.conf['\"]?")


def _check_bash_shared_tunnel_mutation(command: str, _depth: int = 0) -> tuple[bool, str]:
    """Lexical statement/argv-level shared-tunnel guard for bash_exec (F-132 + F-139)."""
    if not command or _depth > 4:
        return False, ""

    # 1. Check python heredoc bodies via AST parser
    for hm in _HEREDOC_PYTHON_RE.finditer(command):
        blocked, why = _check_python_shared_tunnel_mutation(hm.group(2))
        if blocked:
            return True, f"heredoc_python:{why}"

    # 2. Recursively inspect $(...) and `...` substitutions
    for sub in _extract_cmd_substitutions(command):
        blocked, why = _check_bash_shared_tunnel_mutation(sub, _depth=_depth + 1)
        if blocked:
            return True, f"cmd_subst:{why}"

    # 3. Inspect every top-level unquoted statement (tracking simple shell variable assignments)
    shell_vars: dict[str, str] = {}
    for stmt in _split_shell_statements(command):
        if _REDIR_PROXYCHAINS_RE.search(stmt):
            return True, "proxychains_conf_redirect"
        try:
            tokens = _tokenize_shell_statement(stmt)
        except ValueError:
            # Unbalanced quotes/substitutions: strip quotes/escapes and fail-closed if tunnel hints appear
            norm_stmt = stmt.replace("\\", "").replace('"', "").replace("'", "")
            if _TUNNEL_FAIL_CLOSED_HINT_RE.search(norm_stmt):
                return True, "malformed_shell_tunnel_hint"
            tokens = norm_stmt.split()
        # Strip bare shell redirection tokens (> file, 2>&1) from argv before checking command
        clean_tokens: list[str] = []
        skip_next = False
        for tok in tokens:
            if skip_next:
                skip_next = False
                continue
            if tok in (">", ">>", "<", "1>", "2>", "&>", "1>>", "2>>"):
                skip_next = True
                continue
            if re.match(r"^(?:\d?>{1,2}|&>)", tok):
                if _PROXYCHAINS_CONF_RE.search(tok):
                    return True, "proxychains_conf_redirect"
                continue
            clean_tokens.append(tok)

        # Record pure variable assignments (e.g. CMD=ssh; export CMD=$(which ssh); CMD+=h)
        if clean_tokens:
            assign_slice = clean_tokens[1:] if clean_tokens[0] in ("export", "local", "declare", "readonly") else clean_tokens
            if assign_slice and all(_SHELL_VAR_ASSIGN_OP_RE.match(t) for t in assign_slice):
                for t in assign_slice:
                    m_var = _SHELL_VAR_ASSIGN_OP_RE.match(t)
                    if m_var:
                        vname, op, vval = m_var.group(1), m_var.group(2), m_var.group(3)
                        if op == "+=":
                            shell_vars[vname] = shell_vars.get(vname, "") + vval
                        else:
                            shell_vars[vname] = vval
                continue

        # Also capture leading inline env assignments for this statement only
        stmt_vars = dict(shell_vars)
        for t in clean_tokens:
            m_env = _SHELL_VAR_ASSIGN_OP_RE.match(t)
            if not m_env:
                break
            vname, op, vval = m_env.group(1), m_env.group(2), m_env.group(3)
            stmt_vars[vname] = (stmt_vars.get(vname, "") + vval) if op == "+=" else vval

        blocked, why = _check_argv_shared_tunnel_mutation(clean_tokens, shell_vars=stmt_vars, _depth=_depth)
        if blocked:
            return True, why

    return False, ""


def _fold_py_str(node: ast.AST, str_env: dict[str, str]) -> str | None:
    """Fold constant Python string expressions (literals, +, join, f-strings, simple Name lookups)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and node.id in str_env:
        return str_env[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _fold_py_str(node.left, str_env)
        right = _fold_py_str(node.right, str_env)
        if left is not None and right is not None:
            return left + right
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                s = _fold_py_str(val.value, str_env)
                if s is None:
                    return None
                parts.append(s)
            else:
                return None
        return "".join(parts)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        attr = node.func.attr
        if attr == "join" and len(node.args) == 1:
            sep = _fold_py_str(node.func.value, str_env)
            seq = _fold_py_str_list(node.args[0], str_env, {})
            if sep is not None and seq is not None:
                return sep.join(seq)
        if attr in ("strip", "lstrip", "rstrip", "lower", "upper") and not node.args:
            base = _fold_py_str(node.func.value, str_env)
            if base is not None:
                return str(getattr(base, attr)())
    return None


def _fold_py_str_list(
    node: ast.AST,
    str_env: dict[str, str],
    list_env: dict[str, list[str]],
) -> list[str] | None:
    """Fold constant Python list/tuple of strings (including + concatenation and Name lookups)."""
    if isinstance(node, ast.Name) and node.id in list_env:
        return list(list_env[node.id])
    if isinstance(node, (ast.List, ast.Tuple)):
        out: list[str] = []
        for el in node.elts:
            s = _fold_py_str(el, str_env)
            if s is None:
                return None
            out.append(s)
        return out
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _fold_py_str_list(node.left, str_env, list_env)
        right = _fold_py_str_list(node.right, str_env, list_env)
        if left is not None and right is not None:
            return left + right
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "split"
        and not node.args
    ):
        base = _fold_py_str(node.func.value, str_env)
        if base is not None:
            return base.split()
    return None


def _py_call_name(func: ast.AST) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        parent = _py_call_name(func.value)
        return f"{parent}.{func.attr}" if parent else func.attr
    return ""


_PY_SUBPROCESS_FUNCS: frozenset[str] = frozenset(
    {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
        "run",
        "Popen",
        "call",
        "check_call",
        "check_output",
    }
)
_PY_OS_SHELL_FUNCS: frozenset[str] = frozenset({"os.system", "os.popen", "system", "popen"})
_PY_OS_EXEC_LIST_FUNCS: frozenset[str] = frozenset(
    {"os.execv", "os.execve", "os.execvp", "os.execvpe", "execv", "execve", "execvp", "execvpe"}
)
_PY_OS_EXEC_VARARGS_FUNCS: frozenset[str] = frozenset(
    {"os.execl", "os.execle", "os.execlp", "os.execlpe", "execl", "execle", "execlp", "execlpe"}
)
_PY_ASYNCIO_EXEC_FUNCS: frozenset[str] = frozenset(
    {"asyncio.create_subprocess_exec", "create_subprocess_exec"}
)
_PY_ASYNCIO_SHELL_FUNCS: frozenset[str] = frozenset(
    {"asyncio.create_subprocess_shell", "create_subprocess_shell"}
)
_PY_DYNAMIC_TUNNEL_SIGNAL_RE = re.compile(
    r"(?i)\b(?:ssh|chisel|frpc|frps|gost|ligolo|sshuttle|socat|ngrok|iptables|ip6tables|nft|proxychains)\b"
)
_PY_DYNAMIC_FORWARD_SPEC_RE = re.compile(
    r"(?i)(?:dynamicforward|localforward|remoteforward"
    r"|(?<!\w)-D\s*\d{2,5}\b"
    r"|(?<!\w)-[LR]\s*\d{2,5}:[^\s:]+:\d{1,5}\b)"
)
_PY_MUTATING_METHODS: frozenset[str] = frozenset(
    {"append", "extend", "insert", "pop", "remove", "clear", "reverse", "sort", "__setitem__", "update", "setdefault"}
)


def _extract_root_name(node: ast.AST) -> str | None:
    """Return the root ast.Name identifier for simple Name / Subscript chains (e.g. lst[0] -> 'lst')."""
    cur = node
    while isinstance(cur, ast.Subscript):
        cur = cur.value
    if isinstance(cur, ast.Name):
        return cur.id
    return None


def _collect_str_constants(node: ast.AST) -> list[str]:
    return [n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def _has_python_dynamic_tunnel_signal(code: str, folded_blob: str, mutated_concat_blobs: list[str]) -> bool:
    """Return True if dynamic/mutated Python exec code contains tunnel binary or unambiguous forward-spec signals."""
    if _PY_DYNAMIC_TUNNEL_SIGNAL_RE.search(folded_blob) or _PY_DYNAMIC_TUNNEL_SIGNAL_RE.search(code):
        return True
    if _PY_DYNAMIC_FORWARD_SPEC_RE.search(folded_blob) or _PY_DYNAMIC_FORWARD_SPEC_RE.search(code):
        return True
    for blob in mutated_concat_blobs:
        if _PY_DYNAMIC_TUNNEL_SIGNAL_RE.search(blob) or _PY_DYNAMIC_FORWARD_SPEC_RE.search(blob):
            return True
    return False


def _check_python_shared_tunnel_mutation(code: str) -> tuple[bool, str]:
    """AST-based parameter-level shared-tunnel guard for python_exec (F-132 + F-139 + F-142)."""
    if not code or not code.strip():
        return False, ""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        if _TUNNEL_FAIL_CLOSED_HINT_RE.search(code):
            return True, "python_syntax_error_tunnel_hint"
        return False, ""

    # Pass 0 (F-142): Pre-scan mutated/reassigned variables so stale snapshots NEVER leak into str_env/list_env
    assign_counts: dict[str, int] = {}
    mutated_names: set[str] = set()
    var_fragments: dict[str, list[str]] = {}
    alias_edges: list[tuple[str, str]] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            frags = _collect_str_constants(node.value)
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    assign_counts[tgt.id] = assign_counts.get(tgt.id, 0) + 1
                    if frags:
                        var_fragments.setdefault(tgt.id, []).extend(frags)
                    if isinstance(node.value, ast.Name):
                        alias_edges.append((tgt.id, node.value.id))
                elif isinstance(tgt, ast.Subscript):
                    root = _extract_root_name(tgt)
                    if root:
                        mutated_names.add(root)
                        if frags:
                            var_fragments.setdefault(root, []).extend(frags)
                elif isinstance(tgt, (ast.Tuple, ast.List)):
                    for elt in tgt.elts:
                        if isinstance(elt, ast.Name):
                            mutated_names.add(elt.id)
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.target, ast.Name):
                assign_counts[node.target.id] = assign_counts.get(node.target.id, 0) + 1
                if node.value is not None:
                    frags = _collect_str_constants(node.value)
                    if frags:
                        var_fragments.setdefault(node.target.id, []).extend(frags)
                    if isinstance(node.value, ast.Name):
                        alias_edges.append((node.target.id, node.value.id))
            elif isinstance(node.target, ast.Subscript):
                root = _extract_root_name(node.target)
                if root:
                    mutated_names.add(root)
        elif isinstance(node, ast.AugAssign):
            root = _extract_root_name(node.target)
            if root:
                mutated_names.add(root)
                frags = _collect_str_constants(node.value)
                if frags:
                    var_fragments.setdefault(root, []).extend(frags)
        elif isinstance(node, ast.Delete):
            for tgt in node.targets:
                root = _extract_root_name(tgt)
                if root:
                    mutated_names.add(root)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in _PY_MUTATING_METHODS:
                root = _extract_root_name(node.func.value)
                if root:
                    mutated_names.add(root)
                    frags = [s for a in node.args for s in _collect_str_constants(a)]
                    if frags:
                        var_fragments.setdefault(root, []).extend(frags)

    for vname, cnt in assign_counts.items():
        if cnt >= 2:
            mutated_names.add(vname)

    # Propagate mutation taint across simple Name=Name alias assignments (e.g. alias = lst; alias.append("-D"))
    changed = True
    while changed:
        changed = False
        for lhs, rhs in alias_edges:
            if lhs in mutated_names and rhs not in mutated_names:
                mutated_names.add(rhs)
                changed = True
            elif rhs in mutated_names and lhs not in mutated_names:
                mutated_names.add(lhs)
                changed = True

    mutated_concat_blobs: list[str] = []
    for vname in mutated_names:
        frags = var_fragments.get(vname)
        if frags:
            mutated_concat_blobs.append("".join(frags))
            mutated_concat_blobs.append(" ".join(frags))

    # Pass 1: Collect import aliases & constant-fold immutable string/list assignments (2 passes for chained refs)
    alias_map: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for al in node.names:
                alias_map[al.asname or al.name] = al.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for al in node.names:
                alias_map[al.asname or al.name] = f"{node.module}.{al.name}"

    def _resolve_call_name(func: ast.AST) -> str:
        raw = _py_call_name(func)
        if not raw:
            return ""
        head, sep, tail = raw.partition(".")
        if head in alias_map:
            return f"{alias_map[head]}{sep}{tail}" if sep else alias_map[head]
        return raw

    str_env: dict[str, str] = {}
    list_env: dict[str, list[str]] = {}
    all_folded_strings: list[str] = []

    for _pass in range(2):
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                var_name = node.targets[0].id
                if var_name in mutated_names:
                    continue
                s_val = _fold_py_str(node.value, str_env)
                if s_val is not None:
                    str_env[var_name] = s_val
                    all_folded_strings.append(s_val)
                else:
                    l_val = _fold_py_str_list(node.value, str_env, list_env)
                    if l_val is not None:
                        list_env[var_name] = l_val
                        all_folded_strings.extend(l_val)
            elif (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.value is not None
            ):
                var_name = node.target.id
                if var_name in mutated_names:
                    continue
                s_val = _fold_py_str(node.value, str_env)
                if s_val is not None:
                    str_env[var_name] = s_val
                    all_folded_strings.append(s_val)
                else:
                    l_val = _fold_py_str_list(node.value, str_env, list_env)
                    if l_val is not None:
                        list_env[var_name] = l_val
                        all_folded_strings.extend(l_val)
            elif _pass == 0 and isinstance(node, ast.Constant) and isinstance(node.value, str):
                all_folded_strings.append(node.value)

    folded_blob = " ".join(all_folded_strings)

    # Pass 2: Inspect all Call nodes for subprocess/os/asyncio/file-write mutations
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        cname = _resolve_call_name(node.func)

        # File writes to proxychains*.conf
        if cname == "open" or cname.endswith(".open"):
            if node.args:
                p_str = _fold_py_str(node.args[0], str_env)
                mode_arg = node.args[1] if len(node.args) >= 2 else next(
                    (kw.value for kw in node.keywords if kw.arg == "mode"), None
                )
                mode_s = _fold_py_str(mode_arg, str_env) if mode_arg is not None else "r"
                if p_str and _PROXYCHAINS_CONF_RE.search(p_str) and (
                    mode_s is None or any(ch in mode_s for ch in ("w", "a", "x", "+"))
                ):
                    return True, "python_proxychains_conf_write"
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("write_text", "write_bytes"):
            # Path("/etc/proxychains.conf").write_text(...)
            target_obj = node.func.value
            p_cand = _fold_py_str(target_obj, str_env)
            if p_cand is None and isinstance(target_obj, ast.Call) and target_obj.args:
                p_cand = _fold_py_str(target_obj.args[0], str_env)
            if p_cand and _PROXYCHAINS_CONF_RE.search(p_cand):
                return True, "python_path_proxychains_write"
        if cname in ("shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.move") and len(node.args) >= 2:
            dst_s = _fold_py_str(node.args[1], str_env)
            if dst_s and _PROXYCHAINS_CONF_RE.search(dst_s):
                return True, f"python_shutil_proxychains_write:{cname}"

        # subprocess.*
        if cname in _PY_SUBPROCESS_FUNCS:
            cmd_node = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "args"), None)
            if cmd_node is None:
                continue
            s_cmd = _fold_py_str(cmd_node, str_env)
            if s_cmd is not None:
                blocked, why = _check_bash_shared_tunnel_mutation(s_cmd)
                if blocked:
                    return True, f"python_{cname}:{why}"
                continue
            l_cmd = _fold_py_str_list(cmd_node, str_env, list_env)
            if l_cmd is not None:
                blocked, why = _check_argv_shared_tunnel_mutation(l_cmd)
                if blocked:
                    return True, f"python_{cname}:{why}"
                continue
            # Unresolvable/mutated dynamic subprocess call -> fail-closed if tunnel hints exist in code
            if _has_python_dynamic_tunnel_signal(code, folded_blob, mutated_concat_blobs):
                return True, f"python_dynamic_subprocess_fail_closed:{cname}"

        # os.system / os.popen / asyncio.create_subprocess_shell
        if cname in _PY_OS_SHELL_FUNCS or cname in _PY_ASYNCIO_SHELL_FUNCS:
            if not node.args:
                continue
            s_cmd = _fold_py_str(node.args[0], str_env)
            if s_cmd is not None:
                blocked, why = _check_bash_shared_tunnel_mutation(s_cmd)
                if blocked:
                    return True, f"python_{cname}:{why}"
                continue
            if _has_python_dynamic_tunnel_signal(code, folded_blob, mutated_concat_blobs):
                return True, f"python_dynamic_shell_fail_closed:{cname}"

        # os.execv* (file, argv_list)
        if cname in _PY_OS_EXEC_LIST_FUNCS:
            bin_s = _fold_py_str(node.args[0], str_env) if len(node.args) >= 1 else None
            argv_l = _fold_py_str_list(node.args[1], str_env, list_env) if len(node.args) >= 2 else None
            if argv_l is not None:
                eff_argv = [bin_s, *argv_l[1:]] if (bin_s and argv_l) else (argv_l or ([bin_s] if bin_s else []))
                blocked, why = _check_argv_shared_tunnel_mutation(eff_argv)
                if blocked:
                    return True, f"python_{cname}:{why}"
                continue
            if _has_python_dynamic_tunnel_signal(code, folded_blob, mutated_concat_blobs):
                return True, f"python_dynamic_exec_fail_closed:{cname}"

        # os.execl* / asyncio.create_subprocess_exec(prog, arg1, arg2, ...)
        if cname in _PY_OS_EXEC_VARARGS_FUNCS or cname in _PY_ASYNCIO_EXEC_FUNCS:
            folded_args: list[str] = []
            all_resolved = True
            for a in node.args:
                s = _fold_py_str(a, str_env)
                if s is None:
                    all_resolved = False
                    break
                folded_args.append(s)
            if all_resolved and folded_args:
                if cname in _PY_OS_EXEC_VARARGS_FUNCS and len(folded_args) >= 2:
                    # execl(path, arg0, arg1, ...) -> replace arg0 with path
                    eff_argv = [folded_args[0], *folded_args[2:]]
                else:
                    eff_argv = folded_args
                blocked, why = _check_argv_shared_tunnel_mutation(eff_argv)
                if blocked:
                    return True, f"python_{cname}:{why}"
                continue
            if _has_python_dynamic_tunnel_signal(code, folded_blob, mutated_concat_blobs):
                return True, f"python_dynamic_exec_fail_closed:{cname}"

        # eval / exec with tunnel signals -> fail-closed
        if cname in ("eval", "exec"):
            if _has_python_dynamic_tunnel_signal(code, folded_blob, mutated_concat_blobs):
                return True, f"python_dynamic_{cname}_fail_closed"

    return False, ""


def _check_shared_tunnel_mutation(tool_name: str, tool_args: dict[str, Any]) -> tuple[bool, str]:
    """Unified dispatcher for Campaign branch shared-tunnel mutation guard (F-132 + F-139)."""
    if tool_name == "bash_exec":
        return _check_bash_shared_tunnel_mutation(str(tool_args.get("command") or ""))
    if tool_name == "python_exec":
        return _check_python_shared_tunnel_mutation(str(tool_args.get("code") or ""))
    return False, ""


def _compute_multi_flag_multiplier(
    budget_cfg: Any,
    *,
    total_flags: int = 1,
    multi_flag_detected: bool = False,
) -> float:
    fn = getattr(_budget_mod, "compute_multi_flag_multiplier", None)
    if callable(fn):
        return float(
            fn(
                budget_cfg,
                total_flags=total_flags,
                multi_flag_detected=multi_flag_detected,
            )
        )
    max_mult = float(getattr(budget_cfg, "multi_flag_max_multiplier", 6.0) or 6.0)
    base_mult = float(getattr(budget_cfg, "multi_flag_step_multiplier", 3.0) or 3.0)
    eff_total = max(1, int(total_flags or 1))
    if eff_total > 1:
        return float(min(max_mult, max(1.0, float(eff_total))))
    if multi_flag_detected:
        return float(min(max_mult, max(1.0, base_mult)))
    return 1.0


def _resolve_context_thresholds(settings: Settings, tier: ModelTier = "fast") -> dict[str, int]:
    fn = getattr(_settings_mod, "resolve_context_thresholds", None)
    if callable(fn):
        raw = fn(settings, tier)
        if isinstance(raw, dict):
            return {
                "archive_max_tokens": int(
                    raw["archive_max_tokens"]
                    if raw.get("archive_max_tokens") is not None
                    else (
                        raw["max_est_tokens"]
                        if raw.get("max_est_tokens") is not None
                        else getattr(settings.budget, "context_archive_max_tokens", 160000)
                    )
                ),
                "low_watermark_tokens": int(
                    raw["low_watermark_tokens"]
                    if raw.get("low_watermark_tokens") is not None
                    else (
                        raw["archive_low_watermark_tokens"]
                        if raw.get("archive_low_watermark_tokens") is not None
                        else getattr(settings.budget, "context_archive_low_watermark_tokens", 100000)
                    )
                ),
                "keep_recent_turns": int(
                    raw["keep_recent_turns"]
                    if raw.get("keep_recent_turns") is not None
                    else (
                        raw["archive_keep_recent_turns"]
                        if raw.get("archive_keep_recent_turns") is not None
                        else getattr(settings.budget, "context_archive_keep_recent_turns", 8)
                    )
                ),
                "chap_token_threshold": int(
                    raw["chap_token_threshold"]
                    if raw.get("chap_token_threshold") is not None
                    else getattr(settings.budget, "chap_token_threshold", 220000)
                ),
            }
    return {
        "archive_max_tokens": int(getattr(settings.budget, "context_archive_max_tokens", 160000) or 160000),
        "low_watermark_tokens": int(
            getattr(settings.budget, "context_archive_low_watermark_tokens", 100000) or 100000
        ),
        "keep_recent_turns": int(getattr(settings.budget, "context_archive_keep_recent_turns", 8) or 8),
        "chap_token_threshold": int(getattr(settings.budget, "chap_token_threshold", 220000) or 220000),
    }


def _wrap_untrusted_tool_output(tool_name: str, text: str, *, nonce: str) -> str:
    fn = getattr(_tools_base_mod, "wrap_untrusted_tool_output", None)
    if callable(fn):
        return str(fn(tool_name, text, nonce=nonce))
    return text


SUBAGENT_SYSTEM_PROMPT = (
    "You are a focused read-only verification and audit subagent of Tihu-Agent. "
    "Use only the provided tools to investigate the narrow task given by the parent solver. "
    "Do not speculate; return a concise, evidence-backed summary as soon as the task is answered."
)


def build_subagent_contract(
    objective: str,
    *,
    scope_bounds: list[str] | None = None,
    evidence_rules: list[str] | None = None,
    stop_conditions: list[str] | None = None,
) -> str:
    """Build the unified 4-section subagent contract prompt block."""
    bounds = [str(s).strip() for s in (scope_bounds or []) if str(s).strip()] or [
        "Operate strictly inside the assigned target scope and tool allowlist."
    ]
    rules = [str(s).strip() for s in (evidence_rules or []) if str(s).strip()] or [
        "Cite only verbatim tool outputs and include evidence_ref for verified claims."
    ]
    stops = [str(s).strip() for s in (stop_conditions or []) if str(s).strip()] or [
        "Stop immediately once objective is verified, ruled out, or tool budget is reached."
    ]
    lines = [
        "## Objective",
        str(objective or "").strip() or "Complete the assigned narrow verification task.",
        "",
        "## Scope Bounds",
        *[f"- {b}" for b in bounds],
        "",
        "## Evidence Rules",
        *[f"- {r}" for r in rules],
        "",
        "## Stop Conditions",
        *[f"- {s}" for s in stops],
    ]
    return "\n".join(lines)


SubagentStatus = Literal[
    "completed",
    "completed_wrapup",
    "inconclusive",
    "timeout",
    "cancelled",
    "budget_exhausted",
]


class SubagentResult(BaseModel):
    """Compact conclusion returned to the main SolverLoop without polluting main history."""

    ok: bool
    status: SubagentStatus = "completed"
    conclusion: str
    steps_used: int = 0
    tool_calls_count: int = 0
    cost_usd: float = 0.0
    full_log_path: str | None = None


class SubagentWorker:
    """Runs a short, isolated ReAct loop with a restricted tool subset."""

    def __init__(
        self,
        *,
        settings: Settings,
        llm_router: LLMRouter,
        tools: list[BaseTool],
        budget: BudgetTracker | None = None,
        logger: TraceLogger | None = None,
        tool_call_budget: int | None = None,
        grace_wrapup_steps: int = 5,
    ) -> None:
        self.settings = settings
        self.llm_router = llm_router
        self.registry = ToolRegistry(tools)
        self.registry.freeze_schemas()
        self.budget = budget or BudgetTracker()
        self.logger = logger
        self.tool_call_budget: int | None = (
            max(25, min(40, int(tool_call_budget))) if tool_call_budget is not None else None
        )
        self.grace_wrapup_steps: int = max(0, int(grace_wrapup_steps))
        self._broker: Any = None
        self._lease_manager: Any = None

    def bind_challenge_scope(self, challenge_id: str, generation: int = 0) -> None:
        """Bind stateful tools inside SubagentWorker to active challenge scope."""
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_challenge_scope") and callable(getattr(tobj, "bind_challenge_scope")):
                tobj.bind_challenge_scope(challenge_id, generation)

    def clear_scope(self, challenge_id: str | None = None) -> None:
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "clear_scope") and callable(getattr(tobj, "clear_scope")):
                tobj.clear_scope(challenge_id)

    def bind_scripts_dir_getter(self, getter: Any) -> None:
        """Forward per-challenge solve_scripts directory getter to inner tools."""
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_scripts_dir_getter") and callable(getattr(tobj, "bind_scripts_dir_getter")):
                tobj.bind_scripts_dir_getter(getter)

    def bind_blackboard_getter(self, getter: Any) -> None:
        """Forward active Blackboard getter to inner tools."""
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_blackboard_getter") and callable(getattr(tobj, "bind_blackboard_getter")):
                tobj.bind_blackboard_getter(getter)

    def bind_challenge_getter(self, getter: Any) -> None:
        """Forward active challenge_id getter to inner tools."""
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_challenge_getter") and callable(getattr(tobj, "bind_challenge_getter")):
                tobj.bind_challenge_getter(getter)

    def bind_category_getter(self, getter: Any) -> None:
        """Forward active effective category getter to inner tools."""
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_category_getter") and callable(getattr(tobj, "bind_category_getter")):
                tobj.bind_category_getter(getter)

    def bind_cwd_getter(self, getter: Any) -> None:
        """Forward per-challenge working directory getter to inner tools."""
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_cwd_getter") and callable(getattr(tobj, "bind_cwd_getter")):
                tobj.bind_cwd_getter(getter)

    def bind_target_health(self, monitor: Any) -> None:
        """Forward TargetHealthMonitor (or scoped proxy) to inner tools."""
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_target_health") and callable(getattr(tobj, "bind_target_health")):
                tobj.bind_target_health(monitor)

    def bind_peer_blocked_ips_getter(self, getter: Any) -> None:
        """Forward peer challenge blocked IP getter to inner tools."""
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_peer_blocked_ips_getter") and callable(
                getattr(tobj, "bind_peer_blocked_ips_getter")
            ):
                tobj.bind_peer_blocked_ips_getter(getter)

    def bind_broker(self, broker: Any) -> None:
        """Bind optional InternalTypedBroker and forward to duck-typed inner tools."""
        self._broker = broker
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_broker") and callable(getattr(tobj, "bind_broker")):
                tobj.bind_broker(broker)

    def bind_lease_manager(self, lease_manager: Any) -> None:
        """Bind optional IntentLeaseManager and forward to duck-typed inner tools."""
        self._lease_manager = lease_manager
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_lease_manager") and callable(getattr(tobj, "bind_lease_manager")):
                tobj.bind_lease_manager(lease_manager)

    @staticmethod
    def _synthesize_wrapup_fallback(
        messages: list[dict[str, Any]],
        *,
        capped_steps: int,
        last_text: str,
    ) -> str:
        snippets: list[str] = []
        for msg in reversed(messages):
            if msg.get("role") != "tool":
                continue
            raw_content = str(msg.get("content") or "").strip()
            if not raw_content:
                continue
            compact = " ".join(raw_content.split())
            snippets.append(compact[:500])
            if len(snippets) >= 3:
                break
        snippets.reverse()
        parts: list[str] = [f"[Subagent wrapup fallback | max_steps={capped_steps}]"]
        if last_text:
            parts.append(f"Last note: {last_text[:400]}")
        if snippets:
            parts.append("Recent tool outputs:")
            for i, snip in enumerate(snippets, 1):
                parts.append(f"{i}. {snip}")
        else:
            parts.append("No non-empty tool output captured before wrapup.")
        return "\n".join(parts)

    async def run_task(
        self,
        *,
        task: str,
        challenge_id: str = "subagent",
        context: str = "",
        tier: ModelTier = "fast",
        max_steps: int = 6,
        timeout_sec: float | None = None,
        log_dir: Path | None = None,
        step_limit_override: int | None = None,
        state_growth_fn: Any = None,
    ) -> SubagentResult:
        """Execute an isolated sub-task with parent budget, deadline, and strict result status."""
        capped_steps = max(1, min(int(max_steps), 12))
        deadline = (time.monotonic() + float(timeout_sec)) if timeout_sec is not None else None
        eff_tool_call_budget: int | None = self.tool_call_budget
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SUBAGENT_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    f"## Task\n{task.strip()}\n\n"
                    + (f"## Context\n{context.strip()}" if context.strip() else "")
                ).strip(),
            },
        ]
        tool_schemas = self.registry.openai_schemas()
        total_cost = 0.0
        tool_calls_count = 0
        steps_used = 0
        last_text = ""

        try:
            for step in range(1, capped_steps + 1):
                if deadline is not None and (deadline - time.monotonic()) <= 1.0:
                    summary, _, full_log = truncate_output(
                        f"Subagent deadline reached before step {step}/{capped_steps}. Last observation: "
                        + (last_text or "(none)"),
                        max_chars=MAX_TOOL_SUMMARY_CHARS,
                        log_dir=log_dir or self.settings.logs_dir,
                        tool_name="subagent",
                    )
                    return SubagentResult(
                        ok=False,
                        status="timeout",
                        conclusion=summary,
                        steps_used=steps_used,
                        tool_calls_count=tool_calls_count,
                        cost_usd=total_cost,
                        full_log_path=full_log,
                    )

                effective_step_limit = step_limit_override
                if effective_step_limit is None and self.settings.budget.solver_mode == "continuous":
                    effective_step_limit = int(self.settings.budget.continuous_challenge_max_steps)
                can_go, budget_reason = self.budget.can_continue_challenge(
                    challenge_id,
                    self.settings.budget,
                    step_limit_override=effective_step_limit,
                )
                if not can_go:
                    summary, _, full_log = truncate_output(
                        f"Subagent stopped due to budget limit ({budget_reason}). Last observation: "
                        + (last_text or "(none)"),
                        max_chars=MAX_TOOL_SUMMARY_CHARS,
                        log_dir=log_dir or self.settings.logs_dir,
                        tool_name="subagent",
                    )
                    return SubagentResult(
                        ok=False,
                        status="budget_exhausted",
                        conclusion=summary,
                        steps_used=steps_used,
                        tool_calls_count=tool_calls_count,
                        cost_usd=total_cost,
                        full_log_path=full_log,
                    )

                steps_used = step
                tier = "fast"
                worker_effort = getattr(self.settings.budget, "worker_reasoning_effort", "low")
                resp = await self.llm_router.chat(
                    tier="fast",
                    messages=messages,
                    tools=tool_schemas or None,
                    record_payload=False,
                    scope_key=f"{self.budget.run_clock.run_id}:{challenge_id}:subagent",
                    role="subagent",
                    challenge_id=challenge_id,
                    reasoning_effort=worker_effort,
                )
                if hasattr(self.budget, "record_round_trip"):
                    self.budget.record_round_trip(challenge_id)
                call_cost = 0.0
                if resp.receipts:
                    for rec in resp.receipts:
                        accepted, c_delta = self.budget.record_receipt(
                            self.settings, rec, challenge_id=challenge_id, tier="fast"
                        )
                        if accepted and c_delta is not None:
                            call_cost = round(call_cost + c_delta, 8)
                        elif not accepted and rec.cost_usd is not None:
                            call_cost = round(call_cost + float(rec.cost_usd), 8)
                else:
                    call_cost = self.budget.record_llm_usage(
                        self.settings,
                        challenge_id=challenge_id,
                        tier="fast",
                        prompt_tokens=resp.usage.prompt_tokens,
                        cached_tokens=resp.usage.cached_tokens,
                        completion_tokens=resp.usage.completion_tokens,
                        usage_known=resp.usage_known,
                        cache_known=resp.cache_known,
                        role="subagent",
                        model=resp.model,
                        reasoning_tokens=int(getattr(resp.usage, "reasoning_tokens", 0) or 0),
                    )
                total_cost = round(total_cost + call_cost, 8)
                if self.logger is not None:
                    self.logger.log_event(
                        "subagent_llm_call",
                        challenge_id=challenge_id,
                        model=resp.model,
                        tier="fast",
                        usage=build_usage_log_payload(resp, call_cost),
                        data={"step": step, "tools": [tc.name for tc in resp.tool_calls]},
                    )

                messages.append(resp.raw_assistant_message)
                current_text = (resp.content or "").strip()
                if current_text:
                    last_text = current_text

                if not resp.tool_calls:
                    if not current_text:
                        summary, _, full_log = truncate_output(
                            "Subagent returned an empty final response without verified conclusion.",
                            max_chars=MAX_TOOL_SUMMARY_CHARS,
                            log_dir=log_dir or self.settings.logs_dir,
                            tool_name="subagent",
                        )
                        return SubagentResult(
                            ok=False,
                            status="inconclusive",
                            conclusion=summary,
                            steps_used=steps_used,
                            tool_calls_count=tool_calls_count,
                            cost_usd=total_cost,
                            full_log_path=full_log,
                        )
                    summary, _, full_log = truncate_output(
                        current_text,
                        max_chars=MAX_TOOL_SUMMARY_CHARS,
                        log_dir=log_dir or self.settings.logs_dir,
                        tool_name="subagent",
                    )
                    return SubagentResult(
                        ok=True,
                        status="completed",
                        conclusion=summary,
                        steps_used=steps_used,
                        tool_calls_count=tool_calls_count,
                        cost_usd=total_cost,
                        full_log_path=full_log,
                    )

                async def _exec_one_sub(_pos: int, tc_item: Any) -> ToolResult:
                    tool = self.registry.get(tc_item.name)
                    if tool is None:
                        return ToolResult(
                            ok=False,
                            summary=f"Tool '{tc_item.name}' is not enabled in this subagent.",
                            error="tool_not_allowed",
                        )
                    exec_kwargs = dict(tc_item.arguments)
                    if deadline is not None:
                        rem = max(0.5, deadline - time.monotonic())
                        exec_kwargs.setdefault("timeout_sec", rem)
                    return await tool.safe_execute(
                        log_dir=log_dir or self.settings.logs_dir,
                        **exec_kwargs,
                    )

                _sub_parallel = max(1, int(getattr(self.settings.budget, "tool_parallelism", 1) or 1))
                sub_results, sub_wait_ms = await execute_tool_calls_two_phase(
                    resp.tool_calls,
                    _exec_one_sub,
                    max_parallel=_sub_parallel,
                )
                tool_calls_count += len(resp.tool_calls)
                if hasattr(self.budget, "record_tool_telemetry"):
                    self.budget.record_tool_telemetry(challenge_id, len(resp.tool_calls), sub_wait_ms)

                # Phase 2: strictly serial ordered post-processing
                for idx, tc in enumerate(resp.tool_calls):
                    res = sub_results[idx]
                    content = res.summary
                    if self._broker is not None and hasattr(self._broker, "scrub_secrets") and content:
                        try:
                            content = str(self._broker.scrub_secrets(content, challenge_id=challenge_id))
                        except Exception:
                            pass
                    if res.full_log_path and res.full_log_path not in content:
                        content += f"\n[full_log_path={res.full_log_path}]"
                    if idx == len(resp.tool_calls) - 1:
                        content += f"\n[Subagent step {step}/{capped_steps}]"
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "content": content,
                        }
                    )

                if (
                    eff_tool_call_budget is not None
                    and callable(state_growth_fn)
                ):
                    try:
                        if int(state_growth_fn() or 0) > 0:
                            eff_tool_call_budget = min(eff_tool_call_budget + 25, tool_calls_count + 40)
                    except Exception:
                        pass

                if step == capped_steps or (
                    eff_tool_call_budget is not None and tool_calls_count >= eff_tool_call_budget
                ):
                    deadline_ok = deadline is None or (deadline - time.monotonic()) > 1.0
                    wrap_can_go = False
                    if deadline_ok:
                        wrap_step_limit = step_limit_override
                        if wrap_step_limit is None and self.settings.budget.solver_mode == "continuous":
                            wrap_step_limit = int(self.settings.budget.continuous_challenge_max_steps)
                        wrap_can_go, _ = self.budget.can_continue_challenge(
                            challenge_id,
                            self.settings.budget,
                            step_limit_override=wrap_step_limit,
                        )
                    if deadline_ok and wrap_can_go:
                        try:
                            wrap_resp = await self.llm_router.chat(
                                tier=tier,
                                messages=messages
                                + [
                                    {
                                        "role": "user",
                                        "content": (
                                            "步数预算已用尽，禁止再调用工具，请基于已有工具输出直接给出"
                                            "结构化结论、已确认事实与下一步建议。"
                                        ),
                                    }
                                ],
                                tools=None,
                                reasoning_effort="low",
                                record_payload=False,
                                scope_key=f"{self.budget.run_clock.run_id}:{challenge_id}:subagent",
                                role="subagent",
                                challenge_id=challenge_id,
                            )
                            wrap_cost = 0.0
                            if wrap_resp.receipts:
                                for rec in wrap_resp.receipts:
                                    accepted, c_delta = self.budget.record_receipt(
                                        self.settings, rec, challenge_id=challenge_id, tier=tier
                                    )
                                    if accepted and c_delta is not None:
                                        wrap_cost = round(wrap_cost + c_delta, 8)
                                    elif not accepted and rec.cost_usd is not None:
                                        wrap_cost = round(wrap_cost + float(rec.cost_usd), 8)
                            else:
                                wrap_cost = self.budget.record_llm_usage(
                                    self.settings,
                                    challenge_id=challenge_id,
                                    tier=tier,
                                    prompt_tokens=wrap_resp.usage.prompt_tokens,
                                    cached_tokens=wrap_resp.usage.cached_tokens,
                                    completion_tokens=wrap_resp.usage.completion_tokens,
                                    usage_known=wrap_resp.usage_known,
                                    cache_known=wrap_resp.cache_known,
                                    role="subagent",
                                    model=wrap_resp.model,
                                )
                            total_cost = round(total_cost + wrap_cost, 8)
                            if self.logger is not None:
                                self.logger.log_event(
                                    "subagent_final_wrapup",
                                    challenge_id=challenge_id,
                                    model=wrap_resp.model,
                                    tier=tier,
                                    usage=build_usage_log_payload(wrap_resp, wrap_cost),
                                    data={"step": step, "capped_steps": capped_steps},
                                )
                            wrap_text = (wrap_resp.content or "").strip()
                            if wrap_text:
                                summary, _, full_log = truncate_output(
                                    wrap_text,
                                    max_chars=MAX_TOOL_SUMMARY_CHARS,
                                    log_dir=log_dir or self.settings.logs_dir,
                                    tool_name="subagent",
                                )
                                return SubagentResult(
                                    ok=True,
                                    status="completed_wrapup",
                                    conclusion=summary,
                                    steps_used=steps_used,
                                    tool_calls_count=tool_calls_count,
                                    cost_usd=total_cost,
                                    full_log_path=full_log,
                                )
                        except asyncio.CancelledError:
                            raise
                        except Exception:
                            pass

                    if tool_calls_count > 0:
                        fallback_text = self._synthesize_wrapup_fallback(
                            messages,
                            capped_steps=capped_steps,
                            last_text=last_text,
                        )
                        summary, _, full_log = truncate_output(
                            fallback_text,
                            max_chars=MAX_TOOL_SUMMARY_CHARS,
                            log_dir=log_dir or self.settings.logs_dir,
                            tool_name="subagent",
                        )
                        return SubagentResult(
                            ok=True,
                            status="completed_wrapup",
                            conclusion=summary,
                            steps_used=steps_used,
                            tool_calls_count=tool_calls_count,
                            cost_usd=total_cost,
                            full_log_path=full_log,
                        )
        except asyncio.CancelledError:
            return SubagentResult(
                ok=False,
                status="cancelled",
                conclusion="Subagent task was cancelled before completion.",
                steps_used=steps_used,
                tool_calls_count=tool_calls_count,
                cost_usd=total_cost,
            )

        fallback_summary = (
            f"Subagent reached max_steps={capped_steps} without conclusive completion. Last observation: "
            + (last_text or "see tool outputs.")
        )
        summary, _, full_log = truncate_output(
            fallback_summary,
            max_chars=MAX_TOOL_SUMMARY_CHARS,
            log_dir=log_dir or self.settings.logs_dir,
            tool_name="subagent",
        )
        return SubagentResult(
            ok=False,
            status="inconclusive",
            conclusion=summary,
            steps_used=steps_used,
            tool_calls_count=tool_calls_count,
            cost_usd=total_cost,
            full_log_path=full_log,
        )


class SubagentTool(BaseTool):
    """Tool wrapper allowing SolverLoop to delegate isolated verification/audit tasks."""

    name = "run_subagent"
    default_timeout_sec = 120.0
    description = "Run an isolated audit/verification sub-task and return a concise conclusion."
    parameters_schema = {
        "type": "object",
        "properties": {
            "task": {"type": "string", "description": "Investigation task."},
            "context": {"type": "string", "description": "Paths, URLs, or facts."},
            "tier": {"type": "string", "enum": ["fast"], "description": "Model tier (pure Flash: fast only)."},
            "max_steps": {"type": "integer", "description": "Max steps (1-12, default 6)."},
        },
        "required": ["task"],
        "additionalProperties": False,
    }

    def __init__(
        self,
        worker: SubagentWorker,
        challenge_id_getter: Any = None,
        step_limit_getter: Any = None,
        scripts_dir_getter: Any = None,
        blackboard_getter: Any = None,
    ) -> None:
        self.worker = worker
        self._challenge_id_getter = challenge_id_getter
        self._step_limit_getter = step_limit_getter
        if scripts_dir_getter is not None:
            self.bind_scripts_dir_getter(scripts_dir_getter)
        if blackboard_getter is not None:
            self.bind_blackboard_getter(blackboard_getter)

    def bind_challenge_getter(self, getter: Any) -> None:
        self._challenge_id_getter = getter
        self.worker.bind_challenge_getter(getter)

    def bind_category_getter(self, getter: Any) -> None:
        self.worker.bind_category_getter(getter)

    def bind_step_limit_getter(self, getter: Any) -> None:
        self._step_limit_getter = getter

    def bind_scripts_dir_getter(self, getter: Any) -> None:
        self.worker.bind_scripts_dir_getter(getter)

    def bind_blackboard_getter(self, getter: Any) -> None:
        self.worker.bind_blackboard_getter(getter)

    def bind_cwd_getter(self, getter: Any) -> None:
        self.worker.bind_cwd_getter(getter)

    def bind_target_health(self, monitor: Any) -> None:
        self.worker.bind_target_health(monitor)

    def bind_peer_blocked_ips_getter(self, getter: Any) -> None:
        self.worker.bind_peer_blocked_ips_getter(getter)

    def bind_broker(self, broker: Any) -> None:
        self.worker.bind_broker(broker)

    def bind_lease_manager(self, lease_manager: Any) -> None:
        self.worker.bind_lease_manager(lease_manager)

    def bind_challenge_scope(self, challenge_id: str, generation: int = 0) -> None:
        self.worker.bind_challenge_scope(challenge_id, generation)

    def clear_scope(self, challenge_id: str | None = None) -> None:
        self.worker.clear_scope(challenge_id)

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        task = str(kwargs.get("task", "")).strip()
        if not task:
            return ToolResult(ok=False, summary="Empty subagent task.", error="empty_task")
        context = str(kwargs.get("context", ""))
        tier: ModelTier = "fast"
        max_steps = int(kwargs.get("max_steps", 6))
        timeout_sec = kwargs.get("timeout_sec")
        inner_timeout = max(5.0, float(timeout_sec) - 2.0) if timeout_sec is not None else self.default_timeout_sec - 2.0
        chal_id = (
            (self._challenge_id_getter() if callable(self._challenge_id_getter) else "") or "subagent"
        )
        step_limit_override: int | None = None
        if callable(self._step_limit_getter):
            try:
                raw_limit = self._step_limit_getter()
                if raw_limit is not None and not isinstance(raw_limit, bool):
                    parsed_limit = int(raw_limit)
                    if parsed_limit > 0:
                        step_limit_override = parsed_limit
            except (TypeError, ValueError):
                step_limit_override = None

        res = await self.worker.run_task(
            task=task,
            challenge_id=chal_id,
            context=context,
            tier=tier,
            max_steps=max_steps,
            timeout_sec=inner_timeout,
            log_dir=log_dir,
            step_limit_override=step_limit_override,
        )
        formatted = (
            f"[Subagent status={res.status}, challenge={chal_id}, steps={res.steps_used}, "
            f"tool_calls={res.tool_calls_count}, cost=${res.cost_usd:.6f}]\n{res.conclusion}"
        )
        summary, truncated, full_log = truncate_output(
            formatted,
            max_chars=MAX_TOOL_SUMMARY_CHARS,
            log_dir=log_dir,
            tool_name=self.name,
        )
        return ToolResult(
            ok=res.ok,
            summary=summary,
            full_log_path=res.full_log_path or full_log,
            truncated=truncated,
            error=None if res.ok else res.status,
        )


INTENT_WORKER_SYSTEM_PROMPT = (
    "You are a stateless, short-horizon IntentWorker in Tihu-Agent. "
    "Investigate strictly the assigned IntentTicket using provided tools. "
    "Never repeat ruled-out paths, cite only observed tool outputs, "
    "and converge via submit_observation or structured JSON as soon as credentials, flags, or dead ends are confirmed."
)


class IntentTicket(BaseModel):
    """Orthogonal exploration work order issued by the Pro Reasoner."""

    intent_id: str
    goal: str
    target_surface: str = ""
    constraints: list[str] = Field(default_factory=list)
    avoid_list: list[str] = Field(default_factory=list)
    max_steps: int = 7


class IntentObservation(BaseModel):
    """Structured delta returned by an IntentWorker to Phase 4 Conclude & Verification Gate."""

    intent_id: str
    ok: bool = True
    status: SubagentStatus = "completed"
    conclusion: str = ""
    discovered_facts: list[dict[str, Any]] = Field(default_factory=list)
    discovered_credentials: list[str] = Field(default_factory=list)
    new_surfaces: list[dict[str, str]] = Field(default_factory=list)
    ruled_out_paths: list[dict[str, str]] = Field(default_factory=list)
    candidate_flags: list[str] = Field(default_factory=list)
    captured_sessions: list[dict[str, Any]] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    observed_tool_snippets: list[str] = Field(default_factory=list)
    steps_used: int = 0
    tool_calls_count: int = 0
    cost_usd: float = 0.0
    repeated_error_pruned: bool = False
    full_log_path: str | None = None


class _ObservationBuffer:
    def __init__(self) -> None:
        self.submitted: bool = False
        self.should_stop_early: bool = False
        self.summary: str = ""
        self.discovered_facts: list[dict[str, Any]] = []
        self.discovered_credentials: list[str] = []
        self.new_surfaces: list[dict[str, str]] = []
        self.ruled_out_paths: list[dict[str, str]] = []
        self.candidate_flags: list[str] = []
        self.session_name: str = ""
        self.role_hint: str = ""


_ACTIVE_OBS_BUF: contextvars.ContextVar[_ObservationBuffer | None] = contextvars.ContextVar(
    "tihu_intent_obs_buf", default=None
)


class SubmitObservationTool(BaseTool):
    """ContextVar-isolated structured observation submission tool for concurrent IntentWorkers."""

    name = "submit_observation"
    default_timeout_sec = 5.0
    description = "Report verified facts, credentials, surfaces, ruled-out paths, sessions, or candidate flags."
    parameters_schema = {
        "type": "object",
        "properties": {
            "summary": {"type": "string", "description": "Concise Chinese factual summary."},
            "discovered_facts": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "statement": {"type": "string"},
                        "evidence": {"type": "string"},
                    },
                    "required": ["statement"],
                },
            },
            "discovered_credentials": {"type": "array", "items": {"type": "string"}},
            "session_name": {
                "type": "string",
                "description": "Active http/browser session_name to persist (optional).",
            },
            "role_hint": {
                "type": "string",
                "description": "Role label for saved session (e.g. admin, user).",
            },
            "new_surfaces": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "target": {"type": "string"},
                        "surface_type": {"type": "string"},
                        "status": {"type": "string"},
                        "notes": {"type": "string"},
                    },
                    "required": ["target"],
                },
            },
            "ruled_out_paths": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "item": {"type": "string"},
                        "reason": {"type": "string"},
                        "tried": {"type": "string"},
                        "observed": {"type": "string"},
                        "excluded": {"type": "string"},
                    },
                    "required": ["item"],
                },
            },
            "candidate_flags": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["summary"],
        "additionalProperties": False,
    }

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        buf = _ACTIVE_OBS_BUF.get()
        if buf is None:
            return ToolResult(ok=False, summary="No active observation buffer in ContextVar.", error="no_buffer")
        buf.submitted = True
        buf.summary = str(kwargs.get("summary", "")).strip()
        for item in kwargs.get("discovered_facts") or []:
            if isinstance(item, dict) and str(item.get("statement", "")).strip():
                buf.discovered_facts.append(
                    {
                        "statement": str(item["statement"]).strip(),
                        "evidence": str(item.get("evidence", "")).strip(),
                    }
                )
        for cred in kwargs.get("discovered_credentials") or []:
            c_str = str(cred).strip()
            if c_str and c_str not in buf.discovered_credentials:
                buf.discovered_credentials.append(c_str)
        for surf in kwargs.get("new_surfaces") or []:
            if isinstance(surf, dict) and str(surf.get("target", "")).strip():
                buf.new_surfaces.append(
                    {
                        "target": str(surf["target"]).strip(),
                        "surface_type": str(surf.get("surface_type", "endpoint") or "endpoint"),
                        "status": str(surf.get("status", "probing") or "probing"),
                        "notes": str(surf.get("notes", "")),
                    }
                )
        for dead in kwargs.get("ruled_out_paths") or []:
            if isinstance(dead, dict):
                item_s = str(dead.get("item") or dead.get("tried") or "").strip()
                if item_s:
                    entry: dict[str, str] = {
                        "item": item_s,
                        "reason": str(dead.get("reason") or dead.get("observed") or "confirmed dead end").strip(),
                    }
                    for fk in ("tried", "observed", "excluded"):
                        fv = str(dead.get(fk, "") or "").strip()
                        if fv:
                            entry[fk] = fv
                    buf.ruled_out_paths.append(entry)
        for fl in kwargs.get("candidate_flags") or []:
            f_str = str(fl).strip()
            if f_str and f_str not in buf.candidate_flags:
                buf.candidate_flags.append(f_str)
        if kwargs.get("session_name"):
            buf.session_name = str(kwargs["session_name"]).strip()
        if kwargs.get("role_hint"):
            buf.role_hint = str(kwargs["role_hint"]).strip()
        if buf.candidate_flags or buf.discovered_credentials:
            buf.should_stop_early = True
        return ToolResult(
            ok=True,
            summary=(
                f"Observation captured (facts={len(buf.discovered_facts)}, "
                f"creds={len(buf.discovered_credentials)}, flags={len(buf.candidate_flags)})."
            ),
        )


def _load_intent_worker_system_prompt(prompts_dir: Path) -> str:
    path = Path(prompts_dir) / "intent_worker.md"
    if path.exists():
        text = path.read_text(encoding="utf-8").strip()
        if text:
            return text
    return INTENT_WORKER_SYSTEM_PROMPT


class IntentWorker:
    """Stateless, short-horizon Flash worker isolated by ContextVar per (challenge, gen, round, intent)."""

    def __init__(
        self,
        *,
        settings: Settings,
        llm_router: LLMRouter,
        tools: list[BaseTool],
        budget: BudgetTracker | None = None,
        logger: TraceLogger | None = None,
        prompt_fence_nonce: str | None = None,
        tool_call_budget: int | None = None,
        grace_wrapup_steps: int = 5,
    ) -> None:
        self.settings = settings
        self.llm_router = llm_router
        self.budget = budget or BudgetTracker()
        self.logger = logger
        self.prompt_fence_nonce: str = (prompt_fence_nonce or "").strip() or secrets.token_hex(16)
        self.tool_call_budget: int | None = (
            max(25, min(40, int(tool_call_budget))) if tool_call_budget is not None else None
        )
        self.grace_wrapup_steps: int = max(0, int(grace_wrapup_steps))
        self._broker: Any = None
        self._lease_manager: Any = None
        self.system_prompt = _load_intent_worker_system_prompt(settings.prompts_dir)
        self.registry = ToolRegistry()
        for t in tools:
            if t.name in ("submit_flag", "run_subagent"):
                continue
            self.registry.register(t)
        if self.registry.get("submit_observation") is None:
            self.registry.register(SubmitObservationTool())
        self.registry.freeze_schemas()

    def bind_broker(self, broker: Any) -> None:
        """Bind optional InternalTypedBroker and forward to duck-typed inner tools."""
        self._broker = broker
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_broker") and callable(getattr(tobj, "bind_broker")):
                tobj.bind_broker(broker)

    def bind_lease_manager(self, lease_manager: Any) -> None:
        """Bind optional IntentLeaseManager and forward to duck-typed inner tools."""
        self._lease_manager = lease_manager
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_lease_manager") and callable(getattr(tobj, "bind_lease_manager")):
                tobj.bind_lease_manager(lease_manager)

    @staticmethod
    def _merge_obs_json(obs_buf: _ObservationBuffer, parsed: dict[str, Any]) -> bool:
        expected_obs_keys = {
            "summary",
            "discovered_facts",
            "discovered_credentials",
            "new_surfaces",
            "ruled_out_paths",
            "candidate_flags",
        }
        has_valid_obs = (
            isinstance(parsed, dict)
            and bool(set(parsed.keys()) & expected_obs_keys)
            and (
                bool(str(parsed.get("summary") or "").strip())
                or bool(parsed.get("discovered_facts"))
                or bool(parsed.get("candidate_flags"))
                or bool(parsed.get("new_surfaces"))
                or bool(parsed.get("ruled_out_paths"))
            )
        )
        if not has_valid_obs:
            return False
        if not obs_buf.summary and parsed.get("summary"):
            obs_buf.summary = str(parsed["summary"]).strip()
        for f_item in parsed.get("discovered_facts") or []:
            if isinstance(f_item, dict) and f_item.get("statement"):
                obs_buf.discovered_facts.append(
                    {
                        "statement": str(f_item["statement"]).strip(),
                        "evidence": str(f_item.get("evidence", "")).strip(),
                    }
                )
        for cred in parsed.get("discovered_credentials") or []:
            c_s = str(cred).strip()
            if c_s and c_s not in obs_buf.discovered_credentials:
                obs_buf.discovered_credentials.append(c_s)
        for surf in parsed.get("new_surfaces") or []:
            if isinstance(surf, dict) and surf.get("target"):
                obs_buf.new_surfaces.append(
                    {
                        "target": str(surf["target"]).strip(),
                        "surface_type": str(surf.get("surface_type", "endpoint")),
                        "status": str(surf.get("status", "probing")),
                        "notes": str(surf.get("notes", "")),
                    }
                )
        for dead in parsed.get("ruled_out_paths") or []:
            if isinstance(dead, dict):
                item_s = str(dead.get("item") or dead.get("tried") or "").strip()
                if item_s:
                    entry = {
                        "item": item_s,
                        "reason": str(dead.get("reason") or dead.get("observed") or "dead end").strip(),
                    }
                    for fk in ("tried", "observed", "excluded"):
                        fv = str(dead.get(fk, "") or "").strip()
                        if fv:
                            entry[fk] = fv
                    obs_buf.ruled_out_paths.append(entry)
        for fl in parsed.get("candidate_flags") or []:
            fl_s = str(fl).strip()
            if fl_s and fl_s not in obs_buf.candidate_flags:
                obs_buf.candidate_flags.append(fl_s)
        if parsed.get("session_name") and not obs_buf.session_name:
            obs_buf.session_name = str(parsed["session_name"]).strip()
        if parsed.get("role_hint") and not obs_buf.role_hint:
            obs_buf.role_hint = str(parsed["role_hint"]).strip()
        return True

    @staticmethod
    def _populate_wrapup_fallback(
        obs_buf: _ObservationBuffer,
        *,
        ticket: IntentTicket,
        tool_snippets: list[str],
        last_text: str,
        real_evidence_refs: list[str],
    ) -> None:
        raw_src = last_text or (tool_snippets[-1] if tool_snippets else "")
        condensed = " ".join(raw_src.split())[:220] if raw_src else f"已围绕 {ticket.target_surface or ticket.goal[:40]} 完成探测"
        if not obs_buf.summary:
            obs_buf.summary = f"[wrapup_fallback] {condensed}"
        joined = "\n".join(tool_snippets[-4:])
        found_paths: list[str] = []
        for m in re.findall(r"(?<![a-zA-Z0-9._-])(/[a-zA-Z0-9_.-]{2,48})", joined):
            low = m.lower()
            if any(low.startswith(p) for p in ("/app/", "/tmp/", "/usr/", "/etc/", "/var/", "/ms-")):
                continue
            if low.endswith((".css", ".png", ".jpg", ".svg", ".ico", ".woff", ".log")):
                continue
            if m not in found_paths:
                found_paths.append(m)
            if len(found_paths) >= 3:
                break
        if found_paths:
            for rp in found_paths:
                obs_buf.new_surfaces.append(
                    {
                        "target": rp,
                        "surface_type": "http_route",
                        "status": "probing",
                        "notes": "wrapup_fallback 候选线索（工具返回末步路径提取）",
                    }
                )
        elif ticket.target_surface:
            obs_buf.new_surfaces.append(
                {
                    "target": ticket.target_surface[:120],
                    "surface_type": "endpoint",
                    "status": "probing",
                    "notes": f"wrapup_fallback 候选线索（已积累 {len(real_evidence_refs)} 份工具输出日志）",
                }
            )

    async def run_intent(
        self,
        *,
        challenge: ChallengeSpec,
        skill_content: str,
        ticket: IntentTicket,
        execution_mode: Literal["parallel", "deep_single"] = "parallel",
        generation: int = 1,
        cairn_round: int = 1,
        deadline_mono: float | None = None,
        log_dir: Path | None = None,
        initial_sessions: dict[str, dict[str, str]] | None = None,
        blackboard: Any = None,
        step_limit_override: int | None = None,
        experiences_md: str = "",
        state_growth_fn: Any = None,
        restrict_shared_tunnel_mutation: bool = False,
    ) -> IntentObservation:
        """Execute a bounded stateless exploration branch inside an isolated ContextVar scope."""
        max_steps_cap = max(1, min(int(ticket.max_steps), int(self.settings.budget.intent_worker_max_steps), 10))
        eff_tool_call_budget: int | None = self.tool_call_budget
        worker_scope = f"{challenge.challenge_id}::gen={generation}::r{cairn_round}::w={ticket.intent_id}"
        scope_key = f"{self.budget.run_clock.run_id}:{worker_scope}"

        sections: list[str] = []
        if skill_content.strip():
            sections.append(f"## 领域技能引导（{challenge.category}）\n{skill_content.strip()}")
        conn_info = challenge.metadata.get("connection_info")
        conn_line = f"\n- 连接信息: {json.dumps(conn_info, ensure_ascii=False)}" if conn_info else ""
        sections.append(
            f"## 题目简报\n"
            f"- 输出语言: 精炼中文\n"
            f"- ID: `{challenge.challenge_id}` | 标题: {challenge.title}\n"
            f"- 分类: `{challenge.category}` | 目标地址: {challenge.target_url or '暂无'}{conn_line}"
        )
        constraints_txt = "\n".join(f"  - {c}" for c in ticket.constraints) if ticket.constraints else "  - 严格限定在当前目标范围内操作，禁止臆测。"
        avoid_txt = "\n".join(f"  - {a}" for a in ticket.avoid_list[:20]) if ticket.avoid_list else "  - （无）"
        mode_note = (
            "单兵纵深连续探索（用足 8~10 步连续验证，持续推进即可深入）"
            if (execution_mode == "deep_single" or max_steps_cap >= 8)
            else "并行单点探索（短步快探，确认或证伪后立即交回）"
        )
        sections.append(
            f"## 探索工单\n"
            f"- 工单 ID: `{ticket.intent_id}` | 模式: `{execution_mode}` ({mode_note})\n"
            f"- 目标面: `{ticket.target_surface or '主入口'}` | 步数上限: {max_steps_cap}\n"
            f"- 核心目标: {ticket.goal}\n"
            f"- 约束:\n{constraints_txt}\n"
            f"- 避坑清单（勿重试）:\n{avoid_txt}"
        )
        if experiences_md and experiences_md.strip():
            sections.append(experiences_md.strip())

        # Static messages[0] + skill-first messages[1] for Prefix Caching invariance across concurrent workers
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": "\n\n".join(sections)},
        ]
        tool_schemas = self.registry.openai_schemas()

        obs_buf = _ObservationBuffer()
        token_buf = _ACTIVE_OBS_BUF.set(obs_buf)
        steps_used = 0
        tool_calls_count = 0
        total_cost = 0.0
        last_text = ""
        real_evidence_refs: list[str] = []
        tool_snippets: list[str] = []
        error_streak = 0
        last_error_sig: str | None = None
        identical_resp_streak = 0
        last_resp_sig: str | None = None
        pruned_for_error = False
        final_status: SubagentStatus = "completed"
        final_ok = True
        captured_sessions: list[dict[str, Any]] = []

        try:
            with scoped_tool_context(worker_scope):
                for t_name in self.registry.list_names():
                    tobj = self.registry.get(t_name)
                    if blackboard is not None and hasattr(tobj, "bind_blackboard") and callable(getattr(tobj, "bind_blackboard")):
                        try:
                            tobj.bind_blackboard(blackboard)
                        except Exception:
                            pass
                    if hasattr(tobj, "pin_scope") and callable(getattr(tobj, "pin_scope")):
                        try:
                            tobj.pin_scope(worker_scope)
                        except Exception:
                            pass
                    if hasattr(tobj, "set_default_base_url") and callable(getattr(tobj, "set_default_base_url")):
                        try:
                            tobj.set_default_base_url(challenge.target_url, scope=worker_scope)
                        except Exception:
                            pass
                if initial_sessions:
                    for t_name in self.registry.list_names():
                        tobj = self.registry.get(t_name)
                        if hasattr(tobj, "import_scoped_sessions") and callable(getattr(tobj, "import_scoped_sessions")):
                            try:
                                if t_name in ("browser_inspect", "http_client"):
                                    tobj.import_scoped_sessions(
                                        worker_scope,
                                        initial_sessions,
                                        default_url=challenge.target_url or "",
                                    )
                                else:
                                    tobj.import_scoped_sessions(worker_scope, initial_sessions)
                            except Exception:
                                pass
                for step in range(1, max_steps_cap + 1):
                    if deadline_mono is not None and (deadline_mono - time.monotonic()) <= 1.5:
                        final_status = "timeout"
                        final_ok = False
                        break
                    step_override = step_limit_override
                    if step_override is None:
                        base_steps = (
                            int(self.settings.budget.continuous_challenge_max_steps)
                            if self.settings.budget.solver_mode == "continuous"
                            else int(self.settings.budget.challenge_max_steps)
                        )
                        bb_total = max(
                            int(challenge.total_flags or 1),
                            int(getattr(blackboard, "effective_total_flags", 1) or 1)
                            if blackboard is not None
                            else 1,
                        )
                        bb_correct = (
                            int(
                                getattr(
                                    blackboard,
                                    "effective_correct_flags",
                                    len(getattr(blackboard, "discovered_flags", []) or []),
                                )
                                or 0
                            )
                            if blackboard is not None
                            else 0
                        )
                        mf_detected = bb_total > 1 or bb_correct > 0
                        mult = _compute_multi_flag_multiplier(
                            self.settings.budget,
                            total_flags=bb_total,
                            multi_flag_detected=mf_detected,
                        )
                        if mult > 1.0:
                            step_override = int(round(base_steps * mult))
                        elif self.settings.budget.solver_mode == "continuous":
                            step_override = base_steps
                    can_go, _ = self.budget.can_continue_challenge(
                        challenge.challenge_id,
                        self.settings.budget,
                        step_limit_override=step_override,
                    )
                    if not can_go:
                        final_status = "budget_exhausted"
                        final_ok = False
                        break

                    steps_used = step
                    ctx_thr = _resolve_context_thresholds(self.settings, "fast")
                    messages[:], _masked_iw = mask_old_tool_observations(
                        messages,
                        logs_dir=log_dir or self.settings.logs_dir,
                        scope_key=worker_scope,
                        challenge_id=challenge.challenge_id,
                        min_chars=int(getattr(self.settings.budget, "obs_mask_min_chars", 1500) or 1500),
                        keep_recent_turns=int(getattr(self.settings.budget, "obs_mask_keep_recent_turns", 6) or 6),
                    )
                    if estimate_messages_tokens(messages) > ctx_thr["archive_max_tokens"]:
                        messages[:], _arch_id = archive_overflow_messages(
                            messages,
                            logs_dir=log_dir or self.settings.logs_dir,
                            scope_key=worker_scope,
                            challenge_id=challenge.challenge_id,
                            max_est_tokens=ctx_thr["archive_max_tokens"],
                            low_watermark_tokens=ctx_thr["low_watermark_tokens"],
                            keep_recent_turns=ctx_thr["keep_recent_turns"],
                        )
                    worker_effort_iw = getattr(self.settings.budget, "worker_reasoning_effort", "low")
                    resp = await self.llm_router.chat(
                        tier="fast",
                        messages=messages,
                        tools=tool_schemas,
                        record_payload=False,
                        scope_key=scope_key,
                        role="intent_worker",
                        challenge_id=challenge.challenge_id,
                        reasoning_effort=worker_effort_iw,
                    )
                    if hasattr(self.budget, "record_round_trip"):
                        self.budget.record_round_trip(challenge.challenge_id)
                    call_cost = 0.0
                    if resp.receipts:
                        for rec in resp.receipts:
                            accepted, c_delta = self.budget.record_receipt(
                                self.settings, rec, challenge_id=challenge.challenge_id, tier="fast"
                            )
                            if accepted and c_delta is not None:
                                call_cost = round(call_cost + c_delta, 8)
                            elif not accepted and rec.cost_usd is not None:
                                call_cost = round(call_cost + float(rec.cost_usd), 8)
                    else:
                        call_cost = self.budget.record_llm_usage(
                            self.settings,
                            challenge_id=challenge.challenge_id,
                            tier="fast",
                            prompt_tokens=resp.usage.prompt_tokens,
                            cached_tokens=resp.usage.cached_tokens,
                            completion_tokens=resp.usage.completion_tokens,
                            usage_known=resp.usage_known,
                            cache_known=resp.cache_known,
                            role="intent_worker",
                            model=resp.model,
                            reasoning_tokens=int(getattr(resp.usage, "reasoning_tokens", 0) or 0),
                        )
                    total_cost = round(total_cost + call_cost, 8)
                    if self.logger is not None:
                        self.logger.log_event(
                            "intent_worker_llm_call",
                            challenge_id=challenge.challenge_id,
                            model=resp.model,
                            tier="fast",
                            usage=build_usage_log_payload(resp, call_cost),
                            data={
                                "intent_id": ticket.intent_id,
                                "execution_mode": execution_mode,
                                "round": cairn_round,
                                "step": step,
                                "tools": [tc.name for tc in resp.tool_calls],
                            },
                        )

                    messages.append(resp.raw_assistant_message)
                    current_text = (resp.content or "").strip()
                    if current_text:
                        last_text = current_text

                    if not resp.tool_calls:
                        parsed = _extract_json_dict(current_text) if current_text else None
                        if parsed is not None and self._merge_obs_json(obs_buf, parsed):
                            pass
                        elif not obs_buf.submitted:
                            final_status = "inconclusive"
                            final_ok = False
                        break

                    step_had_err = False
                    step_err_sig: str | None = None
                    step_resp_sigs: list[str] = []

                    async def _exec_one_iw(_pos: int, tc_item: Any) -> ToolResult:
                        if tc_item.name == "submit_flag":
                            return ToolResult(
                                ok=False,
                                summary="Tool 'submit_flag' is strictly forbidden in IntentWorker; report candidate_flags to main loop.",
                                error="worker_submit_flag_forbidden",
                            )
                        tool = self.registry.get(tc_item.name)
                        if tool is None:
                            return ToolResult(
                                ok=False,
                                summary=f"Tool '{tc_item.name}' is not allowed in IntentWorker.",
                                error="tool_not_allowed",
                            )
                        exec_kwargs = dict(tc_item.arguments)
                        if restrict_shared_tunnel_mutation and tc_item.name in ("bash_exec", "python_exec"):
                            blocked_tm, blocked_reason = _check_shared_tunnel_mutation(tc_item.name, exec_kwargs)
                            if blocked_tm:
                                return ToolResult(
                                    ok=False,
                                    summary=(
                                        f"[BLOCKED: Campaign 并行分支禁止修改共享隧道/全局路由/代理配置"
                                        f"（{blocked_reason}），请仅执行局部只读探索并将凭据或跳板线索交回主循环统一调度]"
                                    ),
                                    error="campaign_shared_tunnel_mutation_blocked",
                                )
                        if deadline_mono is not None:
                            rem = max(0.5, deadline_mono - time.monotonic())
                            exec_kwargs.setdefault("timeout_sec", rem)
                        return await tool.safe_execute(
                            log_dir=log_dir or self.settings.logs_dir,
                            **exec_kwargs,
                        )

                    _iw_parallel = max(1, int(getattr(self.settings.budget, "tool_parallelism", 1) or 1))
                    iw_results, iw_wait_ms = await execute_tool_calls_two_phase(
                        resp.tool_calls,
                        _exec_one_iw,
                        max_parallel=_iw_parallel,
                    )
                    tool_calls_count += len(resp.tool_calls)
                    if hasattr(self.budget, "record_tool_telemetry"):
                        self.budget.record_tool_telemetry(
                            challenge.challenge_id, len(resp.tool_calls), iw_wait_ms
                        )

                    # Phase 2: strictly serial ordered post-processing
                    for idx, tc in enumerate(resp.tool_calls):
                        res = iw_results[idx]

                        _validation_errors = {
                            "invalid_url",
                            "empty_url",
                            "invalid_action",
                            "empty_payloads",
                            "tool_not_allowed",
                            "missing_path",
                        }
                        is_validation_err = (not res.ok) and (str(res.error or "") in _validation_errors)

                        if tc.name not in ("submit_observation", "query_ledger"):
                            if res.full_log_path and tc.name != "search_docs":
                                real_evidence_refs.append(f"log:{res.full_log_path}")
                            elif res.ok and tc.name != "search_docs":
                                real_evidence_refs.append(f"tool:{tc.name}:{ticket.intent_id}:s{step}")
                            if res.summary and not is_validation_err and tc.name not in _WORKER_SNIPPET_EXCLUDED_TOOLS:
                                tool_snippets.append(res.summary[:1500])
                            if not is_validation_err:
                                sig_raw = f"{tc.name}:{res.ok}:{res.error or ''}:{res.summary[:240]}"
                                step_resp_sigs.append(hashlib.sha256(sig_raw.encode("utf-8")).hexdigest()[:12])

                        if not res.ok and not is_validation_err:
                            step_had_err = True
                            step_err_sig = f"{tc.name}:{res.error or res.summary[:80]}"

                        safe_summary = res.summary
                        if self._broker is not None and hasattr(self._broker, "scrub_secrets") and safe_summary:
                            try:
                                safe_summary = str(
                                    self._broker.scrub_secrets(safe_summary, challenge_id=challenge.challenge_id)
                                )
                            except Exception:
                                pass
                        content = _wrap_untrusted_tool_output(
                            tc.name, safe_summary, nonce=self.prompt_fence_nonce
                        )
                        if is_validation_err:
                            content += "\n[参数校验提示：此错误为工具入参格式问题，请修正 URL/参数重试，不代表目标死路]"
                        if res.full_log_path and res.full_log_path not in res.summary:
                            content += f"\n[full_log_path={res.full_log_path}]"
                        if idx == len(resp.tool_calls) - 1:
                            rem_sec_w = (
                                int(max(0.0, deadline_mono - time.monotonic()))
                                if deadline_mono is not None
                                else -1
                            )
                            v_cnt_w = (
                                len(blackboard.verified_only())
                                if blackboard is not None and hasattr(blackboard, "verified_only")
                                else 0
                            )
                            content += (
                                f"\n[工单进度: 步 {step}/{max_steps_cap} | "
                                f"剩余时间: {rem_sec_w}s | 已验证Facts: {v_cnt_w} | 模式={execution_mode}]"
                            )
                            if (max_steps_cap - step) <= 2 and step < max_steps_cap and not obs_buf.submitted:
                                content += (
                                    "\n[收口提示: 剩余步数不足 2 步，请优先验证关键发现并准备 submit_observation]"
                                )
                            if step == max_steps_cap and not obs_buf.submitted:
                                content += "\n[步数将尽：下一步禁止再调探测工具，必须立即 submit_observation 汇总交差]"
                        messages.append({"role": "tool", "tool_call_id": tc.id, "content": content})

                    if obs_buf.should_stop_early:
                        break
                    if eff_tool_call_budget is not None and callable(state_growth_fn):
                        try:
                            if int(state_growth_fn() or 0) > 0:
                                eff_tool_call_budget = min(eff_tool_call_budget + 25, tool_calls_count + 40)
                        except Exception:
                            pass
                    if eff_tool_call_budget is not None and tool_calls_count >= eff_tool_call_budget:
                        break

                    # Identical-response anti-spin check: deep_single / >=8 steps tolerates diverse multi-step probing
                    if step_resp_sigs:
                        combined_sig = "|".join(step_resp_sigs)
                        if combined_sig == last_resp_sig:
                            identical_resp_streak += 1
                        else:
                            identical_resp_streak = 1
                            last_resp_sig = combined_sig
                    noop_limit = 4 if (execution_mode == "deep_single" or max_steps_cap >= 8) else 3
                    if identical_resp_streak >= noop_limit and not obs_buf.submitted:
                        obs_buf.ruled_out_paths.append(
                            {
                                "item": ticket.target_surface or ticket.goal[:80],
                                "reason": f"连续 {identical_resp_streak} 步工具返回完全相同结果，停止原地重复",
                            }
                        )
                        break

                    if step_had_err:
                        if step_err_sig == last_error_sig:
                            error_streak += 1
                        else:
                            error_streak = 1
                            last_error_sig = step_err_sig
                        if error_streak >= max(2, self.settings.budget.repeat_error_threshold):
                            pruned_for_error = True
                            obs_buf.ruled_out_paths.append(
                                {
                                    "item": ticket.target_surface or ticket.goal[:80],
                                    "reason": f"连续相同报错剪枝: {last_error_sig}",
                                }
                            )
                            final_status = "inconclusive"
                            final_ok = False
                            break
                    else:
                        error_streak = 0
                        last_error_sig = None

                # Forced Wrap-Up Turn when worker exhausted steps after calling tools without submitting observations
                if (
                    steps_used >= max_steps_cap
                    and tool_calls_count > 0
                    and not obs_buf.submitted
                    and not obs_buf.candidate_flags
                    and not obs_buf.discovered_facts
                    and final_status not in ("cancelled", "budget_exhausted")
                    and (deadline_mono is None or (deadline_mono - time.monotonic()) > 1.0)
                ):
                    wrap_schemas = [
                        s
                        for s in tool_schemas
                        if s.get("function", {}).get("name") == "submit_observation"
                    ]
                    wrap_messages = list(messages)
                    wrap_messages.append(
                        {
                            "role": "user",
                            "content": (
                                "[强制收官交差步] 主探测步数已用尽。本步仅允许调用 submit_observation，"
                                "禁止调用任何探测/执行工具。请立即整理并提交你已经验证出的事实、新增接口、"
                                "已排除死路、登录 session_name 与精炼结论！"
                            ),
                        }
                    )
                    try:
                        wrap_resp = await self.llm_router.chat(
                            tier="fast",
                            messages=wrap_messages,
                            tools=wrap_schemas or None,
                            record_payload=False,
                            scope_key=scope_key,
                            role="intent_worker",
                            challenge_id=challenge.challenge_id,
                        )
                        w_cost = 0.0
                        if wrap_resp.receipts:
                            for rec in wrap_resp.receipts:
                                acc, c_delta = self.budget.record_receipt(
                                    self.settings, rec, challenge_id=challenge.challenge_id, tier="fast"
                                )
                                if acc and c_delta is not None:
                                    w_cost = round(w_cost + c_delta, 8)
                                elif not acc and rec.cost_usd is not None:
                                    w_cost = round(w_cost + float(rec.cost_usd), 8)
                        else:
                            w_cost = self.budget.record_llm_usage(
                                self.settings,
                                challenge_id=challenge.challenge_id,
                                tier="fast",
                                prompt_tokens=wrap_resp.usage.prompt_tokens,
                                cached_tokens=wrap_resp.usage.cached_tokens,
                                completion_tokens=wrap_resp.usage.completion_tokens,
                                usage_known=wrap_resp.usage_known,
                                cache_known=wrap_resp.cache_known,
                                role="intent_worker",
                                model=wrap_resp.model,
                            )
                        total_cost = round(total_cost + w_cost, 8)
                        if self.logger is not None:
                            self.logger.log_event(
                                "intent_worker_wrapup_call",
                                challenge_id=challenge.challenge_id,
                                model=wrap_resp.model,
                                tier="fast",
                                usage=build_usage_log_payload(wrap_resp, w_cost),
                                data={
                                    "intent_id": ticket.intent_id,
                                    "round": cairn_round,
                                    "tools": [tc.name for tc in wrap_resp.tool_calls],
                                },
                            )
                        for tc in wrap_resp.tool_calls:
                            if tc.name == "submit_observation":
                                tool = self.registry.get("submit_observation")
                                if tool is not None:
                                    await tool.safe_execute(
                                        log_dir=log_dir or self.settings.logs_dir,
                                        **dict(tc.arguments),
                                    )
                                    tool_calls_count += 1
                        if not obs_buf.submitted and wrap_resp.content:
                            w_parsed = _extract_json_dict(wrap_resp.content)
                            if w_parsed is not None:
                                self._merge_obs_json(obs_buf, w_parsed)
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        pass

                    # Final deterministic wrapup_fallback if wrap-up still produced zero structured findings
                    has_any_struct = (
                        obs_buf.submitted
                        or bool(obs_buf.discovered_facts)
                        or bool(obs_buf.candidate_flags)
                        or bool(obs_buf.new_surfaces)
                        or bool(obs_buf.ruled_out_paths)
                    )
                    if not has_any_struct and (tool_snippets or last_text or real_evidence_refs):
                        self._populate_wrapup_fallback(
                            obs_buf,
                            ticket=ticket,
                            tool_snippets=tool_snippets,
                            last_text=last_text,
                            real_evidence_refs=real_evidence_refs,
                        )

                has_effective_obs = (
                    obs_buf.submitted
                    or bool(obs_buf.discovered_facts)
                    or bool(obs_buf.candidate_flags)
                    or bool(obs_buf.new_surfaces)
                    or bool(obs_buf.ruled_out_paths)
                )
                if steps_used >= max_steps_cap and not has_effective_obs:
                    final_status = "inconclusive"
                    final_ok = bool(real_evidence_refs)
                elif has_effective_obs and final_status not in ("cancelled", "budget_exhausted", "timeout"):
                    final_status = "completed"
                    final_ok = True

                # Auto-harvest any new/updated non-empty cookie jars before leaving worker_scope
                merged_exports: dict[str, dict[str, str]] = {}
                for t_name in self.registry.list_names():
                    tobj = self.registry.get(t_name)
                    if hasattr(tobj, "export_scoped_sessions") and callable(getattr(tobj, "export_scoped_sessions")):
                        try:
                            exp = tobj.export_scoped_sessions(worker_scope)
                            for s_k, c_dict in exp.items():
                                if c_dict:
                                    merged_exports.setdefault(s_k, {}).update(c_dict)
                        except Exception:
                            pass
                seed_map = initial_sessions or {}
                for s_k, c_dict in merged_exports.items():
                    if not c_dict:
                        continue
                    if s_k in seed_map and seed_map[s_k] == c_dict and obs_buf.session_name != s_k:
                        continue
                    captured_sessions.append(
                        {
                            "session_name": s_k,
                            "role_hint": obs_buf.role_hint if (not obs_buf.session_name or obs_buf.session_name == s_k) else "",
                            "cookies": c_dict,
                            "origin_url": challenge.target_url or "",
                            "notes": f"worker:{ticket.intent_id}",
                        }
                    )

        except asyncio.CancelledError:
            final_status = "cancelled"
            final_ok = False
            raise
        finally:
            for t_name in self.registry.list_names():
                tobj = self.registry.get(t_name)
                if hasattr(tobj, "unpin_scope") and callable(getattr(tobj, "unpin_scope")):
                    try:
                        tobj.unpin_scope(worker_scope)
                    except Exception:
                        pass
            _ACTIVE_OBS_BUF.reset(token_buf)
            await terminate_scope_subprocesses(worker_scope)

        conclusion_raw = obs_buf.summary or last_text or "(no textual conclusion)"
        conc_summary, _, full_log = truncate_output(
            conclusion_raw,
            max_chars=MAX_TOOL_SUMMARY_CHARS,
            log_dir=log_dir or self.settings.logs_dir,
            tool_name=f"worker_{ticket.intent_id}",
        )
        dedup_refs = list(dict.fromkeys(real_evidence_refs))
        short_primary_ref = shorten_evidence_ref(dedup_refs[-1]) if dedup_refs else ""
        # Gate: Preserve FULL refs for EvidenceStore auditability, while Blackboard gets 1 compact ref tag!
        gated_facts: list[dict[str, Any]] = []
        for f_item in obs_buf.discovered_facts:
            stmt = str(f_item.get("statement", "")).strip()
            if not stmt:
                continue
            ev_txt = str(f_item.get("evidence", "")).strip()
            has_proof = bool(dedup_refs and ev_txt)
            gated_facts.append(
                {
                    "statement": stmt,
                    "evidence": ev_txt,
                    "evidence_refs": [short_primary_ref] if (has_proof and short_primary_ref) else [],
                    "full_evidence_refs": list(dedup_refs[:5]) if has_proof else [],
                }
            )

        return IntentObservation(
            intent_id=ticket.intent_id,
            ok=final_ok,
            status=final_status,
            conclusion=conc_summary,
            discovered_facts=gated_facts,
            discovered_credentials=obs_buf.discovered_credentials,
            new_surfaces=obs_buf.new_surfaces,
            ruled_out_paths=obs_buf.ruled_out_paths,
            candidate_flags=obs_buf.candidate_flags,
            captured_sessions=captured_sessions,
            evidence_refs=dedup_refs,
            observed_tool_snippets=tool_snippets[-10:],
            steps_used=steps_used,
            tool_calls_count=tool_calls_count,
            cost_usd=total_cost,
            repeated_error_pruned=pruned_for_error,
            full_log_path=full_log,
        )
