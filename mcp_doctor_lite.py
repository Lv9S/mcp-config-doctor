#!/usr/bin/env python3
"""
MCP Config Doctor (Open-Source CLI + Native MCP Stdio Server)
Zero-dependency security, supply-chain, credential-leak, and token-bloat linter
for Model Context Protocol configs (Claude Desktop, Claude Code, Cursor, Windsurf, VS Code).

Usage:
  CLI:        python3 mcp_doctor_lite.py ~/.cursor/mcp.json
  MCP Server: python3 mcp_doctor_lite.py mcp
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
from typing import Any, TextIO

SERVER_NAME = "mcp-config-doctor"
SERVER_VERSION = "1.1.0"
MCP_PROTOCOL_VERSION = "2024-11-05"

SECRET_KEY_RE = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PAT|BEARER|CREDENTIAL)", re.I)
RAW_SECRET_VAL_RE = re.compile(
    r"^(gh[pousr]_[A-Za-z0-9]{25,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{15,}|(?:sk|rk)_live_[A-Za-z0-9]{20,})"
)


def audit_config_dict(config_data: dict[str, Any]) -> dict[str, Any]:
    servers = config_data.get("mcpServers") or config_data.get("servers") or {}
    findings: list[dict[str, str]] = []
    summaries: list[dict[str, Any]] = []

    for name, spec in servers.items():
        if not isinstance(spec, dict):
            continue
        cmd = str(spec.get("command") or "")
        args = [str(a) for a in (spec.get("args") or [])]
        env = spec.get("env") or {}

        resolved = shutil.which(cmd) if cmd and not os.path.isabs(cmd) else (cmd if os.path.exists(cmd) else None)
        if cmd and not resolved:
            findings.append(
                {
                    "server": name,
                    "severity": "HIGH",
                    "code": "MCP-BIN-404",
                    "message": f"Executable '{cmd}' not found on PATH or disk.",
                }
            )

        if os.path.basename(cmd) in ("npx", "bunx", "uvx"):
            unpinned = [
                a for a in args if not a.startswith("-") and "@" not in a[1:] and not a.startswith((".", "/"))
            ]
            if unpinned:
                findings.append(
                    {
                        "server": name,
                        "severity": "MEDIUM",
                        "code": "MCP-SUPPLY-UNPINNED",
                        "message": f"Runner '{cmd}' executes unpinned package(s): {unpinned}",
                    }
                )

        if os.path.basename(cmd) in ("sh", "bash", "zsh") and "-c" in args:
            findings.append(
                {
                    "server": name,
                    "severity": "MEDIUM",
                    "code": "MCP-SHELL-WRAPPER",
                    "message": "Subshell wrapper ('sh -c') increases command-injection exposure.",
                }
            )

        for k, v in (env.items() if isinstance(env, dict) else []):
            sval = str(v)
            if RAW_SECRET_VAL_RE.search(sval) or (
                SECRET_KEY_RE.search(str(k))
                and len(sval) >= 16
                and not sval.startswith(("$", "${", "op://", "vault:"))
            ):
                findings.append(
                    {
                        "server": name,
                        "severity": "CRITICAL",
                        "code": "MCP-PLAIN-SECRET",
                        "message": f"Plaintext credential stored in env['{k}'] (value redacted).",
                    }
                )

        if RAW_SECRET_VAL_RE.search(" ".join(args)):
            findings.append(
                {
                    "server": name,
                    "severity": "CRITICAL",
                    "code": "MCP-ARG-SECRET",
                    "message": "Hardcoded token passed in CLI args (exposed via process listing).",
                }
            )

        summaries.append(
            {
                "server": name,
                "command": cmd,
                "binary_found": bool(resolved),
                "est_schema_tokens": 850,
            }
        )

    total_tokens = sum(s["est_schema_tokens"] for s in summaries)
    if total_tokens > 8000:
        findings.append(
            {
                "server": "*",
                "severity": "LOW",
                "code": "MCP-CONTEXT-BLOAT",
                "message": f"{len(summaries)} servers add ~{total_tokens} schema tokens per turn.",
            }
        )

    crit_high = sum(1 for f in findings if f["severity"] in ("CRITICAL", "HIGH"))
    return {
        "servers_checked": len(summaries),
        "estimated_turn_overhead_tokens": total_tokens,
        "critical_or_high_count": crit_high,
        "servers": summaries,
        "findings": findings,
    }


MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_mcp_config",
        "description": "Audit an MCP JSON configuration string or file path for plaintext credentials, unpinned npx/uvx packages, missing binaries, and token bloat.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "config_json": {"type": "string", "description": "Raw JSON content of mcp.json / claude_desktop_config.json."},
            },
            "required": ["config_json"],
        },
    }
]


def handle_mcp_request(msg: dict[str, Any]) -> dict[str, Any] | None:
    method = msg.get("method", "")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if method.startswith("notifications/"):
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": MCP_TOOLS}}
    if method == "tools/call":
        if params.get("name") == "audit_mcp_config":
            raw = str((params.get("arguments") or {}).get("config_json", "{}"))
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {"content": [{"type": "text", "text": f"Invalid JSON: {exc}"}], "isError": True},
                }
            report = audit_config_dict(parsed)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"content": [{"type": "text", "text": json.dumps(report, indent=2)}], "isError": False},
            }
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": "Unknown tool"}}
    if msg_id is not None:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
    return None


def serve_mcp_stdio(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> int:
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_mcp_request(msg)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and args_list[0] == "mcp":
        return serve_mcp_stdio()

    ap = argparse.ArgumentParser(description="MCP Config Doctor — Security & Token Bloat Auditor for mcp.json")
    ap.add_argument("config", help="Path to mcp.json / claude_desktop_config.json (or 'mcp' to run MCP stdio server)")
    ns = ap.parse_args(args_list)

    with open(ns.config, encoding="utf-8") as f:
        data = json.load(f)
    report = audit_config_dict(data)
    print(json.dumps(report, indent=2))
    return 2 if report["critical_or_high_count"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
