# MCP Config Doctor — Security, Supply-Chain & Token-Bloat Auditor for `mcp.json`

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg?style=for-the-badge)](LICENSE)
[![MCP Server](https://img.shields.io/badge/MCP-Stdio_Server-7c3aed?style=for-the-badge)](https://modelcontextprotocol.io)
[![Get 3-in-1 Pro Suite ($19 PayPal)](https://img.shields.io/badge/Get_Pro_Suite-$19_USD-ffc439?style=for-the-badge&logo=paypal&logoColor=black)](https://www.paypal.com/ncp/payment/3VFPRHH77ENL6)

Zero-dependency security and performance linter for **Model Context Protocol (MCP)** client configuration files (`claude_desktop_config.json`, `.cursor/mcp.json`, Claude Code, Windsurf, VS Code). Run it as a standalone **CLI / CI gate** or attach it as a self-auditing **MCP `stdio` server**.

## What It Catches

- **`MCP-PLAIN-SECRET` (`CRITICAL`)**: Plaintext OpenAI, Anthropic, GitHub PAT, AWS `AKIA`, Slack, or Stripe live keys stored in `env` blocks on disk.
- **`MCP-ARG-SECRET` (`CRITICAL`)**: Credentials passed directly in CLI `args` (exposed to any local user via `ps aux`).
- **`MCP-BIN-404` (`HIGH`)**: Configured server executables missing from `PATH` or disk.
- **`MCP-SUPPLY-UNPINNED` (`MEDIUM`)**: Dynamic runners (`npx -y`, `bunx`, `uvx`) executing unpinned package names vulnerable to registry supply-chain takeover.
- **`MCP-SHELL-WRAPPER` (`MEDIUM`)**: Subshell wrappers (`sh -c` / `bash -c`) widening command-injection surface.
- **`MCP-CONTEXT-BLOAT` (`LOW`)**: Excessive active MCP servers inflating per-turn tool-schema token overhead.

## Quick Start (CLI & CI)

```bash
# Install directly from GitHub (Python 3.10+ stdlib only)
pip install git+https://github.com/Lv9S/mcp-config-doctor.git

# Audit any MCP config file (exits code 2 if CRITICAL/HIGH findings exist)
mcp-config-doctor ~/.cursor/mcp.json
```

## Run as an MCP Server

```json
{
  "mcpServers": {
    "mcp-config-doctor": {
      "command": "mcp-config-doctor",
      "args": ["mcp"]
    }
  }
}
```

---

## Need Runtime Prompt-Injection Firewall + Per-Tenant LLM USD Budget Circuit-Breaker?

**[Get the 3-in-1 AgentShield + MCP-Doctor Pro + HAR-Audit Pro Commercial Suite ($19 USD Instant Automated ZIP via PayPal)](https://www.paypal.com/ncp/payment/3VFPRHH77ENL6)** (details at https://lv9s.github.io/agentshield/).
