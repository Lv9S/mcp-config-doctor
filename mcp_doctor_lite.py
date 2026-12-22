#!/usr/bin/env python3
"""MCP Config Doctor Lite - Quick binary check for mcp.json"""
import json, shutil, sys
cfg = json.load(open(sys.argv[1]))
servers = cfg.get("mcpServers") or cfg.get("servers") or {}
for name, s in servers.items():
    cmd = s.get("command", "")
    ok = bool(shutil.which(cmd))
    print(f"[{'OK' if ok else 'MISSING'}] {name}: command={cmd}")
