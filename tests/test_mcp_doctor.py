import io
import json
from mcp_doctor_lite import audit_config_dict, serve_mcp_stdio


def test_audit_detects_plaintext_secrets_and_unpinned_npx():
    cfg = {
        "mcpServers": {
            "risky-server": {
                "command": "npx",
                "args": ["-y", "unpinned-mcp-pkg"],
                "env": {"OPENAI_API_KEY": "sk-proj-1234567890abcdef1234567890"},
            }
        }
    }
    rep = audit_config_dict(cfg)
    codes = {f["code"] for f in rep["findings"]}
    assert "MCP-PLAIN-SECRET" in codes
    assert "MCP-SUPPLY-UNPINNED" in codes
    assert rep["critical_or_high_count"] >= 1


def test_mcp_stdio_roundtrip():
    cfg_str = json.dumps({"mcpServers": {"demo": {"command": "python3", "args": ["-V"]}}})
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "audit_mcp_config", "arguments": {"config_json": cfg_str}},
        },
    ]
    out = io.StringIO()
    assert serve_mcp_stdio(stdin=io.StringIO("\n".join(json.dumps(r) for r in reqs) + "\n"), stdout=out) == 0
    resps = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    assert len(resps) == 3
    assert resps[0]["result"]["serverInfo"]["name"] == "mcp-config-doctor"
    body = json.loads(resps[2]["result"]["content"][0]["text"])
    assert body["servers_checked"] == 1
