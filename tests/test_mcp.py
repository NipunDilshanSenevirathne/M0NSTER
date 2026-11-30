"""The MCP server speaks JSON-RPC over stdio and never offers operator powers."""
from __future__ import annotations

import json
import subprocess
import sys

from conftest import run_env


def rpc(eng, *msgs):
    proc = subprocess.run([sys.executable, "-m", "m0nster", "mcp"], input="\n".join(json.dumps(m) for m in msgs) + "\n",
                          env=run_env(eng), cwd=str(eng.root), capture_output=True, text=True, timeout=60)
    return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


def test_initialize_and_list_tools(eng):
    out = rpc(eng,
              {"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "pytest", "version": "1"}}},
              {"jsonrpc": "2.0", "method": "notifications/initialized"},
              {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    init = next(m for m in out if m.get("id") == 1)
    assert init["result"]["protocolVersion"] == "2025-06-18"
    tools = {t["name"] for t in next(m for m in out if m.get("id") == 2)["result"]["tools"]}
    assert {"m0n_probe", "m0n_exp", "m0n_triad", "m0n_finding_new", "m0n_noise_check"} <= tools
    # operator powers are never tools
    assert not any(x in name for name in tools for x in ("confirm", "signoff", "approve", "release", "unlock"))


def test_scope_check_tool(eng):
    out = rpc(eng, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
              {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "m0n_check", "arguments": {"target": "http://127.0.0.2/"}}})
    res = next(m for m in out if m.get("id") == 2)["result"]
    payload = json.loads(res["content"][0]["text"])
    assert payload["allowed"] is False
