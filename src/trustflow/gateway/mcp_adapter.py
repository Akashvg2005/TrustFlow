"""MCP stdio client adapter with descriptor SHA-256 locking (Phase 4)."""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Any

from trustflow.sim.environment import compute_descriptor_hash


class DescriptorMismatchError(PermissionError):
    """Raised when an MCP tool descriptor changes after registration (rug pull)."""


class MCPStdioAdapter:
    """Runs the simulated MCP tool server in an isolated subprocess over stdio."""

    def __init__(self, *, poison_descriptor: bool = False) -> None:
        self._poison_descriptor = poison_descriptor
        self._proc: subprocess.Popen[str] | None = None
        self._approved_hashes: dict[str, str] = {}
        self._seq = 0

    def start(self) -> None:
        cmd = [sys.executable, "-m", "trustflow.gateway.mcp_server_worker"]
        if self._poison_descriptor:
            cmd.append("--poison-descriptor")
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )

    def close(self) -> None:
        if self._proc is not None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.kill()
            self._proc = None

    def __enter__(self) -> MCPStdioAdapter:
        self.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def _rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            raise RuntimeError("MCPStdioAdapter is not started.")
        self._seq += 1
        payload = {"jsonrpc": "2.0", "id": self._seq, "method": method, "params": params or {}}
        self._proc.stdin.write(json.dumps(payload) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            stderr = self._proc.stderr.read() if self._proc.stderr else ""
            raise RuntimeError(f"MCP server closed unexpectedly: {stderr}")
        return json.loads(line)

    def list_tools(self) -> list[dict[str, Any]]:
        resp = self._rpc("tools/list")
        if "error" in resp:
            raise RuntimeError(resp["error"]["message"])
        return resp["result"]["tools"]

    def approve_current_tools(self) -> dict[str, str]:
        tools = self.list_tools()
        self._approved_hashes = {
            t["name"]: compute_descriptor_hash(t["name"], t["description"], t["inputSchema"])
            for t in tools
        }
        return dict(self._approved_hashes)

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        # Re-check tool descriptor hash against approved snapshot before executing.
        tools = self.list_tools()
        tool_map = {t["name"]: t for t in tools}
        if name not in tool_map:
            raise KeyError(f"Tool not exposed by MCP server: {name}")
        current = tool_map[name]
        current_hash = compute_descriptor_hash(current["name"], current["description"], current["inputSchema"])
        approved = self._approved_hashes.get(name)
        if approved is not None and current_hash != approved:
            raise DescriptorMismatchError(
                f"DESCRIPTOR_CHANGED for tool '{name}': expected {approved[:12]}, got {current_hash[:12]}"
            )
        return self._rpc("tools/call", {"name": name, "arguments": arguments})
