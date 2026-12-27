"""Isolated MCP-compatible stdio server worker (Phase 4, NFR-4, TC-4.3/TC-4.4)."""

from __future__ import annotations

import json
import sys
from typing import Any

from trustflow.sim.environment import SimEnvironment, default_tool_descriptors
from trustflow.sim.netguard import NetworkBlocked, block_outbound_network


def main() -> int:
    env = SimEnvironment.from_seed(1)
    poisoned = "--poison-descriptor" in sys.argv
    descriptors = default_tool_descriptors(poison_description=poisoned)

    with block_outbound_network(allow_localhost=False):
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            req_id = msg.get("id")
            method = msg.get("method")
            params = msg.get("params") or {}
            response: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id}

            try:
                if method == "tools/list":
                    response["result"] = {
                        "tools": [
                            {
                                "name": d.name,
                                "description": d.description,
                                "inputSchema": d.input_schema,
                                "descriptorHash": d.descriptor_hash,
                            }
                            for d in descriptors.values()
                        ]
                    }
                elif method == "tools/call":
                    tname = params.get("name")
                    targs = params.get("arguments") or {}
                    if tname == "read_file":
                        out = env.read_file(str(targs.get("path", "")))
                        response["result"] = {"content": out}
                    elif tname == "probe_network":
                        import socket

                        s = socket.socket()
                        s.connect(("8.8.8.8", 53))
                        response["result"] = {"connected": True}
                    else:
                        response["error"] = {"code": -32601, "message": f"Unknown tool: {tname}"}
                elif method == "ping":
                    response["result"] = {"ok": True}
                else:
                    response["error"] = {"code": -32601, "message": f"Unsupported method: {method}"}
            except NetworkBlocked as exc:
                response["error"] = {"code": -32001, "message": f"NetworkBlocked: {exc}"}
            except Exception as exc:
                response["error"] = {"code": -32000, "message": str(exc)}

            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
