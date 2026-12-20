"""Read-only CardiGauge MCP server over newline-delimited JSON-RPC 2.0 on stdio."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from . import __version__
from .scan import scan, snippet

SCAN_PATH = "cardigauge_scan_path"
SCAN_SNIPPET = "cardigauge_scan_snippet"
PROTOCOL = "2025-11-25"
SUPPORTED_VERSIONS = (PROTOCOL, "2025-06-18", "2025-03-26", "2024-11-05")
MAX_LINE_BYTES = 8 << 20


def _tools() -> list[dict[str, Any]]:
    def _tool(name: str, description: str, *fields: str) -> dict[str, Any]:
        return {
            "name": name,
            "description": description,
            "annotations": {"readOnlyHint": True, "openWorldHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {k: {"type": "string", "minLength": 1} for k in fields},
                "required": list(fields),
                "additionalProperties": False,
            },
        }

    return [
        _tool(
            SCAN_PATH,
            "Scan a relative file or directory within the server working directory for cardinality risk.",
            "path",
        ),
        _tool(
            SCAN_SNIPPET,
            "Scan Go, Python, TypeScript, JavaScript, PromQL or YAML source for cardinality risk.",
            "language",
            "code",
        ),
    ]


def _rpc_error(rid: Any, code: int, msg: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": msg}}


class Server:
    def __init__(self) -> None:
        self.initialized = False
        self.ready = False

    def handle(self, line: str) -> dict[str, Any] | None:
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            return _rpc_error(None, -32700, "Parse error")

        if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or not isinstance(req.get("method"), str) or not req["method"]:
            return _rpc_error(None, -32600, "Invalid request")

        method = req["method"]
        if "id" not in req or req["id"] is None:
            if method == "notifications/initialized" and self.initialized:
                self.ready = True
            return None

        rid = req["id"]
        if isinstance(rid, bool) or not isinstance(rid, (str, int, float)):
            return _rpc_error(None, -32600, "Invalid id")

        params = req.get("params")
        if params is not None and not isinstance(params, dict):
            return _rpc_error(rid, -32602, "Expected object parameters")
        params = params or {}

        if method == "initialize":
            if self.initialized:
                return _rpc_error(rid, -32600, "Already initialized")
            proto = params.get("protocolVersion")
            if not isinstance(proto, str) or not proto:
                return _rpc_error(rid, -32602, "Missing protocolVersion")
            version = proto if proto in SUPPORTED_VERSIONS else PROTOCOL
            self.initialized = True
            result: Any = {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "cardigauge", "version": __version__},
                "instructions": (
                    "CardiGauge is an offline OpenTelemetry, Prometheus, Datadog, and PromQL "
                    "cardinality gate by Red Peak Software LLC. It is not affiliated with or "
                    "endorsed by OpenTelemetry, CNCF, Prometheus, Datadog, Grafana Labs, or GitHub."
                ),
            }
        elif method == "ping":
            result = {}
        elif method in ("tools/list", "tools/call"):
            if not self.ready:
                return _rpc_error(rid, -32002, "Complete initialization first")
            if method == "tools/list":
                result = {"tools": _tools()}
            else:
                name = params.get("name")
                arguments = params.get("arguments")
                if not isinstance(name, str) or (
                    arguments is not None and not isinstance(arguments, dict)
                ):
                    return _rpc_error(rid, -32602, "Expected name and string arguments")
                args = arguments or {}
                if any(not isinstance(k, str) or not isinstance(v, str) for k, v in args.items()):
                    return _rpc_error(rid, -32602, "Expected name and string arguments")
                if name == SCAN_PATH:
                    if set(args.keys()) != {"path"} or not args["path"]:
                        return _rpc_error(rid, -32602, "Expected path")
                    try:
                        report = scan(args["path"], confined=True)
                        err_msg = None
                    except (ValueError, OSError) as exc:
                        report = None
                        err_msg = str(exc)
                elif name == SCAN_SNIPPET:
                    if set(args.keys()) != {"language", "code"} or not args["language"] or not args["code"]:
                        return _rpc_error(rid, -32602, "Expected language and code")
                    try:
                        report = snippet(args["language"], args["code"])
                        err_msg = None
                    except (ValueError, OSError) as exc:
                        report = None
                        err_msg = str(exc)
                else:
                    return _rpc_error(rid, -32602, "Unknown tool")

                if err_msg is not None:
                    result = {
                        "isError": True,
                        "content": [{"type": "text", "text": err_msg}],
                    }
                else:
                    payload = report.to_dict()
                    result = {
                        "isError": False,
                        "content": [{"type": "text", "text": json.dumps(payload, separators=(",", ":"))}],
                        "structuredContent": payload,
                    }
        else:
            return _rpc_error(rid, -32601, "Method not found")

        return {"jsonrpc": "2.0", "id": rid, "result": result}


def serve(in_stream: TextIO = sys.stdin, out_stream: TextIO = sys.stdout) -> None:
    srv = Server()
    for raw in in_stream:
        if len(raw.encode("utf-8")) > MAX_LINE_BYTES:
            out_stream.write(json.dumps(_rpc_error(None, -32600, "Message exceeds 8 MiB")) + "\n")
            out_stream.flush()
            continue
        line = raw.strip()
        if not line:
            continue
        response = srv.handle(line)
        if response is not None:
            out_stream.write(json.dumps(response) + "\n")
            out_stream.flush()


def main() -> int:
    serve(sys.stdin, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
