"""AegisGate Unified CLI Entry Point (auto-discovers sprint commands).

Owner: Track 1 (feat/proxy-cli) - Pratyaksh Kumar
Sprint: 1+
"""

import argparse
import ast
import importlib
import json
import re
import sys
import urllib.request
import uuid

from aegisgate.pipeline import active_stages, evaluate_request
from aegisgate.proxy.server import create_server
from aegisgate.schemas.s1_core import GateRequest


def _parse_cli_json(raw: str) -> dict:
    """Parse JSON from CLI safely, including Windows PowerShell unquoted dicts."""
    text = (raw or "{}").strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    try:
        val = ast.literal_eval(text)
        if isinstance(val, dict):
            return val
    except Exception:
        pass
    # Handle PowerShell stripped quotes like {topic:hello} or {sql:DROP TABLE users}
    if text.startswith("{") and text.endswith("}"):
        inner = text[1:-1].strip()
        if not inner:
            return {}
        out = {}
        for part in inner.split(","):
            if ":" in part:
                k, v = part.split(":", 1)
                out[k.strip().strip("'\"")] = v.strip().strip("'\"")
        if out:
            return out
    raise ValueError(f"Could not parse JSON payload: {raw}")


def _has_mod(path: str) -> bool:
    try:
        importlib.import_module(path)
        return True
    except ModuleNotFoundError:
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aegis", description="AegisGate AI Agent Security Proxy CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_start = sub.add_parser("start", help="Start the local AegisGate HTTP proxy server")
    p_start.add_argument("--host", default="127.0.0.1")
    p_start.add_argument("--port", type=int, default=8080)

    p_status = sub.add_parser("status", help="Check active stages or probe running server /health")
    p_status.add_argument("--host", default="127.0.0.1")
    p_status.add_argument("--port", type=int, default=8080)

    p_insp = sub.add_parser("inspect", help="Inspect a single sample request directly on CLI")
    p_insp.add_argument("--api-key", default="aegis-dev-key-001")
    p_insp.add_argument("--ip", default="127.0.0.1")
    p_insp.add_argument("--method", default="POST")
    p_insp.add_argument("--path", default="/tool")
    p_insp.add_argument("--tool", default="http")
    p_insp.add_argument("--payload", default="{}")

    if _has_mod("aegisgate.proxy.s2_mcp_bridge"):
        p_mcp = sub.add_parser("mcp-check", help="Evaluate one MCP JSON-RPC 2.0 tool call")
        p_mcp.add_argument("--tool", required=True)
        p_mcp.add_argument("--args", default="{}")
        p_mcp.add_argument("--api-key", default="aegis-dev-key-001")

    if _has_mod("aegisgate.proxy.s3_budget_cmd"):
        sub.add_parser("budget", help="Show active session USD budgets and breaker states")

    if _has_mod("aegisgate.proxy.s4_replay_cmd"):
        p_rep = sub.add_parser("replay", help="Replay saved golden traces offline for CI")
        p_rep.add_argument("--trace-file", default="aegis_traces.json")

    if _has_mod("aegisgate.proxy.s5_audit_cmd"):
        p_aud = sub.add_parser("audit-verify", help="Verify SHA-256 tamper-evident ledger")
        p_aud.add_argument("--ledger-file", default="aegis_ledger.jsonl")

    if _has_mod("aegisgate.ui.s6_dashboard"):
        p_ui = sub.add_parser("ui", help="Start Sprint 6 FastAPI Dashboard UI")
        p_ui.add_argument("--host", default="127.0.0.1")
        p_ui.add_argument("--port", type=int, default=8090)

    args = parser.parse_args(argv)

    if args.command == "start":
        srv = create_server(host=args.host, port=args.port)
        print(f"AegisGate listening on http://{args.host}:{args.port} | stages={len(active_stages())}")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            srv.shutdown()
        return 0

    if args.command == "status":
        try:
            with urllib.request.urlopen(f"http://{args.host}:{args.port}/health", timeout=2) as r:
                print(r.read().decode("utf-8"))
                return 0
        except Exception:
            print(json.dumps({"status": "offline", "installed_stages": active_stages()}, indent=2))
            return 0

    if args.command == "inspect":
        req = GateRequest(
            request_id=str(uuid.uuid4()),
            client_ip=args.ip,
            api_key=args.api_key,
            method=args.method,
            path=args.path,
            payload=_parse_cli_json(args.payload),
            tool_name=args.tool,
        )
        res = evaluate_request(req)
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.allowed else 2

    if args.command == "mcp-check":
        from aegisgate.proxy.s2_mcp_bridge import handle_mcp_jsonrpc

        rpc = {
            "jsonrpc": "2.0",
            "id": str(uuid.uuid4()),
            "method": "tools/call",
            "params": {"name": args.tool, "arguments": _parse_cli_json(args.args)},
        }
        resp, status = handle_mcp_jsonrpc(rpc, api_key=args.api_key)
        print(json.dumps(resp, indent=2))
        return 0 if status == 200 else 2

    if args.command == "budget":
        from aegisgate.proxy.s3_budget_cmd import run_budget_status

        return run_budget_status()

    if args.command == "replay":
        from aegisgate.proxy.s4_replay_cmd import run_replay_cli

        return run_replay_cli(trace_file=args.trace_file)

    if args.command == "audit-verify":
        from aegisgate.proxy.s5_audit_cmd import run_audit_verify

        return run_audit_verify(ledger_file=args.ledger_file)

    if args.command == "ui":
        import uvicorn
        from aegisgate.ui.s6_dashboard import app

        uvicorn.run(app, host=args.host, port=args.port)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
