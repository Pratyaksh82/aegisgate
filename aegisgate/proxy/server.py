"""Sprint 1 Local HTTP Proxy Server (pure Python stdlib).

Owner: Track 1 (feat/proxy-cli) - Pratyaksh Kumar
Sprint: 1 (HTTP listener for /health and /inspect; delegates /mcp if Sprint 2 exists)
"""

import json
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict

from aegisgate import __version__
from aegisgate.pipeline import active_stages, evaluate_request
from aegisgate.schemas.s1_core import GateRequest


class AegisHTTPHandler(BaseHTTPRequestHandler):
    """Handles incoming HTTP inspection and health-check requests."""

    log_path: str = "aegis_audit.jsonl"

    def _send_json(self, status_code: int, body: Dict[str, Any]) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return  # Keep terminal output clean during CLI demos

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "aegisgate",
                    "version": __version__,
                    "active_stages": active_stages(),
                },
            )
            return
        self._send_json(404, {"error": f"Unknown GET route: {self.path}"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
        try:
            body = json.loads(raw_body) if raw_body.strip() else {}
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON body"})
            return

        api_key = self.headers.get("X-API-Key", "")
        client_ip = self.headers.get("X-Forwarded-For", self.client_address[0])

        if self.path == "/mcp":
            try:
                from aegisgate.proxy.s2_mcp_bridge import handle_mcp_jsonrpc
            except ModuleNotFoundError:
                self._send_json(501, {"error": "MCP bridge is available starting in Sprint 2"})
                return
            resp_dict, status = handle_mcp_jsonrpc(body, api_key=api_key, client_ip=client_ip)
            self._send_json(status, resp_dict)
            return

        if self.path == "/inspect":
            req = GateRequest(
                request_id=str(body.get("request_id", uuid.uuid4())),
                client_ip=client_ip,
                api_key=api_key,
                method=str(body.get("method", "POST")),
                path=str(body.get("target_path", "/tool")),
                payload=dict(body.get("payload") or {}),
                tool_name=str(body.get("tool_name", "http")),
                metadata=dict(body.get("metadata") or {}),
            )
            decision = evaluate_request(req, log_path=self.log_path, record_trace=True)
            self._send_json(decision.status_code, decision.to_dict())
            return

        self._send_json(404, {"error": f"Unknown POST route: {self.path}"})


def create_server(host: str = "127.0.0.1", port: int = 8080, log_path: str = "aegis_audit.jsonl") -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer instance."""
    handler_cls = type("BoundAegisHandler", (AegisHTTPHandler,), {"log_path": log_path})
    return ThreadingHTTPServer((host, port), handler_cls)
