"""Sprint 1 Smoke & Foundation Tests (runs standalone in Sprint 1 and cumulatively in S2-S6).

Owner: Track 5 (feat/logs-testing) - Kushagra Arya
Sprint: 1
"""

import json
import threading
import urllib.error
import urllib.request

from aegisgate.logs.s1_jsonl import read_logs
from aegisgate.pipeline import evaluate_request
from aegisgate.proxy.server import create_server
from aegisgate.schemas.s1_core import GateRequest


def _reset_if_needed() -> None:
    try:
        from aegisgate.policy.s3_rbac_breaker import reset_budgets
        reset_budgets()
    except ModuleNotFoundError:
        pass
    try:
        from aegisgate.policy.s5_quarantine import clear_quarantine
        clear_quarantine()
    except ModuleNotFoundError:
        pass


def test_sprint1_valid_request_allowed(tmp_path) -> None:
    _reset_if_needed()
    log_file = str(tmp_path / "audit.jsonl")
    req = GateRequest(
        request_id="s1-ok-1",
        client_ip="127.0.0.1",
        api_key="aegis-dev-key-001",
        method="POST",
        path="/docs/read",
        payload={"topic": "quarterly report summary"},
        tool_name="http",
    )
    resp = evaluate_request(req, log_path=log_file)
    assert resp.allowed is True
    assert resp.status_code == 200
    assert len(read_logs(log_file)) == 1


def test_sprint1_invalid_api_key_blocked(tmp_path) -> None:
    _reset_if_needed()
    log_file = str(tmp_path / "audit.jsonl")
    req = GateRequest(
        request_id="s1-auth-fail",
        client_ip="127.0.0.1",
        api_key="wrong-key",
        method="GET",
        path="/docs/read",
    )
    resp = evaluate_request(req, log_path=log_file)
    assert resp.allowed is False
    assert resp.status_code == 401


def test_sprint1_blocked_ip_and_keyword(tmp_path) -> None:
    _reset_if_needed()
    log_file = str(tmp_path / "audit.jsonl")
    bad_ip_req = GateRequest(
        request_id="s1-ip-block",
        client_ip="192.0.2.99",
        api_key="aegis-dev-key-001",
        method="GET",
        path="/docs/read",
    )
    assert evaluate_request(bad_ip_req, log_path=log_file).allowed is False

    bad_kw_req = GateRequest(
        request_id="s1-kw-block",
        client_ip="127.0.0.1",
        api_key="aegis-dev-key-001",
        method="POST",
        path="/docs/read",
        payload={"cmd": "rm -rf /"},
    )
    assert evaluate_request(bad_kw_req, log_path=log_file).allowed is False


def test_sprint1_http_server_health_and_inspect(tmp_path) -> None:
    _reset_if_needed()
    srv = create_server(host="127.0.0.1", port=0, log_path=str(tmp_path / "http.jsonl"))
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as r:
            assert r.status == 200
            data = json.loads(r.read().decode("utf-8"))
            assert data["status"] == "ok"

        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/inspect",
            data=json.dumps({"payload": {"msg": "hello aegis"}}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-API-Key": "aegis-dev-key-001"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=2) as r:
            assert r.status == 200
            out = json.loads(r.read().decode("utf-8"))
            assert out["allowed"] is True
    finally:
        srv.shutdown()
        srv.server_close()
