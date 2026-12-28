"""Auto-discovering AegisGate security pipeline.

Owner: Track 1 (feat/proxy-cli) - Pratyaksh Kumar
Notes: Automatically loads only the sprint stages present on disk so any
       extracted sprint (Sprint 1..6) runs cleanly without ImportError.
"""

import importlib
import time
from typing import Any, List, Optional

from aegisgate.firewall import s1_basic
from aegisgate.logs import s1_jsonl
from aegisgate.policy import s1_apikey
from aegisgate.schemas.s1_core import GateRequest, GateResponse


def _opt(module_path: str) -> Optional[Any]:
    """Import an optional sprint stage module if it exists in this extraction."""
    try:
        return importlib.import_module(module_path)
    except ModuleNotFoundError:
        return None


def active_stages() -> List[str]:
    """Return names of all sprint modules currently installed on disk."""
    candidates = [
        "aegisgate.policy.s1_apikey",
        "aegisgate.firewall.s1_basic",
        "aegisgate.logs.s1_jsonl",
        "aegisgate.policy.s2_yaml_fs",
        "aegisgate.firewall.s2_sql_ast",
        "aegisgate.proxy.s2_mcp_bridge",
        "aegisgate.logs.s2_rule_hits",
        "aegisgate.policy.s3_rbac_breaker",
        "aegisgate.firewall.s3_pii",
        "aegisgate.firewall.s4_normalizer",
        "aegisgate.policy.s4_fuzzy_match",
        "aegisgate.logs.s4_replay",
        "aegisgate.logs.s5_hash_ledger",
        "aegisgate.logs.s5_anomaly_ml",
        "aegisgate.policy.s5_quarantine",
        "aegisgate.firewall.s6_tuning",
        "aegisgate.ui.s6_dashboard",
    ]
    return [m for m in candidates if _opt(m) is not None]


def evaluate_request(
    req: GateRequest,
    log_path: str = s1_jsonl.DEFAULT_LOG_PATH,
    ledger_path: Optional[str] = None,
    record_trace: bool = False,
) -> GateResponse:
    """Pass an incoming GateRequest through every installed security stage."""
    t0 = time.perf_counter()
    rules = s1_apikey.load_json_rules()

    quarantine_mod = _opt("aegisgate.policy.s5_quarantine")
    rbac_mod = _opt("aegisgate.policy.s3_rbac_breaker")
    yaml_fs_mod = _opt("aegisgate.policy.s2_yaml_fs")
    sql_ast_mod = _opt("aegisgate.firewall.s2_sql_ast")
    pii_mod = _opt("aegisgate.firewall.s3_pii")
    anomaly_mod = _opt("aegisgate.logs.s5_anomaly_ml")
    metrics_mod = _opt("aegisgate.logs.s2_rule_hits")
    replay_mod = _opt("aegisgate.logs.s4_replay")
    ledger_mod = _opt("aegisgate.logs.s5_hash_ledger")
    tuning_mod = _opt("aegisgate.firewall.s6_tuning")

    decision: Optional[GateResponse] = None

    if quarantine_mod and quarantine_mod.is_quarantined(req.api_key):
        decision = GateResponse(
            request_id=req.request_id,
            allowed=False,
            status_code=403,
            reason="API key is quarantined due to anomalous behavior",
            stage="policy.s5_quarantine",
        )

    if decision is None:
        decision = s1_apikey.check_api_key(req, rules)

    if decision is None and rbac_mod:
        decision = rbac_mod.inspect(req, rules)

    if decision is None and yaml_fs_mod:
        decision = yaml_fs_mod.inspect(req, rules)

    if decision is None:
        decision = s1_basic.inspect(req, rules)

    if decision is None and sql_ast_mod:
        sql_text = req.payload.get("sql") or req.payload.get("query")
        if tuning_mod and isinstance(sql_text, str) and sql_text.strip():
            ok, rule_id, reason = tuning_mod.cached_sql_check(sql_text)
            if not ok:
                decision = GateResponse(
                    request_id=req.request_id,
                    allowed=False,
                    status_code=403,
                    reason=reason,
                    stage="firewall.s6_tuning",
                    metadata={"rule_id": rule_id},
                )
        else:
            decision = sql_ast_mod.inspect(req, rules)

    if decision is None and pii_mod:
        pii_mod.inspect(req, rules)

    if decision is None and anomaly_mod and not req.metadata.get("skip_ml"):
        score = anomaly_mod.GLOBAL_ANOMALY_DETECTOR.score_request(req)
        req.metadata["anomaly_score"] = score.score
        if score.quarantined and quarantine_mod:
            quarantine_mod.quarantine_key(req.api_key)
            decision = GateResponse(
                request_id=req.request_id,
                allowed=False,
                status_code=403,
                reason=f"Blocked by ML Anomaly Detector (score={score.score})",
                stage="logs.s5_anomaly_ml",
                metadata={"anomaly": score.to_dict()},
            )

    if decision is None:
        decision = GateResponse(
            request_id=req.request_id,
            allowed=True,
            status_code=200,
            reason="Allowed by all active AegisGate stages",
            stage="pipeline",
            sanitized_payload=req.payload,
            metadata=dict(req.metadata),
        )

    decision.latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    event = s1_jsonl.log_decision(req, decision, log_path=log_path)
    if metrics_mod:
        metrics_mod.GLOBAL_METRICS.record(decision.allowed, decision.stage, decision.latency_ms)
    if record_trace and replay_mod:
        replay_mod.GLOBAL_TRACE_BUFFER.record(req, decision)
    if ledger_mod and ledger_path:
        ledger_mod.append_block(event.to_dict(), ledger_path=ledger_path)

    return decision
