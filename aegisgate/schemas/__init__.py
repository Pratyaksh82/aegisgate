"""Schema package loader that exposes sprint schemas present on disk."""

import importlib

__all__ = []

_SCHEMA_EXPORTS = {
    "s1_core": ["GateRequest", "GateResponse", "AuditEvent"],
    "s2_mcp": ["MCPToolCall", "PolicyVerdict"],
    "s3_rbac_budget": ["RolePolicy", "BudgetState"],
    "s4_trace": ["TraceRecord", "ReplayResult"],
    "s5_audit_ml": ["AuditBlock", "AnomalyScore"],
    "s6_api": ["ApiStatusResponse", "SCHEMA_VERSION"],
}

for _mod_name, _names in _SCHEMA_EXPORTS.items():
    try:
        _mod = importlib.import_module(f"aegisgate.schemas.{_mod_name}")
        for _sym in _names:
            globals()[_sym] = getattr(_mod, _sym)
            __all__.append(_sym)
    except ModuleNotFoundError:
        pass
