"""Shared data contracts across all 5 AegisGate engineering tracks.

Owner: Track 3 (feat/schemas) - Krishna Kumar Sahu
Sprint: 1 (Core dataclasses)
"""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Optional


@dataclass
class GateRequest:
    """Incoming request entering the AegisGate proxy pipeline."""

    request_id: str
    client_ip: str
    api_key: str
    method: str
    path: str
    payload: Dict[str, Any] = field(default_factory=dict)
    tool_name: str = "http"
    role: str = "analyst"
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert dataclass into a JSON-serializable dictionary."""
        return asdict(self)


@dataclass
class GateResponse:
    """Decision returned by Policy/Firewall stages and sent back by Proxy."""

    request_id: str
    allowed: bool
    status_code: int
    reason: str
    stage: str = "pipeline"
    sanitized_payload: Optional[Dict[str, Any]] = None
    latency_ms: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert decision into a JSON-serializable dictionary."""
        return asdict(self)


@dataclass
class AuditEvent:
    """One append-only audit log entry recorded for every request."""

    timestamp: str
    request_id: str
    client_ip: str
    tool_name: str
    action: str
    allowed: bool
    reason: str
    stage: str
    latency_ms: float = 0.0

    @classmethod
    def from_decision(cls, req: GateRequest, resp: GateResponse) -> "AuditEvent":
        """Build an AuditEvent directly from a GateRequest and GateResponse."""
        return cls(
            timestamp=datetime.now(timezone.utc).isoformat(),
            request_id=req.request_id,
            client_ip=req.client_ip,
            tool_name=req.tool_name,
            action=f"{req.method} {req.path}",
            allowed=resp.allowed,
            reason=resp.reason,
            stage=resp.stage,
            latency_ms=round(resp.latency_ms, 3),
        )

    def to_dict(self) -> Dict[str, Any]:
        """Convert audit record into a dictionary for JSONL writing."""
        return asdict(self)
