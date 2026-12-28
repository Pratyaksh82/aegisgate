"""Sprint 1 Append-Only JSONL Audit Logger.

Owner: Track 5 (feat/logs-testing) - Kushagra Arya
Sprint: 1 (Pure Python stdlib only)
"""

import json
import os
from typing import Dict, List

from aegisgate.schemas.s1_core import AuditEvent, GateRequest, GateResponse

DEFAULT_LOG_PATH = os.path.join(os.getcwd(), "aegis_audit.jsonl")


def write_event(event: AuditEvent, log_path: str = DEFAULT_LOG_PATH) -> None:
    """Append a single AuditEvent as one JSON line."""
    parent = os.path.dirname(os.path.abspath(log_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(event.to_dict()) + "\n")


def log_decision(req: GateRequest, resp: GateResponse, log_path: str = DEFAULT_LOG_PATH) -> AuditEvent:
    """Create and persist an AuditEvent for any inspected request."""
    event = AuditEvent.from_decision(req, resp)
    write_event(event, log_path=log_path)
    return event


def read_logs(log_path: str = DEFAULT_LOG_PATH) -> List[Dict]:
    """Read all recorded JSONL events from disk."""
    if not os.path.exists(log_path):
        return []
    events: List[Dict] = []
    with open(log_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events
