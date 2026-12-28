"""Sprint 1 Basic Firewall: IP blocklist and unsafe-keyword filter.

Owner: Track 2 (feat/firewall) - Kushagra Arya
Sprint: 1 (Pure Python stdlib only)
"""

from typing import Iterable, List, Set

from aegisgate.schemas.s1_core import GateRequest, GateResponse

DEFAULT_BLOCKED_IPS: Set[str] = {"192.0.2.99", "203.0.113.50", "10.99.99.99"}
DEFAULT_BLOCKED_KEYWORDS: List[str] = [
    "rm -rf /",
    "drop table",
    "drop database",
    "truncate table",
    "cat /etc/passwd",
]


def check_ip_blocklist(client_ip: str, blocked_ips: Iterable[str] = DEFAULT_BLOCKED_IPS) -> bool:
    """Return True if client_ip is explicitly blocked."""
    return client_ip.strip() in set(blocked_ips)


def find_blocked_keyword(payload_text: str, keywords: Iterable[str] = DEFAULT_BLOCKED_KEYWORDS) -> str:
    """Return the first matching dangerous keyword, or empty string if clean."""
    lowered = payload_text.lower()
    for word in keywords:
        if word.lower() in lowered:
            return word
    return ""


def inspect(req: GateRequest, rules: dict) -> GateResponse | None:
    """Run Sprint 1 IP and keyword checks. Returns GateResponse if blocked, else None."""
    blocked_ips = rules.get("blocked_ips", DEFAULT_BLOCKED_IPS)
    if check_ip_blocklist(req.client_ip, blocked_ips):
        return GateResponse(
            request_id=req.request_id,
            allowed=False,
            status_code=403,
            reason=f"Blocked client IP: {req.client_ip}",
            stage="firewall.s1_basic",
        )

    keywords = rules.get("blocked_keywords", DEFAULT_BLOCKED_KEYWORDS)
    payload_text = str(req.payload)
    hit = find_blocked_keyword(payload_text, keywords)
    if hit:
        return GateResponse(
            request_id=req.request_id,
            allowed=False,
            status_code=403,
            reason=f"Blocked unsafe keyword detected: '{hit}'",
            stage="firewall.s1_basic",
        )
    return None
