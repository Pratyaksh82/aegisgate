"""Sprint 1 API Key Authentication & JSON Policy Loader.

Owner: Track 4 (feat/policy-auth) - Ritika Gour
Sprint: 1 (Pure Python stdlib only)
"""

import json
import os
from typing import Dict, Optional

from aegisgate.schemas.s1_core import GateRequest, GateResponse

DEFAULT_RULES_PATH = os.path.join(os.path.dirname(__file__), "rules_s1.json")


def load_json_rules(path: str = DEFAULT_RULES_PATH) -> Dict:
    """Load Sprint 1 JSON authentication and blocklist rules."""
    if not os.path.exists(path):
        return {
            "valid_api_keys": {"aegis-dev-key-001": "analyst"},
            "blocked_ips": ["192.0.2.99"],
            "blocked_keywords": ["rm -rf /", "drop table"],
        }
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def check_api_key(req: GateRequest, rules: Dict) -> Optional[GateResponse]:
    """Verify X-API-Key against configured keys and attach user role."""
    valid_keys: Dict[str, str] = rules.get("valid_api_keys", {})
    key = (req.api_key or "").strip()
    if not key or key not in valid_keys:
        return GateResponse(
            request_id=req.request_id,
            allowed=False,
            status_code=401,
            reason="Unauthorized: invalid or missing X-API-Key",
            stage="policy.s1_apikey",
        )
    req.role = valid_keys[key]
    return None
