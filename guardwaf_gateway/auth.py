"""
GuardWAF Gateway-to-Downstream Cryptographic Authorization Module.

Implements short-lived, parameter-bound HMAC-SHA256 authorization envelopes
to ensure:
1. Downstream tools reject direct, unproxied invocations.
2. Authorization cannot be forged with static header values.
3. Parameters and action targets are cryptographically bound (tamper-evident).
4. Replay attacks are detected and blocked via action_id nonces within the validity window.
5. Fail-closed behavior on all validation errors.
"""

import hashlib
import hmac
import json
import threading
import time
from typing import Any, Dict, Optional, Tuple


class ReplayCache:
    """Thread-safe TTL in-memory replay cache for action_id nonces."""

    def __init__(self, ttl_seconds: int = 120):
        self._lock = threading.Lock()
        self._ttl = ttl_seconds
        self._seen: Dict[str, float] = {}

    def is_replayed(self, action_id: str) -> bool:
        now = time.time()
        with self._lock:
            # Purge expired nonces
            expired = [aid for aid, expiry in self._seen.items() if expiry < now]
            for aid in expired:
                del self._seen[aid]

            if action_id in self._seen:
                return True

            self._seen[action_id] = now + self._ttl
            return False

    def clear(self):
        with self._lock:
            self._seen.clear()


# Default process-level replay cache
default_replay_cache = ReplayCache()


def canonical_param_hash(parameters: Any) -> str:
    """Computes SHA-256 hash over canonical, key-sorted JSON serialization."""
    if parameters is None:
        serialized = "{}"
    elif isinstance(parameters, (dict, list)):
        serialized = json.dumps(parameters, sort_keys=True, separators=(",", ":"))
    elif isinstance(parameters, (bytes, bytearray)):
        serialized = parameters.decode("utf-8", errors="replace")
    elif isinstance(parameters, str):
        try:
            parsed = json.loads(parameters)
            serialized = json.dumps(parsed, sort_keys=True, separators=(",", ":"))
        except Exception:
            serialized = parameters
    else:
        serialized = str(parameters)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def generate_downstream_auth_headers(
    tool: str,
    action_id: str,
    parameters: Any,
    secret: str,
    ttl_seconds: int = 60,
    agent_id: Optional[str] = None,
    session_id: Optional[str] = None,
    matched_rule: Optional[str] = None,
) -> Dict[str, str]:
    """
    Generates cryptographically signed authorization headers for downstream invocation.
    """
    if not secret:
        raise ValueError("Downstream signing secret cannot be empty.")

    now = int(time.time())
    param_hash = canonical_param_hash(parameters)
    raw_payload = f"{action_id}:{tool}:{now}:{param_hash}".encode("utf-8")
    signature = hmac.new(secret.encode("utf-8"), raw_payload, hashlib.sha256).hexdigest()
    auth_token = f"gwauth.v1.{action_id}.{tool}.{now}.{param_hash}.{signature}"

    headers = {
        "Content-Type": "application/json",
        "X-GuardWAF-Action-Id": action_id,
        "X-GuardWAF-Decision": "allowed",
        "X-GuardWAF-Action-Status": "allowed",
        "X-GuardWAF-Tool": tool,
        "X-GuardWAF-Timestamp": str(now),
        "X-GuardWAF-Param-Hash": param_hash,
        "X-GuardWAF-Signature": signature,
        "X-GuardWAF-Auth-Token": auth_token,
    }
    if agent_id:
        headers["X-GuardWAF-Agent-ID"] = agent_id
    if session_id:
        headers["X-GuardWAF-Session-ID"] = session_id
    if matched_rule:
        headers["X-GuardWAF-Matched-Rule"] = str(matched_rule)

    return headers


def verify_downstream_authorization(
    headers: Dict[str, str],
    endpoint_tool: str,
    body: Any,
    secret: str,
    max_drift_seconds: int = 60,
    replay_cache: Optional[ReplayCache] = None,
) -> Tuple[bool, int, str]:
    """
    Verifies downstream authorization envelope.
    Returns: (is_authorized, http_status_code, error_or_success_message)
    """
    if not secret:
        return False, 500, "Server configuration error: Downstream verification secret not configured"

    # Normalize incoming header keys to lowercase
    lower_hdrs = {k.lower(): v for k, v in headers.items()}

    # 1. Check for token or explicit signature headers
    auth_token = lower_hdrs.get("x-guardwaf-auth-token")
    action_id = lower_hdrs.get("x-guardwaf-action-id")
    decision = lower_hdrs.get("x-guardwaf-decision")
    sig = lower_hdrs.get("x-guardwaf-signature")
    ts_str = lower_hdrs.get("x-guardwaf-timestamp")
    param_hash = lower_hdrs.get("x-guardwaf-param-hash")
    token_tool = lower_hdrs.get("x-guardwaf-tool")

    if auth_token and auth_token.startswith("gwauth.v1."):
        parts = auth_token.split(".")
        if len(parts) == 7:
            _, _, t_aid, t_tool, t_ts, t_phash, t_sig = parts
            action_id = action_id or t_aid
            token_tool = token_tool or t_tool
            ts_str = ts_str or t_ts
            param_hash = param_hash or t_phash
            sig = sig or t_sig

    if not action_id or not sig or not ts_str or not param_hash:
        return False, 401, "Missing authorization: Cryptographic GuardWAF authorization headers required"

    # 2. Decision verification
    if decision != "allowed":
        return False, 403, f"Authorization denied: Invalid decision header '{decision}'"

    # 3. Action/target verification
    norm_endpoint = endpoint_tool.strip("/").split("?")[0]
    if token_tool and token_tool != norm_endpoint:
        return False, 403, f"Action mismatch: Authorization is bound to '{token_tool}', not '{norm_endpoint}'"

    # 4. Timestamp & drift verification
    try:
        ts = int(ts_str)
    except (ValueError, TypeError):
        return False, 403, "Invalid authorization: Malformed timestamp"

    now = int(time.time())
    if abs(now - ts) > max_drift_seconds:
        return False, 403, "Authorization expired: Timestamp is outside allowed validity window"

    # 5. Parameter binding verification
    expected_param_hash = canonical_param_hash(body)
    if not hmac.compare_digest(param_hash, expected_param_hash):
        return False, 403, "Parameter tampering detected: Payload does not match authorized digest"

    # 6. Cryptographic HMAC signature verification
    expected_raw = f"{action_id}:{token_tool or norm_endpoint}:{ts}:{param_hash}".encode("utf-8")
    expected_sig = hmac.new(secret.encode("utf-8"), expected_raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return False, 403, "Invalid authorization: Cryptographic signature mismatch (forged or wrong key)"

    # 7. Anti-replay verification
    cache = replay_cache if replay_cache is not None else default_replay_cache
    if cache.is_replayed(action_id):
        return False, 403, "Replay attack detected: Action ID has already been executed"

    return True, 200, "Authorized"
