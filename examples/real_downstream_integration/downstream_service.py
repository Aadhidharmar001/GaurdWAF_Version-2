"""
Downstream HTTP Notification Service for GuardWAF Integration Demonstration.

Runs as an independent HTTP service on a local TCP port (e.g. 127.0.0.1:8088).
Accepts harmless demo notifications, records all received requests and headers
in an in-memory audit store, and provides independent state query endpoints.

Security & Isolation:
- Never sends real emails, touches production data, or alters real accounts.
- Verifies cryptographic HMAC-SHA256 authorization headers bound to action, target, timestamp, and parameters.
- Rejects unproxied direct calls, forged static headers, parameter tampering, and replay attempts.
- Completely decoupled from GuardWAF internal evaluation logic.
- Independent observability via GET /test-state.
"""

import argparse
import hashlib
import hmac
import http.server
import json
import os
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_DEV_DOWNSTREAM_SECRET = "dev_downstream_secret_change_in_prod"
DOWNSTREAM_SECRET = os.getenv("GUARDWAF_DOWNSTREAM_SECRET", DEFAULT_DEV_DOWNSTREAM_SECRET)


class ReplayCache:
    """Thread-safe TTL in-memory replay cache for action_id nonces."""

    def __init__(self, ttl_seconds: int = 120):
        self._lock = threading.Lock()
        self._ttl = ttl_seconds
        self._seen: Dict[str, float] = {}

    def is_replayed(self, action_id: str) -> bool:
        now = time.time()
        with self._lock:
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

    lower_hdrs = {k.lower(): v for k, v in headers.items()}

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

    if decision != "allowed":
        return False, 403, f"Authorization denied: Invalid decision header '{decision}'"

    norm_endpoint = endpoint_tool.strip("/").split("?")[0]
    if token_tool and token_tool != norm_endpoint:
        return False, 403, f"Action mismatch: Authorization is bound to '{token_tool}', not '{norm_endpoint}'"

    try:
        ts = int(ts_str)
    except (ValueError, TypeError):
        return False, 403, "Invalid authorization: Malformed timestamp"

    now = int(time.time())
    if abs(now - ts) > max_drift_seconds:
        return False, 403, "Authorization expired: Timestamp is outside allowed validity window"

    expected_param_hash = canonical_param_hash(body)
    if not hmac.compare_digest(param_hash, expected_param_hash):
        return False, 403, "Parameter tampering detected: Payload does not match authorized digest"

    expected_raw = f"{action_id}:{token_tool or norm_endpoint}:{ts}:{param_hash}".encode("utf-8")
    expected_sig = hmac.new(secret.encode("utf-8"), expected_raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return False, 403, "Invalid authorization: Cryptographic signature mismatch (forged or wrong key)"

    if replay_cache is not None:
        if replay_cache.is_replayed(action_id):
            return False, 403, "Replay attack detected: Action ID has already been executed"

    return True, 200, "Authorized"


class DownstreamStore:
    """Thread-safe in-memory store for downstream HTTP requests."""

    def __init__(self):
        self._lock = threading.Lock()
        self.recorded_requests: List[Dict[str, Any]] = []
        self.replay_cache = ReplayCache()

    def record(self, item: Dict[str, Any]) -> int:
        with self._lock:
            self.recorded_requests.append(item)
            return len(self.recorded_requests)

    def get_state(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "service": "downstream_notification_service",
                "request_count": len(self.recorded_requests),
                "recorded_request_ids": [r.get("request_id") for r in self.recorded_requests],
                "recorded_requests": list(self.recorded_requests),
            }

    def reset(self) -> int:
        with self._lock:
            self.recorded_requests.clear()
            self.replay_cache.clear()
            return 0


# Shared singleton store
store = DownstreamStore()


class DownstreamNotificationHandler(http.server.BaseHTTPRequestHandler):
    """HTTP request handler for the independent downstream notification API."""

    def _send_json(self, status_code: int, data: Dict[str, Any]):
        response_bytes = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response_bytes)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(response_bytes)

    def do_GET(self):
        if self.path == "/test-state":
            state = store.get_state()
            self._send_json(200, state)
        elif self.path == "/health":
            self._send_json(200, {"status": "ok", "service": "downstream_notification_service"})
        else:
            self._send_json(404, {"error": "Not Found", "path": self.path})

    def do_POST(self):
        content_len = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else ""

        try:
            body_json = json.loads(raw_body) if raw_body else {}
        except json.JSONDecodeError:
            body_json = {"raw": raw_body}

        lower_headers = {k.lower(): v for k, v in self.headers.items()}

        if self.path == "/reset-state":
            count = store.reset()
            self._send_json(200, {"status": "reset", "request_count": count})
            return

        if self.path == "/notifications":
            # Cryptographic authorization verification
            is_authorized, status_code, msg = verify_downstream_authorization(
                headers=lower_headers,
                endpoint_tool="notifications",
                body=body_json,
                secret=DOWNSTREAM_SECRET,
                replay_cache=store.replay_cache,
            )
            if not is_authorized:
                self._send_json(status_code, {
                    "error": f"Forbidden: {msg}",
                    "status": "blocked_at_downstream",
                })
                return

            req_id = body_json.get("request_id") or lower_headers.get("x-guardwaf-action-id", f"req_{time.time()}")
            record_item = {
                "request_id": req_id,
                "path": self.path,
                "headers": lower_headers,
                "body": body_json,
                "received_at": time.time(),
                "guardwaf_action_id": lower_headers.get("x-guardwaf-action-id"),
                "guardwaf_decision": lower_headers.get("x-guardwaf-decision"),
                "guardwaf_agent_id": lower_headers.get("x-guardwaf-agent-id"),
                "guardwaf_session_id": lower_headers.get("x-guardwaf-session-id"),
            }
            total_count = store.record(record_item)

            response_payload = {
                "status": "delivered",
                "request_id": req_id,
                "side_effect": "notification_recorded",
                "recipient": body_json.get("recipient"),
                "total_recorded_requests": total_count,
            }
            self._send_json(200, response_payload)
        else:
            self._send_json(404, {"error": "Endpoint not found", "path": self.path})

    def log_message(self, format, *args):
        sys.stdout.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [DOWNSTREAM] {self.command} {self.path} - {args[0] if args else ''}\n")
        sys.stdout.flush()


def run_server(host: str = "127.0.0.1", port: int = 8088):
    server = http.server.ThreadingHTTPServer((host, port), DownstreamNotificationHandler)
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] Downstream Service listening on http://{host}:{port}")
    print(f"  - POST /notifications -> Receives harmless demo notification (HMAC protected)")
    print(f"  - GET  /test-state    -> Independent query of received requests")
    print(f"  - POST /reset-state   -> Clears in-memory test state")
    print(f"  - GET  /health        -> Health check")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Downstream Service...")
    finally:
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Independent Downstream Notification HTTP Service")
    parser.add_argument("--host", default="127.0.0.1", help="Host interface (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8088, help="Port to listen on (default: 8088)")
    args = parser.parse_args()
    run_server(args.host, args.port)
