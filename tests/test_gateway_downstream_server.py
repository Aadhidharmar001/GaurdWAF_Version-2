"""
Gateway Execution Boundaries & Real Downstream Mock HTTP Server Test Suite.
Verifies real HTTP forwarding, zero downstream execution on blocked/denied requests,
admin authentication boundaries, simulation mode detection, and audit redaction.
"""

import http.server
import json
import threading
import time
from typing import List, Dict, Any
import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.db.database import get_db, init_db
from app.db.orm_models import AuditLog
from app.main import app as gateway_app


class DownstreamMockHandler(http.server.BaseHTTPRequestHandler):
    recorded_requests: List[Dict[str, Any]] = []

    def do_POST(self):
        content_len = int(self.headers.get("Content-Length", 0))
        post_body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else ""

        # Normalize headers to lowercase keys for reliable cross-platform assertions
        lower_headers = {k.lower(): v for k, v in self.headers.items()}
        req_record = {
            "path": self.path,
            "headers": lower_headers,
            "body": post_body,
        }
        DownstreamMockHandler.recorded_requests.append(req_record)

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        response_data = {"status": "success", "echo_path": self.path, "received": True}
        self.wfile.write(json.dumps(response_data).encode("utf-8"))

    def log_message(self, format, *args):
        # Suppress standard logging to keep test output clean
        pass


@pytest.fixture(scope="module")
def real_downstream_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DownstreamMockHandler)
    host, port = server.server_address
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    base_url = f"http://127.0.0.1:{port}"
    yield base_url

    server.shutdown()
    server.server_close()


@pytest.fixture(autouse=True)
def clear_recorded_requests():
    DownstreamMockHandler.recorded_requests.clear()


# --- 1. Allowed requests reach configured downstream endpoint ---
def test_gateway_allowed_request_reaches_downstream(real_downstream_server):
    old_base = settings.DOWNSTREAM_TOOL_BASE_URL
    try:
        settings.DOWNSTREAM_TOOL_BASE_URL = real_downstream_server
        client = TestClient(gateway_app)

        # "lookup_customer" is permitted by policy
        resp = client.post(
            "/proxy/tool",
            json={
                "agent_id": "test_agent_1",
                "session_id": "sess_gw_01",
                "tool": "lookup_customer",
                "parameters": {"customer_id": "cust_alice"},
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "allowed"

        # PROOF: Downstream mock HTTP server received exactly 1 request
        assert len(DownstreamMockHandler.recorded_requests) == 1
        rec = DownstreamMockHandler.recorded_requests[0]
        assert rec["path"] == "/lookup_customer"
        assert rec["headers"].get("x-guardwaf-action-status") == "allowed"
        assert rec["headers"].get("x-guardwaf-decision") == "allowed"
        assert rec["headers"].get("x-guardwaf-agent-id") == "test_agent_1"
        assert rec["headers"].get("x-guardwaf-session-id") == "sess_gw_01"
        assert "x-guardwaf-action-id" in rec["headers"]
        assert "cust_alice" in rec["body"]
    finally:
        settings.DOWNSTREAM_TOOL_BASE_URL = old_base


# --- 2. Denied requests return HTTP 403 and generate ZERO downstream requests ---
def test_gateway_denied_request_generates_zero_downstream(real_downstream_server):
    old_base = settings.DOWNSTREAM_TOOL_BASE_URL
    try:
        settings.DOWNSTREAM_TOOL_BASE_URL = real_downstream_server
        client = TestClient(gateway_app)

        # "delete_records" with count=500 triggers bulk_threshold of 100 -> BLOCKED
        resp = client.post(
            "/proxy/tool",
            json={
                "agent_id": "test_agent_1",
                "session_id": "sess_gw_02",
                "tool": "delete_records",
                "parameters": {"record_count": 500},
            },
        )
        assert resp.status_code == 403
        assert resp.headers.get("x-guardwaf-decision") == "blocked"
        assert "x-guardwaf-action-id" in resp.headers
        data = resp.json()
        assert data["status"] == "blocked"

        # PROOF: Blocked action generated ZERO downstream HTTP calls!
        assert len(DownstreamMockHandler.recorded_requests) == 0, (
            f"SECURITY VIOLATION: Denied request invoked downstream server! Calls: {DownstreamMockHandler.recorded_requests}"
        )
    finally:
        settings.DOWNSTREAM_TOOL_BASE_URL = old_base


# --- 3. Unknown Tool (Default Deny) returns HTTP 403 and generates ZERO downstream requests ---
def test_gateway_unknown_tool_default_deny_zero_downstream(real_downstream_server):
    old_base = settings.DOWNSTREAM_TOOL_BASE_URL
    try:
        settings.DOWNSTREAM_TOOL_BASE_URL = real_downstream_server
        client = TestClient(gateway_app)

        # Unconfigured dangerous tool
        resp = client.post(
            "/proxy/tool",
            json={
                "agent_id": "test_agent_1",
                "session_id": "sess_gw_03",
                "tool": "unconfigured_malicious_tool",
                "parameters": {"payload": "drop database"},
            },
        )
        assert resp.status_code == 403
        assert resp.headers.get("x-guardwaf-decision") == "blocked"
        assert "x-guardwaf-action-id" in resp.headers
        data = resp.json()
        assert data["status"] == "blocked"
        assert "Default Deny" in data["evaluation_details"]["outcome"]

        # PROOF: Zero downstream calls on default-deny
        assert len(DownstreamMockHandler.recorded_requests) == 0
    finally:
        settings.DOWNSTREAM_TOOL_BASE_URL = old_base


# --- 4. Missing downstream config returns explicit simulation mode ---
def test_gateway_missing_downstream_returns_simulation_mode():
    old_base = settings.DOWNSTREAM_TOOL_BASE_URL
    try:
        settings.DOWNSTREAM_TOOL_BASE_URL = None
        client = TestClient(gateway_app)

        resp = client.post(
            "/proxy/tool",
            json={
                "agent_id": "test_agent_1",
                "session_id": "sess_gw_04",
                "tool": "lookup_customer",
                "parameters": {"customer_id": "cust_bob"},
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "allowed"
        # PROOF: Result explicitly reports simulation mode
        assert data["result"]["mode"] == "simulation"
        assert data["result"]["success"] is True
    finally:
        settings.DOWNSTREAM_TOOL_BASE_URL = old_base


# --- 5. Admin endpoint authentication rejection ---
def test_gateway_admin_endpoint_authentication_rejection():
    client = TestClient(gateway_app)

    # 1. No credentials -> 401 Unauthorized
    assert client.get("/logs").status_code == 401
    assert client.get("/hitl/pending").status_code == 401
    assert client.post("/hitl/decide/1", json={"decision": "approve", "reason": "ok"}).status_code == 401

    # 2. Invalid credentials -> 401 Unauthorized
    bad_headers = {"X-Admin-Key": "completely_wrong_admin_token"}
    assert client.get("/logs", headers=bad_headers).status_code == 401

    # 3. Valid credentials -> 200 OK
    good_headers = {"X-Admin-Key": settings.ADMIN_API_KEY}
    assert client.get("/logs", headers=good_headers).status_code == 200
    assert client.get("/hitl/pending", headers=good_headers).status_code == 200


# --- 6. Sensitive data redaction in audit logs and header protection ---
def test_gateway_sensitive_data_redacted_in_audit_logs():
    client = TestClient(gateway_app)

    unique_session = f"sess_leak_check_{time.time()}"
    secret_val = "super_secret_db_pass_98765"

    resp = client.post(
        "/proxy/tool",
        json={
            "agent_id": "agent_auditor",
            "session_id": unique_session,
            "tool": "lookup_customer",
            "parameters": {
                "customer_id": "cust_123",
                "db_password": secret_val,
                "api_key": "raw_secret_key_111",
            },
        },
    )
    assert resp.status_code == 200

    # Query the database audit log directly
    from app.db.database import SessionLocal
    db = SessionLocal()
    try:
        log_entry = db.query(AuditLog).filter(AuditLog.session_id == unique_session).first()
        assert log_entry is not None

        # Verify parameters stored in DB do NOT contain plaintext secrets
        stored_params = json.loads(log_entry.parameters)
        assert stored_params.get("db_password") == "[REDACTED]"
        assert stored_params.get("api_key") == "[REDACTED]"
        assert secret_val not in log_entry.parameters
        assert "raw_secret_key_111" not in log_entry.parameters
    finally:
        db.close()


# --- 7. Pending HITL actions return HTTP 202 Accepted ---
def test_gateway_pending_hitl_returns_202_accepted():
    client = TestClient(gateway_app)
    sess_id = f"sess_hitl_gw_{time.time()}"

    # Satisfy sequence requirement: lookup_customer first with session customer_id
    r1 = client.post(
        "/proxy/tool",
        json={
            "agent_id": "test_agent_hitl",
            "session_id": sess_id,
            "tool": "lookup_customer",
            "parameters": {"customer_id": "cust_hitl_1"},
            "session_context": {"customer_id": "cust_hitl_1"},
        },
    )
    assert r1.status_code == 200

    # Call process_refund with amount > 100 -> triggers HITL
    r2 = client.post(
        "/proxy/tool",
        json={
            "agent_id": "test_agent_hitl",
            "session_id": sess_id,
            "tool": "process_refund",
            "parameters": {"customer_id": "cust_hitl_1", "amount": 250.0},
            "session_context": {"customer_id": "cust_hitl_1"},
        },
    )
    assert r2.status_code == 202
    assert r2.headers.get("x-guardwaf-decision") == "pending_hitl"
    assert "x-guardwaf-hitl-id" in r2.headers
    data = r2.json()
    assert data["status"] == "pending_hitl"
    assert "hitl_id" in data["evaluation_details"]


# --- 8. Downstream service failure returns HTTP 502 Bad Gateway ---
def test_gateway_downstream_502_error_handling():
    old_base = settings.DOWNSTREAM_TOOL_BASE_URL
    try:
        # Point to unreachable localhost port
        settings.DOWNSTREAM_TOOL_BASE_URL = "http://127.0.0.1:59999"
        client = TestClient(gateway_app)

        resp = client.post(
            "/proxy/tool",
            json={
                "agent_id": "test_agent_1",
                "session_id": "sess_gw_502",
                "tool": "lookup_customer",
                "parameters": {"customer_id": "cust_test"},
            },
        )
        assert resp.status_code == 502
        assert "Downstream" in resp.json()["detail"]
    finally:
        settings.DOWNSTREAM_TOOL_BASE_URL = old_base


# --- 9. Gateway API Key Authentication (HTTP 401 on missing/bad key) ---
def test_gateway_api_key_authentication():
    old_gw_key = settings.GATEWAY_API_KEY
    try:
        settings.GATEWAY_API_KEY = "test_agent_secret_gw_key"
        client = TestClient(gateway_app)

        # 1. Missing header -> 401
        r_no_auth = client.post(
            "/proxy/tool",
            json={
                "agent_id": "test_agent_auth",
                "session_id": "sess_gw_auth",
                "tool": "lookup_customer",
                "parameters": {"customer_id": "cust_1"},
            },
        )
        assert r_no_auth.status_code == 401
        assert "Authentication missing" in r_no_auth.json()["detail"]

        # 2. Bad key -> 401
        r_bad_auth = client.post(
            "/proxy/tool",
            headers={"X-API-Key": "completely_wrong_key"},
            json={
                "agent_id": "test_agent_auth",
                "session_id": "sess_gw_auth",
                "tool": "lookup_customer",
                "parameters": {"customer_id": "cust_1"},
            },
        )
        assert r_bad_auth.status_code == 401
        assert "Authentication failed" in r_bad_auth.json()["detail"]

        # 3. Valid key -> 200 OK
        r_good_auth = client.post(
            "/proxy/tool",
            headers={"X-API-Key": "test_agent_secret_gw_key"},
            json={
                "agent_id": "test_agent_auth",
                "session_id": "sess_gw_auth",
                "tool": "lookup_customer",
                "parameters": {"customer_id": "cust_1"},
            },
        )
        assert r_good_auth.status_code == 200
        assert r_good_auth.json()["status"] == "allowed"
    finally:
        settings.GATEWAY_API_KEY = old_gw_key
