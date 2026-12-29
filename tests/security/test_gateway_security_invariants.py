"""
Adversarial Security Regression Tests for Standalone Gateway Invariants:
- CRIT-02: Concurrent HITL replay (8/20/50 threads) & failed-downstream non-reopen
- CRIT-03: Concurrent HTTP cumulative budget limits
- HIGH-03: Raw canonical parameter digest verification (>256-char tail & secret fields)
- HIGH-04: Admin route authentication, CORS lockdown, & production GATEWAY_API_KEY
- MED-07: Persistent global/agent/tenant scoped sliding-window rate limits
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from guardwaf_gateway.config import Settings
from guardwaf_gateway.db.database import get_db
from guardwaf_gateway.db.orm_models import Base
from guardwaf_gateway.main import app as gateway_app, settings as gw_settings


class _DownstreamTracker:
    def __init__(self, fail_mode: bool = False):
        self.lock = threading.Lock()
        self.executions = 0
        self.refund_total = 0.0
        self.payloads = []
        self.fail_mode = fail_mode


@pytest.fixture
def isolated_gateway(tmp_path):
    tracker = _DownstreamTracker()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(ln)
            data = json.loads(body or "{}")
            with tracker.lock:
                tracker.executions += 1
                if isinstance(data, dict) and isinstance(data.get("amount"), (int, float)):
                    tracker.refund_total += float(data["amount"])
                tracker.payloads.append(data)
            if tracker.fail_mode:
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b"downstream error")
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"ok": True}).encode("utf-8"))

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    rules_file = tmp_path / "rules.yaml"
    rules_file.write_text(
        f"""
metadata:
  policy_name: sec_gw_test
  version: "1.0"
default_action: allow
downstream_url: "http://127.0.0.1:{port}/execute"
rules:
  rate_limits:
    - tool: "global_ping"
      max_calls: 2
      window_seconds: 60
      scope: "global"
    - tool: "agent_ping"
      max_calls: 1
      window_seconds: 60
      scope: "agent"
  budget_limits:
    - tool: "issue_refund"
      param_name: "amount"
      max_total: 600.0
      window_seconds: 60
  hitl_rules:
    - tool: "wire_transfer"
      condition_param: "amount"
      greater_than: 100.0
""",
        encoding="utf-8",
    )

    db_file = tmp_path / "gw_sec.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False, "timeout": 30.0})
    Base.metadata.create_all(bind=engine)
    Sess = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    orig = (
        gw_settings.RULES_PATH,
        gw_settings.GATEWAY_API_KEY,
        gw_settings.ADMIN_API_KEY,
        gw_settings.DOWNSTREAM_TOOL_BASE_URL,
    )
    gw_settings.RULES_PATH = str(rules_file)
    gw_settings.GATEWAY_API_KEY = "gw-sec-test-key"
    gw_settings.ADMIN_API_KEY = "admin-sec-test-key"
    gw_settings.DOWNSTREAM_TOOL_BASE_URL = f"http://127.0.0.1:{port}"

    def _ov_db():
        db = Sess()
        try:
            yield db
        finally:
            db.close()

    gateway_app.dependency_overrides[get_db] = _ov_db
    try:
        yield gateway_app, tracker
    finally:
        gateway_app.dependency_overrides.clear()
        gw_settings.RULES_PATH, gw_settings.GATEWAY_API_KEY, gw_settings.ADMIN_API_KEY, gw_settings.DOWNSTREAM_TOOL_BASE_URL = orig
        engine.dispose()
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("concurrency", [8, 20, 50])
def test_crit02_gateway_concurrent_hitl_single_use_claim(isolated_gateway, concurrency):
    app, tracker = isolated_gateway
    client = TestClient(app)
    gw_h = {"X-API-Key": "gw-sec-test-key"}
    adm_h = {"X-Admin-Key": "admin-sec-test-key"}

    susp = client.post(
        "/proxy/tool",
        headers=gw_h,
        json={"agent_id": "a1", "session_id": f"sh_{concurrency}", "tool": "wire_transfer", "parameters": {"amount": 250.0}},
    )
    assert susp.status_code == 202
    assert tracker.executions == 0
    hitl_id = susp.json()["evaluation_details"]["hitl_id"]

    dec = client.post(f"/hitl/decide/{hitl_id}", headers=adm_h, json={"decision": "approve", "approver_id": "secops"})
    assert dec.status_code == 200
    token = dec.json()["approval_token"]

    codes = []
    lock = threading.Lock()
    barrier = threading.Barrier(concurrency)

    def worker():
        c = TestClient(app)
        barrier.wait()
        resp = c.post(
            "/proxy/tool",
            headers=gw_h,
            json={
                "agent_id": "a1",
                "session_id": f"sh_{concurrency}",
                "tool": "wire_transfer",
                "parameters": {"amount": 250.0},
                "approval_token": token,
            },
        )
        with lock:
            codes.append(resp.status_code)

    ts = [threading.Thread(target=worker) for _ in range(concurrency)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()

    assert codes.count(200) == 1
    assert codes.count(403) == concurrency - 1
    assert tracker.executions == 1


def test_crit02_downstream_failure_does_not_reopen_single_use_hitl_token(isolated_gateway):
    app, tracker = isolated_gateway
    tracker.fail_mode = True
    client = TestClient(app)
    gw_h = {"X-API-Key": "gw-sec-test-key"}
    adm_h = {"X-Admin-Key": "admin-sec-test-key"}

    susp = client.post(
        "/proxy/tool",
        headers=gw_h,
        json={"agent_id": "a1", "session_id": "s_fail", "tool": "wire_transfer", "parameters": {"amount": 300.0}},
    )
    hitl_id = susp.json()["evaluation_details"]["hitl_id"]
    token = client.post(f"/hitl/decide/{hitl_id}", headers=adm_h, json={"decision": "approve"}).json()["approval_token"]

    # First execution reaches downstream and gets 500 -> Gateway returns 502
    first = client.post(
        "/proxy/tool",
        headers=gw_h,
        json={"agent_id": "a1", "session_id": "s_fail", "tool": "wire_transfer", "parameters": {"amount": 300.0}, "approval_token": token},
    )
    assert first.status_code == 502
    assert tracker.executions == 1

    # Replay MUST remain blocked (status=failed, never reopened to approved)
    tracker.fail_mode = False
    replay = client.post(
        "/proxy/tool",
        headers=gw_h,
        json={"agent_id": "a1", "session_id": "s_fail", "tool": "wire_transfer", "parameters": {"amount": 300.0}, "approval_token": token},
    )
    assert replay.status_code == 403
    assert tracker.executions == 1


def test_crit03_gateway_concurrent_budget_enforced(isolated_gateway):
    app, tracker = isolated_gateway
    codes = []
    lock = threading.Lock()
    barrier = threading.Barrier(15)

    def worker():
        c = TestClient(app)
        barrier.wait()
        resp = c.post(
            "/proxy/tool",
            headers={"X-API-Key": "gw-sec-test-key"},
            json={"agent_id": "a1", "session_id": "s_budget_race", "tool": "issue_refund", "parameters": {"amount": 80.0}},
        )
        with lock:
            codes.append(resp.status_code)

    ts = [threading.Thread(target=worker) for _ in range(15)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()

    assert codes.count(200) == 7
    assert codes.count(403) == 8
    assert tracker.executions == 7
    assert tracker.refund_total == pytest.approx(560.0)


def test_high03_gateway_hitl_raw_digest_prevents_tail_and_secret_tamper(isolated_gateway):
    app, tracker = isolated_gateway
    client = TestClient(app)
    gw_h = {"X-API-Key": "gw-sec-test-key"}
    adm_h = {"X-Admin-Key": "admin-sec-test-key"}

    orig_params = {"amount": 200.0, "payload": "A" * 260 + "SAFE_CMD", "secret_token": "innocent_tok"}
    susp = client.post(
        "/proxy/tool",
        headers=gw_h,
        json={"agent_id": "a1", "session_id": "s_tamper", "tool": "wire_transfer", "parameters": orig_params},
    )
    assert susp.status_code == 202
    hitl_id = susp.json()["evaluation_details"]["hitl_id"]
    token = client.post(f"/hitl/decide/{hitl_id}", headers=adm_h, json={"decision": "approve"}).json()["approval_token"]

    # Mutate both tail beyond char 256 and secret_token field -> must fail closed 403 with 0 executions
    tampered_tail = client.post(
        "/proxy/tool",
        headers=gw_h,
        json={
            "agent_id": "a1",
            "session_id": "s_tamper",
            "tool": "wire_transfer",
            "parameters": {"amount": 200.0, "payload": "A" * 260 + "EVIL_CMD", "secret_token": "innocent_tok"},
            "approval_token": token,
        },
    )
    assert tampered_tail.status_code == 403

    tampered_secret = client.post(
        "/proxy/tool",
        headers=gw_h,
        json={
            "agent_id": "a1",
            "session_id": "s_tamper",
            "tool": "wire_transfer",
            "parameters": {"amount": 200.0, "payload": "A" * 260 + "SAFE_CMD", "secret_token": "STOLEN"},
            "approval_token": token,
        },
    )
    assert tampered_secret.status_code == 403
    assert tracker.executions == 0

    # Original exact payload executes once
    ok = client.post(
        "/proxy/tool",
        headers=gw_h,
        json={"agent_id": "a1", "session_id": "s_tamper", "tool": "wire_transfer", "parameters": orig_params, "approval_token": token},
    )
    assert ok.status_code == 200
    assert tracker.executions == 1


def test_high04_gateway_admin_routes_and_prod_gateway_key(isolated_gateway):
    app, _ = isolated_gateway
    client = TestClient(app)

    for method, path, body in [
        ("GET", "/compliance/report", None),
        ("POST", "/admin/clear", None),
        ("POST", "/policy/validate", {"yaml_content": "metadata:\n  policy_name: x\nrules: {}"}),
        ("GET", "/redteam/scenarios", None),
        ("POST", "/redteam/simulate/command_injection_rce", None),
        ("POST", "/agent/run", {"user_prompt": "hi"}),
    ]:
        resp = client.request(method, path, json=body)
        assert resp.status_code == 401, f"{method} {path} unexpectedly returned {resp.status_code}"

    # Verify wildcard CORS + credentials is never echoed
    preflight = client.options(
        "/proxy/tool",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"},
    )
    assert preflight.headers.get("access-control-allow-origin") != "*"

    # Production Settings requires GATEWAY_API_KEY
    with pytest.raises(Exception):
        Settings(ENVIRONMENT="production", ADMIN_API_KEY="a" * 32, DATABASE_URL="postgresql://u:p@h/d")  # nosecret


def test_med07_gateway_scoped_rate_limits(isolated_gateway):
    app, tracker = isolated_gateway
    client = TestClient(app)
    gw_h = {"X-API-Key": "gw-sec-test-key"}

    # global scope: 2 calls total across distinct agents and sessions
    r1 = client.post("/proxy/tool", headers=gw_h, json={"agent_id": "ag1", "session_id": "s1", "tool": "global_ping", "parameters": {}})
    r2 = client.post("/proxy/tool", headers=gw_h, json={"agent_id": "ag2", "session_id": "s2", "tool": "global_ping", "parameters": {}})
    r3 = client.post("/proxy/tool", headers=gw_h, json={"agent_id": "ag3", "session_id": "s3", "tool": "global_ping", "parameters": {}})
    assert (r1.status_code, r2.status_code, r3.status_code) == (200, 200, 403)

    # agent scope: max 1 call across sessions for ag_x, separate limit for ag_y
    a1 = client.post("/proxy/tool", headers=gw_h, json={"agent_id": "ag_x", "session_id": "s10", "tool": "agent_ping", "parameters": {}})
    a2 = client.post("/proxy/tool", headers=gw_h, json={"agent_id": "ag_x", "session_id": "s11", "tool": "agent_ping", "parameters": {}})
    b1 = client.post("/proxy/tool", headers=gw_h, json={"agent_id": "ag_y", "session_id": "s12", "tool": "agent_ping", "parameters": {}})
    assert (a1.status_code, a2.status_code, b1.status_code) == (200, 403, 200)
    assert tracker.executions == 4
