"""
Live Distributed Concurrency Verification Suite for CI (Redis 7 + PostgreSQL 16).

Designed to run inside GitHub Actions `stage2b_live_redis_postgres` against real
`redis:7-alpine` and `postgres:16-alpine` service containers using the built,
non-editable `guardwaf` and `guardwaf-gateway` wheels. Never skips silently.
"""

from __future__ import annotations

import concurrent.futures
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid

import psycopg
import yaml
from sqlalchemy import func, select


def _require_env(name: str) -> str:
    val = os.environ.get(name, "").strip()
    if not val:
        raise RuntimeError(f"Required CI environment variable '{name}' is missing.")
    return val


def _wait_for_services(redis_url: str, db_url: str, timeout_s: int = 30) -> None:
    from guardwaf import RedisStateStore

    deadline = time.time() + timeout_s
    last_err = ""
    while time.time() < deadline:
        try:
            r_store = RedisStateStore(redis_url=redis_url)
            if not r_store.is_available():
                raise RuntimeError("RedisStateStore.is_available() returned False")
            with psycopg.connect(db_url) as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
                    cur.fetchone()
            return
        except Exception as exc:
            last_err = repr(exc)
            time.sleep(1.0)
    raise RuntimeError(f"Timed out waiting for Redis/PostgreSQL readiness: {last_err}")


def run_redis_concurrency_tests(redis_url: str, run_id: str) -> None:
    from guardwaf import GuardWAF, PolicyConfig, PolicyRules, RedisStateStore
    from guardwaf.core.models import BudgetLimitRule, PolicyMetadata, RateLimitRule
    from guardwaf.exceptions import GuardWAFSecurityError

    store = RedisStateStore(redis_url=redis_url)
    pol = PolicyConfig(
        metadata=PolicyMetadata(policy_name=f"ci_redis_{run_id}"),
        default_deny=False,
        default_action="allow",
        rules=PolicyRules(
            rate_limits=[
                RateLimitRule(tool="ci_rate", max_calls=3, window_seconds=60),
                RateLimitRule(tool="ci_agent_rate", max_calls=4, window_seconds=60, scope="agent"),
                RateLimitRule(tool="ci_combo", max_calls=2, window_seconds=60),
            ],
            budget_limits=[
                BudgetLimitRule(tool="ci_budget", param_name="amount", max_total=150.0, window_seconds=60),
                BudgetLimitRule(tool="ci_combo", param_name="amount", max_total=100.0, window_seconds=60),
            ],
        ),
    )
    waf = GuardWAF(policy=pol, state_store=store, secret_key=_require_env("GUARDWAF_SECRET_KEY"))
    lock = threading.Lock()
    rate_hits = {"n": 0}
    agent_hits = {"n": 0}
    budget_hits = {"n": 0, "amt": 0.0}
    combo_hits = {"n": 0, "amt": 0.0}

    @waf.protect(tool_name="ci_rate")
    def do_rate(i: int = 0):
        with lock:
            rate_hits["n"] += 1
        return i

    @waf.protect(tool_name="ci_agent_rate")
    def do_agent_rate(i: int = 0):
        with lock:
            agent_hits["n"] += 1
        return i

    @waf.protect(tool_name="ci_budget")
    def do_budget(amount: float = 50.0):
        with lock:
            budget_hits["n"] += 1
            budget_hits["amt"] += amount
        return amount

    @waf.protect(tool_name="ci_combo")
    def do_combo(amount: float = 50.0):
        with lock:
            combo_hits["n"] += 1
            combo_hits["amt"] += amount
        return amount

    # 1. Concurrent rate-limit consumption (20 barrier threads vs max_calls=3)
    sess_rate = f"s_rate_{run_id}"
    bar_r = threading.Barrier(20)

    def wk_rate(i: int):
        with waf.session(session_id=sess_rate):
            bar_r.wait()
            try:
                do_rate(i=i)
                return "OK"
            except GuardWAFSecurityError:
                return "BLOCKED"

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        res_r = list(ex.map(wk_rate, range(20)))
    assert res_r.count("OK") == 3 and rate_hits["n"] == 3, f"Redis rate race failed: {res_r.count('OK')}, {rate_hits}"

    # 2. Repeated calls across multiple sessions on agent-scoped limit (20 barrier threads vs max_calls=4)
    bar_ar = threading.Barrier(20)

    def wk_agent(i: int):
        with waf.session(session_id=f"s_ag_{run_id}_{i}"):
            bar_ar.wait()
            try:
                do_agent_rate(i=i)
                return "OK"
            except GuardWAFSecurityError:
                return "BLOCKED"

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        res_ar = list(ex.map(wk_agent, range(20)))
    assert res_ar.count("OK") == 4 and agent_hits["n"] == 4, f"Redis agent-rate failed: {res_ar.count('OK')}, {agent_hits}"

    # 3. Concurrent budget consumption (20 barrier threads x $50 vs $150)
    sess_bud = f"s_bud_{run_id}"
    bar_b = threading.Barrier(20)

    def wk_bud(_: int):
        with waf.session(session_id=sess_bud):
            bar_b.wait()
            try:
                do_budget(amount=50.0)
                return "OK"
            except GuardWAFSecurityError:
                return "BLOCKED"

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        res_b = list(ex.map(wk_bud, range(20)))
    assert res_b.count("OK") == 3 and budget_hits["n"] == 3 and budget_hits["amt"] == 150.0, (
        f"Redis budget race failed: {res_b.count('OK')}, {budget_hits}"
    )

    # 4. Multi-rule rollback (over-budget must refund rate slot so 2 valid calls still succeed)
    with waf.session(session_id=f"s_combo_{run_id}"):
        try:
            do_combo(amount=150.0)
            raise AssertionError("Over-budget combo call unexpectedly succeeded")
        except GuardWAFSecurityError:
            pass
        do_combo(amount=50.0)
        do_combo(amount=50.0)
        try:
            do_combo(amount=50.0)
            raise AssertionError("Third combo call unexpectedly succeeded")
        except GuardWAFSecurityError:
            pass
    assert combo_hits["n"] == 2 and combo_hits["amt"] == 100.0, f"Redis rollback failed: {combo_hits}"
    print("PASS: Redis Lua atomic rate, budget, multi-session agent scope, and rollback tests.")


def run_postgres_quota_tests(run_id: str) -> None:
    from guardwaf_gateway.db.database import SessionLocal, engine, init_db
    from guardwaf_gateway.db.orm_models import PolicyQuotaState, QuotaEvent
    from guardwaf_gateway.models import ToolCallRequest
    from guardwaf_gateway.proxy.quota import QuotaSpec, try_consume_quota_batch

    init_db()
    assert engine.dialect.name == "postgresql", f"Expected postgresql dialect, got {engine.dialect.name}"

    q_key = f"pg_bud:{run_id}:refund:amount"
    specs = [
        QuotaSpec(
            kind="budget",
            quota_key=q_key,
            tool_name="refund",
            scope="global",
            window_seconds=60,
            limit=600.0,
            increment=80.0,
            shadow=False,
            param_name="amount",
            matched_rule="pg_budget_600",
        )
    ]

    bar = threading.Barrier(20)

    def wk_pg(i: int):
        db = SessionLocal()
        try:
            req = ToolCallRequest(
                agent_id=f"ag_{i}",
                session_id=f"s_{i}",
                tenant_id="t_pg",
                tool="refund",
                parameters={"amount": 80.0},
            )
            bar.wait()
            res = try_consume_quota_batch(db, specs, req, consume=True)
            return "OK" if res is None else "BLOCKED"
        finally:
            db.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        results = list(ex.map(wk_pg, range(20)))
    assert results.count("OK") == 7 and results.count("BLOCKED") == 13, f"PG quota race failed: {results}"

    # Verify persistence across an independent connection
    verify_db = SessionLocal()
    try:
        anchor = verify_db.get(PolicyQuotaState, q_key)
        assert anchor is not None, "Missing PolicyQuotaState anchor row in PostgreSQL"
        cnt = verify_db.execute(select(func.count(QuotaEvent.id)).where(QuotaEvent.quota_key == q_key)).scalar()
        tot = verify_db.execute(select(func.coalesce(func.sum(QuotaEvent.amount), 0.0)).where(QuotaEvent.quota_key == q_key)).scalar()
        assert int(cnt) == 7 and float(tot) == 560.0, f"PG persisted quota mismatch: cnt={cnt}, tot={tot}"

        # Multi-rule rollback test: rate passes, budget denies -> zero rows committed for either key
        rb_rate_key = f"pg_rb_rate:{run_id}"
        rb_bud_key = f"pg_rb_bud:{run_id}"
        rb_specs = [
            QuotaSpec(kind="rate", quota_key=rb_rate_key, tool_name="combo", scope="session", window_seconds=60, limit=2, increment=1.0, shadow=False, matched_rule="r"),
            QuotaSpec(kind="budget", quota_key=rb_bud_key, tool_name="combo", scope="session", window_seconds=60, limit=100.0, increment=150.0, shadow=False, param_name="amount", matched_rule="b"),
        ]
        rb_res = try_consume_quota_batch(
            verify_db,
            rb_specs,
            ToolCallRequest(agent_id="ag", session_id="s_rb", tool="combo", parameters={"amount": 150.0}),
            consume=True,
        )
        assert rb_res is not None and rb_res.status == "blocked"
        leaked_rate = verify_db.execute(select(func.count(QuotaEvent.id)).where(QuotaEvent.quota_key == rb_rate_key)).scalar()
        assert int(leaked_rate) == 0, f"PG rollback leaked {leaked_rate} rate rows"
    finally:
        verify_db.close()

    print("PASS: PostgreSQL SELECT FOR UPDATE quota concurrency, persistence, and rollback tests.")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http_json(url: str, method: str = "GET", body: dict | None = None, headers: dict | None = None, timeout: float = 10.0):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as he:
        raw = he.read().decode("utf-8", errors="replace")
        try:
            return he.code, json.loads(raw)
        except Exception:
            return he.code, {"detail": raw}


def run_multiworker_postgres_gateway_tests(run_id: str) -> None:
    from guardwaf_gateway.db.database import SessionLocal
    from guardwaf_gateway.db.orm_models import HitlQueue
    from guardwaf_gateway.main import _claim_hitl_entry_atomically

    ds_lock = threading.Lock()
    ds_state = {"wire_hits": 0, "refund_hits": 0, "refund_total": 0.0}

    class DSHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            tool = self.path.strip("/").split("/")[-1]
            with ds_lock:
                if tool == "wire_transfer":
                    ds_state["wire_hits"] += 1
                elif tool == "issue_refund":
                    ds_state["refund_hits"] += 1
                    ds_state["refund_total"] += float(payload.get("amount", 0.0))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"ok": True, "tool": tool}).encode("utf-8"))

    ds_port = _free_port()
    ds_server = http.server.ThreadingHTTPServer(("127.0.0.1", ds_port), DSHandler)
    threading.Thread(target=ds_server.serve_forever, daemon=True).start()

    with tempfile.TemporaryDirectory() as td:
        rules_path = os.path.join(td, "rules.yaml")
        with open(rules_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(
                {
                    "metadata": {"policy_name": f"ci_pg_gw_{run_id}", "version": "1.0.0"},
                    "default_deny": False,
                    "default_action": "allow",
                    "rules": {
                        "hitl_rules": [
                            {"tool": "wire_transfer", "condition_param": "amount", "greater_than": 100.0}
                        ],
                        "budget_limits": [
                            {"tool": "issue_refund", "param_name": "amount", "max_total": 600.0, "window_seconds": 60, "scope": "global"}
                        ],
                    },
                },
                f,
            )

        gw_port = _free_port()
        env = os.environ.copy()
        env["RULES_PATH"] = rules_path
        env["DOWNSTREAM_TOOL_BASE_URL"] = f"http://127.0.0.1:{ds_port}"
        env["DOWNSTREAM_TIMEOUT"] = "5"
        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "guardwaf_gateway.main:app", "--host", "127.0.0.1", "--port", str(gw_port), "--workers", "2", "--log-level", "warning"],
            env=env,
            cwd=td,
        )
        base = f"http://127.0.0.1:{gw_port}"
        gw_hdrs = {"X-API-Key": _require_env("GUARDWAF_GATEWAY_KEY")}
        adm_hdrs = {"X-Admin-Key": _require_env("GUARDWAF_ADMIN_KEY")}
        try:
            ready = False
            for _ in range(40):
                try:
                    sc, _ = _http_json(f"{base}/health", timeout=1.0)
                    if sc == 200:
                        ready = True
                        break
                except Exception:
                    pass
                time.sleep(0.25)
            assert ready, "Multi-worker PostgreSQL Gateway failed to become healthy."

            # 1. Concurrent HITL claim & single downstream execution across 2 workers
            sc_p, d_p = _http_json(
                f"{base}/proxy/tool",
                method="POST",
                headers=gw_hdrs,
                body={"agent_id": "ag_pg", "session_id": f"s_hitl_{run_id}", "tool": "wire_transfer", "parameters": {"amount": 250.0}},
            )
            assert sc_p == 202, f"Expected 202 HITL, got {sc_p}: {d_p}"
            hid = d_p["evaluation_details"]["hitl_id"]
            sc_a, d_a = _http_json(f"{base}/hitl/decide/{hid}", method="POST", headers=adm_hdrs, body={"decision": "approve", "reason": "ci_audit"})
            assert sc_a == 200
            tok = d_a["approval_token"]

            bar_h = threading.Barrier(20)

            def replay_hitl(_: int):
                bar_h.wait()
                sc, _ = _http_json(
                    f"{base}/proxy/tool",
                    method="POST",
                    headers=gw_hdrs,
                    body={"agent_id": "ag_pg", "session_id": f"s_hitl_{run_id}", "tool": "wire_transfer", "parameters": {"amount": 250.0}, "approval_token": tok},
                )
                return sc

            with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
                h_codes = list(ex.map(replay_hitl, range(20)))
            assert h_codes.count(200) == 1 and h_codes.count(403) == 19, f"PG HITL replay codes unexpected: {h_codes}"
            assert ds_state["wire_hits"] == 1, f"Expected 1 downstream wire_transfer execution, got {ds_state['wire_hits']}"

            # 2. Concurrent global budget across 2 workers (15 x $80 vs $600)
            bar_b = threading.Barrier(15)

            def spend_pg(i: int):
                bar_b.wait()
                sc, _ = _http_json(
                    f"{base}/proxy/tool",
                    method="POST",
                    headers=gw_hdrs,
                    body={"agent_id": f"ag_{i}", "session_id": f"s_b_{run_id}_{i}", "tool": "issue_refund", "parameters": {"amount": 80.0}},
                )
                return sc

            with concurrent.futures.ThreadPoolExecutor(max_workers=15) as ex:
                b_codes = list(ex.map(spend_pg, range(15)))
            assert b_codes.count(200) == 7 and b_codes.count(403) == 8, f"PG Gateway budget codes: {b_codes}"
            assert ds_state["refund_hits"] == 7 and ds_state["refund_total"] == 560.0, f"PG Gateway downstream: {ds_state}"

            # 3. Worker interruption persistence: simulate crash immediately after atomic claim -> 'executing' blocks replay
            sc_p2, d_p2 = _http_json(
                f"{base}/proxy/tool",
                method="POST",
                headers=gw_hdrs,
                body={"agent_id": "ag_pg", "session_id": f"s_crash_{run_id}", "tool": "wire_transfer", "parameters": {"amount": 300.0}},
            )
            assert sc_p2 == 202
            hid2 = d_p2["evaluation_details"]["hitl_id"]
            sc_a2, d_a2 = _http_json(f"{base}/hitl/decide/{hid2}", method="POST", headers=adm_hdrs, body={"decision": "approve", "reason": "ci_crash"})
            assert sc_a2 == 200
            tok2 = d_a2["approval_token"]

            db = SessionLocal()
            try:
                assert _claim_hitl_entry_atomically(db, hid2) is True
            finally:
                db.close()

            vdb = SessionLocal()
            try:
                row = vdb.get(HitlQueue, hid2)
                assert row is not None and row.status == "executing", f"Expected executing row, got {row.status if row else None}"
            finally:
                vdb.close()

            sc_replay, _ = _http_json(
                f"{base}/proxy/tool",
                method="POST",
                headers=gw_hdrs,
                body={"agent_id": "ag_pg", "session_id": f"s_crash_{run_id}", "tool": "wire_transfer", "parameters": {"amount": 300.0}, "approval_token": tok2},
            )
            assert sc_replay == 403, f"Expected 403 replay block on stuck executing row, got {sc_replay}"
            assert ds_state["wire_hits"] == 1
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
            ds_server.shutdown()

    print("PASS: Multi-worker PostgreSQL Gateway HITL replay, budget enforcement, and crash-state tests.")


def main() -> int:
    redis_url = _require_env("REDIS_URL")
    db_url = _require_env("DATABASE_URL")
    run_id = uuid.uuid4().hex[:8]
    _wait_for_services(redis_url, db_url, timeout_s=30)
    run_redis_concurrency_tests(redis_url, run_id)
    run_postgres_quota_tests(run_id)
    run_multiworker_postgres_gateway_tests(run_id)
    print("ALL_LIVE_REDIS_AND_POSTGRES_CONCURRENCY_TESTS_PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
