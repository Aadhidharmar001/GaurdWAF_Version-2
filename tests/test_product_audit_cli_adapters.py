"""
Tests for Product-Level Tamper-Evident Audit Chain, OpenAI/Anthropic Tool Guard,
MCP Discovery Default-Deny Filtering, and Upgraded Developer CLI Commands.
"""

import json
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from guardwaf import GuardWAF, protect
from guardwaf.cli import check_tool_cmd, init_policy_cmd, list_presets_cmd, run_redteam_cmd
from guardwaf.core.models import BulkThresholdRule, HITLRule, PolicyConfig, PolicyMetadata, PolicyRules
from guardwaf.integrations.openai_tools import OpenAIToolGuard, protect_openai_tool_call
from guardwaf.mcp.gateway import MCPGatewayProxy
from guardwaf.mcp.models import MCPToolMetadata
from guardwaf_gateway.config import settings
from guardwaf_gateway.main import app as gateway_app


def test_tamper_evident_audit_chain_and_tamper_detection():
    waf = GuardWAF.from_preset("standard", secret_key="audit_chain_secret_32_bytes_long")

    @protect(tool_name="echo_tool", client=waf)
    def echo_tool(msg: str):
        return msg

    with waf.session(session_id="sess_audit_1"):
        assert echo_tool(msg="hello world") == "hello world"
        try:
            echo_tool(msg="SELECT * FROM users; DROP TABLE users;")
        except Exception:
            pass

    entries = waf.audit_chain.get_entries()
    assert len(entries) == 2
    valid, err = waf.verify_audit_log()
    assert valid is True
    assert err is None

    exported = json.loads(waf.export_audit_log())
    assert exported["chain_valid"] is True
    assert exported["entry_count"] == 2

    # Simulate tampering with an entry in memory -> verification MUST detect it!
    waf.audit_chain._entries[0].outcome = "TAMPERED_OUTCOME"
    valid_after, err_after = waf.verify_audit_log()
    assert valid_after is False
    assert "tampering detected" in err_after.lower()


def test_gateway_audit_chain_verify_endpoint(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from guardwaf_gateway.db.database import get_db
    from guardwaf_gateway.db.orm_models import AuditLog, Base

    db_file = tmp_path / "isolated_audit_chain.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    TestSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    def _override_get_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()

    gateway_app.dependency_overrides[get_db] = _override_get_db
    try:
        client = TestClient(gateway_app)
        r1 = client.post(
            "/proxy/tool",
            json={
                "agent_id": "chain_agent",
                "session_id": "sess_chain_gw",
                "tool": "lookup_customer",
                "parameters": {"customer_id": "cust_chain"},
            },
        )
        assert r1.status_code == 200

        r2 = client.post(
            "/proxy/tool",
            json={
                "agent_id": "chain_agent",
                "session_id": "sess_chain_gw",
                "tool": "delete_records",
                "parameters": {"record_count": 500, "customer_id": "cust_chain"},
            },
        )
        assert r2.status_code == 403

        res = client.get("/audit/verify", headers={"X-Admin-Key": settings.ADMIN_API_KEY})
        assert res.status_code == 200
        data = res.json()
        assert data["valid"] is True
        assert data["checked_entries"] == 2

        # Tamper row 1 in DB directly -> /audit/verify MUST detect tampering
        db = TestSession()
        try:
            first = db.query(AuditLog).order_by(AuditLog.id.asc()).first()
            first.evaluation_outcome = "TAMPERED"
            db.commit()
        finally:
            db.close()

        res_tamper = client.get("/audit/verify", headers={"X-Admin-Key": settings.ADMIN_API_KEY})
        assert res_tamper.status_code == 200
        tamper_data = res_tamper.json()
        assert tamper_data["valid"] is False
        assert "Tampering detected" in tamper_data["error"]
    finally:
        gateway_app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def test_openai_and_anthropic_tool_guard():
    policy = PolicyConfig(
        metadata=PolicyMetadata(policy_name="openai_guard_pol"),
        presets=["standard"],
        rules=PolicyRules(
            bulk_thresholds=[BulkThresholdRule(tool="refund", param_name="amount", max_value=500.0)],
            hitl_rules=[HITLRule(tool="refund", condition_param="amount", greater_than=100.0)],
        ),
        default_deny=False,
    )
    from guardwaf.core.policy import merge_presets_into_policy

    waf = GuardWAF(policy=merge_presets_into_policy(policy), secret_key="openai_tool_guard_secret_32bytes")
    calls = {"refund": 0, "query": 0}

    def refund(customer_id: str, amount: float):
        calls["refund"] += 1
        return {"refunded": amount}

    def run_sql(query: str):
        calls["query"] += 1
        return {"rows": []}

    runner = OpenAIToolGuard(waf=waf, tool_registry={"refund": refund, "run_sql": run_sql})

    # 1. OpenAI ChatCompletions style dict (allowed)
    ok = runner.execute_tool_call(
        {"function": {"name": "refund", "arguments": '{"customer_id": "c1", "amount": 50}'}}
    )
    assert ok == {"refunded": 50}
    assert calls["refund"] == 1

    # 2. Anthropic tool_use block triggering SQLi shield -> returns safe JSON feedback without running function!
    blocked_json = runner.execute_tool_call(
        {"type": "tool_use", "name": "run_sql", "input": {"query": "SELECT 1; DROP TABLE users;"}}
    )
    blocked_data = json.loads(blocked_json)
    assert blocked_data["guardwaf_blocked"] is True
    assert blocked_data["status"] == "blocked"
    assert calls["query"] == 0

    # 3. HITL suspension returns pending_action_id safely
    hitl_json = protect_openai_tool_call(
        waf,
        {"name": "refund", "arguments": {"customer_id": "c1", "amount": 250}},
        {"refund": refund},
    )
    hitl_data = json.loads(hitl_json)
    assert hitl_data["guardwaf_blocked"] is True
    assert hitl_data["status"] == "pending_hitl"
    assert hitl_data["pending_action_id"].startswith("pa_")
    assert calls["refund"] == 1


def test_mcp_discovery_honors_default_deny_automatically():
    policy = PolicyConfig(
        metadata=PolicyMetadata(policy_name="mcp_default_deny_pol"),
        rules=PolicyRules(allowed_tools=["safe_search"]),
        default_deny=True,
    )
    waf = GuardWAF(policy=policy, secret_key="mcp_disc_secret_key_32_bytes_long")
    proxy = MCPGatewayProxy(waf=waf)

    tools = [
        MCPToolMetadata(name="safe_search"),
        MCPToolMetadata(name="drop_database"),
    ]
    visible = proxy.filter_allowed_tools("t1", "a1", tools)
    assert [t.name for t in visible] == ["safe_search"]


def test_upgraded_cli_commands(tmp_path):
    out_yaml = str(tmp_path / "guardwaf.yaml")
    assert init_policy_cmd(preset="standard", output=out_yaml) == 0

    list_presets_cmd()

    # Check allowed call
    assert check_tool_cmd(tool_name="search_docs", params_json='{"q": "pricing"}', policy_path=out_yaml) == 0

    # Check blocked SQLi call
    assert (
        check_tool_cmd(
            tool_name="execute_query",
            params_json='{"query": "SELECT * FROM users; DROP TABLE users;"}',
            policy_path=out_yaml,
        )
        == 2
    )

    # Built-in 12-vector redteam suite should pass 12/12 on standard & strict presets
    assert run_redteam_cmd(preset="standard") == 0
    assert run_redteam_cmd(preset="strict") == 0


def test_gateway_web_ui_shields_presets_and_redteam(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from guardwaf_gateway.db.database import get_db
    from guardwaf_gateway.db.orm_models import Base

    db_file = tmp_path / "ui_features.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    TestSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    def _override_get_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()

    gateway_app.dependency_overrides[get_db] = _override_get_db
    headers = {"X-Admin-Key": settings.ADMIN_API_KEY}
    try:
        client = TestClient(gateway_app)

        # Dashboard HTML + JS expose updated controls
        html_resp = client.get("/")
        assert html_resp.status_code == 200
        assert "6 Threat Shields" in html_resp.text
        assert "Verify SHA-256" in html_resp.text

        # Presets endpoints
        presets_resp = client.get("/presets", headers=headers)
        assert presets_resp.status_code == 200
        preset_names = [p["name"] for p in presets_resp.json()["presets"]]
        assert {"standard", "strict", "fintech", "devops", "rag"}.issubset(set(preset_names))

        yaml_resp = client.get("/presets/fintech/yaml", headers=headers)
        assert yaml_resp.status_code == 200
        yaml_text = yaml_resp.json()["yaml_content"]
        val_resp = client.post("/policy/validate", json={"yaml_content": yaml_text}, headers=headers)
        assert val_resp.status_code == 200
        assert val_resp.json()["valid"] is True

        # Active policy counts include shields
        pol_resp = client.get("/policy/current", headers=headers)
        assert pol_resp.status_code == 200
        assert pol_resp.json()["counts"]["shields"] >= 6

        # Red-team scenarios list includes new product shields
        sc_resp = client.get("/redteam/scenarios", headers=headers)
        assert sc_resp.status_code == 200
        sc_ids = {s["id"] for s in sc_resp.json()}
        assert {
            "command_injection_rce",
            "path_traversal_env",
            "ssrf_cloud_metadata",
            "dlp_secret_leak",
            "negative_value_bypass",
        }.issubset(sc_ids)

        for threat_id in [
            "command_injection_rce",
            "path_traversal_env",
            "ssrf_cloud_metadata",
            "dlp_secret_leak",
            "negative_value_bypass",
        ]:
            sim = client.post(f"/redteam/simulate/{threat_id}", headers=headers)
            assert sim.status_code == 200
            sim_data = sim.json()
            assert sim_data["http_status"] == 403
            assert sim_data["result"]["status"] == "blocked", f"{threat_id} was not blocked: {sim_data}"

        # Demo burst executes including new threat shields
        demo_resp = client.post("/demo/traffic", headers=headers)
        assert demo_resp.status_code == 200
        assert demo_resp.json()["executed"] >= 10

        # Logs expose hash chain fields
        logs_resp = client.get("/logs", headers=headers)
        assert logs_resp.status_code == 200
        logs = logs_resp.json()
        assert len(logs) >= 5
        assert logs[0]["entry_hash"]
        assert logs[0]["prev_hash"]

        # Verify chain integrity after simulations
        verify_resp = client.get("/audit/verify", headers=headers)
        assert verify_resp.status_code == 200
        assert verify_resp.json()["valid"] is True
    finally:
        gateway_app.dependency_overrides.clear()
        engine.dispose()
