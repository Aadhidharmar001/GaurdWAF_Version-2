"""
Adversarial Security Regression Tests for High, Medium, and Low Remediations:
- HIGH-05, HIGH-06, HIGH-07, HIGH-08
- MED-03, MED-04, MED-05, MED-06
- LOW-02, LOW-03
"""

from datetime import datetime, timedelta, timezone
import os
import subprocess
import sys
import pytest
from fastapi.testclient import TestClient

from guardwaf import (
    ActionEnvelope,
    ActionState,
    DelegatedAuthority,
    GuardWAF,
    GuardWAFConfigurationError,
    GuardWAFHITLRequiredError,
    GuardWAFSecurityError,
    PolicyConfig,
    PolicyRules,
    VerifiedPrincipal,
    verified_session,
)
from guardwaf.control_plane.app import ControlPlaneContainer, create_control_plane_app
from guardwaf.control_plane.auth import jwt as cp_jwt
from guardwaf.control_plane.models.org import Role
from guardwaf.core.keys import DEFAULT_DEV_KEY, KeyManager
from guardwaf.core.models import HITLRule, PolicyMetadata, RateLimitRule
from guardwaf.integrations.crewai import CrewAIAdapter
from guardwaf.integrations.custom import CustomAgentAdapter


def test_high05_identity_enabled_config_semantics(tmp_path):
    cfg_enabled = tmp_path / "id_on.yaml"
    cfg_enabled.write_text("guardwaf:\n  identity:\n    enabled: true\nrules:\n  rate_limits: []\n", encoding="utf-8")
    waf_on = GuardWAF.from_config(str(cfg_enabled), secret_key="k" * 32)
    assert waf_on.strict_identity is True

    cfg_override = tmp_path / "id_override.yaml"
    cfg_override.write_text("guardwaf:\n  identity:\n    enabled: true\n    strict: false\nrules:\n  rate_limits: []\n", encoding="utf-8")
    waf_off = GuardWAF.from_config(str(cfg_override), secret_key="k" * 32)
    assert waf_off.strict_identity is False


def test_high06_ephemeral_dev_keys_and_no_static_cp_jwt_secret(monkeypatch):
    monkeypatch.delenv("GUARDWAF_SECRET_KEY", raising=False)
    monkeypatch.setenv("GUARDWAF_ENV", "development")

    km1 = KeyManager()
    km2 = KeyManager()
    _, k1 = km1.get_active_key()
    _, k2 = km2.get_active_key()
    assert k1 != DEFAULT_DEV_KEY.encode()
    assert k1 != k2
    assert len(k1) == 64

    assert not hasattr(cp_jwt, "DEFAULT_SECRET")
    monkeypatch.setenv("GUARDWAF_ENV", "production")
    with pytest.raises(GuardWAFConfigurationError):
        cp_jwt.create_jwt_token("u1", "u@e.com", "o1", "ADMIN")


def test_high07_pending_hitl_never_exposes_approval_token():
    pol = PolicyConfig(
        metadata=PolicyMetadata(policy_name="hitl_noleak"),
        default_deny=False,
        default_action="allow",
        rules=PolicyRules(hitl_rules=[HITLRule(tool="wire", condition_param="amount", greater_than=100.0)]),
    )
    waf = GuardWAF(policy=pol, secret_key="noleak_secret_32_bytes_long_1234")

    @waf.protect(tool_name="wire")
    def wire(amount: float):
        return amount

    with waf.session(session_id="s_hl"):
        with pytest.raises(GuardWAFHITLRequiredError) as exc:
            wire(250.0)
        assert exc.value.approval_token is None
        pa = waf.state_store.get_pending_action(exc.value.pending_action_id)
        assert pa is not None
        assert pa.status == ActionState.PENDING
        assert pa.approval_token is None


def test_high08_control_plane_auth_rbac_and_tenant_isolation():
    container = ControlPlaneContainer()
    org_a = container.org_service.create_organization("Org A", "org-a")
    org_b = container.org_service.create_organization("Org B", "org-b")
    owner_a = container.org_service.create_user("owner@a.example", "Owner A", password="strong-password-a")
    dev_a = container.org_service.create_user("dev@a.example", "Dev A", password="strong-password-dev")
    container.org_service.add_member(org_a.organization_id, owner_a.user_id, Role.OWNER)
    container.org_service.add_member(org_a.organization_id, dev_a.user_id, Role.DEVELOPER)

    client = TestClient(create_control_plane_app(container))

    # Wrong password / unknown email rejected 401
    assert client.post("/api/v1/auth/token", json={"email": "owner@a.example", "password": "wrong"}).status_code == 401
    assert client.post("/api/v1/auth/token", json={"email": "unknown@a.example", "password": "x"}).status_code == 401

    # Unauthenticated management endpoints return 401
    assert client.post("/api/v1/security/tenant-lockdown", json={"organization_id": org_a.organization_id}).status_code == 401
    assert client.post("/api/v1/agents", json={"agent_id": "x", "name": "X"}).status_code == 401

    # Valid developer login succeeds, but privileged lockdown & cross-tenant access are rejected 403
    dev_tok = client.post("/api/v1/auth/token", json={"email": "dev@a.example", "password": "strong-password-dev"}).json()["access_token"]
    assert client.post(
        "/api/v1/security/tenant-lockdown",
        headers={"Authorization": f"Bearer {dev_tok}"},
        json={"organization_id": org_a.organization_id},
    ).status_code == 403

    owner_tok = client.post("/api/v1/auth/token", json={"email": "owner@a.example", "password": "strong-password-a"}).json()["access_token"]
    assert client.post(
        "/api/v1/security/tenant-lockdown",
        headers={"Authorization": f"Bearer {owner_tok}"},
        json={"organization_id": org_b.organization_id},
    ).status_code == 403


def test_med03_verify_bundle_cli_enforces_digest_and_hmac(tmp_path):
    container = ControlPlaneContainer(key_manager=KeyManager(secret_key="bundle_verify_key_32bytes_long!"))
    container.agent_service.register_agent("ag1", "t1", "Ag1")
    bundle = container.bundle_service.compile_and_sign_bundle("t1", "ag1")

    valid_file = tmp_path / "valid.json"
    valid_file.write_text(bundle.model_dump_json(), encoding="utf-8")

    tampered_sig_file = tmp_path / "forged.json"
    bad = bundle.model_copy(update={"signature": "deadbeef" * 8})
    tampered_sig_file.write_text(bad.model_dump_json(), encoding="utf-8")

    # Fails without key
    assert subprocess.run([sys.executable, "-m", "guardwaf.cli", "verify-bundle", str(valid_file)], capture_output=True).returncode == 1
    # Fails on forged signature even with valid key
    assert subprocess.run([sys.executable, "-m", "guardwaf.cli", "verify-bundle", str(tampered_sig_file), "--key", "bundle_verify_key_32bytes_long!"], capture_output=True).returncode == 1
    # Passes with matching key & unmodified bundle
    assert subprocess.run([sys.executable, "-m", "guardwaf.cli", "verify-bundle", str(valid_file), "--key", "bundle_verify_key_32bytes_long!"], capture_output=True).returncode == 0


def test_med04_med05_med06_low02_low03_invariants():
    # MED-04: resume without active session fails closed (0 executions)
    pol = PolicyConfig(
        metadata=PolicyMetadata(policy_name="med_pol"),
        default_deny=False,
        default_action="allow",
        presets=["standard"],
        rules=PolicyRules(
            rate_limits=[RateLimitRule(tool="cw_tool", max_calls=2, scope="tenant")],
            hitl_rules=[HITLRule(tool="pay", condition_param="amount", greater_than=100.0)],
        ),
    )
    # MED-06: PolicyConfig(presets=["standard"]) automatically populated 6 shields
    assert len(pol.rules.shields) >= 6

    waf = GuardWAF(policy=pol, secret_key="med_test_secret_32_bytes_long!!")
    hits = {"pay": 0}

    @waf.protect(tool_name="pay")
    def pay(amount: float):
        hits["pay"] += 1
        return amount

    with waf.session(session_id="s_med4"):
        with pytest.raises(GuardWAFHITLRequiredError) as exc:
            pay(250.0)
        pa_id = exc.value.pending_action_id
    appr = waf.approve_pending_action(pa_id, approver_id="adm")
    with pytest.raises(GuardWAFSecurityError, match="requires an active matching session"):
        waf.resume_sync(pa_id, appr.approval_token)
    assert hits["pay"] == 0

    # MED-05: ActionEnvelope tampered parameter_digest rejected
    env = ActionEnvelope(tool_name="pay", parameters={"amount": 10}, parameter_digest="bad_digest", session_id="s1")
    allowed, reason, _, _ = waf.runtime_adapter.authorize_action(env)
    assert allowed is False
    assert "digest mismatch" in (reason or "").lower()

    # LOW-02: runtime-status does not print fabricated <0.2ms p50 telemetry
    rt = subprocess.run([sys.executable, "-m", "guardwaf.cli", "runtime-status"], capture_output=True, text=True)
    assert rt.returncode == 0
    assert "< 0.2 ms p50" not in rt.stdout

    # LOW-03: CrewAI and Custom adapters propagate verified_session tenant/agent/session
    waf_s = GuardWAF(policy=pol, strict_identity=True, secret_key="med_test_secret_32_bytes_long!!")
    cw = CrewAIAdapter(waf_s).wrap_tool(lambda x="ok": x, "cw_tool")
    vp = VerifiedPrincipal(principal_id="u1", tenant_id="t_crew", subject="u1", authentication_method="jwt", roles=["admin"])
    auth = DelegatedAuthority(
        authority_id="au_cw",
        tenant_id="t_crew",
        agent_id="ag_crew",
        principal_id="u1",
        allowed_actions=["cw_tool"],
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    with verified_session(session_id="s_crew", principal=vp, authority=auth):
        assert cw(x="1") == "1"
    assert waf_s.state_store.get_tool_call_count("tenant:t_crew", "cw_tool", 60) == 1
