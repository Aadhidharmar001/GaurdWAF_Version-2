"""
Regression Tests for BulkThresholdRule Actions, Strict Numeric Validation,
BudgetLimitRule Type Safety, and KeyManager Persistent / AWS Secret Resolution.
"""

import json
import sys
import types

import pytest
from pydantic import ValidationError

from guardwaf import GuardWAF, PolicyConfig, PolicyRules
from guardwaf.core.keys import DEFAULT_DEV_KEY, KeyManager
from guardwaf.core.models import BudgetLimitRule, BulkThresholdRule, PolicyMetadata
from guardwaf.exceptions import GuardWAFConfigurationError, GuardWAFHITLRequiredError, GuardWAFSecurityError


def _refund_policy(action: str = "block", shadow_mode: bool = False, min_value=None) -> PolicyConfig:
    return PolicyConfig(
        metadata=PolicyMetadata(policy_name="consumer-runtime-test", version="1.0"),
        shadow_mode=False,
        default_deny=True,
        default_action="block",
        rules=PolicyRules(
            bulk_thresholds=[
                BulkThresholdRule(
                    tool="refund",
                    param_name="amount",
                    max_value=100.0,
                    min_value=min_value,
                    allow_negative=False,
                    action=action,
                    shadow_mode=shadow_mode,
                )
            ]
        ),
    )


def test_bulk_threshold_numeric_and_type_validation():
    waf = GuardWAF(policy=_refund_policy())
    hits = {"n": 0}

    @waf.protect(tool_name="refund")
    def refund(amount=None):
        hits["n"] += 1
        return f"refunded:{amount}"

    @waf.protect(tool_name="delete_db")
    def delete_db():
        hits["n"] += 1
        return "deleted"

    with waf.session(session_id="s_num"):
        assert refund(amount=50) == "refunded:50"
        assert refund(amount=100.0) == "refunded:100.0"
        assert refund(amount=0) == "refunded:0"
        assert hits["n"] == 3

        for bad_val in [150, 150.0, -10, "150", True, None, float("nan"), float("inf")]:
            with pytest.raises(GuardWAFSecurityError):
                refund(amount=bad_val)

        with pytest.raises(GuardWAFSecurityError, match="Default Deny"):
            delete_db()

    assert hits["n"] == 3


def test_bulk_threshold_actions_validation_and_hitl():
    with pytest.raises(ValidationError):
        BulkThresholdRule(tool="refund", param_name="amount", max_value=100.0, action="allow_all")

    # require_hitl triggers GuardWAFHITLRequiredError instead of blocking or executing
    waf_hitl = GuardWAF(policy=_refund_policy(action="require_hitl"), secret_key="bulk_hitl_secret_key_32_bytes_long")
    hits = {"n": 0}

    @waf_hitl.protect(tool_name="refund")
    def refund(amount: float):
        hits["n"] += 1
        return amount

    with waf_hitl.session(session_id="s_hitl"):
        with pytest.raises(GuardWAFHITLRequiredError) as exc_info:
            refund(amount=150.0)
        assert exc_info.value.approval_token is None
        assert hits["n"] == 0

        appr = waf_hitl.approve_pending_action(exc_info.value.pending_action_id, approver_id="admin")
        res = waf_hitl.resume_sync(exc_info.value.pending_action_id, appr.approval_token)
        assert res == 150.0
        assert hits["n"] == 1

    # shadow_mode=True returns shadow_blocked status without permitting silent non-shadow bypass
    waf_shadow = GuardWAF(policy=_refund_policy(action="block", shadow_mode=True))
    res_shadow = waf_shadow.inspect("refund", {"amount": 150.0}, record_on_allow=False)
    assert res_shadow.status == "shadow_blocked"


def test_budget_limit_rejects_malformed_numeric_types():
    pol = PolicyConfig(
        metadata=PolicyMetadata(policy_name="bud_num"),
        default_deny=True,
        default_action="block",
        rules=PolicyRules(
            budget_limits=[BudgetLimitRule(tool="refund", param_name="amount", max_total=100.0, window_seconds=60)]
        ),
    )
    waf = GuardWAF(policy=pol)
    hits = {"n": 0}

    @waf.protect(tool_name="refund")
    def refund(amount=None):
        hits["n"] += 1
        return amount

    with waf.session(session_id="s_bud"):
        for bad_val in ["150", True, None, float("nan"), -5]:
            with pytest.raises(GuardWAFSecurityError):
                refund(amount=bad_val)
    assert hits["n"] == 0


def test_key_manager_production_fail_closed_restart_and_aws_secrets_manager(monkeypatch):
    monkeypatch.delenv("GUARDWAF_SECRET_KEY", raising=False)
    monkeypatch.delenv("GUARDWAF_AWS_SECRET_ID", raising=False)
    monkeypatch.setenv("GUARDWAF_ENV", "production")

    with pytest.raises(GuardWAFConfigurationError):
        KeyManager()

    with pytest.raises(GuardWAFConfigurationError):
        KeyManager(secret_key=DEFAULT_DEV_KEY)

    # Persistent secret verifies across independent KeyManager / GuardWAF instances (restart & multi-worker)
    shared = "prod_shared_hmac_secret_min_32_bytes_001"
    w1 = GuardWAF(
        policy=_refund_policy(),
        secret_key=shared,
        environment="production",
    )
    w2 = GuardWAF(
        policy=_refund_policy(),
        secret_key=shared,
        environment="production",
    )
    tok = w1.hitl_workflow.token_mgr.generate_approval_token("pa_1", "intent_h", "param_h", "s1", "ag1")
    assert w2.hitl_workflow.token_mgr.verify_approval_token(tok, "pa_1", "intent_h", "param_h", "s1", "ag1") is True

    # Mock boto3 Secrets Manager client
    class _FakeSM:
        def get_secret_value(self, SecretId):
            if SecretId == "bad-secret":
                return {"SecretString": ""}
            return {"SecretString": json.dumps({"GUARDWAF_SECRET_KEY": "aws_sm_prod_secret_32_bytes_long"})}

    fake_boto3 = types.ModuleType("boto3")
    fake_boto3.client = lambda service, region_name=None: _FakeSM()
    monkeypatch.setitem(sys.modules, "boto3", fake_boto3)

    km_aws = KeyManager(environment="production", aws_secret_id="guardwaf/prod/hmac")
    assert km_aws.get_active_key()[1] == b"aws_sm_prod_secret_32_bytes_long"

    with pytest.raises(GuardWAFConfigurationError):
        KeyManager(environment="production", aws_secret_id="bad-secret")
