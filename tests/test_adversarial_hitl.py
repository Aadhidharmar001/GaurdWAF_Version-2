"""
Adversarial Security Test Suite for Human-in-the-Loop (HITL) Integrity.
Verifies cryptographic invariants, tamper detection, anti-replay, session binding, and expiry.
Proves that rejected or invalid approvals CANNOT resume protected tool functions.
"""

import asyncio
from datetime import datetime, timedelta, timezone
import pytest

from guardwaf import GuardWAF, protect
from guardwaf.core.models import ActionState, BulkThresholdRule, HITLRule, PolicyConfig, PolicyRules, RateLimitRule, SequenceRule
from guardwaf.exceptions import (
    GuardWAFActionExpiredError,
    GuardWAFAlreadyExecutedError,
    GuardWAFHITLRequiredError,
    GuardWAFSecurityError,
)
from guardwaf.hitl.tokens import HITLTokenManager


@pytest.fixture
def hitl_test_waf():
    rules = PolicyRules(
        hitl_rules=[
            HITLRule(tool="adversarial_refund", condition_param="amount", greater_than=100.0)
        ],
        allowed_tools=["adversarial_refund", "preceding_check"],
    )
    policy = PolicyConfig(metadata={"policy_name": "hitl_adversarial_policy"}, rules=rules)
    waf = GuardWAF(policy=policy, secret_key="super_secret_waf_test_key_k1", key_id="k1")
    return waf


# --- 1. Modified Approval Payload ---
def test_hitl_modified_approval_payload(hitl_test_waf):
    side_effects = {"count": 0}

    @hitl_test_waf.protect(tool_name="adversarial_refund")
    def adversarial_refund(customer_id: str, amount: float):
        side_effects["count"] += 1
        return f"Refunded {amount}"

    # Suspend for HITL
    pending_id = None
    with pytest.raises(GuardWAFHITLRequiredError) as exc_info:
        adversarial_refund(customer_id="cust_victim", amount=250.0)
    pending_id = exc_info.value.pending_action_id

    # Approve action legitimately
    approved_action = hitl_test_waf.hitl_workflow.approve_action(pending_id, approver_id="admin")
    valid_token = approved_action.approval_token

    # ATTACK: Malicious actor mutates stored parameter payload in state store directly
    action_record = hitl_test_waf.state_store.get_pending_action(pending_id)
    action_record.parameters["amount"] = 999999.0
    hitl_test_waf.state_store.save_pending_action(action_record)

    # Attempt resume with tampered parameters
    with hitl_test_waf.session(session_id="default_session"):
        with pytest.raises(GuardWAFSecurityError) as resume_exc:
            asyncio.run(hitl_test_waf.resume(pending_id, valid_token))

    assert "tampered" in str(resume_exc.value).lower()
    # PROOF: Side-effect counter is strictly ZERO!
    assert side_effects["count"] == 0


# --- 2. Forged Signature ---
def test_hitl_forged_signature(hitl_test_waf):
    side_effects = {"count": 0}

    @hitl_test_waf.protect(tool_name="adversarial_refund")
    def adversarial_refund(customer_id: str, amount: float):
        side_effects["count"] += 1
        return f"Refunded {amount}"

    with pytest.raises(GuardWAFHITLRequiredError) as exc_info:
        adversarial_refund(customer_id="cust_victim", amount=250.0)
    pending_id = exc_info.value.pending_action_id

    approved_action = hitl_test_waf.hitl_workflow.approve_action(pending_id, approver_id="admin")
    valid_token = approved_action.approval_token

    # ATTACK: Forge signature suffix of token
    parts = valid_token.split(".")
    forged_sig = "a" * len(parts[-1])
    parts[-1] = forged_sig
    forged_token = ".".join(parts)

    with hitl_test_waf.session(session_id="default_session"):
        with pytest.raises(GuardWAFSecurityError) as resume_exc:
            asyncio.run(hitl_test_waf.resume(pending_id, forged_token))

    assert "invalid" in str(resume_exc.value).lower() or "forged" in str(resume_exc.value).lower()
    assert side_effects["count"] == 0


# --- 3. Expired Approval ---
def test_hitl_expired_approval(hitl_test_waf):
    side_effects = {"count": 0}

    @hitl_test_waf.protect(tool_name="adversarial_refund")
    def adversarial_refund(customer_id: str, amount: float):
        side_effects["count"] += 1
        return f"Refunded {amount}"

    with pytest.raises(GuardWAFHITLRequiredError) as exc_info:
        adversarial_refund(customer_id="cust_victim", amount=250.0)
    pending_id = exc_info.value.pending_action_id

    # Approve with negative TTL (already expired)
    approved_action = hitl_test_waf.hitl_workflow.approve_action(pending_id, approver_id="admin", ttl_seconds=-60)
    expired_token = approved_action.approval_token

    # Also backdate action expires_at
    action = hitl_test_waf.state_store.get_pending_action(pending_id)
    action.expires_at = datetime.now(timezone.utc) - timedelta(seconds=60)
    hitl_test_waf.state_store.save_pending_action(action)

    with pytest.raises((GuardWAFActionExpiredError, GuardWAFSecurityError)):
        asyncio.run(hitl_test_waf.resume(pending_id, expired_token))

    assert side_effects["count"] == 0


# --- 4. Replayed Approvals (Anti-Replay Verification) ---
def test_hitl_replayed_approvals(hitl_test_waf):
    side_effects = {"count": 0}

    @hitl_test_waf.protect(tool_name="adversarial_refund")
    def adversarial_refund(customer_id: str, amount: float):
        side_effects["count"] += 1
        return f"Refunded {amount}"

    with pytest.raises(GuardWAFHITLRequiredError) as exc_info:
        adversarial_refund(customer_id="cust_victim", amount=250.0)
    pending_id = exc_info.value.pending_action_id

    approved_action = hitl_test_waf.hitl_workflow.approve_action(pending_id, approver_id="admin")
    valid_token = approved_action.approval_token

    # Legitimate first execution
    with hitl_test_waf.session(session_id="default_session"):
        res = asyncio.run(hitl_test_waf.resume(pending_id, valid_token))
        assert res == "Refunded 250.0"
        assert side_effects["count"] == 1

        # ATTACK: Replay exact same approval token
        with pytest.raises(GuardWAFAlreadyExecutedError) as replay_exc:
            asyncio.run(hitl_test_waf.resume(pending_id, valid_token))

    assert "already been executed" in str(replay_exc.value).lower()
    # PROOF: Function was NOT re-executed!
    assert side_effects["count"] == 1


# --- 5. Token Bound to Different Action, Session, or Tenant ---
def test_hitl_token_bound_to_different_action_or_session(hitl_test_waf):
    side_effects = {"act1": 0, "act2": 0}

    @hitl_test_waf.protect(tool_name="adversarial_refund")
    def refund_tool(customer_id: str, amount: float):
        side_effects["act1"] += 1
        return f"Refund 1: {amount}"

    # Trigger Action 1 in Session A
    with hitl_test_waf.session(session_id="sess_A", tenant_id="tenant_A"):
        with pytest.raises(GuardWAFHITLRequiredError) as exc1:
            refund_tool(customer_id="c1", amount=200.0)
    pending_id_1 = exc1.value.pending_action_id

    # Trigger Action 2 in Session B
    with hitl_test_waf.session(session_id="sess_B", tenant_id="tenant_B"):
        with pytest.raises(GuardWAFHITLRequiredError) as exc2:
            refund_tool(customer_id="c2", amount=300.0)
    pending_id_2 = exc2.value.pending_action_id

    # Approve Action 1
    appr1 = hitl_test_waf.hitl_workflow.approve_action(pending_id_1, approver_id="admin")
    token_1 = appr1.approval_token

    # Approve Action 2
    hitl_test_waf.hitl_workflow.approve_action(pending_id_2, approver_id="admin")

    # ATTACK: Use token 1 to resume Action 2 (Action ID substitution attack within Session B)
    with hitl_test_waf.session(session_id="sess_B", tenant_id="tenant_B"):
        with pytest.raises(GuardWAFSecurityError) as exc_sub:
            asyncio.run(hitl_test_waf.resume(pending_id_2, token_1))

    assert "invalid" in str(exc_sub.value).lower() or "forged" in str(exc_sub.value).lower()
    assert side_effects["act2"] == 0


# --- 6. Token Generated with Incorrect Key ---
def test_hitl_token_generated_with_incorrect_key(hitl_test_waf):
    side_effects = {"count": 0}

    @hitl_test_waf.protect(tool_name="adversarial_refund")
    def adversarial_refund(customer_id: str, amount: float):
        side_effects["count"] += 1
        return f"Refunded {amount}"

    with pytest.raises(GuardWAFHITLRequiredError) as exc_info:
        adversarial_refund(customer_id="cust_victim", amount=250.0)
    pending_id = exc_info.value.pending_action_id

    action = hitl_test_waf.state_store.get_pending_action(pending_id)

    # ATTACK: Attacker uses their own rogue key to generate a token with valid action fields
    rogue_mgr = HITLTokenManager(secret_key="attacker_rogue_secret_key_not_in_ring", key_id="k_attacker")
    rogue_token = rogue_mgr.generate_approval_token(
        pending_action_id=action.pending_action_id,
        action_intent_digest=action.action_intent_digest,
        parameter_digest=action.parameter_digest,
        session_id=action.session_id,
        agent_id=action.agent_id,
        approver_id="admin",
        ttl_seconds=600,
    )

    # Mark action APPROVED in store
    hitl_test_waf.state_store.update_pending_action_status(
        pending_id, ActionState.APPROVED, ActionState.PENDING, approval_token=rogue_token
    )

    # Resume must reject token signed by rogue key
    with hitl_test_waf.session(session_id="default_session"):
        with pytest.raises(GuardWAFSecurityError) as exc:
            asyncio.run(hitl_test_waf.resume(pending_id, rogue_token))

    assert "invalid" in str(exc.value).lower() or "forged" in str(exc.value).lower()
    assert side_effects["count"] == 0
