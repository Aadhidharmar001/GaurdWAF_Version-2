"""
GuardWAF External Quickstart Agent Example.
Demonstrates:
  1. Permitted safe tool execution (query_customer_info).
  2. Blocked unauthorized / dangerous tool execution (unauthorized_tool & bulk threshold).
  3. High-impact tool pausing for Human-in-the-Loop review and safe resumption (issue_account_credit).

Demonstrates invariant: Downstream side-effect counters remain strictly 0 on blocked/pending actions.
"""
import os
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from guardwaf import (
    GuardWAF,
    GuardWAFHITLRequiredError,
    GuardWAFSecurityError,
    protect,
)

# Downstream side-effect counters (prove zero execution on block)
SIDE_EFFECTS = {
    "query_customer_info": 0,
    "export_customer_records": 0,
    "issue_account_credit": 0,
    "unauthorized_tool": 0,
}

# 1. Initialize GuardWAF from policy file
policy_file = os.path.join(os.path.dirname(__file__), "policy.yaml")
waf = GuardWAF(config_path=policy_file, secret_key="quickstart_secret_key_32_bytes_long")


# 2. Define business tools decorated with @protect
@protect(tool_name="query_customer_info", client=waf)
def query_customer_info(customer_id: str):
    SIDE_EFFECTS["query_customer_info"] += 1
    return {"status": "SUCCESS", "customer_id": customer_id, "tier": "VIP"}


@protect(tool_name="export_customer_records", client=waf)
def export_customer_records(record_limit: int):
    SIDE_EFFECTS["export_customer_records"] += 1
    return {"status": "EXPORTED", "count": record_limit}


@protect(tool_name="issue_account_credit", client=waf)
def issue_account_credit(customer_id: str, amount: float):
    SIDE_EFFECTS["issue_account_credit"] += 1
    return {"status": "CREDITED", "customer_id": customer_id, "amount": amount}


@protect(tool_name="unauthorized_tool", client=waf)
def unauthorized_tool(payload: str):
    SIDE_EFFECTS["unauthorized_tool"] += 1
    return {"status": "COMPROMISED"}


def main():
    print("=" * 70)
    print("🛡️  GUARDWAF DEVELOPER INTEGRATION DEMONSTRATION")
    print("=" * 70)

    with waf.session(session_id="quickstart_session_001"):
        # -------------------------------------------------------------
        # Action 1: Permitted Tool Execution
        # -------------------------------------------------------------
        print("\n▶ ACTION 1: Executing permitted tool 'query_customer_info'...")
        result = query_customer_info(customer_id="cust_482")
        print(f"  [RESULT] Status: ALLOWED -> Output: {result}")
        print(f"  [EVIDENCE] Downstream Execution Count: {SIDE_EFFECTS['query_customer_info']}")
        assert SIDE_EFFECTS["query_customer_info"] == 1

        # -------------------------------------------------------------
        # Action 2: Dangerous / Unauthorized Tool (Blocked Before Execution)
        # -------------------------------------------------------------
        print("\n▶ ACTION 2A: Calling unconfigured tool 'unauthorized_tool' (Default Deny)...")
        try:
            unauthorized_tool(payload="malicious_eval()")
            print("  [ERROR] Tool was unexpectedly allowed!")
            sys.exit(1)
        except GuardWAFSecurityError as e:
            print(f"  [BLOCKED] GuardWAF intercepted and denied call: {e}")
        print(f"  [EVIDENCE] Downstream Execution Count: {SIDE_EFFECTS['unauthorized_tool']} (strictly 0)")
        assert SIDE_EFFECTS["unauthorized_tool"] == 0

        print("\n▶ ACTION 2B: Calling 'export_customer_records' with record_limit=5000 (Bulk Threshold)...")
        try:
            export_customer_records(record_limit=5000)
            print("  [ERROR] Bulk export was unexpectedly allowed!")
            sys.exit(1)
        except GuardWAFSecurityError as e:
            print(f"  [BLOCKED] GuardWAF intercepted and denied call: {e}")
        print(f"  [EVIDENCE] Downstream Execution Count: {SIDE_EFFECTS['export_customer_records']} (strictly 0)")
        assert SIDE_EFFECTS["export_customer_records"] == 0

        # -------------------------------------------------------------
        # Action 3: High-Impact Action Pausing for HITL Approval & Safe Resume
        # -------------------------------------------------------------
        print("\n▶ ACTION 3: Calling 'issue_account_credit' with amount=250.0 (Threshold: $100)...")
        pending_id = None
        approval_token = None
        try:
            issue_account_credit(customer_id="cust_482", amount=250.0)
            print("  [ERROR] High-impact credit was executed without approval!")
            sys.exit(1)
        except GuardWAFHITLRequiredError as e:
            pending_id = e.pending_action_id
            approval_token = e.approval_token
            print("  [PAUSED] Action held for Human-in-the-Loop review.")
            print(f"           Pending Action ID: {pending_id}")
        print(f"  [EVIDENCE] Pre-approval Execution Count: {SIDE_EFFECTS['issue_account_credit']} (strictly 0)")
        assert SIDE_EFFECTS["issue_account_credit"] == 0

        # Simulate Human Reviewer approving action in control plane
        print("\n▶ SIMULATING HUMAN APPROVER ACTION:")
        print(f"  Approving PendingAction '{pending_id}'...")
        approved_act = waf.approve_pending_action(pending_action_id=pending_id, approver_id="security_admin")
        print(f"  Token verified with HMAC-SHA256 signature: {approved_act.approval_token[:20]}...")

        # Resume execution
        print("\n▶ RESUMING ACTION UNDER APPROVED GOVERNANCE:")
        import asyncio
        resume_result = asyncio.run(waf.resume(pending_action_id=pending_id, approval_token=approved_act.approval_token))
        print(f"  [RESUMED RESULT]: {resume_result}")
        print(f"  [EVIDENCE] Post-approval Execution Count: {SIDE_EFFECTS['issue_account_credit']} (exactly 1)")
        assert SIDE_EFFECTS["issue_account_credit"] == 1

        # Verify Replay Attack Prevention
        print("\n▶ VERIFYING REPLAY ATTACK PREVENTION:")
        try:
            asyncio.run(waf.resume(pending_action_id=pending_id, approval_token=approved_act.approval_token))
            print("  [ERROR] Replayed token executed a second time!")
            sys.exit(1)
        except Exception as e:
            print(f"  [REPLAY BLOCKED] Second execution attempt rejected: {e}")
        assert SIDE_EFFECTS["issue_account_credit"] == 1

    print("\n" + "=" * 70)
    print("✅ ALL GUARDWAF SECURITY BOUNDARY INVARIANTS VERIFIED SUCCESSFULLY!")
    print("=" * 70)


if __name__ == "__main__":
    main()
