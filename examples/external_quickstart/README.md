# GuardWAF External Quickstart Guide

This sample application demonstrates how an external Python project or AI agent framework consumes **GuardWAF** as an installed package.

It enforces pre-execution governance over 3 categories of tool calls:
1. **Permitted Action**: An authorized tool invocation (`query_customer_info`) executing within policy parameters.
2. **Blocked Dangerous Action**: An unauthorized/unknown tool (`unauthorized_tool` via Default Deny) or bulk extraction violation (`export_customer_records` exceeding volume threshold).
3. **High-Impact Action**: A sensitive financial operation (`issue_account_credit`) that pauses for Human-in-the-Loop (HITL) approval and securely resumes upon signature validation.

---

## 1. Installation & Environment Setup

Install GuardWAF from the wheel distribution:

```bash
# In your project's clean virtual environment:
pip install guardwaf
```

Verify the installation:
```bash
python -m guardwaf --help
```

---

## 2. Policy Configuration (`policy.yaml`)

GuardWAF enforces declarative YAML policies evaluated before any tool executes:

```yaml
metadata:
  policy_name: quickstart_enterprise_policy
  version: 1.0.0
  description: Minimal developer quickstart policy

rules:
  # 1. Block unsafe inputs (SQL injection, script injection)
  parameter_blocklist:
    - tool: query_customer_info
      param_name: customer_id
      blocklist: ["DROP", "SELECT", "UNION", "--"]
      action: block

  # 2. Limit bulk extraction thresholds
  bulk_thresholds:
    - tool: export_customer_records
      param_name: record_limit
      max_value: 100
      action: block

  # 3. Require Human Approval on high-risk operations
  hitl_rules:
    - tool: issue_account_credit
      condition_param: amount
      greater_than: 100.0
      action: require_hitl

  # 4. Explicit Tool Allowlist (Deny-by-default for unlisted tools)
  allowed_tools:
    - query_customer_info
    - export_customer_records
    - issue_account_credit

default_deny: true
default_action: block
```

---

## 3. Running the Quickstart Agent

Run the quickstart agent directly:

```bash
python agent.py
```

### Expected Output
```text
======================================================================
🛡️  GUARDWAF DEVELOPER INTEGRATION DEMONSTRATION
======================================================================

▶ ACTION 1: Executing permitted tool 'query_customer_info'...
  [RESULT] Status: ALLOWED -> Output: {'status': 'SUCCESS', 'customer_id': 'cust_482', 'tier': 'VIP'}
  [EVIDENCE] Downstream Execution Count: 1

▶ ACTION 2A: Calling unconfigured tool 'unauthorized_tool' (Default Deny)...
  [BLOCKED] GuardWAF intercepted and denied call: Action 'unauthorized_tool' blocked by GuardWAF policy: Default Deny: Tool 'unauthorized_tool' is not permitted by policy.
  [EVIDENCE] Downstream Execution Count: 0 (strictly 0)

▶ ACTION 2B: Calling 'export_customer_records' with record_limit=5000 (Bulk Threshold)...
  [BLOCKED] GuardWAF intercepted and denied call: Action 'export_customer_records' blocked by GuardWAF policy: Bulk Threshold Exceeded: Parameter 'record_limit' value 5000 exceeds max 100
  [EVIDENCE] Downstream Execution Count: 0 (strictly 0)

▶ ACTION 3: Calling 'issue_account_credit' with amount=250.0 (Threshold: $100)...
  [PAUSED] Action held for Human-in-the-Loop review.
           Pending Action ID: pa_9bc71a3d4201
  [EVIDENCE] Pre-approval Execution Count: 0 (strictly 0)

▶ SIMULATING HUMAN APPROVER ACTION:
  Approving PendingAction 'pa_9bc71a3d4201'...
  Token verified with HMAC-SHA256 signature: eyJhbGciOiJIUzI1Ni...

▶ RESUMING ACTION UNDER APPROVED GOVERNANCE:
  [RESUMED RESULT]: {'status': 'CREDITED', 'customer_id': 'cust_482', 'amount': 250.0}
  [EVIDENCE] Post-approval Execution Count: 1 (exactly 1)

▶ VERIFYING REPLAY ATTACK PREVENTION:
  [REPLAY BLOCKED] Second execution attempt rejected: Action 'pa_9bc71a3d4201' has already been executed.

======================================================================
✅ ALL GUARDWAF SECURITY BOUNDARY INVARIANTS VERIFIED SUCCESSFULLY!
======================================================================
```

---

## 4. Architectural Boundaries: SDK vs. Gateway Mode

| Mode | Deployment Boundary | Primary Use Case | Trust Model |
| :--- | :--- | :--- | :--- |
| **SDK Mode (`@protect`)** | In-Process Python Runtime | Application-controlled agents (LangChain, CrewAI, AutoGen, custom loops) | Governs tool dispatch loops within the application. Not an OS sandbox against rogue bytecode. |
| **Gateway Mode (`/proxy/tool`)** | Network / Process Boundary | Multi-tenant deployments, untrusted code sandboxes, external LLM agents | Hard security boundary. Evaluates actions independently before forwarding over HTTP. |
