# Five-Minute Quickstart Guide

Go from clean installation to enforcing tool policies, threat shields, human-in-the-loop (HITL) approvals, and verifiable audit logs in under five minutes.

---

## Step 1: Install GuardWAF in an Isolated Virtual Environment

```bash
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install guardwaf
```

*(If installing local build wheels prior to PyPI release, pass the wheel path instead of `guardwaf`.)*

---

## Step 2: Generate & Red-Team a Portable `guardwaf.yaml`

```bash
guardwaf init --preset standard --output guardwaf.yaml
guardwaf validate-policy guardwaf.yaml
guardwaf redteam --policy guardwaf.yaml
```

You can also inspect single tool calls without writing Python:

```bash
guardwaf check --policy guardwaf.yaml --tool execute_query --params '{"query": "SELECT * FROM orders; DROP TABLE users;--"}'
```

---

## Step 3: Wrap Your Agent Tools in `app.py`

```python
import os
from guardwaf import (
    GuardWAF,
    GuardWAFHITLRequiredError,
    GuardWAFSecurityError,
)

# Load portable guardwaf.yaml and fail safely if missing or invalid
waf = GuardWAF.from_config("guardwaf.yaml", secret_key=os.getenv("GUARDWAF_SECRET_KEY"))
downstream_calls = {"refund": 0, "sql": 0}


@waf.protect(tool_name="issue_refund")
def issue_refund(customer_id: str, amount: float) -> dict:
    downstream_calls["refund"] += 1
    return {"status": "refunded", "customer_id": customer_id, "amount": amount}


@waf.protect(tool_name="execute_query")
def execute_query(query: str) -> dict:
    downstream_calls["sql"] += 1
    return {"rows": [{"id": 1}], "query": query}


with waf.session(session_id="quickstart_sess_01", customer_id="cust_001"):
    # 1. Allowed action ($50 <= $100 HITL threshold)
    print("Allowed:", issue_refund(customer_id="cust_001", amount=50.0))

    # 2. Blocked attack (SQLi shield blocks before execute_query runs)
    try:
        execute_query(query="SELECT 1; DROP TABLE users;--")
    except GuardWAFSecurityError as err:
        print("Blocked attack:", err)

    # 3. Suspended action ($250 > $100 HITL threshold)
    pending_id = None
    try:
        issue_refund(customer_id="cust_001", amount=250.0)
    except GuardWAFHITLRequiredError as err:
        pending_id = err.pending_action_id
        print("Suspended for approval:", pending_id)

    # Downstream was called ONLY once (for the permitted $50 refund)
    assert downstream_calls["refund"] == 1
    assert downstream_calls["sql"] == 0

    # 4. Human approves -> Resume single-use execution
    approved = waf.approve_pending_action(pending_id, approver_id="admin_alice")
    resumed = waf.resume_sync(pending_id, approved.approval_token)
    print("Resumed after approval:", resumed)
    assert downstream_calls["refund"] == 2

# 5. Verify tamper-evident SHA-256 audit chain
valid, err = waf.verify_audit_log()
assert valid is True, err
print("SHA-256 audit log verified:", valid)
```

Run it:

```bash
python app.py
```

---

## Step 4 (Optional): Run the Self-Hosted Gateway

Need HTTP process isolation? Run `guardwaf-gateway` alongside your backend tools:

```bash
pip install guardwaf-gateway
guardwaf-gateway run \
  --host 127.0.0.1 \
  --port 8000 \
  --policy guardwaf.yaml \
  --gateway-key "local_gateway_key_32chars_min" \
  --admin-key "local_admin_key_32chars_min"
```

Send a test call:

```bash
curl -s -X POST http://127.0.0.1:8000/proxy/tool \
  -H "Content-Type: application/json" \
  -H "X-API-Key: local_gateway_key_32chars_min" \
  -d '{"agent_id":"demo","session_id":"s1","tool":"issue_refund","parameters":{"customer_id":"cust_1","amount":5000}}'
```

You will receive HTTP `403 Forbidden` and zero downstream calls will occur.
