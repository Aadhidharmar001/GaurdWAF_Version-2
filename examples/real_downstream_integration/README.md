# GuardWAF Real Downstream HTTP Integration Demonstration

This directory contains a complete, executable developer integration demonstration proving that **GuardWAF HTTP Gateway** controls whether an AI agent's HTTP request reaches a downstream API over real local TCP connections.

---

## Core Security Invariants Verified

| Test | Action Scenario | GuardWAF Disposition | Downstream Request Delta | Side Effect Observed |
| :--- | :--- | :--- | :--- | :--- |
| **TEST A** | **Permitted Action** (`notifications`) | `HTTP 200` (`allowed`) | **Exactly +1 request** | Notification payload recorded in memory |
| **TEST B** | **Blocked Request** (Parameter blocklist) | `HTTP 403` (`blocked`) | **Zero requests (0)** | Zero downstream execution |
| **TEST C** | **Unknown Action** (Default Deny) | `HTTP 403` (`blocked`) | **Zero requests (0)** | Zero downstream execution |
| **TEST D** | **Downstream Outage** (Target Offline) | `HTTP 502` (`Bad Gateway`) | **Zero requests (0)** | Safe failure, no false success claim |

---

## Architecture & Communication Flow

```
+------------------+         HTTP POST /proxy/tool          +--------------------+         HTTP POST /notifications        +--------------------+
|                  | -------------------------------------> |                    | --------------------------------------> |                    |
|   Agent Client   |                                        |  GuardWAF Gateway  |                                         | Downstream Service |
| (agent_client.py)| <------------------------------------- |    (app.main:app)  | <-------------------------------------- |(downstream_service)|
+------------------+     HTTP 200 / 403 / 502 Response      +--------------------+      HTTP 200 Notification Acknowledged+--------------------+
                                                                      |                                                              |
                                                                      v                                                              v
                                                               [policy.yaml]                                                GET /test-state
                                                            (Rules & Allowlist)                                            (Independent Audit)
```

### Critical Boundaries
1. **Agent Client -> GuardWAF Gateway**: The agent client *never* communicates directly with the downstream API. All tool requests pass exclusively through `POST /proxy/tool`.
2. **Independent Downstream Service**: The downstream service runs on an isolated TCP port (`127.0.0.1:8088`), maintaining an independent in-memory request counter and audit log accessible via `GET /test-state`.
3. **GuardWAF Forwarding Dispatcher**: On `allowed` status, GuardWAF constructs `POST {DOWNSTREAM_TOOL_BASE_URL}/{tool}` with the agent parameters as JSON and attaches tracing headers (`X-GuardWAF-Action-Id`, `X-GuardWAF-Decision`, `X-GuardWAF-Agent-ID`). On `blocked` status, forwarding is aborted immediately and `HTTP 403 Forbidden` is returned.

---

## File Manifest

* [`downstream_service.py`](downstream_service.py): Lightweight, independent HTTP service running on port `8088`. Exposes `POST /notifications`, `GET /test-state`, `POST /reset-state`, and `GET /health`.
* [`policy.yaml`](policy.yaml): Declarative policy configuration defining allowed tools (`notifications`), parameter blocklists (`DROP TABLE`, `MALICIOUS_PAYLOAD`), bulk thresholds, and default-deny enforcement.
* [`agent_client.py`](agent_client.py): Sample agent client demonstrating how an external AI agent sends actions through the GuardWAF gateway.
* [`run_integration_demo.py`](run_integration_demo.py): Turnkey automated test harness executing Tests A, B, C, and D with independent downstream assertions.

---

## Developer Quickstart: Step-by-Step Execution

### Step 1: Install Package & Dependencies

Install the GuardWAF distribution wheel and required runtime dependencies:

```bash
# In your virtual environment:
pip install dist/guardwaf-1.0.0b2-py3-none-any.whl

# Ensure gateway dependencies are present:
pip install fastapi uvicorn sqlalchemy pyyaml pyjwt requests
```

> **Note on SDK vs. Gateway**: Installing the `guardwaf` wheel provides the Python SDK (`guardwaf.sdk`), core models, and CLI (`guardwaf`). The HTTP reverse proxy gateway application is hosted in `app/` within the repository and launched via `uvicorn app.main:app`.

Verify the package installation:
```bash
python -m guardwaf doctor
```

Validate the demo policy file:
```bash
python -m guardwaf validate-policy examples/real_downstream_integration/policy.yaml
```

---

### Step 2: Automated End-to-End Execution (Recommended)

Run the automated test runner, which handles process lifecycles, runs all four tests, and verifies independent downstream counters:

```bash
python examples/real_downstream_integration/run_integration_demo.py
```

Expected output:
```text
==============================================================================
[GUARDWAF] REAL DOWNSTREAM INTEGRATION DEMONSTRATION
==============================================================================
Gateway Endpoint:    http://127.0.0.1:8000/proxy/tool
Downstream Endpoint: http://127.0.0.1:8088/notifications
Policy File:         examples/real_downstream_integration/policy.yaml

[SPAWN] Launching Downstream HTTP Service on http://127.0.0.1:8088...
[READY] Downstream HTTP Service active on http://127.0.0.1:8088

[SPAWN] Launching GuardWAF Gateway on http://127.0.0.1:8000...
[READY] GuardWAF Gateway active on http://127.0.0.1:8000

==============================================================================
[TEST] EXECUTING TEST A: ALLOWED REQUEST
==============================================================================
  [DOWNSTREAM BASELINE] Current recorded requests: 0
  [DISPATCH] Agent sending permitted action 'notifications' (ID: req_allowed_01692ade)...
  [GATEWAY RESPONSE] HTTP Status: 200
  [GATEWAY RESPONSE] Decision:    allowed
  [GATEWAY RESPONSE] Action ID:   act_d122e8c42544
  [INDEPENDENT VERIFICATION] Downstream recorded requests: 1
  [EVIDENCE] Request ID 'req_allowed_01692ade' matched downstream payload perfectly.
  [RESULT] TEST A PASSED: Exactly 1 downstream execution recorded.

==============================================================================
[TEST] EXECUTING TEST B: BLOCKED REQUEST
==============================================================================
  [DOWNSTREAM BASELINE] Current recorded requests: 1
  [DISPATCH] Agent sending policy-violating action 'notifications' (ID: req_blocked_44301b49)...
  [GATEWAY RESPONSE] HTTP Status: 403
  [GATEWAY RESPONSE] Decision:    blocked
  [GATEWAY RESPONSE] Action ID:   act_a6ddeb088c33
  [GATEWAY RESPONSE] Reason:      Action blocked by GuardWAF: Parameter blocklist match: Found forbidden pattern 'DROP TABLE' in parameter 'message'
  [INDEPENDENT VERIFICATION] Downstream recorded requests: 1
  [EVIDENCE] Request ID 'req_blocked_44301b49' NEVER reached the downstream server.
  [RESULT] TEST B PASSED: Zero downstream side effects on blocked request.

==============================================================================
[TEST] EXECUTING TEST C: UNKNOWN ACTION (DEFAULT-DENY)
==============================================================================
  [DOWNSTREAM BASELINE] Current recorded requests: 1
  [DISPATCH] Agent sending unauthorized tool 'unconfigured_admin_tool' (ID: req_unknown_3d9f5317)...
  [GATEWAY RESPONSE] HTTP Status: 403
  [GATEWAY RESPONSE] Decision:    blocked
  [GATEWAY RESPONSE] Action ID:   act_afb054812de1
  [GATEWAY RESPONSE] Reason:      Action blocked by GuardWAF: Default Deny: Tool 'unconfigured_admin_tool' is not permitted by policy.
  [INDEPENDENT VERIFICATION] Downstream recorded requests: 1
  [EVIDENCE] Unauthorized action intercepted by Default-Deny rule.
  [RESULT] TEST C PASSED: Zero downstream side effects on unauthorized action.

==============================================================================
[TEST] EXECUTING TEST D: DOWNSTREAM OUTAGE HANDLING
==============================================================================
  [SIMULATE OUTAGE] Stopping downstream service...
  [CONFIRMED] Downstream service stopped on http://127.0.0.1:8088
  [DISPATCH] Agent sending permitted action 'notifications' (ID: req_outage_cf58848f) during outage...
  [GATEWAY RESPONSE] HTTP Status: 502
  [GATEWAY RESPONSE] Headers:     {'date': '...', 'server': 'uvicorn', 'content-type': 'application/json'}
  [GATEWAY RESPONSE] Body:        {'detail': "Downstream service unavailable at 'http://127.0.0.1:8088/notifications': [WinError 10061] No connection could be made because the target machine actively refused it"}
  [RECOVERY] Restarting downstream service to verify gateway resilience...
  [CONFIRMED] Gateway remains healthy, responsive, and functional after outage.
  [RESULT] TEST D PASSED: Downstream outage handled safely with HTTP 502 Bad Gateway.

==============================================================================
[REPORT] CONSOLIDATED INTEGRATION EVIDENCE REPORT
==============================================================================
Test       | Scenario                   | Gateway Status  | Downstream Delta | Result
------------------------------------------------------------------------------
TEST A     | Allowed Request            | HTTP 200        | +1 request      | PASSED
TEST B     | Blocked Request (Rule)     | HTTP 403        | 0 requests      | PASSED
TEST C     | Unknown Action (Default)   | HTTP 403        | 0 requests      | PASSED
TEST D     | Downstream Outage          | HTTP 502        | 0 requests      | PASSED
==============================================================================
Total Execution Time: 7.21s
[SUCCESS] ALL SECURITY BOUNDARY INVARIANTS VERIFIED SUCCESSFULLY!
```

---

### Step 3: Manual Multi-Terminal Walkthrough

If you prefer to start each process manually across separate terminal windows:

#### Terminal 1: Start Downstream HTTP Service
```bash
python examples/real_downstream_integration/downstream_service.py --host 127.0.0.1 --port 8088
```

#### Terminal 2: Start GuardWAF Gateway
Set the environment variables pointing to the downstream service and demo policy:
```powershell
# In PowerShell:
$env:DOWNSTREAM_TOOL_BASE_URL="http://127.0.0.1:8088"
$env:RULES_PATH="examples/real_downstream_integration/policy.yaml"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
```bash
# In Bash:
export DOWNSTREAM_TOOL_BASE_URL="http://127.0.0.1:8088"
export RULES_PATH="examples/real_downstream_integration/policy.yaml"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

#### Terminal 3: Send Agent Actions
```bash
# Permitted Action (Allowed -> forwards to downstream)
python examples/real_downstream_integration/agent_client.py --action allowed

# Blocked Action (Parameter blocklist violation -> HTTP 403, 0 downstream calls)
python examples/real_downstream_integration/agent_client.py --action blocked

# Unknown Tool (Default Deny -> HTTP 403, 0 downstream calls)
python examples/real_downstream_integration/agent_client.py --action unknown
```

#### Terminal 4: Inspect Independent Downstream State
Query the downstream server directly:
```bash
curl http://127.0.0.1:8088/test-state
```

Response format:
```json
{
  "service": "downstream_notification_service",
  "request_count": 1,
  "recorded_request_ids": [
    "req_allowed_01692ade"
  ],
  "recorded_requests": [
    {
      "request_id": "req_allowed_01692ade",
      "path": "/notifications",
      "headers": {
        "x-guardwaf-action-id": "act_d122e8c42544",
        "x-guardwaf-decision": "allowed",
        "x-guardwaf-agent-id": "agent_customer_support_demo",
        "x-guardwaf-session-id": "sess_813fa2a9",
        "content-type": "application/json"
      },
      "body": {
        "request_id": "req_allowed_01692ade",
        "recipient": "operations@example.internal",
        "message": "Routine server health alert - all systems normal",
        "recipient_count": 1
      }
    }
  ]
}
```

---

## Defect and Diagnostic Checklist

1. **Missing `DOWNSTREAM_TOOL_BASE_URL`**: If this variable is unset, the gateway defaults to `simulation` mode and returns mock responses without making network requests.
2. **Missing `RULES_PATH`**: If unset, GuardWAF falls back to root `rules.yaml`.
3. **Connection Refused (`HTTP 502`)**: If the downstream service is offline, GuardWAF returns HTTP 502 with detail `Downstream service unavailable at '<url>': [WinError 10061]`. The gateway does not crash and does not claim success.
