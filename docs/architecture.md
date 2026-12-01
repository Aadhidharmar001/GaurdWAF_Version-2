# GuardWAF Architecture & Deployment Boundaries

GuardWAF separates **in-process execution governance (`guardwaf` SDK)** from **network-isolated HTTP reverse proxying (`guardwaf-gateway`)**, while keeping both 100% open-source and self-contained without requiring any external cloud account or control plane.

---

## 1. Deployment Models Overview

### Model A: Local Python SDK (`guardwaf`)
- **Where it runs:** Inside your Python agent process (`@waf.protect`, `OpenAIToolGuard`, `MCPGatewayProxy`, `GuardWAF.inspect()`).
- **Dependencies:** `pydantic`, `pyyaml`, `pyjwt` only. Works 100% offline.
- **State Backends:** `MemoryStateStore` (default), `SQLiteStateStore` (local file), or `RedisStateStore` (`guardwaf[redis]`).
- **Best for:** Fast developer onboarding, single-service Python agents, lowest latency.

### Model B: Self-Hosted HTTP Gateway (`guardwaf-gateway`)
- **Where it runs:** Independent FastAPI/Uvicorn daemon between agent workers and downstream microservices (`POST /proxy/tool`).
- **Cryptographic Downstream Trust:** Signs every allowed outbound tool call with short-lived, parameter-bound HMAC-SHA256 headers (`X-GuardWAF-Auth-Token`, `X-GuardWAF-Param-Hash`, `X-GuardWAF-Timestamp`, `X-GuardWAF-Action-Id`) verified downstream via `verify_downstream_authorization()`.
- **State Backends:** SQLite (development) or PostgreSQL (`guardwaf-gateway[postgres]`, required when `ENVIRONMENT=production`).
- **Best for:** Process boundary isolation, polyglot agents (Node.js/Go/Java calling Python security proxy), centralized HITL HTTP queue.

### Model C: Future Optional Managed GuardWAF Cloud *(Architecture Proposal Only)*
- **Status:** Architectural proposal ([`docs/architecture_guardwaf_cloud.md`](architecture_guardwaf_cloud.md)) — not required by SDK or Gateway.
- **Role:** Optional managed control plane for teams needing org-wide policy distribution, multi-reviewer HITL UI, fleet revocation, and shared compliance dashboards.

---

## 2. Runtime Execution Flow

```text
  Agent / Tool Caller
         │
         ├──► [Local SDK Mode] @waf.protect / AgentRuntimeAdapter
         │         │
         │         ▼
         │    1. Local Revocation Check (O(1) memory set)
         │    2. AuthorityEvaluator (VerifiedPrincipal / DelegatedAuthority)
         │    3. ActionEvaluator (Circuit Breaker, RBAC, Schemas, Rate/Budget,
         │       Sequence, Bulk Bounds, Scope, Egress, Blocklist, 6 Shields,
         │       Conditional HITL, Default Deny)
         │         │
         │         ├──► BLOCKED ──────► Raise GuardWAFSecurityError (0 downstream calls)
         │         ├──► PENDING_HITL ─► Persist PendingAction & Raise GuardWAFHITLRequiredError
         │         └──► ALLOWED ──────► Issue ActionGrant + AuditChain Entry + Execute Tool
         │
         └──► [Self-Hosted Gateway Mode] HTTP POST /proxy/tool
                   │
                   ▼
              1. Client API Key Verification (X-API-Key)
              2. Optional Single-Use HITL Approval Token Verification
              3. Policy Evaluation (Gateway Engine + 6 Shared Shields)
              4. Hash-Chained DB AuditLog Write
                   │
                   ├──► 403 Forbidden / 202 Accepted (0 downstream HTTP requests)
                   └──► 200 OK ──► Forward HMAC-Signed POST /{tool} to Downstream Service
```

---

## 3. Open-Source vs. Hosted Boundary

GuardWAF commits to keeping all runtime security enforcement mechanisms in the Apache 2.0 open-source core:
- **Open Source Forever (Apache 2.0):** Core SDK, `@waf.protect`, `ActionEnvelope`, all 12 policy rule types, all 6 threat shields, built-in presets, HMAC tokens & `ActionGrant`, `MemoryStateStore` / `SQLiteStateStore` / `RedisStateStore`, SHA-256 audit chain, HITL workflow primitives, framework adapters, CLI (`guardwaf`), and `guardwaf-gateway`.
- **Optional Future Managed Cloud:** Multi-org SaaS workspaces, hosted policy registry/signing UI, team SSO/RBAC management console, fleet telemetry aggregation, and managed HA gateway hosting.
