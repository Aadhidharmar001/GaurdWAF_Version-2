# GuardWAF Security Remediation Baseline

**Generated:** 2026-11-30  
**Repository:** `GuardWAF-version2` (`guardwaf==1.0.0b2`, `guardwaf-gateway==1.0.0b2`)  
**Baseline Test Suite Result:** `177 passed, 1 warning in 121.55s` (`.venv\Scripts\python.exe -m pytest -q`)  
**Baseline Secret Scan:** Passed (`scripts/scan_secrets.py`, note `guardwaf/control_plane/auth/jwt.py` fallback secret not covered by scanner regex)

This baseline records empirical reproduction results against the pre-remediation repository state before beginning code changes under the security remediation plan. All findings below were reproduced directly against live SDK/Gateway/Control-Plane code using instrumented downstream counters (`0` mocked authorization paths).

---

## 1. Critical Findings Baseline

### CRIT-01: `strict_identity=True` Bypass via `waf.session()` and All Framework Adapters
- **Affected Component:** SDK Identity & Execution Context Boundary (`session()`, `AuthorityEvaluator`, `AgentRuntimeAdapter`, adapters)
- **Relevant Source Files:**
  - `guardwaf/sdk/context.py` (L109-L169)
  - `guardwaf/engine/authority_evaluator.py` (L41-L125)
  - `guardwaf/sdk/runtime_adapter.py` (L28-L89)
  - `guardwaf/integrations/{langchain,langgraph,crewai,openai_tools,custom}.py`, `guardwaf/mcp/gateway.py`
- **Reproduction Method:** Executed `test_crit_01()` in `scratch/baseline_repro.py` with `GuardWAF(policy=open_policy, strict_identity=True)`.
  1. Invoked `@waf.protect` inside `with waf.session(session_id="s1", principal_id="spoofed_admin", user_role="admin"):`
  2. Invoked `OpenAIToolGuard`, `MCPGatewayProxy`, `LangChainAdapter`, `LangGraphAdapter`, `CrewAIAdapter`, and `CustomAgentAdapter` without `verified_session(...)`.
- **Actual Observed Behavior:**
  ```json
  "crit_01": {
    "session_bypass": true,
    "direct_hits": 1,
    "adapters": {
      "openai": "BYPASSED(hits=1)",
      "mcp": "BYPASSED(hits=1)",
      "langchain": "BYPASSED(hits=1)",
      "langgraph": "BYPASSED(hits=1)",
      "crewai": "BYPASSED(hits=1)",
      "custom": "BYPASSED(hits=1)"
    }
  }
  ```
- **Expected Secure Behavior:** In `strict_identity=True` mode, unverified `session()` contexts (`authentication_method="static_unverified"`) and missing contexts (`exec_ctx is None`) across `@waf.protect` and every framework/MCP/custom adapter must raise `GuardWAFUnverifiedContextError` before downstream execution (`hits=0`).
- **Existing Regression-Test Coverage:** `tests/test_identity_authority.py` tests `@protect` with `ctx=None` (`test_strict_mode_rejects_unverified_context`), but does NOT test `waf.session(...)` spoofing or adapters with `exec_ctx is None`.

### CRIT-02: Gateway Concurrent Replay Executes Single-Use HITL Approval Token Multiple Times
- **Affected Component:** Gateway HITL Resumption & Execution Path
- **Relevant Source Files:**
  - `guardwaf_gateway/main.py` (L252-L393)
  - `guardwaf_gateway/db/orm_models.py` (L26-L44)
- **Reproduction Method:** Executed `test_gateway_findings()` in `scratch/baseline_repro.py`: triggered HITL (`wire_transfer`, `amount=250.0`), approved via `POST /hitl/decide/1`, and dispatched 8 concurrent `POST /proxy/tool` requests behind a `threading.Barrier(8)` carrying the same `approval_token` against a real `ThreadingHTTPServer` downstream counter.
- **Actual Observed Behavior:**
  ```json
  "crit02": {
    "http_200": 5,
    "ds_executions": 5
  }
  ```
  (5 of 8 concurrent HTTP requests returned `200 OK` and executed downstream simultaneously before `executed_at` was populated post-dispatch.)
- **Expected Secure Behavior:** Only 1 HTTP request claims the `APPROVED` HITL record atomically before downstream HTTP dispatch (`APPROVED -> EXECUTING -> EXECUTED`); all concurrent replay requests fail closed (`403`/`409`) with downstream executions `== 1` total.
- **Existing Regression-Test Coverage:** `tests/test_gateway_downstream_server.py` and `tests/test_adversarial_hitl.py` test sequential replay only; no concurrent Gateway HITL replay test exists.

### CRIT-03: Gateway Cumulative `budget_limits` Bypassed Under Concurrent HTTP Requests
- **Affected Component:** Gateway Policy Engine & Interceptor Budget Accounting
- **Relevant Source Files:**
  - `guardwaf_gateway/proxy/interceptor.py` (L214-L261)
  - `guardwaf_gateway/main.py`
  - `guardwaf_gateway/db/orm_models.py`
- **Reproduction Method:** Executed `test_gateway_findings()` in `scratch/baseline_repro.py` with `budget_limits` (`issue_refund`, `param_name=amount`, `max_total=600.0`, `window_seconds=60`) and fired 15 concurrent `POST /proxy/tool` calls (`amount=80.0`) behind `threading.Barrier(15)`.
- **Actual Observed Behavior:**
  ```json
  "crit03": {
    "http_200": 15,
    "ds_refund_total": 1200.0,
    "budget_max": 600.0
  }
  ```
- **Expected Secure Behavior:** At most 7 calls (`$560.0 <= $600.0`) are authorized and forwarded downstream; remaining calls fail closed (`403`) due to atomic pre-execution budget reservation.
- **Existing Regression-Test Coverage:** None testing concurrent HTTP budget requests in Gateway.

### CRIT-04: SDK `SQLiteStateStore` `rate_limits` and `budget_limits` Bypassed Under Concurrent Threads
- **Affected Component:** SDK Split Evaluation/Recording Flow & StateStores
- **Relevant Source Files:**
  - `guardwaf/sdk/decorators.py` (L75-L131)
  - `guardwaf/sdk/runtime_adapter.py` (L50-L77)
  - `guardwaf/engine/evaluator.py` (L231-L847)
  - `guardwaf/state/base.py`, `guardwaf/state/memory.py`, `guardwaf/state/sqlite.py`, `guardwaf/state/redis.py`
- **Reproduction Method:** Executed `test_crit_04()` in `scratch/baseline_repro.py` with `SQLiteStateStore`, `rate_limits` (`max_calls=2`), and `budget_limits` (`max_total=100.0`), firing 15 barrier-synchronized threads per policy (`amount=50.0`).
- **Actual Observed Behavior:**
  ```json
  "crit_04": {
    "rate_executed": 15,
    "rate_max": 2,
    "budget_executed_calls": 15,
    "budget_spent": 750.0,
    "budget_max": 100.0
  }
  ```
- **Expected Secure Behavior:** Atomic check-and-consume inside `StateStore` (`MemoryStateStore`, `SQLiteStateStore` via `BEGIN IMMEDIATE`, `RedisStateStore` via Lua scripts) limits executions to `<= 2` rate calls and `<= $100.0` total spend.
- **Existing Regression-Test Coverage:** `tests/test_state_stores.py` and `tests/test_p0_security_fixes.py` test single-thread contracts and in-memory behavior only; no SQLite/Redis multi-thread concurrency tests exist.

---

## 2. High Findings Baseline

### HIGH-01: `LangChainAdapter.wrap_tool` Crashes on Real `langchain_core` `@tool` (`StructuredTool`)
- **Affected Component:** LangChain Integration Adapter
- **Relevant Source Files:** `guardwaf/integrations/langchain.py` (L1-L117)
- **Reproduction Method:** Executed `scratch/baseline_extras.py` in `.venv-extras` with real `langchain-core`: wrapped `@langchain_core.tools.tool def f_lc(...)` using `LangChainAdapter(waf).wrap_tool(f_lc)`.
- **Actual Observed Behavior:**
  `HIGH-01: ValueError "StructuredTool" object has no field "run"`
- **Expected Secure Behavior:** Properly wraps Pydantic v2 `BaseTool` / `StructuredTool` (supporting `.run`, `._run`, `.arun`, `._arun`, `.invoke`, `.ainvoke`, preserving name/description/args_schema), blocking unauthorized calls before underlying function execution.
- **Existing Regression-Test Coverage:** `tests/test_framework_adapters.py` and `tests/test_phase5b_langchain_e2e.py` use plain Python functions / simple mock objects rather than real `langchain_core` `StructuredTool`.

### HIGH-02: `LangGraphAdapter.wrap_tool` Strips Metadata and Crashes `langgraph.prebuilt.ToolNode`
- **Affected Component:** LangGraph Integration Adapter
- **Relevant Source Files:** `guardwaf/integrations/langgraph.py` (L1-L72)
- **Reproduction Method:** Executed `scratch/baseline_extras.py` in `.venv-extras` with real `langgraph`: wrapped a documented Python function via `LangGraphAdapter(waf).wrap_tool(f_lg)` and passed `[wrapped]` to `ToolNode(...)`.
- **Actual Observed Behavior:**
  `HIGH-02: ValueError Function must have a docstring if description not provided.`
- **Expected Secure Behavior:** `@functools.wraps(tool_func)` preserves `__name__`, `__doc__`, `__annotations__`, and `inspect.signature` (plus `BaseTool` support), so `ToolNode([wrapped])` succeeds and enforces GuardWAF on every tool invocation.
- **Existing Regression-Test Coverage:** Existing tests pass plain functions/dicts without invoking real `langgraph.prebuilt.ToolNode`.

### HIGH-03: Gateway HITL Parameter Tampering Bypass on >256 Char Tails and Sensitive Keys
- **Affected Component:** Gateway HITL Queue Storage & Resume Integrity Verification
- **Relevant Source Files:**
  - `guardwaf_gateway/hitl/queue_manager.py` (L25-L109)
  - `guardwaf_gateway/main.py` (L268-L283)
  - `guardwaf_gateway/security/sanitizer.py`
  - `guardwaf_gateway/db/orm_models.py`
- **Reproduction Method:** Submitted `{"amount": 200.0, "payload": "A"*260 + "SAFE", "secret_token": "clean"}`, approved HITL, then re-submitted same `approval_token` with `payload="A"*260 + "EVIL"` and `secret_token="PWNED"`.
- **Actual Observed Behavior:**
  ```json
  "high03": {
    "status_code": 200,
    "ds_executions": 1,
    "forwarded_secret": "PWNED"
  }
  ```
- **Expected Secure Behavior:** Raw canonical JSON parameters are hashed with SHA-256 (`parameter_digest`) at HITL creation time and checked on resume; tampered suffix or secret-named fields fail with `403` and `0` downstream executions.
- **Existing Regression-Test Coverage:** Tests short non-redacted fields (`amount` tampering) only.

### HIGH-04: Unauthenticated Gateway Administrative Routes & Unrequired Production `GATEWAY_API_KEY`
- **Affected Component:** Gateway HTTP Endpoints & Production Settings Validation
- **Relevant Source Files:** `guardwaf_gateway/main.py`, `guardwaf_gateway/config.py`, `guardwaf_gateway/auth.py`
- **Reproduction Method:** Called `GET /compliance/report`, `POST /admin/clear`, `POST /policy/validate`, `GET /redteam/scenarios` without auth headers while `ADMIN_API_KEY` & `GATEWAY_API_KEY` were configured, and initialized `Settings(ENVIRONMENT="production", ADMIN_API_KEY="a"*32, DATABASE_URL="postgresql://<user>:<pass>@h/d")` without `GATEWAY_API_KEY`.
- **Actual Observed Behavior:**
  ```json
  "high04_unauth": {
    "compliance_report": 200,
    "admin_clear": 200,
    "policy_validate": 200,
    "redteam_scenarios": 200
  },
  "high04_prod_gateway_key": null
  ```
- **Expected Secure Behavior:** Sensitive management/clear/telemetry/SSE/redteam/policy routes enforce `require_admin_auth`; CORS wildcard + credentials is restricted; `ENVIRONMENT=production` fails closed unless `GATEWAY_API_KEY` is configured cleanly.
- **Existing Regression-Test Coverage:** `tests/test_product_audit_cli_adapters.py` (L257, L267, L285) calls `/policy/validate`, `/redteam/scenarios`, `/redteam/simulate/*` without admin headers.

### HIGH-05: Portable Config `guardwaf.identity.enabled: true` Leaves `strict_identity=False`
- **Affected Component:** Portable YAML Configuration Parser
- **Relevant Source Files:** `guardwaf/core/policy.py` (L33-L165)
- **Reproduction Method:** Parsed `guardwaf:\n  identity:\n    enabled: true\n` via `GuardWAF.from_config(...)`.
- **Actual Observed Behavior:** `"high05_strict_identity": false`
- **Expected Secure Behavior:** `identity.enabled: true` enables identity enforcement (unless explicitly disabled by `strict: false`? Wait: handle `identity.enabled` and `identity.strict` precedence cleanly and deterministically).
- **Existing Regression-Test Coverage:** Existing portable YAML tests cover `strict_identity: true`, not `identity.enabled: true`.

### HIGH-06: Predictable Default HMAC Key Fallback (SDK Fixed in Prior OSS Prep; Control Plane JWT Still Vulnerable)
- **Affected Component:** HMAC & JWT Default Secret Management
- **Relevant Source Files:**
  - `guardwaf/core/keys.py` (already updated in prior OSS pass to generate `secrets.token_hex(32)` per process in non-production, still needs explicit warning log verification)
  - `guardwaf/control_plane/auth/jwt.py` (L16: `DEFAULT_SECRET = os.getenv("GUARDWAF_SECRET_KEY", "prod_master_secret_key_phase5a_secure_998877")`)
- **Reproduction Method:** Inspected `GuardWAF(policy=open_policy).key_manager.get_active_key()` vs `DEFAULT_DEV_KEY` and `guardwaf.control_plane.auth.jwt.DEFAULT_SECRET`.
- **Actual Observed Behavior:**
  `"high06_uses_static_dev_key": false` (SDK KeyManager fixed), **but** `"high06_cp_jwt_default_secret": true` (`control_plane/auth/jwt.py` still defaults to `"prod_master_secret_key_phase5a_secure_998877"`!).
- **Expected Secure Behavior:** Neither SDK `KeyManager` nor Control Plane JWT falls back to a public static production secret; non-production uses a cryptographically random ephemeral key with explicit warning log, and production fails closed if `GUARDWAF_SECRET_KEY` is unset.
- **Existing Regression-Test Coverage:** `tests/test_phase5a_console_and_health.py` tests JWT creation using default key without testing missing env secret behavior.

### HIGH-07: `GuardWAFHITLRequiredError` Exposes Pre-Signed `approval_token` Before Human Approval
- **Affected Component:** SDK Evaluator & Decorator HITL Suspension
- **Relevant Source Files:**
  - `guardwaf/engine/evaluator.py` (L122-L184)
  - `guardwaf/sdk/decorators.py` (L120)
- **Reproduction Method:** Triggered HITL suspension on `@waf.protect` and inspected `e.approval_token` on caught `GuardWAFHITLRequiredError`.
- **Actual Observed Behavior:** `"high07_pending_token_leaked": true` (`hitl_apprv.*` minted and returned to agent on `PENDING` action before human approval).
- **Expected Secure Behavior:** `PENDING` actions and `GuardWAFHITLRequiredError` must have `approval_token=None`; signed approval tokens are minted solely upon authenticated `approve_pending_action` / `HITLWorkflowManager.approve_action`.
- **Existing Regression-Test Coverage:** `tests/test_sdk_enforcement.py:211` currently asserts `exc_info.value.approval_token is not None` (requires updating to assert `is None`).

### HIGH-08: Control Plane Server Has Open Auth (`POST /api/v1/auth/token`) & Unauthenticated Management Routes
- **Affected Component:** `guardwaf[control-plane]` FastAPI App
- **Relevant Source Files:** `guardwaf/control_plane/app.py` (L146-L359), `guardwaf/control_plane/auth/jwt.py`, `guardwaf/control_plane/auth/rbac.py`
- **Reproduction Method:** Called `POST /api/v1/auth/token` with arbitrary email & `"wrong"` password and `POST /api/v1/security/tenant-lockdown` with no `Authorization` header on `create_control_plane_app()`.
- **Actual Observed Behavior:** `"high08_cp": {"auth_token_status": 200, "tenant_lockdown_status": 200}`.
- **Expected Secure Behavior:** Password hash verification required on `/auth/token` (fail `401` on invalid credentials); management/mutation/audit routes require valid bearer JWT + `RBACManager` + `verify_tenant_isolation` enforcement (or secure fail-closed dependency injection).
- **Existing Regression-Test Coverage:** `tests/test_control_plane_phase3b.py` and `tests/test_phase5a_console_and_health.py` call Control Plane routes unauthenticated.

---

## 3. Medium & Low Findings Baseline

| Finding | Affected Files | Baseline Command / Observation | Expected Behavior | Existing Tests |
| :--- | :--- | :--- | :--- | :--- |
| **MED-01** | `MANIFEST.in`, `pyproject.gateway.toml`, `scripts/build_release.py` | Sdist separation & `[postgres]` extra added during prior OSS pass; **runtime PostgreSQL connection/init remains unverified** (`psycopg` not tested against live PostgreSQL). | Separate sdists + working Gateway PostgreSQL driver & init. | `test_phase7_package.py` |
| **MED-02** | `pyproject.toml`, `pyproject.gateway.toml`, `.github/workflows/ci_cd.yml` | `requires-python = ">=3.10"` & CI matrix `3.10–3.13` applied in OSS pass; verify wheel installs across Py 3.10–3.13 in Phase 7. | Clean installs on all declared Python versions (`3.10–3.13`). | `test_phase6_compatibility.py` |
| **MED-03** | `guardwaf/cli.py` (L102-L130) | `python -m guardwaf.cli verify-bundle <forged.json>` returned `med03_cli_exit: 0` with forged signature & bad digest (`deadbeef`). | Exit non-zero unless SHA-256 digest AND HMAC signature verify against active/configured key; support `--key` / env key. | None for `verify-bundle` failure cases. |
| **MED-04** | `guardwaf/sdk/client.py` (L359-L365) | `waf.resume_sync(paid_id, appr.approval_token)` outside `session(...)` (`ctx=None`) returned `"med04_no_session_resumed": true, "med04_hits": 1`. | Require active matching session context (and verified principal/tenant binding under strict mode) on `resume()`. | `test_adversarial_hitl.py` only tests mismatched active session. |
| **MED-05** | `guardwaf/sdk/runtime_adapter.py` (L61-L77) | `ActionEnvelope(tool_name='ping', parameters={'x':1}, parameter_digest='wrong_digest')` returned `authorize_action() -> (True, None)`. | Recompute canonical digest and reject (`False` / `GuardWAFSecurityError`) if `parameter_digest` mismatches. | None. |
| **MED-06** | `guardwaf/core/models.py` (L281-L296) | `PolicyConfig(metadata=..., rules=PolicyRules(), presets=["standard"])` produced `"med06_shields_count": 0`. | Expand `presets` into `rules` automatically inside `PolicyConfig` / `GuardWAF.__init__`. | `test_product_rules_and_presets.py` tests `from_preset`/`merge_presets_into_policy` directly. |
| **MED-07** | `guardwaf_gateway/models.py` (L58-L65), `guardwaf_gateway/proxy/rate_limiter.py` (L24-L62) | Gateway rule `max_calls=1, window_seconds=5, scope="global"` allowed both sessions `s_g1` & `s_g2` (`[200, 200]`). | Support `window_seconds` and `scope` (`session`, `agent`, `tenant`, `global`) atomically in DB. | Only same-session static count tested. |
| **LOW-01** | `README.md`, `docs/*` | Docs mostly updated in OSS pass; final post-remediation sync needed after fixes (remove resolved caveats, verify Gateway UI / CLI docs accuracy). | Docs strictly match implemented & verified behavior. | None. |
| **LOW-02** | `guardwaf/cli.py` (L133-L143) | `python -m guardwaf.cli runtime-status` returned `"low02_hardcoded_p50": true` (`< 0.2 ms p50`, fake SSE text). | Report real observable runtime/env/key/policy/state store status honestly without fabricated telemetry. | `test_cli_diagnostics.py` checks exit cleanly. |
| **LOW-03** | `guardwaf/integrations/crewai.py` (L47-L52) | Passes hardcoded `tenant_id="default"` & `agent_id="crewai_agent"` instead of reading active `ExecutionContext` (`verified_session` / `session`). | Propagate active `ExecutionContext` tenant/agent/session/principal into `evaluate_envelope`. | `test_phase7_integrations.py` uses default values. |
