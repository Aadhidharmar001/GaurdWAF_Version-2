# GuardWAF Independent Adversarial Verification Report

**Audit Date:** 2026-11-30  
**Scope:** Strictly read-only/verification-only pre-release audit (zero application source, config, dependency, packaging, existing test, or doc edits made).  
**Final Verdict:** **`READY AFTER SPECIFIC FIXES`**

---

## 1. Environment & Exact Source Revision

| Item | Observed Value |
| :--- | :--- |
| **Git `HEAD`** | `59cbfacd8d5b71af2e04c0d66d1af66ee098c741` (`59cbfac Merge branch 'feature/public-beta-readiness' into main`) |
| **Working Tree State** | `130` uncommitted entries in `git status --short` (unpushed to `origin`) |
| **Host OS & Python** | Windows 11, `Python 3.13.6` |
| **Core Repo Packages (`.venv`)** | `guardwaf 1.0.0b2` (editable), `fastapi 0.163.1`, `pydantic 2.10.4`, `pydantic-settings 2.16.3`, `SQLAlchemy 2.0.38` |
| **Built `dist/` Artifacts** | `guardwaf-1.0.0b2-py3-none-any.whl` (`162823` B), `guardwaf-1.0.0b2.tar.gz` (`129490` B), `guardwaf_gateway-1.0.0b2-py3-none-any.whl` (`64747` B), `guardwaf_gateway-1.0.0b2.tar.gz` (`58819` B) |
| **Isolated Consumer Venvs** | `E:\AI_projects\guardwaf-audit-consumer\.venv-rem-313` (current `1.0.0b2` wheel), `.venv-extras` (real `langchain-core`, `langgraph`, `crewai`, `mcp`), `.venv-clean-gw` (2-worker Gateway + `psycopg`; *note: retained an older `1.0.0b2` `guardwaf` wheel until compared*) |
| **Unavailable Local Infra** | `gh` CLI not installed; `docker` not installed; `wsl -l -v` has `0` distributions; no local `redis-server` or `postgres` daemon |

---

## 2. Original Critical & High Findings — Independent Reproduction Results

All attacks below were executed via standalone adversarial scripts in `scratch/` against the actual SDK, adapters, Control Plane, and 2-worker Uvicorn Gateway using real downstream counters.

| Finding | Original Attack | Independent Reproduction & Script | Actual Patched Behavior | Downstream Hits | Resolved? |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **CRIT-01** | `strict_identity=True` bypass via `waf.session()`, `None` ctx, forged auth methods, expired/mismatched authority, cross-agent/tenant, and 6 adapters | `adv_identity_adapters.py` in `.venv-extras` testing 14 identity/authority vectors + 22 adapter invocation paths | All 14 direct attacks & all 6 adapters (`OpenAIToolGuard`, `MCPGatewayProxy`, `LangChainAdapter`, `LangGraphAdapter`, `CrewAIAdapter`, `CustomAgentAdapter`) blocked | **`0`** (`unauthorized_hits: 0`) | **YES** |
| **CRIT-02** | Concurrent HTTP replay executes single-use HITL approval multiple times | `adv_concurrency_gateway.py` against **2-worker Uvicorn** + WAL SQLite + `ThreadingHTTPServer` at `n=8`, `20`, `50` barrier threads | Strictly `1` HTTP `200` and `(N-1)` HTTP `403` per burst (`8`: `1/7`, `20`: `1/19`, `50`: `1/49`); `0` `500`s | **`1`** per burst (`ds_wire_delta: 1`) | **YES** (single-host WAL; Postgres untested live) |
| **CRIT-03** | Concurrent Gateway requests exceed shared cumulative `budget_limits` | `adv_concurrency_gateway.py`: 15 barrier-synchronized `$80` calls across 2 Uvicorn workers vs `$600` `global` budget | `7` HTTP `200`, `8` HTTP `403` | **`7`** (`$560.0 <= $600.0`) | **YES** (WAL SQLite; Postgres untested live) |
| **CRIT-04** | Concurrent threads bypass SDK `SQLiteStateStore` `rate_limits` and `budget_limits` | `test_sdk_concurrency()` in `.venv-rem-313` (current `1.0.0b2` wheel): 20 threads on `MemoryStateStore` & `SQLiteStateStore` + multi-rule rollback | Both `memory` and `sqlite` enforced `rate_ok=2`, `budget_ok=2` (`$100.0`), and refunded rate slot when over-budget call failed (`rollback_subsequent_hits=2`) | **`2`** rate / **`2`** budget (`$100.0`) | **YES** for Memory/SQLite; **Redis untested live** |
| **HIGH-01** | `LangChainAdapter.wrap_tool` crashes on `langchain_core` `@tool` (`StructuredTool`) | `adv_identity_adapters.py` in `.venv-extras`: `.invoke()`, `.ainvoke()`, `.run()`, SQLi block | Sync `.invoke({"sql":"SELECT 1"})` -> `OK:SELECT 1`; async `.ainvoke({"sql":"SELECT 2"})` -> `OK:SELECT 2`; `DROP TABLE users;` blocked with `GuardWAFSecurityError` | `2` allowed, **`0`** blocked | **YES** |
| **HIGH-02** | `LangGraphAdapter.wrap_tool` strips metadata & crashes `ToolNode` | `adv_identity_adapters.py` in `.venv-extras`: real `StateGraph(MessagesState)` + `ToolNode([lg_s])` | Compiled graph executed tool cleanly (`total_hits_after_legit` incremented `2 -> 3`); unverified session blocked pre-execution | `1` allowed, **`0`** unverified | **YES** |
| **HIGH-03** | Gateway HITL tampering bypass on >256-char tail & `secret_token` | `adv_concurrency_gateway.py` tampered `"A"*260+"EVIL"` & `secret_token="PWNED"` before `n=8/20/50` bursts | Both tamper probes rejected `403` before claiming approval; genuine token remained valid for single execution | **`0`** on tamper | **YES** |
| **HIGH-04** | Unauthenticated Gateway admin/compliance/SSE routes & missing prod `GATEWAY_API_KEY` | `adv_concurrency_gateway.py` unauthenticated requests + `ENVIRONMENT=production` SQLite test | `/compliance/report`, `/admin/clear`, `/policy/validate`, `/redteam/scenarios`, `/stream/events`, `/proxy/tool` all returned `401`; prod SQLite exited with `RuntimeError` | **`0`** | **YES** |
| **HIGH-05** | YAML `guardwaf.identity.enabled: true` left `strict_identity=False` | Clean `.venv-rem-313` check parsing `guardwaf:\n  identity:\n    enabled: true` | `GuardWAF.from_config(...)` returned `strict_identity == True` | N/A | **YES** |
| **HIGH-06** | Static default secret in `guardwaf/control_plane/auth/jwt.py` | Clean `.venv-rem-313` inspection of `cp_jwt.__file__` | Static `prod_master_secret_key_phase5a_secure_998877` removed; ephemeral CSPRNG key generated with warning | N/A | **YES** |
| **HIGH-07** | `GuardWAFHITLRequiredError` exposed signed `approval_token` on `PENDING` | Clean `.venv-rem-313` check triggering `HITLRule` via `@waf.protect` | `e.approval_token` is `None` until `approve_pending_action()` | **`0`** | **YES** |
| **HIGH-08** | Open Control Plane `/api/v1/auth/token` & unauthenticated routes | `adv_deep_investigations.py` `test_control_plane_rbac_and_isolation()` | Wrong password -> `401`; unauth `/security/tenant-lockdown` -> `401`; `DEVELOPER` role -> `403`; cross-tenant `OWNER` -> `403`; same-tenant `OWNER` -> `200` | N/A | **YES** |

**Additional Medium Checks Executed in `.venv-rem-313`:** `MED-04` (`resume_sync` without session blocked: `True`), `MED-05` (`ActionEnvelope` digest tamper `allowed: False`), `MED-06` (`PolicyConfig(presets=['standard'])` auto-expanded `6` shields).

---

## 3. Deep Investigation Results

### A. MCP Context Propagation (`guardwaf/mcp/gateway.py`) — **SECURITY VULNERABILITY (HIGH)**
- **Root Cause:** `MCPGatewayProxy.handle_tool_request` (`guardwaf/mcp/gateway.py:82-89`) constructs `ActionEnvelope(...)` **without** forwarding `session_id` or `principal_id` from `get_current_execution_context()` / `get_current_session()`. `ActionEnvelope` therefore generates a new random `session_id` (`sess_<hex>`) and defaults `principal_id="anonymous"` on every MCP call, which `AgentRuntimeAdapter.authorize_action` copies into `ActionIntent.session_context`.
- **Empirical Evidence:** Calling `MCPGatewayProxy.handle_tool_request` 3 times sequentially inside the **same** `with waf.verified_session(principal=vp, agent=ag, session_id="sess_alice"):` against `RateLimitRule(tool="read_doc", max_calls=1, window_seconds=60)` yielded:
  `SAME_SESSION_MCP_HITS: 3 max_calls=1 keys: ['sess_c35c500a43', 'sess_77323139fd', 'sess_d6aecda9d2']`
- **Classification:** **Security Vulnerability (and Audit/Traceability Defect)** — `strict_identity` principal verification still executes (`AuthorityEvaluator` reads `ExecutionContext` directly), **but** all session-scoped `rate_limits`, session-scoped `budget_limits`, and session-scoped `sequences` policies are completely bypassed on `MCPGatewayProxy`, and audit/telemetry events record `principal_id="anonymous"` with ephemeral random `session_id`s.
- **Comparison:** All 5 other adapters (`OpenAIToolGuard`, `LangChainAdapter`, `LangGraphAdapter`, `CrewAIAdapter`, `CustomAgentAdapter`) go through `BaseFrameworkAdapter.evaluate_envelope` and passed the identical test with `hits: 1` and `keys: ['sess_alice']`.

### B. HITL Worker Interruption (`guardwaf_gateway/main.py`)
Tested across the 6 interruption points (`test_hitl_worker_interruption_points()`):
1. **Before atomic claim:** Record remains `status='approved'`; retry succeeds once.
2. **Immediately after `_claim_hitl_entry_atomically`:** Record moves atomically to `status='executing'`, `execution_started_at` populated, `executed_at=None`.
3. **Immediately before downstream dispatch:** Concurrent worker claim returns `False`; `/proxy/tool` replay with the same valid `approval_token` returns `403`.
4. **During downstream dispatch (worker killed mid-flight):** Downstream may execute `1` time; record remains stuck in `status='executing'`. Duplicate replay is impossible (`403`).
5. **After downstream success, before `_finalize_hitl_entry_status`:** Record remains `status='executing'`; replay returns `403` (`0` duplicate executions).
6. **During final state persistence / downstream HTTP failure:** `_finalize_hitl_entry_status(..., "failed")` transitions `executing -> failed`; subsequent `_claim_hitl_entry_atomically` returns `False` (`approved` is never reopened).
- **Limitation:** Crashed workers leave `HitlQueue.status='executing'` permanently until manual operator intervention or a new HITL request.

### C. Quota Accounting After Downstream Failure (`guardwaf_gateway/proxy/quota.py`)
- **Empirical Evidence (`adv_concurrency_gateway.py`):** With `rate_limits: max_calls=3` on `ping`:
  - Downstream HTTP `500` -> Gateway returned `502` (**1/3 quota consumed**).
  - Downstream timeout -> Gateway returned `504` (**2/3 quota consumed**).
  - Subsequent `200` -> Gateway returned `200` (**3/3 quota consumed**).
  - Next request -> Gateway returned **`403`** (Rate limit exceeded).
- **Assessment:** `try_consume_quota_batch` commits `QuotaEvent` usage *before* downstream HTTP dispatch and does not refund on `502`/`504`/connection reset/lost response. This safely prevents "free retry" amplification against flaky or slow downstream services, with the limitation that confirmed pre-execution refusals (`ECONNREFUSED` before downstream runs) also consume quota.
- **Recommended Policy:** Retain non-refund for ambiguous failures (`500`, `502` mid-stream, `504` timeout, lost response) and support idempotency-keyed retries or optional refund strictly for deterministic pre-connect socket refusal (`ConnectionRefusedError`).

---

## 4. CI Workflow & Live Infrastructure Audit (`.github/workflows/ci_cd.yml`)

- **Workflow Inspection Findings:** `.github/workflows/ci_cd.yml` defines `ubuntu-latest`/`windows-latest` Python `3.10–3.13` matrices and `stage2b_live_redis_postgres` (`postgres:16-alpine` + `redis:7-alpine`). However, `stage2b_live_redis_postgres` (lines 117–129) only executes `store.is_available()`, `GuardWAF(...)` construction, and `init_db()` — **it does not execute concurrent operations against live Redis or PostgreSQL**.
- **Required Live CI Tests Missing:**
  1. Concurrent multi-thread Redis Lua `try_consume_rate_limits` & `try_consume_budgets` + rollback tests against `redis:7-alpine`.
  2. Concurrent multi-thread PostgreSQL `try_consume_quota_batch` (`SELECT ... FOR UPDATE`) & `PolicyQuotaState` tests against `postgres:16-alpine`.
  3. Concurrent multi-worker (`uvicorn --workers 2+`) Gateway HITL claim & budget bursts backed by `postgres:16-alpine`.
  4. Worker interruption (`status='executing'`) persistence verification against `postgres:16-alpine`.
- **Execution Status:** CI could **not** be executed on this machine (`gh` CLI, `docker`, WSL distros, local Redis, and local PostgreSQL are all unavailable, and changes are unpushed). Live Linux, Redis Lua, and PostgreSQL concurrency remain **unverified**.

---

## 5. Classified Findings & Release Blockers

| Severity | Finding | Location | Resolution Status |
| :---: | :--- | :--- | :--- |
| **High** | **MCP Session/Principal Context Loss (`MCPGatewayProxy`)** bypasses all session-scoped rate limits, budgets, and sequence rules and logs `anonymous`/random `sess_*` | `guardwaf/mcp/gateway.py` (`handle_tool_request`) | **Open Blocker** |
| **High** | **Live Linux, Redis Lua, and PostgreSQL Concurrency Unverified** (`ci_cd.yml` `stage2b` only runs `init_db()`; CI unexecuted) | `.github/workflows/ci_cd.yml` (`stage2b_live_redis_postgres`) | **Open Blocker** |
| **Medium** | **Version `1.0.0b2` Artifact Reuse Collision** caused stale `.venv-clean-gw` wheel (`rate_ok=20`) until checked against `.venv-rem-313` (`rate_ok=2`) | `pyproject.toml`, `pyproject.gateway.toml` | **Open Blocker (Bump to `1.0.0b3`)** |
| **Informational** | **Stuck `executing` HITL Rows on Worker Crash & Pre-Connect Quota Consumption on `502`** | `guardwaf_gateway/main.py`, `guardwaf_gateway/proxy/quota.py` | Documented operational boundary |

---

## 6. Final Audit Decision

### **`READY AFTER SPECIFIC FIXES`**

GuardWAF's core authorization engine, strict identity checks, LangChain/LangGraph/CrewAI/OpenAI/Custom adapters, Control Plane auth/RBAC, SDK SQLite concurrency, and single-host WAL 2-worker Gateway HITL/budget invariants held up under independent adversarial testing. Before building `1.0.0b3` or tagging a public beta, complete these three specific fixes:

1. **Fix `MCPGatewayProxy.handle_tool_request`** (`guardwaf/mcp/gateway.py`) to propagate `session_id` and `principal_id` from `get_current_execution_context()` / `get_current_session()` (matching `BaseFrameworkAdapter.evaluate_envelope`), plus add a regression test for session-scoped MCP rate limits/budgets/sequences.
2. **Expand `.github/workflows/ci_cd.yml` (`stage2b_live_redis_postgres`)** to execute real concurrent Redis Lua, PostgreSQL `SELECT ... FOR UPDATE`, and multi-worker Gateway HITL/budget tests, and run the workflow to green on GitHub Actions (`ubuntu-latest` + `windows-latest`).
3. **Bump version to `1.0.0b3`** in `pyproject.toml` and `pyproject.gateway.toml` before building and validating the final release artifacts.
