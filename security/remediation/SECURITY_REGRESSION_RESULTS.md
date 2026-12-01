# Security Regression Results

**Test Command (Full Suite):** `.venv\Scripts\python.exe -m pytest -q`  
**Observed Result:** `199 passed, 1 warning in 112.21s (0:01:52)`  
**Security Suite Command:** `.venv\Scripts\python.exe -m pytest tests/security -v`  
**Observed Result:** `22 passed, 1 warning in 15.58s`  
**Secret Scanner (`scripts/scan_secrets.py`):** `PASSED: Zero hardcoded secrets detected across repository.`

---

## 1. Adversarial Security Test Suite Coverage (`tests/security/`)

| File | Tests Covered | Key Assertions & Invariants Verified |
| :--- | :--- | :--- |
| `tests/security/test_crit_identity_and_concurrency.py` | `CRIT-01`, `CRIT-04` | - Spoofed `waf.session(principal_id="spoofed_admin", user_role="admin")` rejected under `strict_identity=True` (`hits == 0`).<br>- All 6 adapters (`OpenAIToolGuard`, `MCPGatewayProxy`, `LangChainAdapter`, `LangGraphAdapter`, `CrewAIAdapter`, `CustomAgentAdapter`) blocked unauthenticated calls (`hits == 0`).<br>- `verified_session` permitted legitimate execution across adapters (`hits == 3`).<br>- 15-thread & 25-thread `threading.Barrier` races on both `MemoryStateStore` & `SQLiteStateStore` capped `rate_limits` at `2/2` and `budget_limits` at `$100.0/$100.0` (2 calls).<br>- Multi-rule rollback verified rate quota preserved when budget quota blocked.<br>- `RedisStateStore` raises `RuntimeError` cleanly without client (fails closed). |
| `tests/security/test_gateway_security_invariants.py` | `CRIT-02`, `CRIT-03`, `HIGH-03`, `HIGH-04`, `MED-07` | - Concurrent HITL replay at `8`, `20`, and `50` barrier-synchronized threads behind real `ThreadingHTTPServer`: strictly `1` HTTP `200`, `(N - 1)` HTTP `403`, and `1` downstream execution.<br>- Failed downstream HTTP `500` -> Gateway `502`, subsequent HITL replay returns `403` (`executions` remains `1`).<br>- 15 concurrent `$80` HTTP requests vs `$600` budget: `7` HTTP `200`, `8` HTTP `403`, `$560.0` downstream spend.<br>- >256-char payload suffix tampering AND `secret_token` tampering rejected `403` with `0` downstream hits.<br>- Unauthenticated `/compliance/report`, `/admin/clear`, `/policy/validate`, `/redteam/scenarios`, `/redteam/simulate/*`, `/agent/run` return `401`.<br>- Wildcard CORS + credentials absent; production `Settings` without `GATEWAY_API_KEY` rejected.<br>- Scoped Gateway `rate_limits` (`global`, `agent`) enforced cleanly across sessions. |
| `tests/security/test_high_med_low_remediations.py` | `HIGH-05`..`HIGH-08`, `MED-03`..`MED-06`, `LOW-02`..`LOW-03` | - `identity.enabled: true` -> `strict_identity=True`; `strict: false` respected.<br>- Ephemeral per-process `KeyManager` CSPRNG keys; Control Plane JWT production fail-closed & zero static `DEFAULT_SECRET`.<br>- `GuardWAFHITLRequiredError.approval_token` & `PENDING` `PendingAction.approval_token` are `None`.<br>- Control Plane `/auth/token` rejects invalid credentials (`401`); unauthenticated `/security/tenant-lockdown` & `/agents` return `401`; wrong RBAC role (`DEVELOPER`) and cross-tenant `OWNER` calls return `403`.<br>- `guardwaf verify-bundle` exits `1` on missing key or forged signature, `0` on genuine signed bundle with matching key.<br>- `GuardWAF.resume_sync` without active session raises `GuardWAFSecurityError` (`hits == 0`).<br>- Tampered `ActionEnvelope.parameter_digest` rejected (`allowed=False`).<br>- `PolicyConfig(presets=["standard"])` auto-expands 6 shields.<br>- `runtime-status` omits `< 0.2 ms p50`; `CrewAIAdapter` propagates `tenant:t_crew` rate scope. |

---

## 2. Live Framework Extras & Multi-Worker Validation (Isolated External Venvs)

| Test Target | Environment | Observed Result |
| :--- | :--- | :--- |
| Real `langchain_core` `@tool` (`StructuredTool`) sync `.invoke()` + async `.ainvoke()` + SQLi block | `.venv-extras` (non-editable wheel) | **PASSED** — `LC:SELECT 1`, `LC:SELECT 2` executed; `DROP TABLE users;` blocked with `GuardWAFSecurityError` (`hits["lc"] == 2`). |
| Real `langgraph` `StateGraph` + `ToolNode([lg_w, lc_w])` | `.venv-extras` (non-editable wheel) | **PASSED** — Allowed calls ran inside compiled graph (`hits == {'lc': 1, 'lg': 1}`); `DROP TABLE users;` blocked pre-execution. |
| Real `crewai.tools.BaseTool` & `mcp.types.Tool` | `.venv-extras` (non-editable wheel) | **PASSED** — `RealCrewTool.run` executed permitted call (`hits["cw"] == 1`); `MCPGatewayProxy` filtered tools cleanly. |
| Multi-Worker Gateway (`uvicorn --workers 2`, WAL SQLite) | `.venv-clean-gw` (non-editable wheel + `[postgres]`) | **PASSED** — 16 concurrent cross-worker HITL replays: `1` HTTP `200`, `15` HTTP `403`, `1` downstream hit. 15 concurrent `$80` budget calls: `7` HTTP `200`, `$560.0` downstream spend. Admin routes `401`. |

---

## 3. Unexecuted Live Infrastructure Targets (Explicitly Declared)

- **Linux (`ubuntu-latest`) host run:** Not executed locally (`wsl -l -v` has 0 installed distributions and `docker` is unavailable on this Windows host). Configured in `.github/workflows/ci_cd.yml`.
- **Live PostgreSQL server runtime concurrency:** Not executed locally (no PostgreSQL daemon running on host). PostgreSQL `psycopg 3.3.9` resolution, `PolicyQuotaState`/`QuotaEvent`/`HitlQueue` DDL generation (`postgresql.dialect()`), and `SELECT ... FOR UPDATE` SQL paths are verified/configured in CI (`stage2b_live_redis_postgres`).
- **Live Redis server Lua runtime concurrency:** Not executed locally (no Redis daemon running on host). Fail-closed behavior verified locally; live `redis:7-alpine` CI job configured in `.github/workflows/ci_cd.yml`.
