# GuardWAF Threat Model, Guarantees & Operational Boundaries

GuardWAF is runtime action authorization middleware designed to govern **executable agent tool calls** rather than relying solely on probabilistic text moderation.

---

## 1. Threat Model & Assets Protected

GuardWAF assumes an AI agent receives untrusted context (user prompts, web pages, emails, database rows, retrieved RAG chunks) and can propose arbitrary tool names and parameter dictionaries.

**Threats Mitigated by GuardWAF:**
- **Prompt Injection Resulting in Unauthorized Tool Calls:** E.g., indirect prompt injection attempting to switch from `search_docs` to `run_shell` or `issue_refund`, blocked via `default_deny`, `role_permissions`, `sequences`, and `parameter_schemas`.
- **Parameter Abuse & Injection Payloads:** Stacked SQL (`DROP TABLE`), shell metacharacters (`&& curl | sh`), path traversal (`../../.env`), SSRF (`169.254.169.254`), DLP secret/card exfiltration, negative numeric amounts (`amount: -500`), envelope digest tampering (`ActionEnvelope.parameter_digest`), and bulk thresholds.
- **Unbounded Spend / Loop Consumption & Race Conditions:** Runaway loops caught via atomic `rate_limits`, `budget_limits`, and `circuit_breaker` auto-quarantine using serialized DB/state transactions (SQLite `BEGIN IMMEDIATE` WAL, PostgreSQL `SELECT ... FOR UPDATE`, and Redis Lua `EVAL`).
- **HITL Replay & Tampering Attacks:** Pre-signed approval tokens are never exposed while `PENDING`; resumption requires an active matching session (and verified principal when `strict_identity=True`), binds raw canonical SHA-256 `parameter_digest`, and atomically claims `approved -> executing` before downstream dispatch.
- **Direct Downstream API Bypass (Gateway Mode):** Downstream services enforcing `verify_downstream_authorization()` reject requests missing valid parameter-bound HMAC-SHA256 signatures, expired timestamps, or replayed `X-GuardWAF-Action-Id` nonces.

---

## 2. What GuardWAF Guarantees (Public Beta Scope)

1. **Pre-Execution Interception (Zero Downstream Calls on Block):** When GuardWAF evaluates an action as `blocked` or `pending_hitl` inside `@waf.protect`, framework adapters, `GuardWAF.inspect`, or `/proxy/tool`, the wrapped tool body / downstream HTTP endpoint is **not invoked** (`0` executions).
2. **Fail-Closed Identity & Configuration Parsing:** Missing `guardwaf.yaml`, malformed YAML, or unknown top-level config keys raise `GuardWAFConfigurationError`. With `strict_identity=True` (or YAML `identity.enabled: true` / `identity.strict: true`), unverified `session()` contexts (`static_unverified`) and unauthenticated framework adapters raise `GuardWAFUnverifiedContextError` before tool execution.
3. **Production Secret Key & Endpoint Enforcement:** When `GUARDWAF_ENV=production` / `ENVIRONMENT=production`, both the SDK (`GUARDWAF_SECRET_KEY`), Control Plane (`GUARDWAF_SECRET_KEY`), and Gateway (`GUARDWAF_ADMIN_KEY`, `GUARDWAF_GATEWAY_KEY`, `GUARDWAF_DOWNSTREAM_SECRET`, non-SQLite `DATABASE_URL`) fail closed on missing/default secrets. All Gateway management, clear, SSE stream, compliance report, redteam, and policy validation routes enforce administrative authentication, and non-production runs without `GUARDWAF_SECRET_KEY` use ephemeral per-process CSPRNG keys.
4. **Tamper-Evident Audit Logging & Signed Bundles:** Audit trails use SHA-256 hash chaining (`waf.verify_audit_log()`, Gateway `GET /audit/verify`), and `guardwaf verify-bundle` fails closed unless both canonical SHA-256 payload digest and HMAC-SHA256 signature verify with the supplied signing key.

---

## 3. System Non-Goals & Operational Boundaries

GuardWAF is **Public Developer Beta** software. Carefully review these architectural boundaries:

- **Not an OS / Python Sandbox:** GuardWAF cannot protect against untrusted arbitrary Python code running inside the *same Python process* (`eval`, malicious plugins) monkey-patching memory, `_guardwaf_raw_func`, or environment variables. Use process/container isolation (`guardwaf-gateway`) when executing untrusted agent code.
- **External Downstream Non-Idempotency:** GuardWAF guarantees at-most-once dispatch from the single-use HITL claim (`approved -> executing -> executed`, marking network timeouts/5xx downstream failures as `failed` without reopening to `approved`), but cannot prevent remote side effects if a downstream server crashes mid-commit—downstream APIs still need provider idempotency keys for network retry safety.
- **Pattern-Based Shields Have False Positives & Evasions:** Regex/AST shields catch common SQLi, CMDi, SSRF, path traversal, DLP, and prompt injection patterns reliably, but zero-day obfuscation or domain-specific encodings may evade heuristics—pair shields with strict allowlisting (`default_deny: true`, `parameter_schemas`, and `egress_rules`).
- **Multi-Worker Gateway Storage & Control Plane Preview:** Multi-worker HTTP Gateway deployments must use PostgreSQL (`guardwaf-gateway[postgres]`) rather than single-host SQLite, and `guardwaf[control-plane]` remains an in-memory reference server preview unless backed by custom persistent repositories.
