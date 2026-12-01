# GuardWAF Configuration & Policy Reference

GuardWAF supports two YAML configuration schemas, both parsed and strictly validated by `GuardWAF.from_config(...)` and `load_policy_from_yaml(...)`:
1. **Portable `guardwaf:` Configuration Schema** (recommended for application config files)
2. **Declarative Policy Schema** (`metadata`, `presets`, `rules`, `default_deny`)

Unknown top-level keys or invalid types fail safely with `GuardWAFConfigurationError`.

---

## 1. Portable `guardwaf.yaml` Reference

```yaml
guardwaf:
  # "enforce" blocks unauthorized calls; "shadow" or "audit" logs without blocking downstream
  mode: enforce

  # Security preset(s) to merge: standard, strict, fintech, devops, rag
  preset: standard

  # Optional environment override ("development" | "production")
  environment: development

  identity:
    enabled: true
    # identity.enabled: true enables strict_identity unless strict: false is explicitly set
    strict: false

  authorization:
    enabled: true
    default_deny: false        # Set true to block any tool not listed in rules/allowed_tools
    default_action: allow      # "block" | "allow"

  rate_limiting:
    enabled: true

  audit:
    enabled: true

  hitl:
    enabled: true

  state_store:
    backend: memory            # "memory" | "sqlite" | "redis"
    # sqlite_path: "guardwaf_state.db"
    # redis_url: "redis://localhost:6379/0"

  rules:
    rate_limits:
      - tool: send_email
        max_calls: 10
        window_seconds: 60
        scope: session         # "session" | "agent" | "tenant" | "global"

    budget_limits:
      - tool: issue_refund
        param_name: amount
        max_total: 1000.0
        window_seconds: 3600
        scope: session

    bulk_thresholds:
      - tool: issue_refund
        param_name: amount
        max_value: 500.0
        min_value: 1.0
        allow_negative: false

    sequences:
      - tool: wire_transfer
        requires: ["verify_recipient"]
        forbidden_predecessors: ["flag_fraud"]
        max_age_seconds: 300

    parameter_schemas:
      - tool: create_ticket
        required_params: ["title"]
        allowed_params: ["title", "priority"]
        reject_unknown_params: true
        param_types:
          title: str
        allowed_values:
          priority: ["low", "medium", "high"]
        min_length:
          title: 3
        max_length:
          title: 120

    data_scope:
      - tool: delete_records
        param_name: customer_id
        check_session_customer_id: true

    egress_rules:
      - tool: fetch_url
        param_name: url
        require_https: true
        block_private_ips: true
        blocked_domains: ["internal.local"]

    role_permissions:
      - tool: admin_reset
        allowed_roles: ["admin"]
        require_role: true

    parameter_blocklist:
      - tool: execute_query
        param_name: query
        blocklist: ["DROP TABLE", "TRUNCATE"]

    hitl_rules:
      - tool: issue_refund
        condition_param: amount
        greater_than: 100.0
        # Also supports: always: true, min_risk_score: 70.0,
        # operator: gt|gte|lt|lte|eq|neq|contains|matches|in|not_in, value: ...

    circuit_breaker:
      enabled: true
      max_consecutive_blocks: 5
      max_blocks_in_window: 10
      window_seconds: 60
      cooldown_seconds: 300
      scope: session

    allowed_tools:
      - lookup_customer
      - verify_recipient
```

---

## 2. Built-in Threat Shields & Presets

### Threat Shields (`rules.shields`)
Configured via `name` (`sqli`, `command_injection`, `path_traversal`, `ssrf`, `dlp`, `prompt_injection`):

```yaml
shields:
  - name: sqli
    enabled: true
    action: block              # "block" | "require_hitl" | "audit" | "redact" (dlp only)
    tools: ["*"]
    exclude_tools: []
    exclude_params: []
    options:
      read_only_only: false
      block_unbounded_mutations: true
```

### Security Presets (`guardwaf presets`)
- **`standard`**: All 6 shields enabled + circuit breaker (`default_deny: false`).
- **`strict`**: All 6 shields + strict circuit breaker (`default_deny: true`, requires `allowed_tools` or tool rules).
- **`fintech`**: All 6 shields + negative-amount blocks + refund/transfer bulk thresholds & HITL thresholds.
- **`devops`**: Command injection, sensitive file extension blocklist (`.pem`, `.key`, `.env`), SSRF, DLP secrets, SQLi, prompt injection.
- **`rag`**: SSRF, prompt injection, DLP, path traversal (`default_deny: false`).

---

## 3. Environment Variables & Gateway Settings

| Variable | Package | Purpose | Production Requirement |
| :--- | :--- | :--- | :--- |
| `GUARDWAF_ENV` | SDK | `"development"` or `"production"` | Set `"production"` in prod |
| `GUARDWAF_SECRET_KEY` | SDK | HMAC signing key for HITL tokens & `ActionGrant` | **Required** in production (min 32 bytes recommended) |
| `GUARDWAF_TELEMETRY_ENABLED` | SDK | Opt-in local feature metrics (`false` by default) | Keep `"false"` for offline/zero telemetry |
| `ENVIRONMENT` | Gateway | `"development"`, `"test"`, or `"production"` | Set `"production"` in prod |
| `DATABASE_URL` | Gateway | SQLAlchemy URL (`sqlite:///...` or `postgresql://...`) | **Non-SQLite DB required** in production |
| `GUARDWAF_ADMIN_KEY` | Gateway | Admin API authentication key (`/hitl/*`, `/logs`, `/audit/verify`) | **Required** non-default in production |
| `GUARDWAF_DOWNSTREAM_SECRET` | Gateway | Shared HMAC-SHA256 signing secret sent to downstream tools | **Required** non-default in production |
| `GUARDWAF_GATEWAY_KEY` | Gateway | Client API key (`X-API-Key` / Bearer) on `/proxy/tool` | **Required** non-empty in production |
| `GUARDWAF_CORS_ORIGINS` | Gateway | Comma-separated allowed CORS origins (default: localhost:8000) | Explicit origin list recommended |
| `GUARDWAF_RULES_PATH` | Gateway | Path to Gateway policy YAML file (`--policy`) | Valid policy file required |
