# GuardWAF Troubleshooting Guide

Common setup, configuration, and runtime errors—with verified solutions.

---

## 1. Installation & Dependency Issues

### `Requires-Python >= 3.10` / Failed `mcp` or `greenlet` install on Python 3.9
- **Cause:** Both `guardwaf` (`[mcp]` / `[all]`) and `guardwaf-gateway` require **Python 3.10 – 3.13** (`mcp` requires `Python>=3.10`, and modern `greenlet` wheels drop Python 3.9 Windows binaries).
- **Fix:** Upgrade your virtualenv interpreter to Python 3.10+:
  ```bash
  python3.11 -m venv .venv
  ```

### `ModuleNotFoundError: No module named 'psycopg'` in Gateway Production Mode
- **Cause:** `guardwaf-gateway --env production` requires PostgreSQL, and the base `guardwaf-gateway` package excludes database drivers to keep installs lightweight.
- **Fix:** Install the `[postgres]` extra:
  ```bash
  pip install "guardwaf-gateway[postgres]"
  ```

### `GuardWAFConfigurationError: Redis state store requested in config, but 'redis' package is not installed`
- **Fix:**
  ```bash
  pip install "guardwaf[redis]"
  ```

### `ImportError: The GuardWAF Control Plane server requires FastAPI and Uvicorn`
- **Fix:**
  ```bash
  pip install "guardwaf[control-plane]"
  ```

---

## 2. Configuration, Keys & CLI Bundle Errors

### `GuardWAFConfigurationError: Configuration file not found`
- **Cause:** `GuardWAF.from_config("guardwaf.yaml")` fails closed when the referenced file does not exist.
- **Fix:** Generate a starter config or pass the absolute/relative path explicitly:
  ```bash
  guardwaf init --preset standard --output guardwaf.yaml
  ```

### `CRITICAL SECURITY ERROR: GUARDWAF_SECRET_KEY ... required in production`
- **Cause:** Running with `GUARDWAF_ENV=production` (`environment="production"`) refuses ephemeral or default dev keys. In non-production, omitting `GUARDWAF_SECRET_KEY` generates a cryptographically random per-process ephemeral key (meaning approval tokens/bundles do not persist across restarts).
- **Fix:** Provide a high-entropy signing key (`>= 32` bytes):
  ```bash
  export GUARDWAF_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
  ```

### `guardwaf verify-bundle` fails with missing verification key or signature mismatch
- **Cause:** `guardwaf verify-bundle` fails closed unless both the canonical SHA-256 payload digest and HMAC-SHA256 signature verify using the bundle's signing key.
- **Fix:** Pass `--key` or export `GUARDWAF_SECRET_KEY`:
  ```bash
  guardwaf verify-bundle bundle.json --key "$GUARDWAF_SECRET_KEY"
  ```

---

## 3. Runtime Interception & Session Context Issues

### Unexpected `Default Deny: Tool '...' is not permitted by policy`
- **Cause:** Your policy sets `default_deny: true` (default in `strict` preset and `default_rules.yaml`), and the tool name is not listed under `allowed_tools` or any rule.
- **Fix:** Add the tool name to `rules.allowed_tools`, or use `preset: standard` (`default_deny: false`) during prototyping.

### `GuardWAFUnverifiedContextError` with `strict_identity=True` or `identity.enabled: true`
- **Cause:** `strict_identity=True` (and portable YAML `identity.enabled: true` unless `identity.strict: false` is explicitly set) requires a verified principal from `verified_session(...)`, rejecting unverified `waf.session(...)` calls and unauthenticated adapter calls.
- **Fix:** Wrap execution in `with waf.verified_session(principal=..., agent=..., authority=...):`.

### `Resume denied: Action '...' requires an active matching session context`
- **Cause:** `waf.resume(...)` and `waf.resume_sync(...)` require an active `with waf.session(session_id=...):` block (or explicit `session_context=...`) matching the session that created the HITL action.
- **Fix:** Re-enter the matching session context before calling `waf.resume()` or `waf.resume_sync()`.
