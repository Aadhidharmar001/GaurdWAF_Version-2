# GuardWAF Release Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0b3] - 2026-12-28 — Production-Readiness, Container & CI/CD Hardening

### Changed
- **Dynamic Gateway & SDK Environment Resolution**: Updated `guardwaf_gateway/config.py` (`Settings`), `guardwaf/cli.py`, and `guardwaf/core/keys.py` (`KeyManager`) to resolve `ENVIRONMENT`, `GUARDWAF_ENV`, and `GUARDWAF_ENVIRONMENT` dynamically on instantiation without import-time freezing, and added automatic `postgresql+psycopg://` normalization when `psycopg` v3 is used without `psycopg2`.
- **Container, Compose & ECS Production Hardening**: Updated `Dockerfile` (plus `.dockerignore`) to copy package metadata and both `guardwaf/` and `guardwaf_gateway/`, install `guardwaf-gateway[postgres]` (`psycopg[binary]>=3.1.0`), and invoke `guardwaf_gateway.main:app`; removed hardcoded passwords and placeholder AWS account IDs from `docker-compose.yml`, `docker-compose.production.yml`, and `infra/ecs-task-def.json`, wiring fail-closed environment/Secrets Manager injection and Postgres healthchecks.
- **Documentation & Release Alignment (`1.0.0b3`)**: Unified release version references to `1.0.0b3` across `CHANGELOG.md`, `RELEASE.md`, `docs/getting_started/installation.md`, `docs/release_instructions.md`, and `security/remediation/FINAL_RELEASE_READINESS.md` with dual-package (`guardwaf` + `guardwaf-gateway`) release steps.

### Security
- **Hardened Secret Scanner & CI/CD Gates**: Expanded `scripts/scan_secrets.py` to detect `postgresql://`/`redis://` credentials and hardcoded Compose/YAML/env secret assignments while permitting safe `${VAR}` interpolation; updated `scripts/verify_package_install.py` to use `system_site_packages=False` with `try/finally` cleanup; removed `|| echo` suppression from `pip-audit` and replaced `echo` placeholders in `.github/workflows/ci_cd.yml` with Trivy scanning and fail-closed ECS deploy steps.
- **Root Policy & Repository Hygiene**: Replaced internal domain reference in `rules.yaml` with `example.com`, removed overly broad default `allowed_tools` entries (`fetch_url`, `read_file`, `run_command`, `benchmark_tool`, `test_tool`), updated `.gitignore` for build outputs, and removed temporary submission/audit artifacts.

---

## [1.0.0b2] - 2026-11-30 — Open-Source Public Developer Beta & Dual-Package PyPI Split

### Changed
- **Relicensed to Apache License 2.0**: Replaced MIT License with Apache License 2.0 across `LICENSE`, `NOTICE`, `pyproject.toml`, `pyproject.gateway.toml`, and project documentation, preserving historical attribution.
- **Dual-Package Public Distribution**: Separated lightweight in-process Python SDK (`guardwaf`, requiring only `pydantic`, `pyyaml`, `pyjwt`) from the standalone HTTP reverse proxy (`guardwaf-gateway`) with isolated `MANIFEST.in` builds preventing sdist cross-contamination.
- **Accurate Python Version Alignment (`>=3.10`)**: Updated `requires-python`, PyPI classifiers, and CI matrix to Python 3.10–3.13 matching downstream `mcp` and `sqlalchemy`/`greenlet` wheel compatibility.
- **Honest Developer Documentation & Cloud Boundary**: Rewrote `README.md`, `installation.md`, `quickstart.md`, `compatibility.md`, `threat_model.md`, `configuration.md`, `troubleshooting.md`, and `release_instructions.md`, and published the future optional `GuardWAF Cloud` architectural proposal (`docs/architecture_guardwaf_cloud.md`).

### Added
- **Portable Configuration Entrypoint**: Added `GuardWAF.from_config("guardwaf.yaml")` and dual `@waf.protect` / `@protect` decorator ergonomics.
- **Gateway PostgreSQL Extra**: Added `guardwaf-gateway[postgres]` optional dependency (`psycopg[binary]>=3.1.0`).
- **Community Templates & Checklists**: Added `.github/PULL_REQUEST_TEMPLATE.md` and `.github/ISSUE_TEMPLATE/config.yml` alongside updated bug report, feature request, and beta feedback templates.

### Security
- **Critical Concurrency & Identity Hardening**:
  - Enforced rejection of `static_unverified` / unauthenticated sessions in `AuthorityEvaluator` and unconditional authority checks in `AgentRuntimeAdapter` (`CRIT-01`).
  - Added atomic database state claims (`APPROVED -> EXECUTING -> EXECUTED`/`failed`) before downstream dispatch in `guardwaf-gateway` to block concurrent HITL token replay (`CRIT-02`).
  - Replaced non-atomic budget/rate accounting with transactional DB quota reservations (`BEGIN IMMEDIATE` / `SELECT ... FOR UPDATE`) in Gateway (`CRIT-03`, `MED-07`) and atomic `try_consume_rate_limits` / `try_consume_budgets` across SDK `MemoryStateStore`, `SQLiteStateStore` (`BEGIN IMMEDIATE` WAL), and `RedisStateStore` (Lua `EVAL`) (`CRIT-04`).
- **Gateway, Control Plane & SDK Hardening**:
  - Bound Gateway HITL verification to raw canonical SHA-256 `parameter_digest` preventing >256-char tail and sensitive-field tampering (`HIGH-03`).
  - Enforced `require_admin_auth` across Gateway `/admin/clear`, `/compliance/report`, `/stream/events`, `/policy/validate`, `/redteam/*`, and `/agent/run`, tightened CORS, and mandated `GUARDWAF_GATEWAY_KEY` in production (`HIGH-04`).
  - Fixed `guardwaf.identity.enabled: true` strict enforcement, stopped emitting `approval_token` on `PENDING` HITL errors, hardened `guardwaf verify-bundle` HMAC+SHA256 verification, enforced session binding on `GuardWAF.resume()`, verified `ActionEnvelope.parameter_digest`, and added Pydantic `PolicyConfig` preset auto-expansion (`HIGH-05`, `HIGH-07`, `MED-03`–`MED-06`).
  - Secured `guardwaf[control-plane]` `/api/v1/auth/token` with salted PBKDF2 password authentication, removed static JWT fallback secret, and enforced bearer JWT + RBAC + tenant isolation on all management endpoints (`HIGH-06`, `HIGH-08`).
  - Upgraded `LangChainAdapter` (`BaseTool`/`StructuredTool` proxy), `LangGraphAdapter` (`@functools.wraps` + signature preservation for `ToolNode`), and `CrewAIAdapter` context propagation (`HIGH-01`, `HIGH-02`, `LOW-03`).
- **Ephemeral Dev Keys by Default**: Replaced static development key fallbacks in `KeyManager` and Control Plane JWT with per-process CSPRNG generation when `secret_key` / `GUARDWAF_SECRET_KEY` is omitted outside production (while failing closed in production).
- **Removed Hardcoded Internal Domains**: Replaced internal placeholder domain literals inside packaged default rules and gateway configs with neutral `example.com`.

---

## [1.0.0-beta.1] - 2026-09-09 — Initial Public Developer Beta Preparation

### Added
- Streamlined onboarding starter kits (`examples/external_beta/`, `examples/external_quickstart/`).
- Initial GitHub YAML issue forms and `SECURITY.md` Private Security Advisory guidance.
- Deep threat shields (`sqli`, `command_injection`, `path_traversal`, `ssrf`, `dlp`, `prompt_injection`), built-in presets, and tamper-evident SHA-256 audit hash chaining.

---

## [0.1.0] - Initial Prototype
- Core `@protect` decorator and initial policy evaluation prototypes.
