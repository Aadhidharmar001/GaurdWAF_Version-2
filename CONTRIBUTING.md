# Contributing to GuardWAF

Thank you for your interest in contributing to GuardWAF! Contributions from developers, security researchers, and AI engineers are welcome.

GuardWAF is distributed under the **Apache License, Version 2.0**. Under Section 5 of the Apache License 2.0, any Contribution intentionally submitted by you for inclusion in this project shall be governed by the Apache License, Version 2.0 unless explicitly stated otherwise.

---

## Development Setup

### Prerequisites
- Python **3.10, 3.11, 3.12, or 3.13**
- Git

### 1. Clone and Create an Isolated Virtual Environment

```bash
git clone https://github.com/Aadhidharmar001/GaurdWAF_Version-2.git
cd GaurdWAF_Version-2

python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1

pip install --upgrade pip
pip install -e ".[all,dev]"
```

---

## Quality & Security Verification

Before opening a Pull Request:

1. **Run the Full Test Suite:**
   ```bash
   python -m pytest
   ```
2. **Run Linters:**
   ```bash
   ruff check .
   flake8 . --max-line-length=140 --ignore=E501,W503,E203
   ```
3. **Run Secret Scanner:**
   ```bash
   python scripts/scan_secrets.py
   ```
4. **Build & Verify Clean Non-Editable Installation (if packaging or imports changed):**
   ```bash
   python scripts/build_release.py
   twine check dist/*
   python scripts/verify_package_install.py
   ```

---

## Core Contributor Invariants

Every change to authorization or proxy code must preserve these invariants:

1. **Zero Downstream Execution on Block**: If an action is `blocked` or `pending_hitl`, downstream tool functions or HTTP backends must **never** be called (`0` executions).
2. **Fail-Closed Defaults**: Missing configuration, malformed schemas, invalid tokens, or state errors must deny execution cleanly.
3. **Offline Hot-Path Independence**: Core SDK enforcement must remain 100% offline with zero mandatory cloud account, telemetry, or external control-plane dependencies.
4. **Canonical Parameter Integrity**: SHA-256 parameter digest checks on HITL approvals must hash canonical raw parameters, not truncated/redacted display copies.
5. **Zero Hardcoded Secrets or Private Infrastructure**: Never commit credentials, private keys, or internal company domains/IPs.

---

## Pull Request Workflow

1. Fork or branch from `main` (`git checkout -b fix/short-description` or `feat/short-description`).
2. Keep changes focused and add regression tests (never mock GuardWAF authorization logic in tests).
3. Run all checks above and confirm your code works cleanly when installed as a wheel outside the repository.
4. Open a PR filling out [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md).

## Reporting Security Vulnerabilities

Do **not** open public issues or pull requests for vulnerabilities or policy bypasses. Follow [`SECURITY.md`](SECURITY.md).
