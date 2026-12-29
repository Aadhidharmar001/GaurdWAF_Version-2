# Release & PyPI Publishing Instructions

This guide documents how maintainers build, validate, and publish `guardwaf` and `guardwaf-gateway` distributions cleanly under the Apache License 2.0.

---

## 1. Pre-Release Quality Gate

Run inside a clean repository environment before tagging:

```bash
# 1. Full test suite
python -m pytest

# 2. Linting
ruff check .
flake8 . --max-line-length=140 --ignore=E501,W503,E203

# 3. Secret scan (must exit 0)
python scripts/scan_secrets.py

# 4. Generate SPDX SBOM snapshot
python scripts/generate_sbom.py --output sbom.spdx.json
```

---

## 2. Build Clean Dual-Package Artifacts

```bash
python scripts/build_release.py
twine check dist/*
```

Inspect generated archives in `dist/`:
- `dist/guardwaf-<version>-py3-none-any.whl` and `dist/guardwaf-<version>.tar.gz`
- `dist/guardwaf_gateway-<version>-py3-none-any.whl` and `dist/guardwaf_gateway-<version>.tar.gz`

Verify that:
- `guardwaf-*.tar.gz` excludes `guardwaf_gateway/`, `tests/`, `.db`, `.env`, and `app/`.
- `guardwaf_gateway-*.tar.gz` excludes `guardwaf/`, `tests/`, `.db`, `.env`, and `app/`.
- Both include `LICENSE` (Apache-2.0) and `NOTICE`.

---

## 3. Clean Non-Editable Installation Verification

Always validate installation from the built wheels outside the repository root:

```bash
python scripts/verify_package_install.py
```

And manually verify inside a separate temporary workspace:
- `guardwaf.__file__` resolves to `site-packages` (never repo root).
- Blocked tool calls execute **0 times** downstream.
- Supported Python versions (`3.10`, `3.11`, `3.12`, `3.13`) pass clean installation checks.

---

## 4. Publishing to TestPyPI and PyPI via Trusted Publishing (OIDC)

GuardWAF uses GitHub Actions OIDC Trusted Publishing in [`.github/workflows/publish_pypi.yml`](../.github/workflows/publish_pypi.yml) so long-lived API tokens are never stored in secrets.

### One-Time Registry Setup (TestPyPI & PyPI)
1. Sign in to [test.pypi.org](https://test.pypi.org) and [pypi.org](https://pypi.org).
2. Under **Your account -> Publishing -> Add a new pending publisher**, register both:
   - **Project 1**: `guardwaf`
   - **Project 2**: `guardwaf-gateway`
   with:
   - **Owner**: `Aadhidharmar001`
   - **Repository**: `GaurdWAF_Version-2`
   - **Workflow name**: `publish_pypi.yml`
   - **Environment name**: `testpypi` (on TestPyPI) and `pypi` (on PyPI)
3. Ensure matching GitHub Environments (`testpypi` and `pypi`) exist in Repository Settings -> Environments.

### Publishing Order
1. **TestPyPI Dry-Run First:** Trigger **Actions -> Publish GuardWAF to PyPI & TestPyPI -> `testpypi`** (or publish a `-beta`/pre-release GitHub Release `v1.0.0b3`).
2. Verify installation from TestPyPI in a clean virtualenv:
   ```bash
   pip install --index-url https://test.pypi.org/simple/ --extra-index-url https://pypi.org/simple/ guardwaf==1.0.0b3
   pip install --index-url https://test.pypi.org/simple/ --extra-index-url https://pypi.org/simple/ guardwaf-gateway==1.0.0b3
   ```
3. **Production PyPI Release:** Only after explicit maintainer authorization and resolving all release blockers, trigger the `pypi` environment workflow or publish a stable GA release tag (without a `b`/`-beta` pre-release suffix).
