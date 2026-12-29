# GuardWAF Release Engineering Procedure

This document outlines the step-by-step process for building, verifying, and publishing both GuardWAF release packages (`guardwaf` and `guardwaf-gateway`) to TestPyPI and PyPI.

---

## 🚀 Dual-Package Release Process (`1.0.0b3`)

### 1. Version Bump
Keep package metadata and cross-package minimum version pins aligned across **both** distributions:
- `pyproject.toml`:
  ```toml
  [project]
  name = "guardwaf"
  version = "1.0.0b3"

  [project.optional-dependencies]
  gateway = ["guardwaf-gateway>=1.0.0b3"]
  ```
- `pyproject.gateway.toml`:
  ```toml
  [project]
  name = "guardwaf-gateway"
  version = "1.0.0b3"
  dependencies = ["guardwaf>=1.0.0b3", ...]
  ```
- Runtime version constants in `guardwaf/__init__.py`, `guardwaf_gateway/__init__.py`, `guardwaf_gateway/config.py`, and release notes in `CHANGELOG.md`.

### 2. Pre-Release Checks
```bash
python -m pytest -q --tb=short
python scripts/scan_secrets.py
```

### 3. Build Dual-Package Release Artifacts
Run the automated dual-package release builder (which builds isolated `guardwaf` and `guardwaf-gateway` wheels and sdists into `dist/` without cross-contamination):
```bash
python scripts/build_release.py
```
This generates both `.whl` and `.tar.gz` artifacts in `dist/`:
- `dist/guardwaf-1.0.0b3-py3-none-any.whl` and `dist/guardwaf-1.0.0b3.tar.gz`
- `dist/guardwaf_gateway-1.0.0b3-py3-none-any.whl` and `dist/guardwaf_gateway-1.0.0b3.tar.gz`

### 4. Check Package Metadata with Twine
```bash
twine check dist/*
```

### 5. Verify Package Integrity in Isolated Environment
Validate that both wheels install cleanly with `system_site_packages=False` and execute outside the repository root:
```bash
python scripts/verify_package_install.py
```

### 6. Publish via OIDC Trusted Publishing
Use `.github/workflows/publish_pypi.yml` (OIDC Trusted Publishing to `testpypi` or `pypi`; see `docs/release_instructions.md` for environment and tag details such as `v1.0.0b3`). Manual fallback if authorized:
```bash
twine upload --repository testpypi dist/*
```
