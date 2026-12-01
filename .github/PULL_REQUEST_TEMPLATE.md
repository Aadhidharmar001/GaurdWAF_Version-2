## Summary

Describe the problem solved or improvement made and reference any related issue (`Fixes #<issue_number>`).

## Type of Change

- [ ] Bug fix (non-breaking change addressing an issue)
- [ ] New feature or adapter improvement
- [ ] Security hardening / invariant fix
- [ ] Documentation or example update
- [ ] Packaging / CI / build improvement

## Security Invariants Checklist

Every PR affecting GuardWAF runtime behavior must confirm:

- [ ] **Zero Downstream Execution on Block**: Blocked or `pending_hitl` calls never enter downstream functions or downstream HTTP endpoints.
- [ ] **Fail-Closed Default**: Missing config, invalid schemas, or unexpected authorization errors deny execution safely.
- [ ] **No Cloud Coupling**: Local SDK evaluation remains 100% offline with zero mandatory cloud API, account, or telemetry dependencies.
- [ ] **No Secrets Committed**: Ran `python scripts/scan_secrets.py` with zero findings.

## Testing Verification

- [ ] Ran `python -m pytest` locally and all tests pass without mocking GuardWAF security logic.
- [ ] Verified changes against clean non-editable install if packaging/imports changed (`python scripts/verify_package_install.py`).

## Licensing (Apache-2.0)

By submitting this pull request, you confirm that your contribution is licensed under the **Apache License, Version 2.0** (see Section 5 of `LICENSE`) and that you have the right to submit it.
