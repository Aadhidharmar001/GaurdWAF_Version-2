# GuardWAF Security & Responsible Disclosure Policy

GuardWAF is security middleware for governing AI agent tool execution. We take vulnerability reports seriously and appreciate responsible disclosure from security researchers and users.

---

## Reporting a Security Vulnerability

> [!CAUTION]
> **Do NOT disclose security vulnerabilities or policy bypasses via public GitHub issues, discussions, or pull requests.**

Report vulnerabilities privately through **GitHub Private Security Advisories**:
👉 **[Submit a Private Security Advisory](https://github.com/Aadhidharmar001/GaurdWAF_Version-2/security/advisories/new)**

### Helpful Details to Include
- Component affected (`guardwaf` SDK, `guardwaf-gateway`, HITL tokens, Threat Shields, Framework Adapters, or Packaging).
- GuardWAF version, Python version, and configuration mode (`enforce` / `strict_identity` / `SQLiteStateStore` / Gateway).
- Minimal proof-of-concept showing unauthorized downstream execution or token/auth bypass.
- Never attach real production API keys, secrets, or sensitive customer payloads.

---

## Target Response & Remediation SLAs

| Milestone | Target | Description |
| :--- | :--- | :--- |
| **Initial Acknowledgement** | Within 48 hours | Confirm receipt and triage assignment |
| **Reproduction & Severity Triage** | Within 5 business days | Validate reproduction and impact |
| **Fix & Release Coordination** | Target 14 business days (Critical/High prioritized) | Develop regression tests, patch, and publish GitHub Security Advisory |

---

## Severity Guidelines

- **Critical:** Pre-execution policy bypass resulting in unauthorized downstream execution, cryptographic token forgery, single-use replay bypass under concurrency, or identity enforcement bypass.
- **High:** Parameter tampering bypass, unauthenticated access to sensitive administrative APIs, or crash/bypass in a documented framework adapter.
- **Medium / Low:** Non-bypass edge cases, configuration diagnostics gaps, or minor information disclosure.
