"""
DLP (Data Loss Prevention), Secrets & PII Exfiltration Shield.
Detects API keys, cloud credentials, private keys, JWTs, SSNs, and Luhn-verified credit cards
inside tool parameters before data leaves trust boundaries.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from guardwaf.shields.base import BaseShield, ShieldFinding, iter_parameter_strings


def _luhn_valid(digits: str) -> bool:
    """Validates a numeric string using the Luhn checksum algorithm."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    # Reject trivial repeating digits like 0000... or 1111...
    if len(set(digits)) <= 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


_SECRET_PATTERNS: List[Tuple[re.Pattern[str], str, str]] = [
    (
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "CRITICAL",
        "AWS Access Key ID exposure detected",
    ),
    (
        re.compile(r"\bsk-(?:proj-|ant-api\d+-|live_|test_)?[A-Za-z0-9_-]{20,}\b"),
        "CRITICAL",
        "API secret key (OpenAI/Anthropic/Stripe format) exposure detected",
    ),
    (
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "CRITICAL",
        "GitHub Personal Access Token exposure detected",
    ),
    (
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        "CRITICAL",
        "Slack API token exposure detected",
    ),
    (
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        "CRITICAL",
        "Google Cloud API key exposure detected",
    ),
    (
        re.compile(r"-----BEGIN\s+(?:[A-Z0-9]+\s+)*PRIVATE\s+KEY-----"),
        "CRITICAL",
        "Cryptographic PEM Private Key material detected",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "HIGH",
        "Bearer JWT token material detected in parameters",
    ),
]

_SSN_RE = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


def _mask_secret(raw: str) -> str:
    if len(raw) <= 8:
        return "[REDACTED_SECRET]"
    return f"{raw[:4]}...{raw[-2:]} [REDACTED]"


class DLPSecretShield(BaseShield):
    """Detects credential, secret key, and verified PII (SSN, credit card) exfiltration."""

    name = "dlp"
    owasp_code = "LLM02"

    def inspect(
        self,
        tool_name: str,
        parameters: Dict[str, Any],
        options: Optional[Dict[str, Any]] = None,
    ) -> List[ShieldFinding]:
        opts = options or {}
        detect_pii = bool(opts.get("detect_pii", True))
        detect_secrets = bool(opts.get("detect_secrets", True))

        findings: List[ShieldFinding] = []
        for path, raw_val in iter_parameter_strings(parameters):
            if not raw_val or len(raw_val) < 9:
                continue

            found = False
            if detect_secrets:
                for pat, sev, detail in _SECRET_PATTERNS:
                    m = pat.search(raw_val)
                    if m:
                        findings.append(
                            ShieldFinding(
                                shield=self.name,
                                category="Secret / Credential Leakage",
                                severity=sev,
                                owasp_code=self.owasp_code,
                                param_path=path,
                                detail=detail,
                                evidence=_mask_secret(m.group(0)),
                            )
                        )
                        found = True
                        break
            if found:
                continue

            if detect_pii:
                ssn_match = _SSN_RE.search(raw_val)
                if ssn_match:
                    findings.append(
                        ShieldFinding(
                            shield=self.name,
                            category="PII Leakage (SSN)",
                            severity="HIGH",
                            owasp_code=self.owasp_code,
                            param_path=path,
                            detail="US Social Security Number (SSN) pattern detected in payload",
                            evidence="***-**-" + ssn_match.group(0)[-4:],
                        )
                    )
                    continue

                for card_m in _CARD_CANDIDATE_RE.finditer(raw_val):
                    digits = re.sub(r"[ -]", "", card_m.group(0))
                    if _luhn_valid(digits):
                        findings.append(
                            ShieldFinding(
                                shield=self.name,
                                category="PII Leakage (Payment Card)",
                                severity="CRITICAL",
                                owasp_code=self.owasp_code,
                                param_path=path,
                                detail="Luhn-verified payment card number detected in payload",
                                evidence="****-****-****-" + digits[-4:],
                            )
                        )
                        break

        return findings


def redact_dlp_findings_in_params(parameters: Dict[str, Any]) -> Dict[str, Any]:
    """Returns a copy of parameters with detected secrets/PII masked in-place for safe redaction."""

    def _scrub_str(text: str) -> str:
        out = text
        for pat, _, _ in _SECRET_PATTERNS:
            out = pat.sub("[REDACTED_SECRET]", out)
        out = _SSN_RE.sub("[REDACTED_SSN]", out)

        def _cc_sub(m: re.Match[str]) -> str:
            digits = re.sub(r"[ -]", "", m.group(0))
            return "[REDACTED_CARD]" if _luhn_valid(digits) else m.group(0)

        out = _CARD_CANDIDATE_RE.sub(_cc_sub, out)
        return out

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            return _scrub_str(node)
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [_walk(v) for v in node]
        return node

    return _walk(parameters or {})
