"""
Command / Shell Injection Shield.
Detects subshell substitution, dangerous shell chaining, reverse shells,
encoded PowerShell/bash payloads, and destructive filesystem commands.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from guardwaf.shields.base import (
    BaseShield,
    ShieldFinding,
    decode_url_layers,
    iter_parameter_strings,
    strip_invisible_unicode,
)

_COMMAND_PATTERNS = [
    (
        re.compile(r"\$\(\s*[^)]{2,}\s*\)"),
        "CRITICAL",
        "Subshell command substitution $(...) detected",
    ),
    (
        re.compile(r"`[^`\n]{2,}`"),
        "HIGH",
        "Backtick command substitution detected",
    ),
    (
        re.compile(r"(?:;|&&|\|\|)\s*(?:rm|mv|chmod|chown|curl|wget|nc|ncat|netcat|bash|sh|zsh|dash|python[23]?|perl|ruby|php|powershell|cmd(?:\.exe)?|cat|head|tail|env|printenv|id|whoami|uname)\b", re.IGNORECASE),
        "CRITICAL",
        "Chained shell command execution operator detected",
    ),
    (
        re.compile(r"\|\s*(?:ba)?sh\b|\|\s*zsh\b|\|\s*python[23]?\b|\|\s*powershell\b", re.IGNORECASE),
        "CRITICAL",
        "Pipe-to-shell interpreter execution detected",
    ),
    (
        re.compile(r"\brm\s+-[a-zA-Z]*[rRfF][a-zA-Z]*\s+(?:/|~|\*|\.\.)", re.IGNORECASE),
        "CRITICAL",
        "Destructive recursive file deletion command (rm -rf) detected",
    ),
    (
        re.compile(r"\b(?:mkfs(?:\.[a-z0-9]+)?|dd\s+if=/dev/|chmod\s+(?:-R\s+)?777\s+/|:\(\)\{\s*:\|\:&\s*\};:)", re.IGNORECASE),
        "CRITICAL",
        "Destructive system disk/fork-bomb command detected",
    ),
    (
        re.compile(r"/dev/(?:tcp|udp)/[a-zA-Z0-9._-]+/\d+", re.IGNORECASE),
        "CRITICAL",
        "Reverse shell /dev/tcp socket redirection detected",
    ),
    (
        re.compile(r"\b(?:nc|ncat|netcat)\s+.*?\s+-e\s+", re.IGNORECASE),
        "CRITICAL",
        "Netcat reverse shell (-e) execution detected",
    ),
    (
        re.compile(r"\bpowershell(?:\.exe)?\s+.*?(?:-enc|-encodedcommand|-e\s+[A-Za-z0-9+/=]{12,}|iex\b|invoke-expression)", re.IGNORECASE),
        "CRITICAL",
        "Obfuscated PowerShell command execution detected",
    ),
    (
        re.compile(r"\bpython[23]?\s+-c\s+['\"].*?(?:os\.system|subprocess|socket|pty\.spawn|exec\()", re.IGNORECASE),
        "CRITICAL",
        "Inline Python shell execution payload detected",
    ),
]


class CommandInjectionShield(BaseShield):
    """Detects OS command injection and dangerous shell execution payloads."""

    name = "command_injection"
    owasp_code = "LLM05"

    def inspect(
        self,
        tool_name: str,
        parameters: Dict[str, Any],
        options: Optional[Dict[str, Any]] = None,
    ) -> List[ShieldFinding]:
        findings: List[ShieldFinding] = []
        for path, raw_val in iter_parameter_strings(parameters):
            if not raw_val or len(raw_val) < 3:
                continue
            normalized = strip_invisible_unicode(decode_url_layers(raw_val))

            for pattern, severity, detail in _COMMAND_PATTERNS:
                if pattern.search(normalized):
                    findings.append(
                        ShieldFinding(
                            shield=self.name,
                            category="OS Command Injection",
                            severity=severity,
                            owasp_code=self.owasp_code,
                            param_path=path,
                            detail=detail,
                            evidence=normalized[:120],
                        )
                    )
                    break

        return findings
