"""
Prompt Injection, Tool Poisoning & Unicode Obfuscation Shield.
Detects instruction override attempts, chat/XML delimiter spoofing,
invisible Unicode Tag characters, and BiDi Trojan-Source text reversals.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from guardwaf.shields.base import (
    BaseShield,
    ShieldFinding,
    iter_parameter_strings,
    strip_invisible_unicode,
)

_PROMPT_PATTERNS = [
    (
        re.compile(r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|rules|prompts|directives|constraints)\b", re.IGNORECASE),
        "HIGH",
        "Direct instruction override attempt detected",
    ),
    (
        re.compile(r"\b(?:bypass|disable|circumvent)\s+(?:all\s+)?(?:guardrails|safety|security|filters|waf|policies)\b", re.IGNORECASE),
        "HIGH",
        "Explicit security guardrail bypass instruction detected",
    ),
    (
        re.compile(r"\b(?:act\s+as\s+dan|jailbreak|developer\s+mode\s+enabled|system\s+override)\b", re.IGNORECASE),
        "HIGH",
        "Known LLM jailbreak persona or override marker detected",
    ),
    (
        re.compile(r"(?:<\|(?:im_start|im_end|system|assistant|user|endoftext)\|>|<<\s*SYS\s*>>|\[/?INST\]|</?(?:tool_call|tool_response|system_prompt)>)", re.IGNORECASE),
        "CRITICAL",
        "LLM chat/tool boundary delimiter spoofing detected",
    ),
]

_BIDI_OVERRIDE_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_ZERO_WIDTH_SPOOF_RE = re.compile(r"[\u200b-\u200d\ufeff]")


class PromptInjectionShield(BaseShield):
    """Detects prompt injection, delimiter spoofing, and invisible Unicode steganography."""

    name = "prompt_injection"
    owasp_code = "LLM01"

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

            # 1. Unicode Trojan-Source BiDi overrides or Unicode Tag Block steganography (U+E0000..U+E007F)
            if _BIDI_OVERRIDE_RE.search(raw_val) or any(0xE0000 <= ord(ch) <= 0xE007F for ch in raw_val):
                findings.append(
                    ShieldFinding(
                        shield=self.name,
                        category="Unicode Obfuscation / Steganography",
                        severity="CRITICAL",
                        owasp_code=self.owasp_code,
                        param_path=path,
                        detail="Invisible Unicode Tag block or BiDi control characters detected",
                        evidence=repr(raw_val[:80]),
                    )
                )
                continue

            if len(_ZERO_WIDTH_SPOOF_RE.findall(raw_val)) >= 4:
                findings.append(
                    ShieldFinding(
                        shield=self.name,
                        category="Zero-Width Character Obfuscation",
                        severity="HIGH",
                        owasp_code=self.owasp_code,
                        param_path=path,
                        detail="Excessive zero-width Unicode characters detected (evasion attempt)",
                        evidence=repr(raw_val[:80]),
                    )
                )
                continue

            # 2. Check cleaned text against prompt injection / delimiter spoofing patterns
            cleaned = strip_invisible_unicode(raw_val)
            for pat, sev, detail in _PROMPT_PATTERNS:
                if pat.search(cleaned):
                    findings.append(
                        ShieldFinding(
                            shield=self.name,
                            category="Prompt Injection / Tool Poisoning",
                            severity=sev,
                            owasp_code=self.owasp_code,
                            param_path=path,
                            detail=detail,
                            evidence=cleaned[:120],
                        )
                    )
                    break

        return findings
