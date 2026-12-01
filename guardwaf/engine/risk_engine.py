"""
Unified Threat & Behavioral Risk Engine for GuardWAF.
Combines information-theoretic Shannon entropy analysis, deep threat shield findings,
tool impact profiling, and OWASP LLM/Agentic Top 10 classification.
"""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Tuple

from guardwaf.core.models import SessionContext
from guardwaf.shields import ShieldFinding, run_shields

OWASP_MAPPING: Dict[str, Tuple[str, str]] = {
    "prompt_injection": ("LLM01", "Direct/Indirect Prompt Injection"),
    "data_leakage": ("LLM02", "Sensitive Information Disclosure"),
    "improper_output": ("LLM05", "Improper Output Handling & Injection Payload"),
    "excessive_agency": ("LLM06", "Excessive Agency & Unbounded Execution"),
    "system_prompt_leak": ("LLM07", "System Prompt Leakage & Governance Bypass"),
    "unbounded_consumption": ("LLM10", "Unbounded Resource Consumption / Denial of Service"),
}

_HIGH_IMPACT_TOOL_KEYWORDS = (
    "delete",
    "drop",
    "truncate",
    "exec",
    "execute",
    "shell",
    "command",
    "bash",
    "transfer",
    "refund",
    "payout",
    "wire",
    "grant",
    "sudo",
    "chmod",
    "write_file",
    "send_email",
    "http_post",
)


def calculate_shannon_entropy(text: str) -> float:
    """Calculates Shannon entropy (bits/char) to detect encoded or obfuscated payloads."""
    if not text:
        return 0.0
    length = len(text)
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = -sum((c / length) * math.log2(c / length) for c in counts.values())
    return round(entropy, 3)


class ThreatRiskEvaluator:
    """
    Unified Risk & Threat Scoring Engine shared across the GuardWAF SDK and HTTP Gateway.
    """

    @staticmethod
    def evaluate(
        tool_name: str,
        parameters: Dict[str, Any],
        session_context: Optional[SessionContext] = None,
        matched_rule: Optional[str] = None,
        precomputed_findings: Optional[List[ShieldFinding]] = None,
        run_all_shields_for_telemetry: bool = True,
    ) -> Dict[str, Any]:
        score = 10.0  # Clean baseline
        risk_factors: List[str] = []

        # 1. Payload Shannon Entropy Check
        payload_str = str(parameters or {})
        entropy = calculate_shannon_entropy(payload_str)
        if entropy > 4.5 and len(payload_str) >= 16:
            entropy_risk = min((entropy - 4.0) * 14.0, 25.0)
            score += entropy_risk
            risk_factors.append(f"High Payload Entropy ({entropy:.2f}): Potential obfuscation or encoded payload.")

        # 2. Threat Shield Findings
        findings = precomputed_findings
        if findings is None and run_all_shields_for_telemetry:
            findings = run_shields(tool_name, parameters)
        findings = findings or []

        seen_categories = set()
        for finding in findings:
            if finding.category not in seen_categories:
                score += finding.severity_score
                seen_categories.add(finding.category)
            risk_factors.append(f"[{finding.owasp_code}] {finding.category} ({finding.param_path}): {finding.detail}")

        # 3. Tool Impact Classification (domain-agnostic keyword & capability profiling)
        tool_lower = tool_name.lower()
        if any(kw in tool_lower for kw in _HIGH_IMPACT_TOOL_KEYWORDS):
            score += 15.0
            risk_factors.append(f"High-Impact Capability: Tool '{tool_name}' performs state-mutating or external actions.")

        # 4. Identity / Session Context Completeness
        if session_context is not None and not session_context.customer_id and not session_context.principal_id:
            score += 8.0
            risk_factors.append("Unbound Identity: Session context lacks customer_id or verified principal_id.")

        # 5. Policy Rule Match Uplift
        if matched_rule and not findings:
            score += 35.0
            risk_factors.append(f"Policy Rule Triggered: {matched_rule}")

        final_score = min(max(round(score, 1), 0.0), 99.9)

        if final_score >= 75.0:
            risk_level = "CRITICAL"
        elif final_score >= 50.0:
            risk_level = "HIGH"
        elif final_score >= 25.0:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        # Determine primary OWASP category
        primary_owasp = OWASP_MAPPING["excessive_agency"]
        if findings:
            code = findings[0].owasp_code
            for owasp_tuple in OWASP_MAPPING.values():
                if owasp_tuple[0] == code:
                    primary_owasp = owasp_tuple
                    break
        elif matched_rule and ("rate_limits" in matched_rule or "bulk_thresholds" in matched_rule or "budget_limits" in matched_rule):
            primary_owasp = OWASP_MAPPING["unbounded_consumption"]
        elif matched_rule and "data_scope" in matched_rule:
            primary_owasp = OWASP_MAPPING["data_leakage"]

        return {
            "risk_score": final_score,
            "risk_level": risk_level,
            "entropy": entropy,
            "primary_owasp_code": primary_owasp[0],
            "primary_owasp_title": primary_owasp[1],
            "risk_factors": risk_factors,
            "threat_count": len(findings),
            "findings": findings,
        }
