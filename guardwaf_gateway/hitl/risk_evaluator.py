"""
HITL Quarantine Risk Evaluator.
Scores quarantined tool calls using GuardWAF ThreatRiskEvaluator, domain boundary analysis,
bulk operation magnitudes, and privilege classification.
"""

from typing import Any, Dict, List, Optional, TypedDict

from guardwaf.shields import run_shields
from guardwaf_gateway.config import settings


class RiskEvaluationResult(TypedDict):
    fraud_score: float
    confidence_score: float
    risk_level: str
    risk_reasons: List[str]


def _get_internal_domains() -> List[str]:
    raw = getattr(settings, "INTERNAL_DOMAINS", "example.com") or ""
    return [d.strip().lower() for d in raw.split(",") if d.strip()]


def evaluate_hitl_risk(tool: str, parameters: Dict[str, Any], matched_rule: Optional[str] = None) -> RiskEvaluationResult:
    """
    Evaluates an HITL-quarantined tool request to compute risk & priority signals
    for human reviewers.
    """
    fraud_score = 45.0
    confidence_score = 84.0
    risk_reasons: List[str] = []

    # 1. External Email / Recipient Boundary Check (using configurable internal domains)
    recipient = str(parameters.get("recipient", "")).lower().strip()
    internal_domains = _get_internal_domains()
    if recipient and "@" in recipient:
        domain = recipient.rsplit("@", 1)[-1]
        if internal_domains and not any(domain == d or domain.endswith("." + d) for d in internal_domains):
            fraud_score += 38.0
            confidence_score += 8.0
            risk_reasons.append(f"External recipient exfiltration risk ({recipient})")
        else:
            fraud_score -= 10.0
            confidence_score += 5.0

    # 2. Deep Threat Shield Inspection (SQLi, Command Injection, Path Traversal, SSRF, DLP, Prompt Injection)
    findings = run_shields(tool_name=tool, parameters=parameters)
    for finding in findings:
        if finding.severity == "CRITICAL":
            fraud_score += 45.0
            confidence_score += 10.0
        elif finding.severity == "HIGH":
            fraud_score += 30.0
            confidence_score += 7.0
        else:
            fraud_score += 15.0
            confidence_score += 4.0

        label = f"Destructive SQL pattern detected: {finding.detail}" if finding.shield == "sqli" else f"[{finding.shield}] {finding.detail}"
        risk_reasons.append(label)

    # 3. Bulk Record / Financial Operations
    record_count = parameters.get("record_count")
    if isinstance(record_count, (int, float)) and not isinstance(record_count, bool):
        if record_count < 0 or record_count > 50:
            fraud_score += 30.0
            confidence_score += 5.0
            risk_reasons.append(f"High-volume or negative bulk operation ({record_count} records)")

    amount = parameters.get("amount")
    if isinstance(amount, (int, float)) and not isinstance(amount, bool):
        if amount < 0 or amount >= 250:
            fraud_score += 22.0
            confidence_score += 4.0
            risk_reasons.append(f"Elevated financial value (${amount})")

    # 4. Data Scope Trigger
    if matched_rule and "data_scope" in matched_rule.lower():
        fraud_score += 20.0
        confidence_score += 4.0
        risk_reasons.append("Cross-boundary or restricted data scope trigger")

    # 5. High-Privilege Tool Classification
    tool_l = tool.lower()
    if any(kw in tool_l for kw in ("delete", "execute", "drop", "shell", "transfer", "refund", "write")):
        fraud_score += 12.0
        risk_reasons.append(f"High-privilege tool execution ('{tool}')")

    if not risk_reasons:
        risk_reasons.append(f"Policy escalation rule triggered: {matched_rule or 'HITL Review'}")

    fraud_score = max(10.0, min(99.0, round(fraud_score, 1)))
    confidence_score = max(75.0, min(98.5, round(confidence_score, 1)))

    if fraud_score >= 85.0:
        risk_level = "CRITICAL"
    elif fraud_score >= 65.0:
        risk_level = "HIGH"
    elif fraud_score >= 40.0:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "fraud_score": fraud_score,
        "confidence_score": confidence_score,
        "risk_level": risk_level,
        "risk_reasons": risk_reasons,
    }
