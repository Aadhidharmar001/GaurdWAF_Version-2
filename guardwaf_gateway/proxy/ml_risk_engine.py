"""
Gateway Threat & Risk Scoring Engine.
Delegates to GuardWAF's unified ThreatRiskEvaluator & built-in threat shields.
"""

from typing import Any, Dict, List, Optional

from guardwaf.core.models import SessionContext as CoreSessionContext
from guardwaf.engine.risk_engine import (
    OWASP_MAPPING,
    ThreatRiskEvaluator,
    calculate_shannon_entropy,
)
from guardwaf.shields import run_shields
from guardwaf_gateway.models import ToolCallRequest


def scan_payload_for_threat_vectors(parameters: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Inspects tool call parameters across all GuardWAF built-in threat shields."""
    shield_findings = run_shields(tool_name="gateway_probe", parameters=parameters)
    results: List[Dict[str, Any]] = []
    for f in shield_findings:
        owasp_tuple = next(
            (v for v in OWASP_MAPPING.values() if v[0] == f.owasp_code),
            OWASP_MAPPING["excessive_agency"],
        )
        cat_label = f.category
        if f.shield == "sqli":
            cat_label = "SQL Injection"
        elif f.shield == "prompt_injection":
            cat_label = "Prompt Injection"
        elif f.shield == "dlp":
            cat_label = "Data Exfiltration"

        results.append(
            {
                "shield": f.shield,
                "category": cat_label,
                "severity": f.severity,
                "owasp": owasp_tuple,
                "param_path": f.param_path,
                "detail": f.detail,
            }
        )
    return results


def evaluate_ml_risk_score(req: ToolCallRequest, matched_rule: Optional[str] = None) -> Dict[str, Any]:
    """
    Computes a composite threat & anomaly risk score (0-100) using Shannon entropy,
    deep threat shields (SQLi, Command Injection, Path Traversal, SSRF, DLP, Prompt Injection),
    and capability profiling.
    """
    core_ctx = None
    if req.session_context:
        core_ctx = CoreSessionContext(
            session_id=req.session_id,
            customer_id=req.session_context.customer_id,
            user_role=req.session_context.user_role,
            allowed_scope_ids=list(req.session_context.allowed_scope_ids),
        )
    return ThreatRiskEvaluator.evaluate(
        tool_name=req.tool,
        parameters=req.parameters,
        session_context=core_ctx,
        matched_rule=matched_rule,
        run_all_shields_for_telemetry=True,
    )
