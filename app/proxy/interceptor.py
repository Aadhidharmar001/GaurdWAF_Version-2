from sqlalchemy.orm import Session

from app.models import PolicyConfig, RuleResult, ToolCallRequest
from app.proxy.data_scope import evaluate_data_scope
from app.proxy.ml_risk_engine import evaluate_ml_risk_score
from app.proxy.param_validator import (
    evaluate_bulk_threshold,
    evaluate_parameter_blocklist,
)
from app.proxy.rate_limiter import evaluate_rate_limit
from app.proxy.sequence_guard import evaluate_sequence
from app.proxy.shadow_mode import apply_shadow_mode_transformation


def evaluate_tool_call_request(req: ToolCallRequest, policy: PolicyConfig, db: Session) -> RuleResult:
    global_shadow = policy.shadow_mode
    rules = policy.rules

    final_res = None

    # 1. Rate Limiting Check
    for rule in rules.rate_limits:
        res = evaluate_rate_limit(req, rule, db, global_shadow)
        if res:
            final_res = apply_shadow_mode_transformation(res)
            break

    # 2. Sequence Enforcement Check
    if not final_res:
        for rule in rules.sequences:
            res = evaluate_sequence(req, rule, db, global_shadow)
            if res:
                final_res = apply_shadow_mode_transformation(res)
                break

    # 3. Bulk Operations Threshold Check
    if not final_res:
        for rule in rules.bulk_thresholds:
            res = evaluate_bulk_threshold(req, rule, global_shadow)
            if res:
                final_res = apply_shadow_mode_transformation(res)
                break

    # 4. Data Scope & Session Context Check
    if not final_res:
        for rule in rules.data_scope:
            res = evaluate_data_scope(req, rule, global_shadow)
            if res:
                final_res = apply_shadow_mode_transformation(res)
                break

    # 5. Parameter Blocklist Check
    if not final_res:
        for rule in rules.parameter_blocklist:
            res = evaluate_parameter_blocklist(req, rule, global_shadow)
            if res:
                final_res = apply_shadow_mode_transformation(res)
                break

    # 6. HITL Rules Check
    if not final_res and hasattr(rules, "hitl_rules"):
        for rule in rules.hitl_rules:
            if rule.tool == req.tool:
                if rule.condition_param and rule.greater_than is not None:
                    val = req.parameters.get(rule.condition_param)
                    if isinstance(val, (int, float)) and val > rule.greater_than:
                        is_shadow = rule.shadow_mode or global_shadow
                        status = "shadow_blocked" if is_shadow else "pending_hitl"
                        res = RuleResult(
                            status=status,
                            outcome=f"HITL approval required: Parameter '{rule.condition_param}' ({val}) exceeds threshold ({rule.greater_than})",
                            matched_rule=f"hitl_rules: '{rule.condition_param}' > {rule.greater_than}",
                        )
                        final_res = apply_shadow_mode_transformation(res)
                        break

    if not final_res:
        all_configured_tools = {
            r.tool for r in (
                rules.rate_limits + rules.sequences + rules.bulk_thresholds +
                rules.data_scope + rules.parameter_blocklist + getattr(rules, "hitl_rules", [])
            )
        }
        for s in rules.sequences:
            if hasattr(s, "required_predecessor") and s.required_predecessor:
                all_configured_tools.add(s.required_predecessor)
        if hasattr(rules, "allowed_tools") and rules.allowed_tools:
            all_configured_tools.update(rules.allowed_tools)

        default_deny = getattr(policy, "default_deny", True)
        default_action = getattr(policy, "default_action", "block" if default_deny else "allow")

        if default_deny and default_action == "block" and req.tool not in all_configured_tools:
            final_res = RuleResult(
                status="shadow_blocked" if global_shadow else "blocked",
                outcome=f"Default Deny: Tool '{req.tool}' is not permitted by policy.",
                matched_rule="default_deny: unconfigured_tool",
            )
        else:
            final_res = RuleResult(status="allowed", outcome="Clear", matched_rule=None)

    # Compute ML Threat & Anomaly Metrics
    ml_eval = evaluate_ml_risk_score(req, final_res.matched_rule)
    final_res.risk_score = ml_eval["risk_score"]
    final_res.risk_level = ml_eval["risk_level"]
    final_res.entropy = ml_eval["entropy"]
    final_res.owasp_code = ml_eval["primary_owasp_code"]
    final_res.risk_factors = ml_eval["risk_factors"]

    return final_res
