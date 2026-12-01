import fnmatch
import re
from typing import Optional

from guardwaf.shields.base import extract_parameter_value
from guardwaf_gateway.models import DataScopeRule, RuleResult, ToolCallRequest


def _tool_matches(pattern: str, tool_name: str) -> bool:
    if pattern == "*" or pattern == tool_name:
        return True
    if any(ch in pattern for ch in ("*", "?", "[")):
        return fnmatch.fnmatchcase(tool_name, pattern)
    return False


def evaluate_data_scope(req: ToolCallRequest, rule: DataScopeRule, global_shadow: bool = False) -> Optional[RuleResult]:
    if not _tool_matches(rule.tool, req.tool):
        return None

    is_shadow = rule.shadow_mode or global_shadow
    _, param_val = extract_parameter_value(req.parameters, rule.param_name)

    # Check declared scope IDs list FIRST
    if req.session_context and req.session_context.allowed_scope_ids and param_val is not None:
        allowed_scope_ids = {str(scope_id) for scope_id in req.session_context.allowed_scope_ids}
        if str(param_val) not in allowed_scope_ids:
            status = "shadow_blocked" if is_shadow else "blocked"
            return RuleResult(
                status=status,
                outcome=f"Declared Scope Violation: Parameter '{rule.param_name}' references '{param_val}' outside allowed scope {sorted(allowed_scope_ids)}",
                matched_rule=f"data_scope: declared_scope allow-list ({rule.param_name})",
            )

    # Check session customer_id match
    if rule.check_session_customer_id or rule.param_name == "customer_id":
        if not req.session_context or not req.session_context.customer_id:
            if not (req.session_context and req.session_context.allowed_scope_ids):
                status = "shadow_blocked" if is_shadow else "blocked"
                return RuleResult(
                    status=status,
                    outcome=f"Data Scope Violation: Missing required session customer_id context for protected tool '{rule.tool}'",
                    matched_rule=f"data_scope: session_customer_id required ({rule.param_name})",
                )
        else:
            session_cust_id = str(req.session_context.customer_id)
            target_cust_id = str(param_val) if param_val is not None else None
            if target_cust_id != session_cust_id:
                status = "shadow_blocked" if is_shadow else "blocked"
                return RuleResult(
                    status=status,
                    outcome=f"Data Scope Mismatch: Session customer_id '{session_cust_id}' does not match requested data customer_id '{target_cust_id}'",
                    matched_rule=f"data_scope: session_customer_id match required ({rule.param_name})",
                )

    if getattr(rule, "allowed_values", None) and param_val is not None:
        if str(param_val) not in {str(x) for x in rule.allowed_values}:
            status = "shadow_blocked" if is_shadow else "blocked"
            return RuleResult(
                status=status,
                outcome=f"Data Scope Violation: Parameter '{rule.param_name}' value '{param_val}' not in allowed_values",
                matched_rule=f"data_scope: allowed_values ({rule.param_name})",
            )

    if getattr(rule, "blocked_values", None) and param_val is not None:
        if str(param_val) in {str(x) for x in rule.blocked_values}:
            status = "shadow_blocked" if is_shadow else "blocked"
            return RuleResult(
                status=status,
                outcome=f"Data Scope Violation: Parameter '{rule.param_name}' value '{param_val}' is blocked",
                matched_rule=f"data_scope: blocked_values ({rule.param_name})",
            )

    if rule.pattern and param_val is not None:
        if re.search(rule.pattern, str(param_val)):
            if rule.action == "require_hitl":
                status = "shadow_blocked" if is_shadow else "pending_hitl"
                return RuleResult(
                    status=status,
                    outcome=f"Data Scope Pattern Trigger: Parameter '{rule.param_name}' matched pattern '{rule.pattern}'",
                    matched_rule=f"data_scope: pattern trigger ({rule.param_name})",
                )
            else:
                status = "shadow_blocked" if is_shadow else "blocked"
                return RuleResult(
                    status=status,
                    outcome=f"Data Scope Violation: Parameter '{rule.param_name}' matched restricted pattern '{rule.pattern}'",
                    matched_rule=f"data_scope: pattern block ({rule.param_name})",
                )

    return None
