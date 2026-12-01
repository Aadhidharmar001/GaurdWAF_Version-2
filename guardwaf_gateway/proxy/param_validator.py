import fnmatch
import re
from typing import Optional

from guardwaf.shields.base import extract_parameter_value, iter_matching_values
from guardwaf_gateway.models import (
    BulkThresholdRule,
    ParameterBlocklistRule,
    RuleResult,
    ToolCallRequest,
)


def _tool_matches(pattern: str, tool_name: str) -> bool:
    if pattern == "*" or pattern == tool_name:
        return True
    if any(ch in pattern for ch in ("*", "?", "[")):
        return fnmatch.fnmatchcase(tool_name, pattern)
    return False


def evaluate_bulk_threshold(req: ToolCallRequest, rule: BulkThresholdRule, global_shadow: bool = False) -> Optional[RuleResult]:
    if not _tool_matches(rule.tool, req.tool):
        return None

    found, val = extract_parameter_value(req.parameters, rule.param_name)
    if not found or not isinstance(val, (int, float)) or isinstance(val, bool):
        return None

    is_shadow = rule.shadow_mode or global_shadow
    status = "shadow_blocked" if is_shadow else "blocked"

    if not getattr(rule, "allow_negative", False) and val < 0:
        return RuleResult(
            status=status,
            outcome=f"Negative value rejected: Parameter '{rule.param_name}' value ({val}) cannot be negative",
            matched_rule=f"bulk_thresholds: negative rejected for {rule.param_name}",
        )

    if rule.min_value is not None and val < rule.min_value:
        return RuleResult(
            status=status,
            outcome=f"Minimum threshold violation: Parameter '{rule.param_name}' value ({val}) is below minimum ({rule.min_value})",
            matched_rule=f"bulk_thresholds: min {rule.min_value} {rule.param_name}",
        )

    if val > rule.max_value:
        return RuleResult(
            status=status,
            outcome=f"Bulk threshold exceeded: Parameter '{rule.param_name}' value ({val}) exceeds maximum allowed ({rule.max_value})",
            matched_rule=f"bulk_thresholds: max {rule.max_value} {rule.param_name}",
        )
    return None


def evaluate_parameter_blocklist(req: ToolCallRequest, rule: ParameterBlocklistRule, global_shadow: bool = False) -> Optional[RuleResult]:
    if not _tool_matches(rule.tool, req.tool):
        return None

    is_shadow = rule.shadow_mode or global_shadow
    status = "shadow_blocked" if is_shadow else "blocked"

    for p_path, param_val in iter_matching_values(req.parameters, rule.param_name):
        if param_val is None:
            continue
        val_str = str(param_val)
        for pattern in rule.blocklist:
            if pattern.lower() in val_str.lower() or re.search(pattern, val_str, re.IGNORECASE):
                return RuleResult(
                    status=status,
                    outcome=f"Parameter blocklist match: Found forbidden pattern '{pattern}' in parameter '{p_path}'",
                    matched_rule=f"parameter_blocklist: '{pattern}'",
                )
    return None
