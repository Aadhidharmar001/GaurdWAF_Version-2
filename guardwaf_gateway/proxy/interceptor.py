import fnmatch
import re
from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional

from sqlalchemy.orm import Session

from guardwaf.shields import SHIELD_REGISTRY, check_url_egress
from guardwaf.shields.base import extract_parameter_value, iter_matching_values, iter_parameter_strings
from guardwaf_gateway.db.orm_models import AuditLog
from guardwaf_gateway.models import HITLRule, PolicyConfig, RuleResult, ToolCallRequest
from guardwaf_gateway.proxy.data_scope import evaluate_data_scope
from guardwaf_gateway.proxy.ml_risk_engine import evaluate_ml_risk_score
from guardwaf_gateway.proxy.param_validator import (
    evaluate_bulk_threshold,
    evaluate_parameter_blocklist,
)
from guardwaf_gateway.proxy.rate_limiter import evaluate_rate_limit
from guardwaf_gateway.proxy.sequence_guard import evaluate_sequence
from guardwaf_gateway.proxy.shadow_mode import apply_shadow_mode_transformation

_TYPE_CHECKERS = {
    "str": lambda v: isinstance(v, str),
    "string": lambda v: isinstance(v, str),
    "int": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "float": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "bool": lambda v: isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "list": lambda v: isinstance(v, list),
    "array": lambda v: isinstance(v, list),
    "dict": lambda v: isinstance(v, dict),
    "object": lambda v: isinstance(v, dict),
}


def _tool_matches(pattern: str, tool_name: str) -> bool:
    if pattern == "*" or pattern == tool_name:
        return True
    if any(ch in pattern for ch in ("*", "?", "[")):
        return fnmatch.fnmatchcase(tool_name, pattern)
    return False


def _eval_hitl_condition(rule: HITLRule, val: Any) -> bool:
    if rule.condition_param and rule.greater_than is not None and not rule.operator:
        return isinstance(val, (int, float)) and not isinstance(val, bool) and val > rule.greater_than
    if not rule.operator:
        return False
    op = rule.operator.lower()
    target = rule.value
    if op == "gt":
        return isinstance(val, (int, float)) and not isinstance(val, bool) and target is not None and val > float(target)
    if op == "gte":
        return isinstance(val, (int, float)) and not isinstance(val, bool) and target is not None and val >= float(target)
    if op == "lt":
        return isinstance(val, (int, float)) and not isinstance(val, bool) and target is not None and val < float(target)
    if op == "lte":
        return isinstance(val, (int, float)) and not isinstance(val, bool) and target is not None and val <= float(target)
    if op == "eq":
        return val == target
    if op == "neq":
        return val != target
    if op == "contains":
        return val is not None and target is not None and str(target).lower() in str(val).lower()
    if op == "matches":
        return val is not None and target is not None and bool(re.search(str(target), str(val), re.IGNORECASE))
    if op == "in":
        return isinstance(target, (list, tuple, set)) and val in target
    if op == "not_in":
        return isinstance(target, (list, tuple, set)) and val not in target
    return False


def evaluate_tool_call_request(req: ToolCallRequest, policy: PolicyConfig, db: Session) -> RuleResult:
    global_shadow = policy.shadow_mode
    rules = policy.rules

    final_res: Optional[RuleResult] = None

    # 1. Role Permission Check (RBAC)
    for rule in getattr(rules, "role_permissions", []):
        if _tool_matches(rule.tool, req.tool):
            role = req.session_context.user_role if req.session_context else None
            is_shadow = rule.shadow_mode or global_shadow
            status = "shadow_blocked" if is_shadow else "blocked"
            if rule.require_role and not role:
                final_res = apply_shadow_mode_transformation(
                    RuleResult(
                        status=status,
                        outcome=f"Role Authorization Failed: Tool '{req.tool}' requires user_role",
                        matched_rule=f"role_permissions: role required for '{rule.tool}'",
                    )
                )
                break
            if role and rule.denied_roles and role in rule.denied_roles:
                final_res = apply_shadow_mode_transformation(
                    RuleResult(
                        status=status,
                        outcome=f"Role Denied: Role '{role}' is forbidden from invoking '{req.tool}'",
                        matched_rule=f"role_permissions: denied_role '{role}'",
                    )
                )
                break
            if rule.allowed_roles and role not in rule.allowed_roles:
                final_res = apply_shadow_mode_transformation(
                    RuleResult(
                        status=status,
                        outcome=f"Role Unauthorized: Role '{role}' not in allowed_roles {rule.allowed_roles}",
                        matched_rule=f"role_permissions: allowed_roles '{rule.tool}'",
                    )
                )
                break

    # 2. Strict Parameter Schema Validation
    if not final_res:
        for rule in getattr(rules, "parameter_schemas", []):
            if _tool_matches(rule.tool, req.tool):
                is_shadow = rule.shadow_mode or global_shadow
                status = "shadow_blocked" if is_shadow else "blocked"
                for req_p in rule.required_params:
                    found, val = extract_parameter_value(req.parameters, req_p)
                    if not found or val is None:
                        final_res = apply_shadow_mode_transformation(
                            RuleResult(
                                status=status,
                                outcome=f"Schema Violation: Missing required parameter '{req_p}' for tool '{req.tool}'",
                                matched_rule=f"parameter_schemas: required '{req_p}'",
                            )
                        )
                        break
                if final_res:
                    break
                if rule.reject_unknown_params and rule.allowed_params is not None:
                    allowed_set = set(rule.allowed_params)
                    unknown = [k for k in req.parameters.keys() if k not in allowed_set]
                    if unknown:
                        final_res = apply_shadow_mode_transformation(
                            RuleResult(
                                status=status,
                                outcome=f"Schema Violation: Unexpected parameter(s) {unknown} rejected",
                                matched_rule="parameter_schemas: reject_unknown_params",
                            )
                        )
                        break
                for pname, expected_type in rule.param_types.items():
                    found, val = extract_parameter_value(req.parameters, pname)
                    if found and val is not None:
                        checker = _TYPE_CHECKERS.get(expected_type.lower())
                        if checker and not checker(val):
                            final_res = apply_shadow_mode_transformation(
                                RuleResult(
                                    status=status,
                                    outcome=f"Schema Type Violation: '{pname}' expected '{expected_type}', got '{type(val).__name__}'",
                                    matched_rule=f"parameter_schemas: type '{pname}'",
                                )
                            )
                            break
                if final_res:
                    break
                for pname, allowed_vals in rule.allowed_values.items():
                    found, val = extract_parameter_value(req.parameters, pname)
                    if found and val not in allowed_vals:
                        final_res = apply_shadow_mode_transformation(
                            RuleResult(
                                status=status,
                                outcome=f"Schema Enum Violation: '{pname}' value '{val}' not in {allowed_vals}",
                                matched_rule=f"parameter_schemas: allowed_values '{pname}'",
                            )
                        )
                        break
                if final_res:
                    break
                for pname, pat in rule.patterns.items():
                    found, val = extract_parameter_value(req.parameters, pname)
                    if found and val is not None and not re.search(pat, str(val)):
                        final_res = apply_shadow_mode_transformation(
                            RuleResult(
                                status=status,
                                outcome=f"Schema Format Violation: '{pname}' failed pattern '{pat}'",
                                matched_rule=f"parameter_schemas: pattern '{pname}'",
                            )
                        )
                        break
                if final_res:
                    break

    # 3. Sequence Enforcement Check (Stateless / Read-only pre-quota check)
    if not final_res:
        for rule in rules.sequences:
            res = evaluate_sequence(req, rule, db, global_shadow)
            if res:
                final_res = apply_shadow_mode_transformation(res)
                break

    # 4. Bulk Operations Threshold Check
    if not final_res:
        for rule in rules.bulk_thresholds:
            res = evaluate_bulk_threshold(req, rule, global_shadow)
            if res:
                final_res = apply_shadow_mode_transformation(res)
                break

    # 5. Cumulative Budget Negative-Value Pre-Check (Atomic consumption executes post-HITL below)
    if not final_res:
        for rule in getattr(rules, "budget_limits", []):
            if _tool_matches(rule.tool, req.tool):
                found, val = extract_parameter_value(req.parameters, rule.param_name)
                if found and isinstance(val, (int, float)) and not isinstance(val, bool) and val < 0:
                    is_shadow = rule.shadow_mode or global_shadow
                    status = "shadow_blocked" if is_shadow else "blocked"
                    final_res = apply_shadow_mode_transformation(
                        RuleResult(
                            status=status,
                            outcome=f"Negative Budget Violation: '{rule.param_name}' value {val} cannot be negative",
                            matched_rule=f"budget_limits: negative rejected '{rule.param_name}'",
                        )
                    )
                    break

    # 7. Data Scope & Session Context Check
    if not final_res:
        for rule in rules.data_scope:
            res = evaluate_data_scope(req, rule, global_shadow)
            if res:
                final_res = apply_shadow_mode_transformation(res)
                break

    # 8. Egress Rules Check
    if not final_res:
        for rule in getattr(rules, "egress_rules", []):
            if _tool_matches(rule.tool, req.tool):
                is_shadow = rule.shadow_mode or global_shadow
                status = "shadow_blocked" if is_shadow else "blocked"
                targets = (
                    list(iter_parameter_strings(req.parameters))
                    if rule.param_name == "*"
                    else [(p, str(v)) for p, v in iter_matching_values(req.parameters, rule.param_name) if v is not None]
                )
                for p_path, p_str in targets:
                    if "://" in p_str or rule.allowed_domains or rule.blocked_domains:
                        urls = re.findall(r"([a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^\s'\"<>]+)", p_str)
                        if not urls and p_str.strip().startswith(("http", "file", "ftp", "gopher")):
                            urls = [p_str.strip()]
                        for url in urls:
                            viol = check_url_egress(
                                url,
                                allowed_domains=rule.allowed_domains or None,
                                blocked_domains=rule.blocked_domains or None,
                                require_https=rule.require_https,
                                block_private_ips=rule.block_private_ips,
                            )
                            if viol:
                                _, cat, detail = viol
                                final_res = apply_shadow_mode_transformation(
                                    RuleResult(
                                        status=status,
                                        outcome=f"Egress Policy Violation ({cat}): {detail}",
                                        matched_rule=f"egress_rules: {cat} on '{p_path}'",
                                    )
                                )
                                break
                        if final_res:
                            break
                if final_res:
                    break

    # 9. Parameter Blocklist Check
    if not final_res:
        for rule in rules.parameter_blocklist:
            res = evaluate_parameter_blocklist(req, rule, global_shadow)
            if res:
                final_res = apply_shadow_mode_transformation(res)
                break

    # 10. Default Deny Check (Enforce least-privilege allowlisting before deep shields)
    if not final_res:
        configured_patterns: List[str] = [
            r.tool
            for r in (
                list(rules.rate_limits)
                + list(rules.sequences)
                + list(rules.bulk_thresholds)
                + list(getattr(rules, "budget_limits", []))
                + list(rules.data_scope)
                + list(rules.parameter_blocklist)
                + list(getattr(rules, "parameter_schemas", []))
                + list(getattr(rules, "egress_rules", []))
                + list(getattr(rules, "role_permissions", []))
                + list(getattr(rules, "hitl_rules", []))
            )
        ]
        for s in rules.sequences:
            configured_patterns.extend(s.get_predecessors())
        if hasattr(rules, "allowed_tools") and rules.allowed_tools:
            configured_patterns.extend(rules.allowed_tools)

        default_deny = getattr(policy, "default_deny", True)
        default_action = getattr(policy, "default_action", "block" if default_deny else "allow")

        if default_deny and default_action == "block" and not any(_tool_matches(pat, req.tool) for pat in configured_patterns):
            final_res = RuleResult(
                status="shadow_blocked" if global_shadow else "blocked",
                outcome=f"Default Deny: Tool '{req.tool}' is not permitted by policy.",
                matched_rule="default_deny: unconfigured_tool",
            )
            if global_shadow:
                final_res = apply_shadow_mode_transformation(final_res)

    # 11. Built-in Threat Shields Evaluation
    if not final_res:
        for s_rule in getattr(rules, "shields", []):
            if not s_rule.enabled:
                continue
            if not any(_tool_matches(tp, req.tool) for tp in s_rule.tools):
                continue
            if any(_tool_matches(ep, req.tool) for ep in s_rule.exclude_tools):
                continue
            shield_impl = SHIELD_REGISTRY.get(s_rule.name)
            if not shield_impl:
                continue
            inspect_params = (
                {k: v for k, v in req.parameters.items() if k not in set(s_rule.exclude_params)}
                if s_rule.exclude_params
                else req.parameters
            )
            findings = shield_impl.inspect(req.tool, inspect_params, options=s_rule.options)
            if not findings:
                continue
            top = findings[0]
            is_shadow = s_rule.shadow_mode or global_shadow
            if s_rule.action in ("audit", "redact"):
                continue
            status = "shadow_blocked" if is_shadow else ("pending_hitl" if s_rule.action == "require_hitl" else "blocked")
            final_res = apply_shadow_mode_transformation(
                RuleResult(
                    status=status,
                    outcome=f"Threat Shield Blocked [{top.shield}/{top.owasp_code}]: {top.detail} (param: '{top.param_path}')",
                    matched_rule=f"shields.{s_rule.name}: {top.category}",
                )
            )
            break

    # Compute Unified Risk & Threat Score
    ml_eval = evaluate_ml_risk_score(req, final_res.matched_rule if final_res else None)

    # 12. HITL Rules Check
    if not final_res and hasattr(rules, "hitl_rules"):
        for rule in rules.hitl_rules:
            if _tool_matches(rule.tool, req.tool):
                is_shadow = rule.shadow_mode or global_shadow
                triggered = False
                outcome = ""
                matched_id = ""
                if getattr(rule, "always", False):
                    triggered = True
                    outcome = f"HITL approval required: Tool '{req.tool}' requires human approval"
                    matched_id = f"hitl_rules: always '{rule.tool}'"
                elif getattr(rule, "min_risk_score", None) is not None and ml_eval["risk_score"] >= rule.min_risk_score:
                    triggered = True
                    outcome = f"HITL risk escalation: Risk score {ml_eval['risk_score']} >= {rule.min_risk_score}"
                    matched_id = f"hitl_rules: min_risk_score >= {rule.min_risk_score}"
                elif rule.condition_param:
                    found, val = extract_parameter_value(req.parameters, rule.condition_param)
                    if found and _eval_hitl_condition(rule, val):
                        triggered = True
                        op_desc = f"{rule.operator} {rule.value}" if rule.operator else f"> {rule.greater_than}"
                        outcome = f"HITL approval required: Parameter '{rule.condition_param}' ({val}) matched ({op_desc})"
                        matched_id = f"hitl_rules: '{rule.condition_param}' {op_desc}"

                if triggered:
                    status = "shadow_blocked" if is_shadow else "pending_hitl"
                    final_res = apply_shadow_mode_transformation(
                        RuleResult(status=status, outcome=outcome, matched_rule=matched_id)
                    )
                    break

    # 13. Atomic Rate Limit & Cumulative Budget Enforcement (DB-serialized across threads/workers)
    if not final_res or final_res.status != "blocked":
        from guardwaf_gateway.proxy.quota import QuotaSpec, resolve_gateway_scope_key, try_consume_quota_batch

        quota_specs: List[QuotaSpec] = []
        for rule in rules.rate_limits:
            if _tool_matches(rule.tool, req.tool):
                scope_name = (getattr(rule, "scope", "session") or "session").strip().lower()
                window_seconds = int(getattr(rule, "window_seconds", 60) or 60)
                scope_key = resolve_gateway_scope_key(scope_name, req)
                quota_specs.append(
                    QuotaSpec(
                        kind="rate",
                        quota_key=f"gw:rate:{scope_key}:{req.tool}",
                        tool_name=req.tool,
                        scope=scope_name,
                        window_seconds=window_seconds,
                        limit=float(rule.max_calls_per_minute),
                        increment=1.0,
                        shadow=bool(rule.shadow_mode or global_shadow),
                        matched_rule=f"rate_limits: max {rule.max_calls_per_minute}/{window_seconds}s ({scope_name})",
                    )
                )

        for rule in getattr(rules, "budget_limits", []):
            if _tool_matches(rule.tool, req.tool):
                found, val = extract_parameter_value(req.parameters, rule.param_name)
                if found and isinstance(val, (int, float)) and not isinstance(val, bool) and val >= 0:
                    scope_name = (getattr(rule, "scope", "session") or "session").strip().lower()
                    window_seconds = int(getattr(rule, "window_seconds", 3600) or 3600)
                    scope_key = resolve_gateway_scope_key(scope_name, req)
                    quota_specs.append(
                        QuotaSpec(
                            kind="budget",
                            quota_key=f"gw:budget:{scope_key}:{req.tool}:{rule.param_name}",
                            tool_name=req.tool,
                            scope=scope_name,
                            window_seconds=window_seconds,
                            limit=float(rule.max_total),
                            increment=float(val),
                            shadow=bool(rule.shadow_mode or global_shadow),
                            param_name=rule.param_name,
                            matched_rule=f"budget_limits: max_total {rule.max_total}/{window_seconds}s ({scope_name})",
                        )
                    )

        if quota_specs:
            # If pending_hitl already matched, check limits read-only so over-budget/throttled calls block without queuing,
            # while valid HITL calls suspend without prematurely deducting budget.
            is_pending_hitl = bool(final_res and final_res.status == "pending_hitl")
            quota_res = try_consume_quota_batch(db, quota_specs, req, consume=not is_pending_hitl)
            if quota_res:
                transformed = apply_shadow_mode_transformation(quota_res)
                if transformed.status == "blocked":
                    final_res = transformed
                elif not final_res:
                    final_res = transformed

    # 14. Final Allow Fallback
    if not final_res:
        final_res = RuleResult(status="allowed", outcome="Clear", matched_rule=None)

    final_res.risk_score = ml_eval["risk_score"]
    final_res.risk_level = ml_eval["risk_level"]
    final_res.entropy = ml_eval["entropy"]
    final_res.owasp_code = ml_eval["primary_owasp_code"]
    final_res.risk_factors = ml_eval["risk_factors"]

    return final_res
