"""
Master In-Process Rule Evaluator.
Evaluates ActionIntent against PolicyConfig using pluggable StateStore.
Enforces Circuit Breakers, Role RBAC, Parameter Schemas, Rate Limits, Sequences (with TTL),
Bulk & Negative Bounds, Cumulative Budgets, Data Scope, Egress Controls, Blocklists,
Built-in Threat Shields, Risk Escalation, HITL Suspension, and Default Deny.
"""

from __future__ import annotations

import fnmatch
import hashlib
import math
import re
import threading
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from guardwaf.core.canonical import canonicalize_parameters
from guardwaf.core.models import (
    ActionIntent,
    ActionState,
    HITLRule,
    PendingAction,
    PolicyConfig,
    RuleResult,
)
from guardwaf.engine.risk_engine import ThreatRiskEvaluator
from guardwaf.hitl.tokens import HITLTokenManager
from guardwaf.shields import (
    SHIELD_REGISTRY,
    ShieldFinding,
    check_url_egress,
    redact_dlp_findings_in_params,
)
from guardwaf.shields.base import (
    extract_parameter_value,
    iter_matching_values,
    iter_parameter_strings,
)
from guardwaf.state.base import StateStore
from guardwaf.state.memory import MemoryStateStore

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


def _resolve_scope_key(scope: str, intent: ActionIntent, session_id: str) -> str:
    s = (scope or "session").lower()
    if s == "agent":
        return f"agent:{intent.agent_id}"
    if s == "tenant":
        tenant = intent.session_context.tenant_id if intent.session_context else "default"
        return f"tenant:{tenant}"
    if s == "global":
        return "global"
    return session_id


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


class ActionEvaluator:
    def __init__(
        self,
        policy: PolicyConfig,
        state_store: Optional[StateStore] = None,
        hitl_token_mgr: Optional[HITLTokenManager] = None,
    ):
        self.policy = policy
        self.state_store = state_store or MemoryStateStore()
        self.hitl_token_mgr = hitl_token_mgr or HITLTokenManager()
        self._consume_track_lock = threading.Lock()
        self._consumed_intents: Dict[str, Tuple[Set[Tuple[str, str]], Set[Tuple[str, str, str]]]] = {}

    def _create_pending_action(
        self,
        intent: ActionIntent,
        session_id: str,
        principal_id: Optional[str],
        matched_rule: str,
        outcome: str,
        risk_eval: Dict[str, Any],
    ) -> RuleResult:
        pending_id = f"pa_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=600)
        canon_params = canonicalize_parameters(intent.parameters)
        intent_digest = hashlib.sha256(intent.model_dump_json().encode("utf-8")).hexdigest()

        tenant_id = (
            intent.session_context.tenant_id
            if (intent.session_context and intent.session_context.tenant_id)
            else "default"
        )
        pending_action = PendingAction(
            pending_action_id=pending_id,
            tenant_id=tenant_id,
            agent_id=intent.agent_id,
            delegating_principal=principal_id,
            session_id=session_id,
            tool_name=intent.tool_name,
            canonical_parameters=canon_params,
            parameters=intent.parameters,
            parameter_digest=intent.parameter_digest,
            action_intent_digest=intent_digest,
            policy_decision="pending_hitl",
            matched_rule=matched_rule,
            created_at=now,
            expires_at=expires_at,
            status=ActionState.PENDING,
            idempotency_key=f"idemp_{uuid.uuid4().hex[:12]}",
            approval_token=None,
        )

        self.state_store.save_pending_action(pending_action)

        return RuleResult(
            status="pending_hitl",
            outcome=outcome,
            matched_rule=matched_rule,
            risk_score=risk_eval["risk_score"],
            risk_level=risk_eval["risk_level"],
            entropy=risk_eval["entropy"],
            owasp_code=risk_eval["primary_owasp_code"],
            risk_factors=risk_eval["risk_factors"],
            hitl_id=pending_id,
            hitl_approval_token=None,
            pending_action=pending_action,
        )

    def _finalize_block(
        self,
        intent: ActionIntent,
        session_id: str,
        outcome: str,
        matched_rule: str,
        is_shadow: bool,
        findings: Optional[List[ShieldFinding]] = None,
        risk_score_floor: float = 75.0,
    ) -> RuleResult:
        risk_eval = ThreatRiskEvaluator.evaluate(
            tool_name=intent.tool_name,
            parameters=intent.parameters,
            session_context=intent.session_context,
            matched_rule=matched_rule,
            precomputed_findings=findings,
            run_all_shields_for_telemetry=findings is None,
        )
        final_score = max(risk_eval["risk_score"], risk_score_floor)
        final_level = "CRITICAL" if final_score >= 75.0 else risk_eval["risk_level"]

        if not is_shadow:
            cb = getattr(self.policy.rules, "circuit_breaker", None)
            if cb and cb.enabled:
                cb_scope = _resolve_scope_key(cb.scope, intent, session_id)
                self.state_store.record_block_event(cb_scope, intent.tool_name, matched_rule)
                stats = self.state_store.get_circuit_breaker_stats(cb_scope, cb.window_seconds)
                if (
                    stats["consecutive_blocks"] >= cb.max_consecutive_blocks
                    or stats["window_blocks"] >= cb.max_blocks_in_window
                ):
                    self.state_store.trip_circuit_breaker(cb_scope, cb.cooldown_seconds)

        status = "shadow_blocked" if is_shadow else "blocked"
        return RuleResult(
            status=status,
            outcome=outcome,
            matched_rule=matched_rule,
            risk_score=final_score,
            risk_level=final_level,
            entropy=risk_eval["entropy"],
            owasp_code=risk_eval["primary_owasp_code"],
            risk_factors=risk_eval["risk_factors"],
        )

    def _rollback_quota_ops(self, rollback_ops: List[Tuple[Any, ...]]) -> None:
        for op in reversed(rollback_ops):
            try:
                if op[0] == "rate":
                    self.state_store.refund_rate_limit_record(op[1], op[2], op[3])
                elif op[0] == "budget":
                    self.state_store.refund_budget_record(op[1], op[2], op[3], op[4], op[5])
            except Exception:
                pass

    def _consume_quotas_atomically(
        self,
        intent: ActionIntent,
        session_id: str,
        global_shadow: bool,
        consume: bool = True,
    ) -> Optional[RuleResult]:
        """Atomically validates and (when consume=True) reserves rate and cumulative budget quotas."""
        rules = self.policy.rules
        rate_groups: Dict[Tuple[str, str], List[Tuple[Any, int, int, bool]]] = defaultdict(list)
        for rule in rules.rate_limits:
            if _tool_matches(rule.tool, intent.tool_name):
                r_scope = _resolve_scope_key(getattr(rule, "scope", "session"), intent, session_id)
                is_shadow = bool(rule.shadow_mode or global_shadow)
                rate_groups[(r_scope, intent.tool_name)].append(
                    (rule, int(rule.max_calls), int(rule.window_seconds), is_shadow)
                )

        budget_groups: Dict[Tuple[str, str, str, float], List[Tuple[Any, float, int, bool]]] = defaultdict(list)
        for rule in getattr(rules, "budget_limits", []):
            if _tool_matches(rule.tool, intent.tool_name):
                found, val = extract_parameter_value(intent.parameters, rule.param_name)
                if found and isinstance(val, (int, float)) and not isinstance(val, bool) and val >= 0:
                    b_scope = _resolve_scope_key(rule.scope, intent, session_id)
                    is_shadow = bool(rule.shadow_mode or global_shadow)
                    budget_groups[(b_scope, intent.tool_name, rule.param_name, float(val))].append(
                        (rule, float(rule.max_total), int(rule.window_seconds), is_shadow)
                    )

        if not rate_groups and not budget_groups:
            return None

        if not consume:
            for (r_scope, t_name), items in rate_groups.items():
                for rule, max_c, win_s, is_shadow in items:
                    cnt = self.state_store.get_tool_call_count(r_scope, t_name, win_s)
                    if cnt >= max_c:
                        return self._finalize_block(
                            intent,
                            session_id,
                            f"Rate Limit Exceeded: Max {max_c} calls in {win_s}s for tool '{t_name}' (Current: {cnt})",
                            f"rate_limits: max {max_c}/{win_s}s",
                            is_shadow,
                            risk_score_floor=75.0,
                        )
            for (b_scope, t_name, p_name, val), items in budget_groups.items():
                for rule, max_tot, win_s, is_shadow in items:
                    used = self.state_store.get_budget_usage(b_scope, t_name, p_name, win_s)
                    if used + val > max_tot + 1e-9:
                        return self._finalize_block(
                            intent,
                            session_id,
                            f"Cumulative Budget Exceeded: Tool '{t_name}' parameter '{p_name}' "
                            f"({used} used + {val} requested > {max_tot} max in {win_s}s)",
                            f"budget_limits: max_total {max_tot}/{win_s}s",
                            is_shadow,
                            risk_score_floor=80.0,
                        )
            return None

        rollback_ops: List[Tuple[Any, ...]] = []
        consumed_rate: Set[Tuple[str, str]] = set()
        consumed_budget: Set[Tuple[str, str, str]] = set()
        shadow_block_res: Optional[RuleResult] = None

        for (r_scope, t_name), items in rate_groups.items():
            non_shadow_limits = [(max_c, win_s) for _, max_c, win_s, is_sh in items if not is_sh]
            shadow_limits = [(max_c, win_s) for _, max_c, win_s, is_sh in items if is_sh]
            rec_id = f"rc_{uuid.uuid4().hex}"
            if non_shadow_limits:
                ok, cnt, failed = self.state_store.try_consume_rate_limits(
                    r_scope, t_name, non_shadow_limits, status="allowed", record_id=rec_id
                )
                if not ok:
                    self._rollback_quota_ops(rollback_ops)
                    max_c, win_s = failed or non_shadow_limits[0]
                    return self._finalize_block(
                        intent,
                        session_id,
                        f"Rate Limit Exceeded: Max {max_c} calls in {win_s}s for tool '{t_name}' (Current: {cnt})",
                        f"rate_limits: max {max_c}/{win_s}s",
                        False,
                        risk_score_floor=75.0,
                    )
                rollback_ops.append(("rate", r_scope, t_name, rec_id))
                consumed_rate.add((r_scope, t_name))
                for _, max_c, win_s, _ in shadow_limits:
                    if cnt - 1 >= max_c and shadow_block_res is None:
                        shadow_block_res = self._finalize_block(
                            intent,
                            session_id,
                            f"Rate Limit Exceeded: Max {max_c} calls in {win_s}s for tool '{t_name}' (Current: {cnt - 1})",
                            f"rate_limits: max {max_c}/{win_s}s",
                            True,
                            risk_score_floor=75.0,
                        )
            else:
                exceeded_spec: Optional[Tuple[int, int, int]] = None
                for _, max_c, win_s, _ in shadow_limits:
                    cnt = self.state_store.get_tool_call_count(r_scope, t_name, win_s)
                    if cnt >= max_c and exceeded_spec is None:
                        exceeded_spec = (cnt, max_c, win_s)
                rec_status = "shadow_blocked" if exceeded_spec else "allowed"
                self.state_store.try_consume_rate_limits(
                    r_scope, t_name, [], status=rec_status, record_id=rec_id
                )
                rollback_ops.append(("rate", r_scope, t_name, rec_id))
                consumed_rate.add((r_scope, t_name))
                if exceeded_spec and shadow_block_res is None:
                    cnt, max_c, win_s = exceeded_spec
                    shadow_block_res = self._finalize_block(
                        intent,
                        session_id,
                        f"Rate Limit Exceeded: Max {max_c} calls in {win_s}s for tool '{t_name}' (Current: {cnt})",
                        f"rate_limits: max {max_c}/{win_s}s",
                        True,
                        risk_score_floor=75.0,
                    )

        for (b_scope, t_name, p_name, val), items in budget_groups.items():
            non_shadow_limits = [(max_tot, win_s) for _, max_tot, win_s, is_sh in items if not is_sh]
            shadow_limits = [(max_tot, win_s) for _, max_tot, win_s, is_sh in items if is_sh]
            rec_id = f"bg_{uuid.uuid4().hex}"
            if non_shadow_limits:
                ok, used, failed = self.state_store.try_consume_budgets(
                    b_scope, t_name, p_name, val, non_shadow_limits, record_id=rec_id
                )
                if not ok:
                    self._rollback_quota_ops(rollback_ops)
                    max_tot, win_s = failed or non_shadow_limits[0]
                    return self._finalize_block(
                        intent,
                        session_id,
                        f"Cumulative Budget Exceeded: Tool '{t_name}' parameter '{p_name}' "
                        f"({used} used + {val} requested > {max_tot} max in {win_s}s)",
                        f"budget_limits: max_total {max_tot}/{win_s}s",
                        False,
                        risk_score_floor=80.0,
                    )
                rollback_ops.append(("budget", b_scope, t_name, p_name, val, rec_id))
                consumed_budget.add((b_scope, t_name, p_name))
                for _, max_tot, win_s, _ in shadow_limits:
                    if (used - val) + val > max_tot + 1e-9 and shadow_block_res is None:
                        shadow_block_res = self._finalize_block(
                            intent,
                            session_id,
                            f"Cumulative Budget Exceeded: Tool '{t_name}' parameter '{p_name}' "
                            f"({used - val} used + {val} requested > {max_tot} max in {win_s}s)",
                            f"budget_limits: max_total {max_tot}/{win_s}s",
                            True,
                            risk_score_floor=80.0,
                        )
            else:
                exceeded_b: Optional[Tuple[float, float, int]] = None
                for _, max_tot, win_s, _ in shadow_limits:
                    used = self.state_store.get_budget_usage(b_scope, t_name, p_name, win_s)
                    if used + val > max_tot + 1e-9 and exceeded_b is None:
                        exceeded_b = (used, max_tot, win_s)
                self.state_store.try_consume_budgets(
                    b_scope, t_name, p_name, val, [], record_id=rec_id
                )
                rollback_ops.append(("budget", b_scope, t_name, p_name, val, rec_id))
                consumed_budget.add((b_scope, t_name, p_name))
                if exceeded_b and shadow_block_res is None:
                    used, max_tot, win_s = exceeded_b
                    shadow_block_res = self._finalize_block(
                        intent,
                        session_id,
                        f"Cumulative Budget Exceeded: Tool '{t_name}' parameter '{p_name}' "
                        f"({used} used + {val} requested > {max_tot} max in {win_s}s)",
                        f"budget_limits: max_total {max_tot}/{win_s}s",
                        True,
                        risk_score_floor=80.0,
                    )

        with self._consume_track_lock:
            if len(self._consumed_intents) > 4096:
                self._consumed_intents.clear()
            self._consumed_intents[intent.intent_id] = (consumed_rate, consumed_budget)

        return shadow_block_res

    def record_execution(self, intent: ActionIntent, status: str = "allowed") -> None:
        """Records successful/shadow tool execution state (rate limits, sequence, budgets, circuit breaker reset)."""
        session_id = intent.session_context.session_id if intent.session_context else "default_session"
        with self._consume_track_lock:
            already_rate, already_budget = self._consumed_intents.pop(intent.intent_id, (set(), set()))

        rate_scopes_recorded: Set[Tuple[str, str]] = set(already_rate)
        matched_rate_rules = [r for r in self.policy.rules.rate_limits if _tool_matches(r.tool, intent.tool_name)]
        if matched_rate_rules:
            for rule in matched_rate_rules:
                r_scope = _resolve_scope_key(getattr(rule, "scope", "session"), intent, session_id)
                rk = (r_scope, intent.tool_name)
                if rk not in rate_scopes_recorded:
                    self.state_store.record_tool_call(r_scope, intent.tool_name, status)
                    rate_scopes_recorded.add(rk)
        elif (session_id, intent.tool_name) not in rate_scopes_recorded:
            self.state_store.record_tool_call(session_id, intent.tool_name, status)

        self.state_store.record_sequence_state(session_id, intent.tool_name)

        cb = getattr(self.policy.rules, "circuit_breaker", None)
        if cb and cb.enabled and status == "allowed":
            cb_scope = _resolve_scope_key(cb.scope, intent, session_id)
            self.state_store.record_allow_event(cb_scope)

        budget_keys_recorded: Set[Tuple[str, str, str]] = set(already_budget)
        for rule in getattr(self.policy.rules, "budget_limits", []):
            if _tool_matches(rule.tool, intent.tool_name):
                found, val = extract_parameter_value(intent.parameters, rule.param_name)
                if found and isinstance(val, (int, float)) and not isinstance(val, bool) and val > 0:
                    b_scope = _resolve_scope_key(rule.scope, intent, session_id)
                    bk = (b_scope, intent.tool_name, rule.param_name)
                    if bk not in budget_keys_recorded:
                        self.state_store.record_budget_usage(b_scope, intent.tool_name, rule.param_name, float(val))
                        budget_keys_recorded.add(bk)

    def evaluate(self, intent: ActionIntent, consume: bool = True) -> RuleResult:
        global_shadow = self.policy.shadow_mode
        rules = self.policy.rules
        session_id = intent.session_context.session_id if intent.session_context else "default_session"
        principal_id = intent.session_context.principal_id if intent.session_context else None

        # 0. Circuit Breaker Check
        cb = getattr(rules, "circuit_breaker", None)
        if cb and cb.enabled:
            cb_scope = _resolve_scope_key(cb.scope, intent, session_id)
            stats = self.state_store.get_circuit_breaker_stats(cb_scope, cb.window_seconds)
            if stats.get("tripped_until"):
                return RuleResult(
                    status="shadow_blocked" if global_shadow else "blocked",
                    outcome=(
                        f"Circuit Breaker Tripped: Scope '{cb_scope}' quarantined after repeated policy violations "
                        f"({stats['consecutive_blocks']} consecutive / {stats['window_blocks']} in {cb.window_seconds}s)"
                    ),
                    matched_rule="circuit_breaker: quarantined",
                    risk_score=95.0,
                    risk_level="CRITICAL",
                    owasp_code="LLM10",
                )

        # 1. Tool-Level Role Permissions (RBAC)
        for rule in getattr(rules, "role_permissions", []):
            if _tool_matches(rule.tool, intent.tool_name):
                role = intent.session_context.user_role if intent.session_context else None
                is_shadow = rule.shadow_mode or global_shadow
                if rule.require_role and not role:
                    return self._finalize_block(
                        intent,
                        session_id,
                        f"Role Authorization Failed: Tool '{intent.tool_name}' requires an authenticated user_role",
                        f"role_permissions: role required for '{rule.tool}'",
                        is_shadow,
                        risk_score_floor=85.0,
                    )
                if role and rule.denied_roles and role in rule.denied_roles:
                    return self._finalize_block(
                        intent,
                        session_id,
                        f"Role Denied: Role '{role}' is forbidden from invoking '{intent.tool_name}'",
                        f"role_permissions: denied_role '{role}'",
                        is_shadow,
                        risk_score_floor=90.0,
                    )
                if rule.allowed_roles and role not in rule.allowed_roles:
                    return self._finalize_block(
                        intent,
                        session_id,
                        f"Role Unauthorized: Role '{role}' not in allowed_roles {rule.allowed_roles} for '{intent.tool_name}'",
                        f"role_permissions: allowed_roles check for '{rule.tool}'",
                        is_shadow,
                        risk_score_floor=85.0,
                    )

        # 2. Strict Parameter Schema Validation
        for rule in getattr(rules, "parameter_schemas", []):
            if _tool_matches(rule.tool, intent.tool_name):
                is_shadow = rule.shadow_mode or global_shadow
                for req_p in rule.required_params:
                    found, val = extract_parameter_value(intent.parameters, req_p)
                    if not found or val is None:
                        return self._finalize_block(
                            intent,
                            session_id,
                            f"Schema Violation: Missing required parameter '{req_p}' for tool '{intent.tool_name}'",
                            f"parameter_schemas: required '{req_p}'",
                            is_shadow,
                            risk_score_floor=70.0,
                        )

                if rule.reject_unknown_params and rule.allowed_params is not None:
                    allowed_set = set(rule.allowed_params)
                    unknown = [k for k in intent.parameters.keys() if k not in allowed_set]
                    if unknown:
                        return self._finalize_block(
                            intent,
                            session_id,
                            f"Schema Violation: Unexpected parameter(s) {unknown} rejected by strict schema",
                            "parameter_schemas: reject_unknown_params",
                            is_shadow,
                            risk_score_floor=80.0,
                        )

                for pname, expected_type in rule.param_types.items():
                    found, val = extract_parameter_value(intent.parameters, pname)
                    if found and val is not None:
                        checker = _TYPE_CHECKERS.get(expected_type.lower())
                        if checker and not checker(val):
                            return self._finalize_block(
                                intent,
                                session_id,
                                f"Schema Type Violation: Parameter '{pname}' expected type '{expected_type}', got '{type(val).__name__}'",
                                f"parameter_schemas: type '{pname}:{expected_type}'",
                                is_shadow,
                                risk_score_floor=75.0,
                            )

                for pname, allowed_vals in rule.allowed_values.items():
                    found, val = extract_parameter_value(intent.parameters, pname)
                    if found and val not in allowed_vals:
                        return self._finalize_block(
                            intent,
                            session_id,
                            f"Schema Enum Violation: Parameter '{pname}' value '{val}' not in allowed values {allowed_vals}",
                            f"parameter_schemas: allowed_values '{pname}'",
                            is_shadow,
                            risk_score_floor=80.0,
                        )

                for pname, min_len in rule.min_length.items():
                    found, val = extract_parameter_value(intent.parameters, pname)
                    if found and isinstance(val, (str, list, dict)) and len(val) < min_len:
                        return self._finalize_block(
                            intent,
                            session_id,
                            f"Schema Length Violation: Parameter '{pname}' length {len(val)} < min_length {min_len}",
                            f"parameter_schemas: min_length '{pname}'",
                            is_shadow,
                            risk_score_floor=65.0,
                        )

                for pname, max_len in rule.max_length.items():
                    found, val = extract_parameter_value(intent.parameters, pname)
                    if found and isinstance(val, (str, list, dict)) and len(val) > max_len:
                        return self._finalize_block(
                            intent,
                            session_id,
                            f"Schema Length Violation: Parameter '{pname}' length {len(val)} > max_length {max_len}",
                            f"parameter_schemas: max_length '{pname}'",
                            is_shadow,
                            risk_score_floor=75.0,
                        )

                for pname, pat in rule.patterns.items():
                    found, val = extract_parameter_value(intent.parameters, pname)
                    if found and val is not None and not re.search(pat, str(val)):
                        return self._finalize_block(
                            intent,
                            session_id,
                            f"Schema Format Violation: Parameter '{pname}' failed pattern '{pat}'",
                            f"parameter_schemas: pattern '{pname}'",
                            is_shadow,
                            risk_score_floor=75.0,
                        )

        # 3. Sequence Enforcement Check (Stateless / Read-only pre-quota check)
        for rule in rules.sequences:
            if _tool_matches(rule.tool, intent.tool_name):
                is_shadow = rule.shadow_mode or global_shadow
                max_age = getattr(rule, "max_age_seconds", None)
                for pred in rule.get_predecessors():
                    if not self.state_store.has_executed_predecessor(session_id, pred, max_age_seconds=max_age):
                        ttl_note = f" within last {max_age}s" if max_age else ""
                        return self._finalize_block(
                            intent,
                            session_id,
                            f"Sequence Violation: Tool '{intent.tool_name}' requires prior execution of '{pred}'{ttl_note} in session '{session_id}'",
                            f"sequences: required '{pred}'",
                            is_shadow,
                            risk_score_floor=85.0,
                        )

                for forbid_pred in getattr(rule, "forbidden_predecessors", []):
                    if self.state_store.has_executed_predecessor(session_id, forbid_pred, max_age_seconds=max_age):
                        return self._finalize_block(
                            intent,
                            session_id,
                            f"Sequence Conflict: Tool '{intent.tool_name}' cannot run after '{forbid_pred}' in session '{session_id}'",
                            f"sequences: forbidden_predecessor '{forbid_pred}'",
                            is_shadow,
                            risk_score_floor=85.0,
                        )

        # 5. Bulk Operations Threshold & Strict Numeric Type / Negative Value Check
        for rule in rules.bulk_thresholds:
            if _tool_matches(rule.tool, intent.tool_name):
                is_shadow = rule.shadow_mode or global_shadow
                found, val = extract_parameter_value(intent.parameters, rule.param_name)
                if not found or val is None:
                    return self._finalize_block(
                        intent,
                        session_id,
                        f"Missing Numeric Parameter: Required parameter '{rule.param_name}' is missing or None",
                        f"bulk_thresholds: missing '{rule.param_name}'",
                        is_shadow,
                        risk_score_floor=85.0,
                    )
                if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
                    return self._finalize_block(
                        intent,
                        session_id,
                        f"Invalid Numeric Type: Parameter '{rule.param_name}' expected finite number, got {type(val).__name__}",
                        f"bulk_thresholds: invalid numeric type for '{rule.param_name}'",
                        is_shadow,
                        risk_score_floor=85.0,
                    )
                if not getattr(rule, "allow_negative", False) and val < 0:
                    return self._finalize_block(
                        intent,
                        session_id,
                        f"Negative Value Violation: Parameter '{rule.param_name}' value {val} cannot be negative",
                        f"bulk_thresholds: negative value rejected for '{rule.param_name}'",
                        is_shadow,
                        risk_score_floor=90.0,
                    )

                threshold_reason: Optional[str] = None
                threshold_rule_id: Optional[str] = None
                threshold_floor = 70.0
                if rule.min_value is not None and val < rule.min_value:
                    threshold_reason = f"Minimum Threshold Violation: Parameter '{rule.param_name}' value {val} is below min {rule.min_value}"
                    threshold_rule_id = f"bulk_thresholds: min {rule.min_value} for '{rule.param_name}'"
                    threshold_floor = 75.0
                elif val > rule.max_value:
                    threshold_reason = f"Bulk Threshold Exceeded: Parameter '{rule.param_name}' value {val} exceeds max {rule.max_value}"
                    threshold_rule_id = f"bulk_thresholds: max {rule.max_value} for '{rule.param_name}'"
                    threshold_floor = 70.0

                if threshold_reason and threshold_rule_id:
                    rule_action = getattr(rule, "action", "block")
                    if rule_action == "audit" and not is_shadow:
                        continue
                    if rule_action == "require_hitl" and not is_shadow:
                        risk_eval = ThreatRiskEvaluator.evaluate(
                            intent.tool_name,
                            intent.parameters,
                            intent.session_context,
                            matched_rule=threshold_rule_id,
                        )
                        return self._create_pending_action(
                            intent,
                            session_id,
                            principal_id,
                            matched_rule=threshold_rule_id,
                            outcome=threshold_reason,
                            risk_eval=risk_eval,
                        )
                    return self._finalize_block(
                        intent,
                        session_id,
                        threshold_reason,
                        threshold_rule_id,
                        is_shadow,
                        risk_score_floor=threshold_floor,
                    )

        # 6. Cumulative Budget Strict Numeric & Negative-Value Pre-Check (Atomic consumption occurs post-HITL below)
        for rule in getattr(rules, "budget_limits", []):
            if _tool_matches(rule.tool, intent.tool_name):
                is_shadow = rule.shadow_mode or global_shadow
                found, val = extract_parameter_value(intent.parameters, rule.param_name)
                if not found or val is None:
                    return self._finalize_block(
                        intent,
                        session_id,
                        f"Missing Budget Parameter: Required parameter '{rule.param_name}' is missing or None",
                        f"budget_limits: missing '{rule.param_name}'",
                        is_shadow,
                        risk_score_floor=85.0,
                    )
                if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
                    return self._finalize_block(
                        intent,
                        session_id,
                        f"Invalid Budget Numeric Type: Parameter '{rule.param_name}' expected finite number, got {type(val).__name__}",
                        f"budget_limits: invalid numeric type for '{rule.param_name}'",
                        is_shadow,
                        risk_score_floor=85.0,
                    )
                if val < 0:
                    return self._finalize_block(
                        intent,
                        session_id,
                        f"Negative Budget Violation: Parameter '{rule.param_name}' value {val} cannot be negative",
                        f"budget_limits: negative value rejected for '{rule.param_name}'",
                        is_shadow,
                        risk_score_floor=90.0,
                    )

        # 7. Data Scope & Session Context Check
        for rule in rules.data_scope:
            if _tool_matches(rule.tool, intent.tool_name):
                _, param_val = extract_parameter_value(intent.parameters, rule.param_name)
                is_shadow = rule.shadow_mode or global_shadow

                if intent.session_context and intent.session_context.allowed_scope_ids and param_val is not None:
                    allowed_scope_ids = {str(sid) for sid in intent.session_context.allowed_scope_ids}
                    if str(param_val) not in allowed_scope_ids:
                        return self._finalize_block(
                            intent,
                            session_id,
                            f"Declared Scope Violation: Parameter '{rule.param_name}' value '{param_val}' not in allowed scope {sorted(allowed_scope_ids)}",
                            f"data_scope: allowed_scope check for '{rule.param_name}'",
                            is_shadow,
                            risk_score_floor=85.0,
                        )

                if rule.check_session_customer_id or rule.param_name == "customer_id":
                    if not intent.session_context or not intent.session_context.customer_id:
                        from guardwaf.sdk.context import get_current_execution_context

                        exec_ctx = get_current_execution_context()
                        has_delegated_auth = (
                            exec_ctx
                            and exec_ctx.authority
                            and (
                                "*" in exec_ctx.authority.allowed_actions
                                or intent.tool_name in exec_ctx.authority.allowed_actions
                            )
                        )
                        if not has_delegated_auth and not (intent.session_context and intent.session_context.allowed_scope_ids):
                            return self._finalize_block(
                                intent,
                                session_id,
                                f"Data Scope Violation: Missing required session customer_id context for protected tool '{rule.tool}'",
                                f"data_scope: session customer_id match required for '{rule.param_name}'",
                                is_shadow,
                                risk_score_floor=95.0,
                            )
                    else:
                        session_cust_id = str(intent.session_context.customer_id)
                        target_cust_id = str(param_val) if param_val is not None else None
                        if target_cust_id != session_cust_id:
                            return self._finalize_block(
                                intent,
                                session_id,
                                f"Data Scope Mismatch: Session customer_id '{session_cust_id}' does not match requested data customer_id '{target_cust_id}'",
                                f"data_scope: session customer_id match required for '{rule.param_name}'",
                                is_shadow,
                                risk_score_floor=90.0,
                            )

                if getattr(rule, "allowed_values", None) and param_val is not None:
                    if str(param_val) not in {str(x) for x in rule.allowed_values}:
                        return self._finalize_block(
                            intent,
                            session_id,
                            f"Data Scope Violation: Parameter '{rule.param_name}' value '{param_val}' not in allowed_values",
                            f"data_scope: allowed_values '{rule.param_name}'",
                            is_shadow,
                            risk_score_floor=85.0,
                        )

                if getattr(rule, "blocked_values", None) and param_val is not None:
                    if str(param_val) in {str(x) for x in rule.blocked_values}:
                        return self._finalize_block(
                            intent,
                            session_id,
                            f"Data Scope Violation: Parameter '{rule.param_name}' value '{param_val}' is explicitly blocked",
                            f"data_scope: blocked_values '{rule.param_name}'",
                            is_shadow,
                            risk_score_floor=85.0,
                        )

                if getattr(rule, "pattern", None) and param_val is not None:
                    if re.search(rule.pattern, str(param_val)):
                        if not is_shadow and getattr(rule, "action", "block") == "require_hitl":
                            risk_eval = ThreatRiskEvaluator.evaluate(
                                intent.tool_name,
                                intent.parameters,
                                intent.session_context,
                                matched_rule=f"data_scope: pattern '{rule.pattern}' on '{rule.param_name}'",
                            )
                            return self._create_pending_action(
                                intent,
                                session_id,
                                principal_id,
                                matched_rule=f"data_scope: pattern '{rule.pattern}' on '{rule.param_name}'",
                                outcome=f"Data Scope Pattern Trigger: Parameter '{rule.param_name}' matched pattern '{rule.pattern}'",
                                risk_eval=risk_eval,
                            )
                        return self._finalize_block(
                            intent,
                            session_id,
                            f"Data Scope Pattern Trigger: Parameter '{rule.param_name}' matched pattern '{rule.pattern}'",
                            f"data_scope: pattern '{rule.pattern}' on '{rule.param_name}'",
                            is_shadow,
                            risk_score_floor=85.0,
                        )

        # 8. Egress Rules Check (URLs, Domains, HTTPS, Private IPs, Paths)
        for rule in getattr(rules, "egress_rules", []):
            if _tool_matches(rule.tool, intent.tool_name):
                is_shadow = rule.shadow_mode or global_shadow
                targets = (
                    list(iter_parameter_strings(intent.parameters))
                    if rule.param_name == "*"
                    else [(p, str(v)) for p, v in iter_matching_values(intent.parameters, rule.param_name) if v is not None]
                )
                for p_path, p_str in targets:
                    if "://" in p_str or rule.allowed_domains or rule.blocked_domains:
                        url_candidates = re.findall(r"([a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^\s'\"<>]+)", p_str)
                        if not url_candidates and p_str.strip().startswith(("http", "file", "ftp", "gopher")):
                            url_candidates = [p_str.strip()]
                        for url in url_candidates:
                            violation = check_url_egress(
                                url,
                                allowed_domains=rule.allowed_domains or None,
                                blocked_domains=rule.blocked_domains or None,
                                require_https=rule.require_https,
                                block_private_ips=rule.block_private_ips,
                            )
                            if violation:
                                _, cat, detail = violation
                                return self._finalize_block(
                                    intent,
                                    session_id,
                                    f"Egress Policy Violation ({cat}): {detail}",
                                    f"egress_rules: {cat} on '{p_path}'",
                                    is_shadow,
                                    risk_score_floor=90.0,
                                )

                    if rule.blocked_paths:
                        norm_p = p_str.replace("\\", "/").lower()
                        for bp in rule.blocked_paths:
                            if bp.replace("\\", "/").lower() in norm_p:
                                return self._finalize_block(
                                    intent,
                                    session_id,
                                    f"Path Egress Violation: '{p_path}' matched blocked path '{bp}'",
                                    f"egress_rules: blocked_path '{bp}'",
                                    is_shadow,
                                    risk_score_floor=90.0,
                                )

                    if rule.allowed_paths:
                        norm_p = p_str.replace("\\", "/")
                        if not any(norm_p.startswith(ap.replace("\\", "/")) for ap in rule.allowed_paths):
                            return self._finalize_block(
                                intent,
                                session_id,
                                f"Path Egress Violation: '{p_path}' is outside allowed_paths {rule.allowed_paths}",
                                f"egress_rules: allowed_paths '{p_path}'",
                                is_shadow,
                                risk_score_floor=85.0,
                            )

        # 9. Recursive Parameter Blocklist Check
        for rule in rules.parameter_blocklist:
            if _tool_matches(rule.tool, intent.tool_name):
                is_shadow = rule.shadow_mode or global_shadow
                for p_path, param_val in iter_matching_values(intent.parameters, rule.param_name):
                    if param_val is None:
                        continue
                    val_str = str(param_val)
                    for pattern in rule.blocklist:
                        if re.search(pattern, val_str, re.IGNORECASE):
                            return self._finalize_block(
                                intent,
                                session_id,
                                f"Parameter Blocklist Trigger: Parameter '{p_path}' matched blocked pattern '{pattern}'",
                                f"parameter_blocklist: matched '{pattern}' on '{rule.param_name}'",
                                is_shadow,
                                risk_score_floor=95.0,
                            )

        # 10. Built-in Threat Shields Evaluation
        shield_findings: List[ShieldFinding] = []
        redacted_params: Optional[Dict[str, Any]] = None
        for s_rule in getattr(rules, "shields", []):
            if not s_rule.enabled:
                continue
            if not any(_tool_matches(tp, intent.tool_name) for tp in s_rule.tools):
                continue
            if any(_tool_matches(ep, intent.tool_name) for ep in s_rule.exclude_tools):
                continue

            shield_impl = SHIELD_REGISTRY.get(s_rule.name)
            if not shield_impl:
                continue

            # Filter excluded params from shallow/top-level inspection
            inspect_params = intent.parameters
            if s_rule.exclude_params:
                excluded = set(s_rule.exclude_params)
                inspect_params = {k: v for k, v in intent.parameters.items() if k not in excluded}

            findings = shield_impl.inspect(intent.tool_name, inspect_params, options=s_rule.options)
            if not findings:
                continue

            shield_findings.extend(findings)
            top = findings[0]
            is_shadow = s_rule.shadow_mode or global_shadow
            matched_id = f"shields.{s_rule.name}: {top.category}"

            if s_rule.action == "redact" and s_rule.name == "dlp":
                redacted_params = redact_dlp_findings_in_params(intent.parameters)
                continue
            elif s_rule.action == "audit":
                continue
            elif s_rule.action == "require_hitl" and not is_shadow:
                risk_eval = ThreatRiskEvaluator.evaluate(
                    intent.tool_name,
                    intent.parameters,
                    intent.session_context,
                    matched_rule=matched_id,
                    precomputed_findings=shield_findings,
                    run_all_shields_for_telemetry=False,
                )
                return self._create_pending_action(
                    intent,
                    session_id,
                    principal_id,
                    matched_rule=matched_id,
                    outcome=f"Threat Shield Escalation [{top.shield}]: {top.detail} (param: {top.param_path})",
                    risk_eval=risk_eval,
                )
            else:
                return self._finalize_block(
                    intent,
                    session_id,
                    f"Threat Shield Blocked [{top.shield}/{top.owasp_code}]: {top.detail} (param: '{top.param_path}')",
                    matched_id,
                    is_shadow,
                    findings=shield_findings,
                    risk_score_floor=85.0 if top.severity == "CRITICAL" else 75.0,
                )

        # 11. Compute Risk Score for Conditional Risk Escalation & Observability
        risk_eval = ThreatRiskEvaluator.evaluate(
            tool_name=intent.tool_name,
            parameters=intent.parameters,
            session_context=intent.session_context,
            matched_rule=None,
            precomputed_findings=shield_findings if getattr(rules, "shields", None) else None,
            run_all_shields_for_telemetry=not bool(getattr(rules, "shields", None)),
        )

        # 12. Default Deny Check for unconfigured tools (Enforces Deny-by-Default before HITL/quota consumption)
        default_deny = getattr(self.policy, "default_deny", True)
        default_action = getattr(self.policy, "default_action", "block" if default_deny else "allow")
        if default_deny and default_action == "block":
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
                    + list(rules.hitl_rules)
                )
            ]
            for s in rules.sequences:
                configured_patterns.extend(s.get_predecessors())
            if hasattr(rules, "allowed_tools") and rules.allowed_tools:
                configured_patterns.extend(rules.allowed_tools)

            if not any(_tool_matches(pat, intent.tool_name) for pat in configured_patterns):
                return self._finalize_block(
                    intent,
                    session_id,
                    f"Default Deny: Tool '{intent.tool_name}' is not permitted by policy.",
                    "default_deny: unconfigured_tool",
                    global_shadow,
                    risk_score_floor=80.0,
                )

        # 13. HITL Rules Check (Threshold, General Operators, Always, & Risk Escalation)
        for rule in rules.hitl_rules:
            if _tool_matches(rule.tool, intent.tool_name):
                is_shadow = rule.shadow_mode or global_shadow
                triggered = False
                trigger_reason = ""
                matched_id = ""

                if getattr(rule, "always", False):
                    triggered = True
                    trigger_reason = f"HITL Approval Required: Tool '{intent.tool_name}' always requires human approval"
                    matched_id = f"hitl_rules: always for '{rule.tool}'"
                elif getattr(rule, "min_risk_score", None) is not None and risk_eval["risk_score"] >= rule.min_risk_score:
                    triggered = True
                    trigger_reason = (
                        f"HITL Risk Escalation: Risk score {risk_eval['risk_score']} >= threshold {rule.min_risk_score}"
                    )
                    matched_id = f"hitl_rules: min_risk_score >= {rule.min_risk_score}"
                elif rule.condition_param:
                    found, val = extract_parameter_value(intent.parameters, rule.condition_param)
                    if found and _eval_hitl_condition(rule, val):
                        triggered = True
                        op_desc = f"{rule.operator} {rule.value}" if rule.operator else f"> {rule.greater_than}"
                        trigger_reason = (
                            f"HITL Approval Required: Parameter '{rule.condition_param}' ({val}) matched condition ({op_desc})"
                        )
                        matched_id = f"hitl_rules: '{rule.condition_param}' {op_desc}"

                if triggered:
                    quota_pre = self._consume_quotas_atomically(
                        intent, session_id, global_shadow, consume=bool(is_shadow and consume)
                    )
                    if quota_pre is not None and quota_pre.status == "blocked":
                        return quota_pre
                    if is_shadow:
                        return RuleResult(
                            status="shadow_blocked",
                            outcome=trigger_reason,
                            matched_rule=matched_id,
                            risk_score=max(risk_eval["risk_score"], 60.0),
                            risk_level=risk_eval["risk_level"],
                            entropy=risk_eval["entropy"],
                            owasp_code=risk_eval["primary_owasp_code"],
                            risk_factors=risk_eval["risk_factors"],
                        )
                    return self._create_pending_action(
                        intent,
                        session_id,
                        principal_id,
                        matched_rule=matched_id,
                        outcome=trigger_reason,
                        risk_eval=risk_eval,
                    )

        # 14. Atomic Rate Limit & Cumulative Budget Consumption (CRIT-04)
        quota_res = self._consume_quotas_atomically(intent, session_id, global_shadow, consume=consume)
        if quota_res is not None:
            return quota_res

        return RuleResult(
            status="allowed",
            outcome="Action Permitted by Policy.",
            matched_rule=None,
            risk_score=risk_eval["risk_score"],
            risk_level=risk_eval["risk_level"],
            entropy=risk_eval["entropy"],
            owasp_code=risk_eval["primary_owasp_code"],
            risk_factors=risk_eval["risk_factors"],
            redacted_parameters=redacted_params,
        )
