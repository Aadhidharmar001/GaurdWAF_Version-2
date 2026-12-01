"""
Core Python Function Decorator (@protect) for Synchronous and Asynchronous Tools.
Enforces deterministic runtime policy checks, threat shields, identity authority boundaries,
budget/circuit-breaker accounting, and registers tools for HITL resume execution.
"""

import asyncio
import functools
import inspect
import time
import uuid
from typing import Any, Callable, Optional, Tuple

from guardwaf.core.canonical import compute_parameter_digest
from guardwaf.core.models import ActionIntent, RuleResult, SessionContext
from guardwaf.exceptions import GuardWAFHITLRequiredError, GuardWAFSecurityError
from guardwaf.sdk.client import GuardWAF
from guardwaf.sdk.context import get_current_execution_context, get_current_session
from guardwaf.telemetry.events import TelemetryEvent


def _evaluate_pre_execution(
    func: Callable,
    target_name: str,
    agent_id: str,
    client: Optional[GuardWAF],
    args: tuple,
    kwargs: dict,
) -> Tuple[inspect.BoundArguments, RuleResult]:
    """Shared pre-execution authorization & telemetry pipeline for sync and async tools."""
    active_client = client or GuardWAF.get_default_instance()
    if not active_client:
        raise RuntimeError("GuardWAF client is not initialized. Initialize GuardWAF() first.")

    active_client.register_tool(target_name, func)

    start_time = time.time()
    sig = inspect.signature(func)
    bound_args = sig.bind(*args, **kwargs)
    bound_args.apply_defaults()
    params = {}
    for p_name, p_obj in sig.parameters.items():
        if p_name not in bound_args.arguments:
            continue
        val = bound_args.arguments[p_name]
        if p_obj.kind == inspect.Parameter.VAR_KEYWORD and isinstance(val, dict):
            params.update(val)
        else:
            params[p_name] = val

    param_digest = compute_parameter_digest(params)

    exec_ctx = get_current_execution_context()
    session_ctx = get_current_session()
    if session_ctx is None:
        session_ctx = SessionContext(session_id="default_session")
    session_id = session_ctx.session_id
    effective_agent_id = exec_ctx.agent.agent_id if (exec_ctx and exec_ctx.agent) else agent_id
    effective_tenant_id = exec_ctx.tenant_id if exec_ctx else "default"

    if hasattr(active_client, "revocation_client") and active_client.revocation_client:
        active_client.revocation_client.check_kill_switch_local(effective_tenant_id, effective_agent_id)

    active_client.authority_evaluator.evaluate_authority(exec_ctx, target_name, params)

    intent = ActionIntent(
        intent_id=f"intent_{uuid.uuid4().hex[:10]}",
        agent_id=effective_agent_id,
        tool_name=target_name,
        parameters=params,
        parameter_digest=param_digest,
        session_context=session_ctx,
    )

    eval_res = active_client.evaluator.evaluate(intent)
    latency_ms = round((time.time() - start_time) * 1000, 2)

    event = TelemetryEvent(
        event_type="ACTION_PENDING"
        if eval_res.status == "pending_hitl"
        else ("ACTION_BLOCKED" if eval_res.status == "blocked" else "ACTION_ALLOWED"),
        event_id=f"evt_{uuid.uuid4().hex[:10]}",
        principal_id=exec_ctx.principal.principal_id if (exec_ctx and exec_ctx.principal) else None,
        agent_id=effective_agent_id,
        tenant_id=effective_tenant_id,
        authority_id=exec_ctx.authority.authority_id if (exec_ctx and exec_ctx.authority) else None,
        authentication_method=exec_ctx.principal.authentication_method if (exec_ctx and exec_ctx.principal) else "unverified",
        session_id=session_id,
        tool_name=target_name,
        parameters=params,
        parameter_digest=param_digest,
        status=eval_res.status,
        outcome=eval_res.outcome,
        matched_rule=eval_res.matched_rule,
        hitl_id=eval_res.hitl_id,
        pending_action_id=eval_res.pending_action.pending_action_id if eval_res.pending_action else None,
        latency_ms=latency_ms,
    )

    if eval_res.status == "blocked":
        active_client.telemetry.emit(event)
        raise GuardWAFSecurityError(
            message=f"Action '{target_name}' blocked by GuardWAF policy: {eval_res.outcome}",
            tool_name=target_name,
            matched_rule=eval_res.matched_rule,
            details={
                "status": eval_res.status,
                "risk_level": eval_res.risk_level,
                "risk_score": eval_res.risk_score,
                "owasp_code": eval_res.owasp_code,
            },
        )
    elif eval_res.status == "pending_hitl":
        active_client.telemetry.emit(event)
        pending_id = eval_res.pending_action.pending_action_id if eval_res.pending_action else eval_res.hitl_id
        raise GuardWAFHITLRequiredError(
            message=f"Action '{target_name}' requires Human-in-the-Loop approval: {eval_res.outcome}",
            pending_action_id=pending_id,
            tool_name=target_name,
            approval_token=eval_res.hitl_approval_token,
            hitl_id=pending_id,
            details={"status": eval_res.status, "risk_score": eval_res.risk_score},
        )

    del_auth_id = exec_ctx.authority.authority_id if (exec_ctx and exec_ctx.authority) else None
    grant = active_client.signer.issue_grant(intent, delegated_authority_id=del_auth_id)
    event.grant_id = grant.grant_id
    active_client.telemetry.emit(event)

    active_client.evaluator.record_execution(intent, eval_res.status)
    return bound_args, eval_res


def _apply_redaction_if_needed(bound_args: inspect.BoundArguments, eval_res: RuleResult, args: tuple, kwargs: dict):
    if eval_res.redacted_parameters is None:
        return args, kwargs
    var_kw_param = next(
        (n for n, p in bound_args.signature.parameters.items() if p.kind == inspect.Parameter.VAR_KEYWORD),
        None,
    )
    for k, v in eval_res.redacted_parameters.items():
        if k in bound_args.arguments and k != var_kw_param:
            bound_args.arguments[k] = v
        elif var_kw_param and isinstance(bound_args.arguments.get(var_kw_param), dict):
            bound_args.arguments[var_kw_param][k] = v
    return bound_args.args, bound_args.kwargs


def protect(
    func_or_tool_name: Any = None,
    tool_name: Optional[str] = None,
    agent_id: str = "default_agent",
    client: Optional[GuardWAF] = None,
):
    """
    Decorator for wrapping Python tool functions with GuardWAF runtime execution protection.
    Supports both bare (`@protect` / `@waf.protect`) and parameterized (`@protect(tool_name="...")`) usage.
    Registers tool execution bodies with the GuardWAF client for HITL resume.
    """
    direct_func: Optional[Callable] = None
    resolved_tool_name = tool_name

    if callable(func_or_tool_name):
        direct_func = func_or_tool_name
    elif isinstance(func_or_tool_name, str) and resolved_tool_name is None:
        resolved_tool_name = func_or_tool_name

    def decorator(func: Callable) -> Callable:
        target_name = resolved_tool_name or func.__name__

        gw_client = client or GuardWAF.get_default_instance()
        if gw_client:
            gw_client.register_tool(target_name, func)

        if asyncio.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args, **kwargs) -> Any:
                bound_args, eval_res = _evaluate_pre_execution(func, target_name, agent_id, client, args, kwargs)
                call_args, call_kwargs = _apply_redaction_if_needed(bound_args, eval_res, args, kwargs)
                return await func(*call_args, **call_kwargs)

            if hasattr(async_wrapper, "__wrapped__"):
                delattr(async_wrapper, "__wrapped__")
            async_wrapper._guardwaf_raw_func = func

            return async_wrapper

        else:

            @functools.wraps(func)
            def sync_wrapper(*args, **kwargs) -> Any:
                bound_args, eval_res = _evaluate_pre_execution(func, target_name, agent_id, client, args, kwargs)
                call_args, call_kwargs = _apply_redaction_if_needed(bound_args, eval_res, args, kwargs)
                return func(*call_args, **call_kwargs)

            if hasattr(sync_wrapper, "__wrapped__"):
                delattr(sync_wrapper, "__wrapped__")
            sync_wrapper._guardwaf_raw_func = func

            return sync_wrapper

    if direct_func is not None:
        return decorator(direct_func)

    return decorator
