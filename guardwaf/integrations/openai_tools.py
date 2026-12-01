"""
OpenAI & Anthropic Tool-Calling Integration for GuardWAF.
Safely parses LLM tool_calls / tool_use payloads, enforces pre-execution GuardWAF
policies and threat shields, and returns clean results or structured safety feedback.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, Optional, Tuple

from guardwaf.exceptions import GuardWAFHITLRequiredError, GuardWAFSecurityError
from guardwaf.integrations.base import BaseFrameworkAdapter
from guardwaf.sdk.client import GuardWAF


def _extract_tool_call_fields(tool_call: Any) -> Tuple[str, Dict[str, Any]]:
    """
    Normalizes tool call objects/dicts from:
    - OpenAI ChatCompletionMessageToolCall (`tool_call.function.name`, `tool_call.function.arguments`)
    - OpenAI Responses API (`tool_call.name`, `tool_call.arguments`)
    - Anthropic `tool_use` block (`{"type": "tool_use", "name": ..., "input": ...}`)
    - Plain dicts (`{"name": ..., "arguments": ...}` or `{"tool": ..., "parameters": ...}`)
    """
    if isinstance(tool_call, dict):
        if "function" in tool_call and isinstance(tool_call["function"], dict):
            name = tool_call["function"]["name"]
            raw_args = tool_call["function"].get("arguments", {})
        elif "input" in tool_call and "name" in tool_call:
            name = tool_call["name"]
            raw_args = tool_call["input"]
        elif "tool" in tool_call:
            name = tool_call["tool"]
            raw_args = tool_call.get("parameters", tool_call.get("arguments", {}))
        else:
            name = tool_call["name"]
            raw_args = tool_call.get("arguments", {})
    else:
        if hasattr(tool_call, "function"):
            name = tool_call.function.name
            raw_args = getattr(tool_call.function, "arguments", {})
        elif hasattr(tool_call, "input"):
            name = tool_call.name
            raw_args = tool_call.input
        else:
            name = tool_call.name
            raw_args = getattr(tool_call, "arguments", {})

    if isinstance(raw_args, str):
        raw_args = raw_args.strip()
        params = json.loads(raw_args) if raw_args else {}
    elif isinstance(raw_args, dict):
        params = raw_args
    else:
        params = {}

    if not isinstance(params, dict):
        raise ValueError("Tool call arguments must deserialize to a JSON object.")

    return name, params


class OpenAIToolGuard(BaseFrameworkAdapter):
    """
    Pre-execution firewall runner for OpenAI & Anthropic function/tool calls.
    """

    def __init__(self, waf: GuardWAF, tool_registry: Optional[Dict[str, Callable]] = None):
        super().__init__(waf=waf, protocol_name="openai_tools")
        self.tool_registry: Dict[str, Callable] = dict(tool_registry or {})

    def register(self, tool_name: str, func: Callable) -> None:
        self.tool_registry[tool_name] = func
        self.waf.register_tool(tool_name, func)

    def wrap_tool(self, tool: Callable, tool_name: Optional[str] = None) -> Callable:
        t_name = tool_name or getattr(tool, "__name__", "openai_tool")
        self.register(t_name, tool)

        def _guarded(**kwargs):
            return self.execute_tool_call(
                {"name": t_name, "arguments": kwargs},
                raise_on_block=True,
            )

        return _guarded

    def execute_tool_call(
        self,
        tool_call: Any,
        *,
        tenant_id: str = "default",
        agent_id: str = "openai_agent",
        session_id: str = "sess_default",
        raise_on_block: bool = False,
    ) -> Any:
        """
        Evaluates and executes an OpenAI/Anthropic tool call.
        When `raise_on_block=False` (recommended for LLM agent loops), blocked or HITL-suspended
        calls return a JSON string explaining the block without executing downstream code.
        """
        try:
            tool_name, params = _extract_tool_call_fields(tool_call)
        except Exception as exc:
            if raise_on_block:
                raise GuardWAFSecurityError(f"Malformed tool call payload: {exc}", tool_name="unknown") from exc
            return json.dumps({"guardwaf_blocked": True, "status": "blocked", "reason": f"Malformed tool arguments: {exc}"})

        if tool_name not in self.tool_registry:
            msg = f"Tool '{tool_name}' is not registered in OpenAIToolGuard registry."
            if raise_on_block:
                raise GuardWAFSecurityError(msg, tool_name=tool_name)
            return json.dumps({"guardwaf_blocked": True, "status": "blocked", "reason": msg})

        try:
            allowed, reason, grant, pending = self.evaluate_envelope(
                tool_name=tool_name,
                parameters=params,
                tenant_id=tenant_id,
                agent_id=agent_id,
                session_id=session_id,
            )
        except GuardWAFSecurityError as sec_err:
            if raise_on_block:
                raise
            return json.dumps(
                {
                    "guardwaf_blocked": True,
                    "status": "blocked",
                    "tool": tool_name,
                    "reason": str(sec_err),
                }
            )

        if not allowed:
            if pending:
                if raise_on_block:
                    raise GuardWAFHITLRequiredError(
                        message=reason or f"Action '{tool_name}' requires Human-in-the-Loop approval.",
                        pending_action_id=pending.pending_action_id,
                        tool_name=tool_name,
                        hitl_id=pending.pending_action_id,
                    )
                return json.dumps(
                    {
                        "guardwaf_blocked": True,
                        "status": "pending_hitl",
                        "tool": tool_name,
                        "pending_action_id": pending.pending_action_id,
                        "reason": reason,
                    }
                )
            if raise_on_block:
                raise GuardWAFSecurityError(
                    reason or f"Tool '{tool_name}' blocked by GuardWAF.",
                    tool_name=tool_name,
                )
            return json.dumps(
                {
                    "guardwaf_blocked": True,
                    "status": "blocked",
                    "tool": tool_name,
                    "reason": reason,
                }
            )

        func = self.tool_registry[tool_name]
        return func(**params)


def protect_openai_tool_call(
    waf: GuardWAF,
    tool_call: Any,
    tool_registry: Dict[str, Callable],
    *,
    tenant_id: str = "default",
    agent_id: str = "openai_agent",
    session_id: str = "sess_default",
    raise_on_block: bool = False,
) -> Any:
    """Convenience one-shot helper for executing a guarded OpenAI/Anthropic tool call."""
    guard = OpenAIToolGuard(waf=waf, tool_registry=tool_registry)
    return guard.execute_tool_call(
        tool_call,
        tenant_id=tenant_id,
        agent_id=agent_id,
        session_id=session_id,
        raise_on_block=raise_on_block,
    )
