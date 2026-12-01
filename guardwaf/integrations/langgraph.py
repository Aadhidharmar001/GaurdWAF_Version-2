"""
LangGraph Framework Adapter for GuardWAF Pre-Execution State Tool Governance.
Translates LangGraph node/tool calls into ActionEnvelope and evaluates GuardWAF security policies.
Preserves wrapped function metadata (__name__, __doc__, __annotations__, __signature__)
for `langgraph.prebuilt.ToolNode` compatibility and supports LangChain BaseTool objects.
"""

import functools
import inspect
from typing import Any, Callable, Dict, Optional

from guardwaf.exceptions import GuardWAFSecurityError
from guardwaf.integrations.base import BaseFrameworkAdapter
from guardwaf.sdk.client import GuardWAF

try:
    from langchain_core.tools import BaseTool as _LCBaseTool
except ImportError:
    _LCBaseTool = None


class LangGraphAdapter(BaseFrameworkAdapter):
    """
    Adapter for securing LangGraph state node tool execution.
    """

    def __init__(self, waf: GuardWAF):
        super().__init__(waf=waf, protocol_name="langgraph")

    def _authorize_node_call(self, t_name: str, tool_func: Callable, args: tuple, kwargs: dict) -> None:
        params: Dict[str, Any] = {}
        try:
            sig = inspect.signature(tool_func)
            bound = sig.bind_partial(*args, **kwargs)
            for k, v in bound.arguments.items():
                p = sig.parameters[k]
                if p.kind == inspect.Parameter.VAR_KEYWORD and isinstance(v, dict):
                    params.update(v)
                else:
                    params[k] = v
        except Exception:
            if args:
                if isinstance(args[0], dict):
                    params.update(args[0])
                else:
                    params["input"] = args[0]
            params.update(kwargs)

        from guardwaf.sdk.context import get_current_execution_context

        exec_ctx = get_current_execution_context()
        ctx_tenant = exec_ctx.tenant_id if exec_ctx and exec_ctx.tenant_id else "default"
        ctx_agent = exec_ctx.agent.agent_id if exec_ctx and exec_ctx.agent else "langgraph_agent"
        ctx_session = exec_ctx.session_id if exec_ctx and exec_ctx.session_id else "sess_default"

        allowed, reason, _, pending = self.evaluate_envelope(
            tool_name=t_name,
            parameters=params,
            tenant_id=params.get("tenant_id") or kwargs.get("tenant_id") or ctx_tenant,
            agent_id=params.get("agent_id") or kwargs.get("agent_id") or ctx_agent,
            session_id=params.get("session_id") or kwargs.get("session_id") or ctx_session,
        )

        if not allowed:
            if pending:
                from guardwaf.exceptions import GuardWAFHITLRequiredError

                raise GuardWAFHITLRequiredError(
                    message=reason or f"Action '{t_name}' requires Human-in-the-Loop approval.",
                    pending_action_id=pending.pending_action_id,
                    tool_name=t_name,
                    hitl_id=pending.pending_action_id,
                )
            raise GuardWAFSecurityError(
                reason or f"LangGraph tool '{t_name}' blocked by GuardWAF policy.",
                tool_name=t_name,
            )

    def wrap_tool(self, tool_func: Any, tool_name: Optional[str] = None) -> Any:
        if (_LCBaseTool is not None and isinstance(tool_func, _LCBaseTool)) or (
            not callable(tool_func) and hasattr(tool_func, "_run")
        ):
            from guardwaf.integrations.langchain import LangChainAdapter

            return LangChainAdapter(waf=self.waf).wrap_tool(tool_func, tool_name=tool_name)

        t_name = tool_name or getattr(tool_func, "__name__", "langgraph_tool")
        execution_counter = {"count": 0}

        if inspect.iscoroutinefunction(tool_func):

            @functools.wraps(tool_func)
            async def _protected_async_node_execution(*args, **kwargs):
                self._authorize_node_call(t_name, tool_func, args, kwargs)
                execution_counter["count"] += 1
                return await tool_func(*args, **kwargs)

            _protected_async_node_execution.execution_counter = execution_counter
            if hasattr(tool_func, "__signature__"):
                _protected_async_node_execution.__signature__ = tool_func.__signature__
            else:
                try:
                    _protected_async_node_execution.__signature__ = inspect.signature(tool_func)
                except (ValueError, TypeError):
                    pass
            return _protected_async_node_execution

        @functools.wraps(tool_func)
        def _protected_node_execution(*args, **kwargs):
            self._authorize_node_call(t_name, tool_func, args, kwargs)
            execution_counter["count"] += 1
            return tool_func(*args, **kwargs)

        _protected_node_execution.execution_counter = execution_counter
        try:
            _protected_node_execution.__signature__ = inspect.signature(tool_func)
        except (ValueError, TypeError):
            pass
        return _protected_node_execution

    wrap_node_tool = wrap_tool


def protect_langgraph_tool(tool_func: Any, waf: GuardWAF, tool_name: Optional[str] = None) -> Any:
    adapter = LangGraphAdapter(waf=waf)
    return adapter.wrap_tool(tool_func, tool_name=tool_name)
