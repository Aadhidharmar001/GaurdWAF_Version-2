"""
LangChain Framework Adapter for GuardWAF Pre-Execution Tool Governance.
Translates LangChain tool invocations to ActionEnvelope and delegates 100% of policy evaluation to GuardWAF engine.
Supports real `langchain_core.tools.BaseTool` / `StructuredTool` (Pydantic v2), async/sync invoke,
as well as plain Python callables and DummyLangChainTool mocks.
"""

import functools
import inspect
from typing import Any, Callable, Dict, Optional

from pydantic import Field

from guardwaf.exceptions import GuardWAFSecurityError
from guardwaf.integrations.base import BaseFrameworkAdapter
from guardwaf.sdk.client import GuardWAF

try:
    from langchain_core.runnables import ensure_config as _lc_ensure_config
    from langchain_core.tools import BaseTool as _LCBaseTool
except ImportError:
    _LCBaseTool = None
    _lc_ensure_config = None


class DummyLangChainTool:
    """Mock/Fallback LangChain tool container for testing when langchain_core package is not installed."""

    def __init__(self, name: str, func: Callable, description: str = ""):
        self.name = name
        self.func = func
        self.description = description
        self.execution_count = 0

    def run(self, tool_input: Any = None, **kwargs) -> Any:
        if tool_input is not None and not kwargs:
            if isinstance(tool_input, dict):
                return self.func(**tool_input)
            return self.func(tool_input)
        return self.func(**kwargs)

    def invoke(self, input_data: Any = None, config: Any = None, **kwargs) -> Any:
        if isinstance(input_data, dict):
            return self.func(**input_data, **kwargs)
        if input_data is not None and not kwargs:
            return self.func(input_data)
        return self.func(**kwargs)

    def __call__(self, *args, **kwargs) -> Any:
        if args and not kwargs:
            return self.run(args[0])
        return self.run(**kwargs)


def _bind_callable_params(func: Optional[Callable], args_schema: Any, args: tuple, kwargs: dict) -> Dict[str, Any]:
    """Extracts named parameters from positional and keyword tool invocation arguments."""
    clean_kwargs = {k: v for k, v in kwargs.items() if k not in ("config", "run_manager", "callbacks")}
    if not args:
        return dict(clean_kwargs)

    if func is not None and callable(func):
        try:
            sig = inspect.signature(func)
            bound = sig.bind_partial(*args, **clean_kwargs)
            params: Dict[str, Any] = {}
            for k, v in bound.arguments.items():
                p = sig.parameters[k]
                if p.kind == inspect.Parameter.VAR_KEYWORD and isinstance(v, dict):
                    params.update(v)
                else:
                    params[k] = v
            return params
        except Exception:
            pass

    if args_schema is not None and hasattr(args_schema, "model_fields"):
        field_names = list(args_schema.model_fields.keys())
        params = dict(clean_kwargs)
        for idx, val in enumerate(args):
            if idx < len(field_names):
                params[field_names[idx]] = val
            else:
                params[f"arg_{idx}"] = val
        return params

    params = {"input": args[0]} if len(args) == 1 else {f"arg_{i}": v for i, v in enumerate(args)}
    params.update(clean_kwargs)
    return params


if _LCBaseTool is not None:

    class _GuardWAFProtectedLangChainTool(_LCBaseTool):
        """Pydantic v2 compatible BaseTool proxy enforcing GuardWAF pre-execution authorization."""

        inner_tool: Any
        waf_adapter: Any
        execution_counter: Dict[str, int] = Field(default_factory=lambda: {"count": 0})

        def _authorize_and_count(self, args: tuple, kwargs: dict) -> None:
            inner_fn = getattr(self.inner_tool, "func", None) or getattr(self.inner_tool, "_run", None)
            params = _bind_callable_params(inner_fn, self.args_schema, args, kwargs)
            self.waf_adapter._authorize_invocation(self.name, params)
            self.execution_counter["count"] += 1

        def _forward_kwargs(self, target_method: Callable, config: Any, run_manager: Any, kwargs: Dict[str, Any]) -> Dict[str, Any]:
            forwarded = dict(kwargs)
            try:
                sig_params = inspect.signature(target_method).parameters
                accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_params.values())
                if run_manager is not None and ("run_manager" in sig_params or accepts_var_kw):
                    forwarded["run_manager"] = run_manager
                if "config" in sig_params or accepts_var_kw:
                    if config is not None:
                        forwarded["config"] = config
                    elif _lc_ensure_config is not None:
                        forwarded["config"] = _lc_ensure_config()
            except Exception:
                pass
            return forwarded

        def _run(self, *args, config: Any = None, run_manager: Any = None, **kwargs) -> Any:
            self._authorize_and_count(args, kwargs)
            forwarded = self._forward_kwargs(self.inner_tool._run, config, run_manager, kwargs)
            return self.inner_tool._run(*args, **forwarded)

        async def _arun(self, *args, config: Any = None, run_manager: Any = None, **kwargs) -> Any:
            self._authorize_and_count(args, kwargs)
            if hasattr(self.inner_tool, "_arun") and callable(self.inner_tool._arun):
                forwarded = self._forward_kwargs(self.inner_tool._arun, config, run_manager, kwargs)
                return await self.inner_tool._arun(*args, **forwarded)
            forwarded = self._forward_kwargs(self.inner_tool._run, config, run_manager, kwargs)
            return self.inner_tool._run(*args, **forwarded)


class LangChainAdapter(BaseFrameworkAdapter):
    def __init__(self, waf: GuardWAF):
        super().__init__(waf=waf, protocol_name="langchain")

    def _authorize_invocation(self, tool_name: str, params: Dict[str, Any]) -> None:
        from guardwaf.sdk.context import get_current_execution_context

        ctx_tenant = "default"
        ctx_agent = "langchain_agent"
        ctx_session = "sess_default"

        exec_ctx = get_current_execution_context()
        if exec_ctx and exec_ctx.tenant_id:
            ctx_tenant = exec_ctx.tenant_id
        if exec_ctx and exec_ctx.agent and exec_ctx.agent.agent_id:
            ctx_agent = exec_ctx.agent.agent_id
        if exec_ctx and exec_ctx.session_id:
            ctx_session = exec_ctx.session_id

        allowed, reason, _, pending = self.evaluate_envelope(
            tool_name=tool_name,
            parameters=params,
            tenant_id=params.get("tenant_id") or ctx_tenant,
            agent_id=params.get("agent_id") or ctx_agent,
            session_id=params.get("session_id") or ctx_session,
        )
        if not allowed:
            if pending:
                from guardwaf.exceptions import GuardWAFHITLRequiredError

                raise GuardWAFHITLRequiredError(
                    message=reason or f"Action '{tool_name}' requires Human-in-the-Loop approval.",
                    pending_action_id=pending.pending_action_id,
                    tool_name=tool_name,
                    hitl_id=pending.pending_action_id,
                )
            raise GuardWAFSecurityError(
                reason or f"LangChain tool '{tool_name}' blocked by GuardWAF policy.",
                tool_name=tool_name,
            )

    def wrap_tool(self, tool: Any, tool_name: Optional[str] = None) -> Any:
        t_name = tool_name or getattr(tool, "name", getattr(tool, "__name__", "langchain_tool"))

        # Real LangChain BaseTool / StructuredTool (Pydantic v2 BaseModel cannot mutate .run)
        if _LCBaseTool is not None and isinstance(tool, _LCBaseTool):
            return _GuardWAFProtectedLangChainTool(
                name=t_name,
                description=getattr(tool, "description", "") or t_name,
                args_schema=getattr(tool, "args_schema", None),
                return_direct=bool(getattr(tool, "return_direct", False)),
                response_format=getattr(tool, "response_format", "content"),
                inner_tool=tool,
                waf_adapter=self,
            )

        if hasattr(tool, "_run") and callable(tool._run):
            target_func = tool._run
        elif hasattr(tool, "run") and callable(tool.run):
            target_func = tool.run
        elif callable(tool):
            target_func = tool
        else:
            raise ValueError(f"Unsupported LangChain tool type: {type(tool)}")

        execution_counter = {"count": 0}
        schema = getattr(tool, "args_schema", None)

        @functools.wraps(target_func if callable(tool) else target_func)
        def _protected_run(*args, **kwargs):
            params = _bind_callable_params(target_func if callable(target_func) else None, schema, args, kwargs)
            self._authorize_invocation(t_name, params)
            execution_counter["count"] += 1
            return target_func(*args, **kwargs)

        _protected_run.execution_counter = execution_counter

        if hasattr(tool, "run"):
            # Custom non-BaseTool mock object (e.g. DummyLangChainTool)
            try:
                tool.run = _protected_run
                if not hasattr(tool, "invoke"):
                    tool.invoke = lambda input_data=None, **kw: _protected_run(**input_data, **kw) if isinstance(input_data, dict) else _protected_run(input_data, **kw)
                return tool
            except (AttributeError, ValueError, TypeError):
                pass

        return DummyLangChainTool(
            name=t_name,
            func=_protected_run,
            description=getattr(tool, "description", ""),
        )


def protect_tool(tool: Any, waf: GuardWAF, tool_name: Optional[str] = None) -> Any:
    adapter = LangChainAdapter(waf=waf)
    return adapter.wrap_tool(tool, tool_name=tool_name)
