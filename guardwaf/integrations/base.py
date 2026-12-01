"""
Abstract Base Framework Adapter Interface.
Enforces thin framework translation layers without duplicating security or policy engine logic.
"""

from abc import ABC, abstractmethod
from typing import Any, Dict

from guardwaf.core.action_envelope import ActionEnvelope
from guardwaf.sdk.client import GuardWAF
from guardwaf.sdk.runtime_adapter import AgentRuntimeAdapter


class BaseFrameworkAdapter(ABC):
    """
    Abstract Base Class for all AI Agent Framework Adapters.
    Adapters ONLY translate framework-specific tool invocations into an ActionEnvelope.
    Zero security or policy logic is implemented inside adapters!
    """

    def __init__(self, waf: GuardWAF, protocol_name: str = "custom"):
        self.waf = waf
        self.protocol_name = protocol_name
        self.runtime_adapter = AgentRuntimeAdapter(waf=waf)

    @abstractmethod
    def wrap_tool(self, tool: Any) -> Any:
        pass

    def evaluate_envelope(
        self,
        tool_name: str,
        parameters: Dict[str, Any],
        tenant_id: str = "default",
        agent_id: str = "default_agent",
        principal_id: str = "anonymous",
        session_id: str = "sess_default",
    ):
        from guardwaf.sdk.context import get_current_execution_context, get_current_session

        exec_ctx = get_current_execution_context()
        active_session = get_current_session()

        resolved_tenant = tenant_id
        if resolved_tenant == "default":
            if exec_ctx and exec_ctx.tenant_id:
                resolved_tenant = exec_ctx.tenant_id
            elif active_session and active_session.tenant_id:
                resolved_tenant = active_session.tenant_id

        resolved_agent = agent_id
        if resolved_agent in ("default_agent", "crewai_agent", "langchain_agent", "langgraph_agent", "openai_agent", "custom_agent"):
            if exec_ctx and exec_ctx.agent and exec_ctx.agent.agent_id:
                resolved_agent = exec_ctx.agent.agent_id
            elif exec_ctx and exec_ctx.authority and exec_ctx.authority.agent_id:
                resolved_agent = exec_ctx.authority.agent_id

        resolved_principal = principal_id
        if resolved_principal == "anonymous":
            if exec_ctx and exec_ctx.principal and exec_ctx.principal.principal_id:
                resolved_principal = exec_ctx.principal.principal_id
            elif active_session and active_session.principal_id:
                resolved_principal = active_session.principal_id

        resolved_session = session_id
        if resolved_session == "sess_default":
            if exec_ctx and exec_ctx.session_id:
                resolved_session = exec_ctx.session_id
            elif active_session and active_session.session_id:
                resolved_session = active_session.session_id

        envelope = ActionEnvelope(
            protocol=self.protocol_name,
            tenant_id=resolved_tenant,
            agent_id=resolved_agent,
            principal_id=resolved_principal,
            session_id=resolved_session,
            tool_name=tool_name,
            parameters=parameters,
        )
        return self.runtime_adapter.authorize_action(envelope)
