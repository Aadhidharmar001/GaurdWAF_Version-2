# Framework Compatibility Matrix & Operational Boundaries

GuardWAF requires **Python 3.10 – 3.13** (`requires-python >= 3.10`).

---

## Runtime & Package Matrix

| Integration / Package | Extra / Install | Verification Status (Public Beta) | Notes & Operational Boundaries |
| :--- | :--- | :--- | :--- |
| **Core Python Functions** (`@waf.protect`, `@protect`) | `pip install guardwaf` | **Verified** | Supports sync and `async def` callables. `MemoryStateStore` and `SQLiteStateStore` (WAL + `BEGIN IMMEDIATE`) enforce atomic `rate_limits`, `budget_limits`, and single-use HITL `APPROVED -> EXECUTING -> EXECUTED` transitions under concurrent threads. |
| **OpenAI & Anthropic Tool Payloads** (`OpenAIToolGuard`) | `pip install guardwaf` | **Verified** | Normalizes ChatCompletions `tool_calls`, Responses API objects, and Anthropic `tool_use` blocks. Enforces verified `ExecutionContext` (`verified_session`) when `strict_identity=True`. |
| **CrewAI** (`CrewAIAdapter` / `protect_crewai_tool`) | `pip install "guardwaf[crewai]"` | **Verified** | Verified with real `crewai.tools.BaseTool` (`_run`/`run`) and plain callables. Automatically propagates active `ExecutionContext` / `SessionContext` (`tenant_id`, `agent_id`, `principal_id`, `session_id`) alongside explicit overrides. |
| **MCP Proxy** (`MCPGatewayProxy`) | `pip install "guardwaf[mcp]"` | **Verified** | Verified tool discovery filtering (`mcp.types.Tool`) and `handle_tool_request` parameter digest integrity checks + `strict_identity` enforcement. Note: `mcp` PyPI package requires Python `>= 3.10`. |
| **LangGraph** (`LangGraphAdapter`) | `pip install "guardwaf[langgraph]"` | **Verified** | Preserves `__name__`, `__doc__`, `__annotations__`, and `inspect.signature` via `@functools.wraps` for `langgraph.prebuilt.ToolNode` / `StateGraph` compatibility, and delegates `BaseTool` objects cleanly. |
| **LangChain** (`LangChainAdapter`) | `pip install "guardwaf[langchain]"` | **Verified** | Wraps Pydantic v2 `langchain_core.tools.BaseTool` / `StructuredTool` cleanly via a `BaseTool` proxy (supporting `.run`, `.invoke`, `._arun`, `.ainvoke`, and schema preservation) plus `DummyLangChainTool` and plain callables. |
| **Standalone HTTP Gateway** (`guardwaf-gateway`) | `pip install guardwaf-gateway` | **Verified** | Enforces atomic DB HITL single-use claim before downstream dispatch, atomic DB rate/budget quota transactions across `session`/`agent`/`tenant`/`global` scopes, raw canonical `parameter_digest` verification, HMAC downstream headers, and admin auth across management/telemetry/SSE endpoints. Multi-worker production deployments require PostgreSQL (`guardwaf-gateway[postgres]`). |
| **Redis State Store** (`RedisStateStore`) | `pip install "guardwaf[redis]"` | **Lua Atomic (Live Cluster via CI)** | Implements atomic Redis Lua `EVAL` scripts for `rate_limits` and `budget_limits`, failing closed when unavailable or misconfigured; live multi-node Redis cluster behavior depends on your Redis instance. |
| **Control Plane Server** (`guardwaf.control_plane.app`) | `pip install "guardwaf[control-plane]"` | **Experimental Preview** | Enforces salted PBKDF2 password login on `/api/v1/auth/token`, bearer JWT verification, RBAC permissions, and tenant isolation across management endpoints. Ships with `MemoryControlPlaneRepository` by default unless backed by your own persistent repository. |
