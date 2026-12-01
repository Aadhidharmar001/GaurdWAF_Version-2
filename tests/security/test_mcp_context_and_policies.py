"""
Mandatory Regression Tests for MCP Session & Principal Context Propagation.
Verifies TEST A (session rate limits), TEST B (session budgets), TEST C (sequences),
TEST D (identity propagation & cross-session/tenant isolation), and TEST E (strict fail-closed).
"""

from guardwaf import GuardWAF, MemoryStateStore, PolicyConfig, PolicyRules
from guardwaf.core.models import BudgetLimitRule, PolicyMetadata, RateLimitRule, SequenceRule
from guardwaf.identity.models import AgentIdentity, VerifiedPrincipal
from guardwaf.mcp.gateway import MCPGatewayProxy
from guardwaf.mcp.models import MCPToolRequest, MCPToolResponse


def _make_principal(pid: str = "alice", tenant_id: str = "t1", auth_method: str = "oidc_jwt") -> VerifiedPrincipal:
    return VerifiedPrincipal(
        principal_id=pid,
        tenant_id=tenant_id,
        subject=pid,
        authentication_method=auth_method,
        roles=["analyst"],
    )


def _make_agent(aid: str = "mcp_ag1", tenant_id: str = "t1", owner: str = "alice") -> AgentIdentity:
    return AgentIdentity(agent_id=aid, tenant_id=tenant_id, owner_principal_id=owner, name=aid)


def test_mcp_session_rate_limits():
    """TEST A: Session-scoped rate_limits (max_calls=1) cannot be bypassed by regenerated session IDs."""
    store = MemoryStateStore()
    pol = PolicyConfig(
        metadata=PolicyMetadata(policy_name="mcp_rate"),
        default_deny=False,
        default_action="allow",
        rules=PolicyRules(rate_limits=[RateLimitRule(tool="read_doc", max_calls=1, window_seconds=60)]),
    )
    waf = GuardWAF(policy=pol, state_store=store, strict_identity=True)
    ds_hits = {"n": 0}

    def ds(req: MCPToolRequest) -> MCPToolResponse:
        ds_hits["n"] += 1
        return MCPToolResponse(id=req.id, result={"ok": True})

    proxy = MCPGatewayProxy(waf, downstream_handler=ds)
    vp = _make_principal("alice", "t1")
    ag = _make_agent("ag1", "t1", "alice")

    with waf.verified_session(principal=vp, agent=ag, session_id="sess_mcp_a"):
        r1 = proxy.handle_tool_request(MCPToolRequest(id="1", tenant_id="t1", agent_id="ag1", tool_name="read_doc", arguments={"id": 1}))
        r2 = proxy.handle_tool_request(MCPToolRequest(id="2", tenant_id="t1", agent_id="ag1", tool_name="read_doc", arguments={"id": 2}))
        r3 = proxy.handle_tool_request(MCPToolRequest(id="3", tenant_id="t1", agent_id="ag1", tool_name="read_doc", arguments={"id": 3}))

    assert r1.error is None
    assert r2.error is not None
    assert r3.error is not None
    assert ds_hits["n"] == 1
    assert proxy.downstream_execution_count == 1
    assert list(store._call_history.keys()) == ["sess_mcp_a"]


def test_mcp_session_budget_limits():
    """TEST B: Session-scoped budget_limits cannot be bypassed across multiple MCP calls."""
    store = MemoryStateStore()
    pol = PolicyConfig(
        metadata=PolicyMetadata(policy_name="mcp_budget"),
        default_deny=False,
        default_action="allow",
        rules=PolicyRules(
            budget_limits=[BudgetLimitRule(tool="charge", param_name="amount", max_total=100.0, window_seconds=60)]
        ),
    )
    waf = GuardWAF(policy=pol, state_store=store, strict_identity=True)
    spent = {"n": 0, "total": 0.0}

    def ds(req: MCPToolRequest) -> MCPToolResponse:
        spent["n"] += 1
        spent["total"] += float(req.arguments["amount"])
        return MCPToolResponse(id=req.id, result={"charged": req.arguments["amount"]})

    proxy = MCPGatewayProxy(waf, downstream_handler=ds)
    vp = _make_principal("alice", "t1")
    ag = _make_agent("ag1", "t1", "alice")

    with waf.verified_session(principal=vp, agent=ag, session_id="sess_mcp_b"):
        r1 = proxy.handle_tool_request(MCPToolRequest(id="1", tenant_id="t1", agent_id="ag1", tool_name="charge", arguments={"amount": 60.0}))
        r2 = proxy.handle_tool_request(MCPToolRequest(id="2", tenant_id="t1", agent_id="ag1", tool_name="charge", arguments={"amount": 60.0}))
        r3 = proxy.handle_tool_request(MCPToolRequest(id="3", tenant_id="t1", agent_id="ag1", tool_name="charge", arguments={"amount": 60.0}))

    assert r1.error is None
    assert r2.error is not None
    assert r3.error is not None
    assert spent["n"] == 1
    assert spent["total"] == 60.0


def test_mcp_sequence_enforcement():
    """TEST C: Sequence policy blocks operation without predecessor and allows after predecessor in same verified session."""
    store = MemoryStateStore()
    pol = PolicyConfig(
        metadata=PolicyMetadata(policy_name="mcp_seq"),
        default_deny=False,
        default_action="allow",
        rules=PolicyRules(
            sequences=[SequenceRule(tool="transfer", required_predecessor="authenticate", max_age_seconds=60)]
        ),
    )
    waf = GuardWAF(policy=pol, state_store=store, strict_identity=True)
    executed = []

    def ds(req: MCPToolRequest) -> MCPToolResponse:
        executed.append(req.tool_name)
        return MCPToolResponse(id=req.id, result={"tool": req.tool_name})

    proxy = MCPGatewayProxy(waf, downstream_handler=ds)
    vp = _make_principal("alice", "t1")
    ag = _make_agent("ag1", "t1", "alice")

    with waf.verified_session(principal=vp, agent=ag, session_id="sess_mcp_seq"):
        r_early = proxy.handle_tool_request(MCPToolRequest(id="1", tenant_id="t1", agent_id="ag1", tool_name="transfer", arguments={"amt": 10}))
        assert r_early.error is not None
        assert executed == []

        r_auth = proxy.handle_tool_request(MCPToolRequest(id="2", tenant_id="t1", agent_id="ag1", tool_name="authenticate", arguments={}))
        assert r_auth.error is None

        r_ok = proxy.handle_tool_request(MCPToolRequest(id="3", tenant_id="t1", agent_id="ag1", tool_name="transfer", arguments={"amt": 10}))
        assert r_ok.error is None
        assert executed == ["authenticate", "transfer"]


def test_mcp_identity_propagation_and_cross_session_isolation(monkeypatch):
    """TEST D: Verified principal_id & session_id propagate into ActionEnvelope/ActionIntent, and cross-session/tenant isolation holds."""
    store = MemoryStateStore()
    pol = PolicyConfig(
        metadata=PolicyMetadata(policy_name="mcp_id"),
        default_deny=False,
        default_action="allow",
        rules=PolicyRules(rate_limits=[RateLimitRule(tool="read_doc", max_calls=1, window_seconds=60)]),
    )
    waf = GuardWAF(policy=pol, state_store=store, strict_identity=True)
    seen_envelopes = []
    ds_hits = {"n": 0}

    def ds(req: MCPToolRequest) -> MCPToolResponse:
        ds_hits["n"] += 1
        return MCPToolResponse(id=req.id, result={"ok": True})

    proxy = MCPGatewayProxy(waf, downstream_handler=ds)
    orig_auth = proxy.adapter.authorize_action

    def spy_auth(envelope):
        seen_envelopes.append(envelope)
        return orig_auth(envelope)

    monkeypatch.setattr(proxy.adapter, "authorize_action", spy_auth)

    vp_alice = _make_principal("alice", "t1")
    vp_bob = _make_principal("bob", "t1")
    ag = _make_agent("ag1", "t1", "alice")

    with waf.verified_session(principal=vp_alice, agent=ag, session_id="sess_alice"):
        r_a1 = proxy.handle_tool_request(MCPToolRequest(id="1", tenant_id="t1", agent_id="ag1", tool_name="read_doc", arguments={"id": 1}))
        r_a2 = proxy.handle_tool_request(MCPToolRequest(id="2", tenant_id="t1", agent_id="ag1", tool_name="read_doc", arguments={"id": 2}))
        r_cross_tenant = proxy.handle_tool_request(MCPToolRequest(id="3", tenant_id="t_evil", agent_id="ag1", tool_name="read_doc", arguments={"id": 3}))

    with waf.verified_session(principal=vp_bob, agent=ag, session_id="sess_bob"):
        r_b1 = proxy.handle_tool_request(MCPToolRequest(id="4", tenant_id="t1", agent_id="ag1", tool_name="read_doc", arguments={"id": 4}))

    assert r_a1.error is None
    assert r_a2.error is not None
    assert r_cross_tenant.error is not None
    assert r_b1.error is None
    assert ds_hits["n"] == 2
    assert seen_envelopes[0].principal_id == "alice"
    assert seen_envelopes[0].session_id == "sess_alice"
    assert seen_envelopes[-1].principal_id == "bob"
    assert seen_envelopes[-1].session_id == "sess_bob"


def test_mcp_strict_identity_context_absence_and_unverified_fail_closed():
    """TEST E: Missing execution context and unverified session() fail closed in strict_identity mode."""
    pol = PolicyConfig(
        metadata=PolicyMetadata(policy_name="mcp_strict"),
        default_deny=False,
        default_action="allow",
        rules=PolicyRules(),
    )
    waf = GuardWAF(policy=pol, strict_identity=True)
    ds_hits = {"n": 0}

    def ds(req: MCPToolRequest) -> MCPToolResponse:
        ds_hits["n"] += 1
        return MCPToolResponse(id=req.id, result={"ok": True})

    proxy = MCPGatewayProxy(waf, downstream_handler=ds)

    r_missing = proxy.handle_tool_request(MCPToolRequest(id="1", tenant_id="t1", agent_id="ag1", tool_name="read_doc", arguments={}))
    assert r_missing.error is not None and r_missing.error["code"] == -32001

    with waf.session(session_id="s_spoof", principal_id="admin", user_role="admin", tenant_id="t1"):
        r_unverified = proxy.handle_tool_request(MCPToolRequest(id="2", tenant_id="t1", agent_id="ag1", tool_name="read_doc", arguments={}))
    assert r_unverified.error is not None and r_unverified.error["code"] == -32001

    vp_bad = _make_principal("evil", "t1", auth_method="static_unverified")
    with waf.verified_session(principal=vp_bad, session_id="s_bad"):
        r_bad_auth = proxy.handle_tool_request(MCPToolRequest(id="3", tenant_id="t1", agent_id="ag1", tool_name="read_doc", arguments={}))
    assert r_bad_auth.error is not None and r_bad_auth.error["code"] == -32001
    assert ds_hits["n"] == 0
