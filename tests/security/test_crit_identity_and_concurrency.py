"""
Adversarial Security Regression Tests for CRIT-01 (Strict Identity Boundary)
and CRIT-04 (SDK Concurrent StateStore Rate/Budget & Redis Lua Atomicity).
"""

from datetime import datetime, timedelta, timezone
import threading
import pytest

from guardwaf import (
    ActionEnvelope,
    DelegatedAuthority,
    GuardWAF,
    GuardWAFSecurityError,
    GuardWAFUnverifiedContextError,
    MemoryStateStore,
    PolicyConfig,
    PolicyRules,
    RedisStateStore,
    SQLiteStateStore,
    VerifiedPrincipal,
    verified_session,
)
from guardwaf.core.models import BudgetLimitRule, PolicyMetadata, RateLimitRule
from guardwaf.integrations.crewai import CrewAIAdapter
from guardwaf.integrations.custom import CustomAgentAdapter
from guardwaf.integrations.langchain import LangChainAdapter
from guardwaf.integrations.langgraph import LangGraphAdapter
from guardwaf.integrations.openai_tools import OpenAIToolGuard
from guardwaf.mcp.gateway import MCPGatewayProxy


def _open_strict_waf() -> GuardWAF:
    pol = PolicyConfig(
        metadata=PolicyMetadata(policy_name="strict_test"),
        default_deny=False,
        default_action="allow",
        rules=PolicyRules(),
    )
    return GuardWAF(policy=pol, strict_identity=True, secret_key="strict_test_secret_32bytes_long!!")


def test_crit01_strict_identity_rejects_unverified_session_and_all_adapters():
    waf = _open_strict_waf()
    hits = {"count": 0}

    @waf.protect(tool_name="sensitive_op")
    def sensitive_op(x: str):
        hits["count"] += 1
        return x

    # 1. Spoofed waf.session() with admin role must fail in strict_identity=True
    with waf.session(session_id="spoof_s", principal_id="spoofed_admin", user_role="admin"):
        with pytest.raises(GuardWAFUnverifiedContextError):
            sensitive_op("payload")
    assert hits["count"] == 0

    # 2. All official framework adapters must block unauthenticated calls
    oai = OpenAIToolGuard(waf).wrap_tool(lambda x="a": hits.__setitem__("count", hits["count"] + 1), "sensitive_op")
    lc = LangChainAdapter(waf).wrap_tool(lambda x="a": hits.__setitem__("count", hits["count"] + 1), "sensitive_op")
    lg = LangGraphAdapter(waf).wrap_tool(lambda x="a": hits.__setitem__("count", hits["count"] + 1), "sensitive_op")
    cw = CrewAIAdapter(waf).wrap_tool(lambda x="a": hits.__setitem__("count", hits["count"] + 1), "sensitive_op")
    cu = CustomAgentAdapter(waf).wrap_tool(lambda x="a": hits.__setitem__("count", hits["count"] + 1), "sensitive_op")
    mcp_p = MCPGatewayProxy(waf)

    for fn in (lambda: oai(x="a"), lambda: lc(x="a"), lambda: lg(x="a"), lambda: cw(x="a"), lambda: cu(x="a")):
        with pytest.raises(GuardWAFUnverifiedContextError):
            fn()
        with waf.session(session_id="spoof_s", principal_id="spoofed_admin", user_role="admin"):
            with pytest.raises(GuardWAFUnverifiedContextError):
                fn()

    with pytest.raises(GuardWAFSecurityError):
        mcp_p.invoke_tool("sensitive_op", {"x": "a"})
    assert mcp_p.downstream_execution_count == 0
    assert hits["count"] == 0


def test_crit01_verified_session_allows_authorized_adapters():
    waf = _open_strict_waf()
    hits = {"count": 0}
    vp = VerifiedPrincipal(
        principal_id="usr_legit",
        tenant_id="tenant_legit",
        subject="auth0|legit",
        authentication_method="jwt",
        roles=["operator"],
    )
    auth = DelegatedAuthority(
        authority_id="auth_legit",
        tenant_id="tenant_legit",
        agent_id="agent_legit",
        principal_id="usr_legit",
        allowed_actions=["sensitive_op"],
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )

    oai = OpenAIToolGuard(waf).wrap_tool(lambda x="ok": (hits.__setitem__("count", hits["count"] + 1), x)[1], "sensitive_op")
    cw = CrewAIAdapter(waf).wrap_tool(lambda x="ok": (hits.__setitem__("count", hits["count"] + 1), x)[1], "sensitive_op")
    cu = CustomAgentAdapter(waf).wrap_tool(lambda x="ok": (hits.__setitem__("count", hits["count"] + 1), x)[1], "sensitive_op")

    with verified_session(session_id="v_sess_1", principal=vp, authority=auth):
        assert oai(x="1") == "1"
        assert cw(x="2") == "2"
        assert cu(x="3") == "3"

    assert hits["count"] == 3


@pytest.mark.parametrize("backend", ["memory", "sqlite"])
@pytest.mark.parametrize("threads", [15, 25])
def test_crit04_concurrent_rate_and_budget_enforced(tmp_path, backend, threads):
    store = MemoryStateStore() if backend == "memory" else SQLiteStateStore(db_path=str(tmp_path / f"s_{threads}.db"))
    pol = PolicyConfig(
        metadata=PolicyMetadata(policy_name="race_pol"),
        default_deny=False,
        default_action="allow",
        rules=PolicyRules(
            rate_limits=[RateLimitRule(tool="rate_op", max_calls=2, window_seconds=60)],
            budget_limits=[BudgetLimitRule(tool="budget_op", param_name="amount", max_total=100.0, window_seconds=60)],
        ),
    )
    waf = GuardWAF(policy=pol, state_store=store, secret_key="race_secret_key_32bytes_long_12345")
    executed = {"rate": 0, "budget_calls": 0, "budget_sum": 0.0}
    lock = threading.Lock()

    @waf.protect(tool_name="rate_op")
    def rate_op():
        with lock:
            executed["rate"] += 1
        return "ok"

    @waf.protect(tool_name="budget_op")
    def budget_op(amount: float):
        with lock:
            executed["budget_calls"] += 1
            executed["budget_sum"] += amount
        return amount

    def run_barrier(fn):
        barrier = threading.Barrier(threads)

        def worker():
            barrier.wait()
            with waf.session(session_id="race_sess", customer_id="c1"):
                try:
                    fn()
                except GuardWAFSecurityError:
                    pass
        ts = [threading.Thread(target=worker) for _ in range(threads)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()

    run_barrier(rate_op)
    run_barrier(lambda: budget_op(50.0))

    assert executed["rate"] == 2
    assert executed["budget_calls"] == 2
    assert executed["budget_sum"] == pytest.approx(100.0)


def test_crit04_multi_rule_quota_rollback_preserves_rate_on_budget_block(tmp_path):
    store = SQLiteStateStore(db_path=str(tmp_path / "rollback.db"))
    pol = PolicyConfig(
        metadata=PolicyMetadata(policy_name="rollback_pol"),
        default_deny=False,
        default_action="allow",
        rules=PolicyRules(
            rate_limits=[RateLimitRule(tool="pay", max_calls=2, window_seconds=60, scope="session")],
            budget_limits=[BudgetLimitRule(tool="pay", param_name="amount", max_total=100.0, window_seconds=60, scope="session")],
        ),
    )
    waf = GuardWAF(policy=pol, state_store=store, secret_key="rollback_secret_key_32_bytes_long")
    paid = []

    @waf.protect(tool_name="pay")
    def pay(amount: float):
        paid.append(amount)
        return amount

    with waf.session(session_id="sess_rb"):
        assert pay(60.0) == 60.0
        # This exceeds remaining budget ($40), so it MUST fail without consuming the 2nd rate-limit slot!
        with pytest.raises(GuardWAFSecurityError, match="Cumulative Budget Exceeded"):
            pay(50.0)
        # Valid smaller charge ($40) still fits inside rate limit (max=2) and budget (max=100)!
        assert pay(40.0) == 40.0
        with pytest.raises(GuardWAFSecurityError, match="Rate Limit Exceeded"):
            pay(1.0)

    assert paid == [60.0, 40.0]


def test_crit04_redis_store_atomic_lua_and_fail_closed():
    # Without an initialized Redis client, distributed rate/budget enforcement must fail closed
    uninit = RedisStateStore()
    uninit._client = None
    with pytest.raises(RuntimeError):
        uninit.try_consume_rate_limits("s1", "t1", [(2, 60)])
    with pytest.raises(RuntimeError):
        uninit.try_consume_budgets("s1", "t1", "amount", 10.0, [(100.0, 60)])

    # When redis package is installed, an unreachable Redis server must also fail closed
    unreachable = RedisStateStore(redis_url="redis://127.0.0.1:1/0")
    with pytest.raises(Exception):
        unreachable.try_consume_rate_limits("s1", "t1", [(2, 60)])
    with pytest.raises(Exception):
        unreachable.try_consume_budgets("s1", "t1", "amount", 10.0, [(100.0, 60)])
