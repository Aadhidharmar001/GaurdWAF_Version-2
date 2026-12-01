"""
Comprehensive Tests for Product-Level Policy Controls & Security Presets:
- Negative-value bypass prevention & min_value bounds
- Cumulative Budget Limits (Memory + SQLite)
- Sequence TTL expiration & forbidden_predecessors
- Strict Parameter Schema validation
- Network & Path Egress Rules
- Tool-Level RBAC Role Permissions
- Conditional HITL Operators & Risk Score Escalation
- Auto-Quarantine Circuit Breaker
- Built-in Zero-Config Presets (standard, strict, fintech, devops, rag)
"""

import time

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from guardwaf import GuardWAF, GuardWAFHITLRequiredError, GuardWAFSecurityError, protect
from guardwaf.core.models import (
    BudgetLimitRule,
    BulkThresholdRule,
    CircuitBreakerConfig,
    EgressRule,
    HITLRule,
    ParameterSchemaRule,
    PolicyConfig,
    PolicyMetadata,
    PolicyRules,
    RolePermissionRule,
    SequenceRule,
    SessionContext,
)
from guardwaf.core.policy import load_policy_from_yaml
from guardwaf.state.sqlite import SQLiteStateStore
from guardwaf_gateway.db.orm_models import Base as GWBase
from guardwaf_gateway.models import SessionContext as GWSessionContext
from guardwaf_gateway.models import ToolCallRequest
from guardwaf_gateway.proxy.interceptor import evaluate_tool_call_request
from guardwaf_gateway.rules_engine.loader import parse_policy_yaml


def test_negative_amount_bypass_blocked_in_sdk_and_gateway():
    rules = PolicyRules(
        bulk_thresholds=[BulkThresholdRule(tool="refund", param_name="amount", max_value=100.0, min_value=1.0)]
    )
    waf = GuardWAF(
        policy=PolicyConfig(metadata=PolicyMetadata(policy_name="neg_guard"), rules=rules),
        secret_key="neg_guard_secret_key_32_bytes_long",
    )
    executed = {"n": 0}

    @protect(tool_name="refund", client=waf)
    def refund(amount: float):
        executed["n"] += 1
        return amount

    assert refund(amount=50.0) == 50.0
    with pytest.raises(GuardWAFSecurityError, match="Negative Value Violation"):
        refund(amount=-5000.0)
    with pytest.raises(GuardWAFSecurityError, match="Minimum Threshold Violation"):
        refund(amount=0.5)
    assert executed["n"] == 1

    # Gateway parity check
    gw_pol = parse_policy_yaml(
        """
metadata:
  policy_name: gw_neg
rules:
  bulk_thresholds:
    - tool: refund
      param_name: amount
      max_value: 100
      min_value: 1
"""
    )
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    GWBase.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    try:
        res_neg = evaluate_tool_call_request(
            ToolCallRequest(agent_id="a1", session_id="s1", tool="refund", parameters={"amount": -500}),
            gw_pol,
            db,
        )
        assert res_neg.status == "blocked"
        assert "Negative" in res_neg.outcome
    finally:
        db.close()


def test_cumulative_budget_limits_memory_and_sqlite(tmp_path):
    for store in [None, SQLiteStateStore(db_path=str(tmp_path / "budget.db"))]:
        rules = PolicyRules(
            budget_limits=[
                BudgetLimitRule(tool="payout", param_name="amount", max_total=100.0, window_seconds=3600)
            ]
        )
        waf = GuardWAF(
            policy=PolicyConfig(metadata=PolicyMetadata(policy_name="budget_pol"), rules=rules),
            state_store=store,
            secret_key="budget_secret_key_32_bytes_long_123",
        )
        executed = {"total": 0.0}

        @protect(tool_name="payout", client=waf)
        def payout(amount: float):
            executed["total"] += amount
            return amount

        with waf.session(session_id="sess_budget"):
            assert payout(amount=40.0) == 40.0
            assert payout(amount=40.0) == 40.0
            # 40 + 40 + 30 = 110 > 100 cumulative limit!
            with pytest.raises(GuardWAFSecurityError, match="Cumulative Budget Exceeded"):
                payout(amount=30.0)
            # Smaller amount (20) still fits within remaining budget (80 + 20 = 100)
            assert payout(amount=20.0) == 20.0
            assert executed["total"] == 100.0


def test_sequence_ttl_expiration_and_forbidden_predecessor():
    rules = PolicyRules(
        sequences=[
            SequenceRule(
                tool="deploy_prod",
                required_predecessor="run_tests",
                forbidden_predecessors=["bypass_ci"],
                max_age_seconds=1,
            )
        ],
        allowed_tools=["run_tests", "bypass_ci", "deploy_prod"],
    )
    waf = GuardWAF(
        policy=PolicyConfig(metadata=PolicyMetadata(policy_name="seq_ttl"), rules=rules),
        secret_key="seq_ttl_secret_key_32_bytes_long",
    )

    @protect(tool_name="run_tests", client=waf)
    def run_tests():
        return "tested"

    @protect(tool_name="bypass_ci", client=waf)
    def bypass_ci():
        return "bypassed"

    @protect(tool_name="deploy_prod", client=waf)
    def deploy_prod():
        return "deployed"

    with waf.session(session_id="sess_ttl"):
        run_tests()
        assert deploy_prod() == "deployed"
        # Wait past 1s TTL -> predecessor authorization expires!
        time.sleep(1.15)
        with pytest.raises(GuardWAFSecurityError, match="Sequence Violation"):
            deploy_prod()

    # Forbidden predecessor in separate session
    with waf.session(session_id="sess_conflict"):
        run_tests()
        bypass_ci()
        with pytest.raises(GuardWAFSecurityError, match="Sequence Conflict"):
            deploy_prod()


def test_parameter_schema_egress_and_role_rbac():
    rules = PolicyRules(
        role_permissions=[
            RolePermissionRule(tool="admin_wipe", allowed_roles=["admin", "secops"], denied_roles=["guest"])
        ],
        parameter_schemas=[
            ParameterSchemaRule(
                tool="create_ticket",
                required_params=["title", "priority"],
                allowed_params=["title", "priority", "notes"],
                reject_unknown_params=True,
                param_types={"title": "str", "priority": "int"},
                allowed_values={"priority": [1, 2, 3]},
                min_length={"title": 3},
                patterns={"title": r"^[A-Za-z0-9 _-]+$"},
            )
        ],
        egress_rules=[
            EgressRule(
                tool="call_webhook",
                param_name="url",
                allowed_domains=["hooks.example.com"],
                require_https=True,
                block_private_ips=True,
            )
        ],
    )
    waf = GuardWAF(
        policy=PolicyConfig(metadata=PolicyMetadata(policy_name="enterprise_pol"), rules=rules),
        secret_key="enterprise_pol_secret_32_bytes_long",
    )

    @protect(tool_name="admin_wipe", client=waf)
    def admin_wipe():
        return "wiped"

    @protect(tool_name="create_ticket", client=waf)
    def create_ticket(**kwargs):
        return kwargs

    @protect(tool_name="call_webhook", client=waf)
    def call_webhook(url: str):
        return url

    # 1. RBAC checks
    with waf.session(session_id="s_rbac", user_role="user"):
        with pytest.raises(GuardWAFSecurityError, match="Role Unauthorized"):
            admin_wipe()
    with waf.session(session_id="s_rbac_ok", user_role="admin"):
        assert admin_wipe() == "wiped"

    # 2. Schema checks
    assert create_ticket(title="Server Issue", priority=1) == {"title": "Server Issue", "priority": 1}
    with pytest.raises(GuardWAFSecurityError, match="Unexpected parameter"):
        create_ticket(title="Server Issue", priority=1, __proto__="pollute")
    with pytest.raises(GuardWAFSecurityError, match="Schema Enum Violation"):
        create_ticket(title="Server Issue", priority=99)
    with pytest.raises(GuardWAFSecurityError, match="Schema Type Violation"):
        create_ticket(title="Server Issue", priority="1")

    # 3. Egress checks
    assert call_webhook(url="https://hooks.example.com/v1/notify") == "https://hooks.example.com/v1/notify"
    with pytest.raises(GuardWAFSecurityError, match="Insecure HTTP Egress"):
        call_webhook(url="http://hooks.example.com/v1/notify")
    with pytest.raises(GuardWAFSecurityError, match="Unauthorized Egress Domain"):
        call_webhook(url="https://attacker.evil/exfil")


def test_conditional_hitl_operators_and_circuit_breaker():
    rules = PolicyRules(
        hitl_rules=[
            HITLRule(tool="prod_deploy", always=True),
            HITLRule(tool="send_email", condition_param="recipient", operator="not_in", value=["ops@company.com"]),
        ],
        circuit_breaker=CircuitBreakerConfig(
            enabled=True,
            max_consecutive_blocks=3,
            max_blocks_in_window=5,
            window_seconds=60,
            cooldown_seconds=60,
        ),
        allowed_tools=["safe_ping", "prod_deploy", "send_email"],
    )
    waf = GuardWAF(
        policy=PolicyConfig(metadata=PolicyMetadata(policy_name="cb_hitl_pol"), rules=rules),
        secret_key="cb_hitl_secret_key_32_bytes_long_12",
    )

    @protect(tool_name="safe_ping", client=waf)
    def safe_ping():
        return "pong"

    @protect(tool_name="prod_deploy", client=waf)
    def prod_deploy():
        return "deployed"

    @protect(tool_name="send_email", client=waf)
    def send_email(recipient: str):
        return recipient

    with waf.session(session_id="sess_hitl_ops"):
        with pytest.raises(GuardWAFHITLRequiredError):
            prod_deploy()
        assert send_email(recipient="ops@company.com") == "ops@company.com"
        with pytest.raises(GuardWAFHITLRequiredError):
            send_email(recipient="external@gmail.com")

    # Circuit breaker test: 3 consecutive unconfigured/blocked calls trip the breaker
    @protect(tool_name="forbidden_tool", client=waf)
    def forbidden_tool():
        return "nope"

    with waf.session(session_id="sess_cb"):
        assert safe_ping() == "pong"
        for _ in range(3):
            with pytest.raises(GuardWAFSecurityError, match="Default Deny"):
                forbidden_tool()
        # Now even safe_ping is quarantined by the tripped circuit breaker!
        with pytest.raises(GuardWAFSecurityError, match="Circuit Breaker Tripped"):
            safe_ping()


def test_presets_and_yaml_preset_expansion():
    for pname in ["standard", "strict", "fintech", "devops", "rag"]:
        waf = GuardWAF.from_preset(pname, secret_key="preset_secret_key_32_bytes_long_123")
        res_bad = waf.inspect("exec_sql", {"query": "SELECT 1; DROP TABLE users;"})
        if pname == "rag":
            # rag preset disables sqli unless enabled, check ssrf/prompt instead
            res_ssrf = waf.inspect("fetch", {"url": "http://169.254.169.254/latest/meta-data/"})
            assert res_ssrf.status == "blocked"
        else:
            assert res_bad.status == "blocked"

    # Standard preset allows arbitrary safe tool without manual allowlist
    std_waf = GuardWAF.from_preset("standard")
    res_ok = std_waf.inspect("my_custom_tool", {"text": "Summarize quarterly revenue"})
    assert res_ok.status == "allowed"

    # Strict preset denies unconfigured tools
    strict_waf = GuardWAF.from_preset("strict")
    res_deny = strict_waf.inspect("my_custom_tool", {"text": "hello"})
    assert res_deny.status == "blocked"
    assert "Default Deny" in res_deny.outcome

    # YAML `presets: [standard]` expansion
    yaml_pol = load_policy_from_yaml(
        """
metadata:
  policy_name: yaml_preset_combo
presets:
  - standard
rules:
  rate_limits:
    - tool: search
      max_calls: 5
"""
    )
    assert len(yaml_pol.rules.shields) >= 6
    assert yaml_pol.default_deny is False
