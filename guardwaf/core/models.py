"""
Core Data Models for GuardWAF Action Authorization Engine.
Supports comprehensive pre-execution policies, threat shields, schemas, budgets,
egress controls, RBAC, conditional HITL gates, and circuit breakers.
"""

import enum
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

_PRESET_EXPANSION_STATE = threading.local()


class ActionState(str, enum.Enum):
    CREATED = "CREATED"
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"
    EXECUTING = "EXECUTING"
    EXECUTED = "EXECUTED"


class SessionContext(BaseModel):
    session_id: str
    principal_id: Optional[str] = None
    customer_id: Optional[str] = None
    tenant_id: Optional[str] = "default"
    user_role: Optional[str] = "user"
    allowed_scope_ids: List[str] = Field(default_factory=list)


class AgentIdentity(BaseModel):
    agent_id: str
    owning_team: Optional[str] = "engineering"
    approved_scopes: List[str] = Field(default_factory=list)
    status: str = "active"


class ActionIntent(BaseModel):
    intent_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    agent_id: str
    tool_name: str
    parameters: Dict[str, Any] = Field(default_factory=dict)
    parameter_digest: str
    session_context: Optional[SessionContext] = None


class ActionGrant(BaseModel):
    grant_id: str
    issuer: str = "guardwaf-local-engine"
    subject_agent: str
    principal_id: Optional[str] = None
    tenant_id: Optional[str] = "default"
    delegated_authority_id: Optional[str] = None
    session_id: str

    target_action: str
    parameter_digest: str
    policy_version: str = "v1"
    key_id: str = "k1"
    issued_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime
    nonce: str
    signature: str


class PendingAction(BaseModel):
    pending_action_id: str
    tenant_id: Optional[str] = "default"
    agent_id: str

    delegating_principal: Optional[str] = None
    session_id: str
    tool_name: str
    canonical_parameters: str
    parameters: Dict[str, Any] = Field(default_factory=dict)
    parameter_digest: str
    action_intent_digest: str
    policy_decision: str = "pending_hitl"
    matched_rule: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime
    status: ActionState = ActionState.PENDING
    approver_id: Optional[str] = None
    approved_at: Optional[datetime] = None
    denied_reason: Optional[str] = None
    execution_status: str = "UNEXECUTED"
    idempotency_key: str
    approval_token: Optional[str] = None


class RuleResult(BaseModel):
    status: str  # "allowed", "blocked", "pending_hitl", "shadow_blocked"
    outcome: str
    matched_rule: Optional[str] = None
    risk_score: Optional[float] = 0.0
    risk_level: Optional[str] = "LOW"
    entropy: Optional[float] = 0.0
    owasp_code: Optional[str] = "LLM06"
    risk_factors: List[str] = Field(default_factory=list)
    redacted_parameters: Optional[Dict[str, Any]] = None
    hitl_id: Optional[str] = None
    hitl_approval_token: Optional[str] = None
    pending_action: Optional[PendingAction] = None


# --- Policy Rule Configurations ---


class RateLimitRule(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    tool: str
    max_calls: int = Field(alias="max_calls_per_minute", default=10)
    window_seconds: int = 60
    scope: str = "session"  # "session", "agent", "tenant", "global"
    action: str = "block"
    shadow_mode: bool = False


class SequenceRule(BaseModel):
    tool: str
    required_predecessor: Optional[str] = None
    requires: List[str] = Field(default_factory=list)
    forbidden_predecessors: List[str] = Field(default_factory=list)
    max_age_seconds: Optional[int] = None
    action: str = "block"
    shadow_mode: bool = False

    def get_predecessors(self) -> List[str]:
        if self.requires:
            return self.requires
        if self.required_predecessor:
            return [self.required_predecessor]
        return []


class BulkThresholdRule(BaseModel):
    tool: str
    param_name: str
    max_value: float
    min_value: Optional[float] = None
    allow_negative: bool = False
    action: Literal["block", "require_hitl", "audit"] = "block"
    shadow_mode: bool = False


class BudgetLimitRule(BaseModel):
    """Cumulative numeric budget limit across multiple calls in a time window."""

    tool: str
    param_name: str
    max_total: float
    window_seconds: int = 3600
    scope: str = "session"  # "session", "agent", "tenant"
    action: str = "block"
    shadow_mode: bool = False


class DataScopeRule(BaseModel):
    tool: str
    param_name: str
    pattern: Optional[str] = None
    check_session_customer_id: bool = False
    allowed_values: List[str] = Field(default_factory=list)
    blocked_values: List[str] = Field(default_factory=list)
    action: str = "block"
    shadow_mode: bool = False


class ParameterBlocklistRule(BaseModel):
    tool: str
    param_name: str
    blocklist: List[str]
    action: str = "block"
    shadow_mode: bool = False


class ParameterSchemaRule(BaseModel):
    """Strict structural, type, enum, length, and unknown-parameter enforcement."""

    tool: str
    required_params: List[str] = Field(default_factory=list)
    allowed_params: Optional[List[str]] = None
    reject_unknown_params: bool = False
    param_types: Dict[str, str] = Field(default_factory=dict)  # str, int, float, bool, list, dict
    allowed_values: Dict[str, List[Any]] = Field(default_factory=dict)
    patterns: Dict[str, str] = Field(default_factory=dict)
    min_length: Dict[str, int] = Field(default_factory=dict)
    max_length: Dict[str, int] = Field(default_factory=dict)
    action: str = "block"
    shadow_mode: bool = False


class EgressRule(BaseModel):
    """Network domain, HTTPS, private-IP, and filesystem egress controls."""

    tool: str
    param_name: str = "*"
    allowed_domains: List[str] = Field(default_factory=list)
    blocked_domains: List[str] = Field(default_factory=list)
    require_https: bool = False
    block_private_ips: bool = True
    allowed_paths: List[str] = Field(default_factory=list)
    blocked_paths: List[str] = Field(default_factory=list)
    action: str = "block"
    shadow_mode: bool = False


class RolePermissionRule(BaseModel):
    """Tool-level RBAC enforcement based on SessionContext.user_role."""

    tool: str
    allowed_roles: List[str] = Field(default_factory=list)
    denied_roles: List[str] = Field(default_factory=list)
    require_role: bool = True
    action: str = "block"
    shadow_mode: bool = False


class HITLRule(BaseModel):
    tool: str
    condition_param: Optional[str] = None
    greater_than: Optional[float] = None
    operator: Optional[str] = None  # gt, gte, lt, lte, eq, neq, contains, matches, in, not_in
    value: Optional[Any] = None
    always: bool = False
    min_risk_score: Optional[float] = None  # 0-100 scale
    action: str = "require_hitl"
    shadow_mode: bool = False


class ShieldRule(BaseModel):
    """Built-in threat shield configuration (sqli, command_injection, path_traversal, ssrf, dlp, prompt_injection)."""

    name: str
    enabled: bool = True
    tools: List[str] = Field(default_factory=lambda: ["*"])
    exclude_tools: List[str] = Field(default_factory=list)
    exclude_params: List[str] = Field(default_factory=list)
    action: str = "block"  # "block", "require_hitl", "audit", "redact"
    options: Dict[str, Any] = Field(default_factory=dict)
    shadow_mode: bool = False


class CircuitBreakerConfig(BaseModel):
    """Auto-quarantines runaway or probing sessions/agents after repeated policy blocks."""

    enabled: bool = False
    max_consecutive_blocks: int = 5
    max_blocks_in_window: int = 10
    window_seconds: int = 60
    cooldown_seconds: int = 300
    scope: str = "session"  # "session" or "agent"


class PolicyRules(BaseModel):
    rate_limits: List[RateLimitRule] = Field(default_factory=list)
    sequences: List[SequenceRule] = Field(default_factory=list)
    bulk_thresholds: List[BulkThresholdRule] = Field(default_factory=list)
    budget_limits: List[BudgetLimitRule] = Field(default_factory=list)
    data_scope: List[DataScopeRule] = Field(default_factory=list)
    parameter_blocklist: List[ParameterBlocklistRule] = Field(default_factory=list)
    parameter_schemas: List[ParameterSchemaRule] = Field(default_factory=list)
    egress_rules: List[EgressRule] = Field(default_factory=list)
    role_permissions: List[RolePermissionRule] = Field(default_factory=list)
    hitl_rules: List[HITLRule] = Field(default_factory=list)
    shields: List[ShieldRule] = Field(default_factory=list)
    circuit_breaker: Optional[CircuitBreakerConfig] = None
    allowed_tools: List[str] = Field(default_factory=list)


class PolicyMetadata(BaseModel):
    policy_name: str
    version: str = "1.0"
    description: Optional[str] = "GuardWAF Security Policy"


class PolicyConfig(BaseModel):
    metadata: PolicyMetadata
    shadow_mode: bool = False
    presets: List[str] = Field(default_factory=list)
    rules: PolicyRules = Field(default_factory=PolicyRules)
    default_deny: bool = True
    default_action: str = "block"

    @field_validator("rules", mode="before")
    @classmethod
    def _coerce_rules(cls, v: Any) -> Any:
        if v is None:
            return PolicyRules()
        if isinstance(v, dict):
            return PolicyRules(**v)
        return v

    def model_post_init(self, __context: Any) -> None:
        if not self.presets or getattr(_PRESET_EXPANSION_STATE, "expanding", False):
            return
        _PRESET_EXPANSION_STATE.expanding = True
        try:
            from guardwaf.presets import merge_presets_into_policy

            merge_presets_into_policy(self)
        finally:
            _PRESET_EXPANSION_STATE.expanding = False
