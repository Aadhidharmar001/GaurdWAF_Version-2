from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

# --- Session Context & Request Schemas ---


class SessionContext(BaseModel):
    customer_id: Optional[str] = None
    user_role: Optional[str] = "user"
    allowed_scope_ids: List[str] = Field(default_factory=list)


class AgentIdentity(BaseModel):
    agent_id: str
    owning_team: Optional[str] = "engineering"
    approved_scopes: List[str] = Field(default_factory=list)
    status: str = "active"


class ToolCallRequest(BaseModel):
    agent_id: str
    session_id: str
    tenant_id: str = "default"
    tool: str
    parameters: Dict[str, Any] = Field(default_factory=dict)
    session_context: Optional[SessionContext] = None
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


class ToolCallResponse(BaseModel):
    action_id: Optional[str] = None
    status: str
    message: str
    evaluation_details: Dict[str, Any]
    result: Optional[Any] = None


class HITLDecision(BaseModel):
    decision: str  # "approve" or "reject"
    reason: Optional[str] = None
    approver_id: Optional[str] = "admin"


# --- Policy & Rule Definition Schemas ---


class RateLimitRule(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    tool: str
    max_calls_per_minute: int = Field(alias="max_calls", default=10)
    window_seconds: int = 60
    scope: str = "session"  # "session", "agent", "tenant", "global"
    action: str = "block"
    shadow_mode: bool = False

    @property
    def max_calls(self) -> int:
        return self.max_calls_per_minute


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
    action: str = "block"
    shadow_mode: bool = False


class BudgetLimitRule(BaseModel):
    tool: str
    param_name: str
    max_total: float
    window_seconds: int = 3600
    scope: str = "session"  # "session", "agent", "tenant", "global"
    action: str = "block"
    shadow_mode: bool = False


class DataScopeRule(BaseModel):
    tool: str
    param_name: str
    pattern: Optional[str] = None
    check_session_customer_id: bool = False
    allowed_values: List[str] = Field(default_factory=list)
    blocked_values: List[str] = Field(default_factory=list)
    action: str = "require_hitl"
    shadow_mode: bool = False


class ParameterBlocklistRule(BaseModel):
    tool: str
    param_name: str
    blocklist: List[str]
    action: str = "block"
    shadow_mode: bool = False


class ParameterSchemaRule(BaseModel):
    tool: str
    required_params: List[str] = Field(default_factory=list)
    allowed_params: Optional[List[str]] = None
    reject_unknown_params: bool = False
    param_types: Dict[str, str] = Field(default_factory=dict)
    allowed_values: Dict[str, List[Any]] = Field(default_factory=dict)
    patterns: Dict[str, str] = Field(default_factory=dict)
    min_length: Dict[str, int] = Field(default_factory=dict)
    max_length: Dict[str, int] = Field(default_factory=dict)
    action: str = "block"
    shadow_mode: bool = False


class EgressRule(BaseModel):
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
    operator: Optional[str] = None
    value: Optional[Any] = None
    always: bool = False
    min_risk_score: Optional[float] = None
    action: str = "require_hitl"
    shadow_mode: bool = False


class ShieldRule(BaseModel):
    name: str
    enabled: bool = True
    tools: List[str] = Field(default_factory=lambda: ["*"])
    exclude_tools: List[str] = Field(default_factory=list)
    exclude_params: List[str] = Field(default_factory=list)
    action: str = "block"
    options: Dict[str, Any] = Field(default_factory=dict)
    shadow_mode: bool = False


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
    allowed_tools: List[str] = Field(default_factory=list)


class PolicyMetadata(BaseModel):
    policy_name: str
    version: str = "1.0"
    description: str = "GuardWAF Security Policy"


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
        if not self.presets:
            return
        from guardwaf.presets import get_preset_policy

        existing = {s.name for s in self.rules.shields}
        for preset_name in self.presets:
            preset_pol = get_preset_policy(preset_name)
            for s in preset_pol.rules.shields:
                if s.name not in existing:
                    self.rules.shields.append(
                        ShieldRule(
                            name=s.name,
                            enabled=s.enabled,
                            tools=list(s.tools),
                            exclude_tools=list(s.exclude_tools),
                            exclude_params=list(s.exclude_params),
                            action=s.action,
                            options=dict(s.options),
                            shadow_mode=s.shadow_mode,
                        )
                    )
                    existing.add(s.name)
