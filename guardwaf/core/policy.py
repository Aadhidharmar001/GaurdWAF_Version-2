"""
Policy Loader and YAML Parser Module for GuardWAF.
Supports full declarative rule definitions, built-in presets, and schema validation.
"""

import os
from typing import Any, Dict, List, Literal, Optional, Tuple

import yaml
from pydantic import BaseModel, ConfigDict, Field

from guardwaf.core.models import (
    BudgetLimitRule,
    BulkThresholdRule,
    CircuitBreakerConfig,
    DataScopeRule,
    EgressRule,
    HITLRule,
    ParameterBlocklistRule,
    ParameterSchemaRule,
    PolicyConfig,
    PolicyMetadata,
    PolicyRules,
    RateLimitRule,
    RolePermissionRule,
    SequenceRule,
    ShieldRule,
)
from guardwaf.exceptions import GuardWAFConfigurationError
from guardwaf.presets import merge_presets_into_policy


class _ToggleSection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = True


class _IdentitySection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = True
    strict: bool = False


class _AuthorizationSection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = True
    default_deny: Optional[bool] = None
    default_action: Optional[Literal["block", "allow"]] = None


class _StateStoreSection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    backend: Literal["memory", "sqlite", "redis"] = "memory"
    sqlite_path: Optional[str] = None
    redis_url: Optional[str] = None


class PortableGuardWAFConfig(BaseModel):
    """Validated portable `guardwaf:` YAML configuration schema."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal["enforce", "shadow", "audit"] = "enforce"
    preset: Optional[str] = None
    presets: List[str] = Field(default_factory=list)
    environment: Optional[str] = None
    strict_identity: bool = False
    identity: _IdentitySection = Field(default_factory=_IdentitySection)
    authorization: _AuthorizationSection = Field(default_factory=_AuthorizationSection)
    rate_limiting: _ToggleSection = Field(default_factory=_ToggleSection)
    audit: _ToggleSection = Field(default_factory=_ToggleSection)
    hitl: _ToggleSection = Field(default_factory=_ToggleSection)
    state_store: _StateStoreSection = Field(default_factory=_StateStoreSection)
    rules: Optional[Dict[str, Any]] = None
    default_deny: Optional[bool] = None
    default_action: Optional[Literal["block", "allow"]] = None


_ALLOWED_TOP_LEVEL_KEYS = {
    "guardwaf",
    "metadata",
    "shadow_mode",
    "presets",
    "rules",
    "default_deny",
    "default_action",
}


def parse_config_dict(data: Dict[str, Any]) -> Tuple[PolicyConfig, Dict[str, Any]]:
    """
    Parses and strictly validates a YAML configuration dictionary.
    Supports both the portable `guardwaf:` schema and the declarative `metadata`/`rules` schema.
    Returns (PolicyConfig, runtime_options_dict).
    """
    if not isinstance(data, dict) or not data:
        raise GuardWAFConfigurationError("Configuration file is empty or must evaluate to a YAML mapping.")

    unknown_top = set(data.keys()) - _ALLOWED_TOP_LEVEL_KEYS
    if unknown_top:
        raise GuardWAFConfigurationError(
            f"Invalid configuration key(s): {', '.join(sorted(unknown_top))}. "
            f"Allowed top-level keys: {', '.join(sorted(_ALLOWED_TOP_LEVEL_KEYS))}."
        )

    runtime_opts: Dict[str, Any] = {
        "strict_identity": False,
        "audit_enabled": True,
        "state_store_config": None,
        "environment": None,
    }

    normalized = dict(data)

    if "guardwaf" in data:
        gw_raw = data["guardwaf"]
        if not isinstance(gw_raw, dict):
            raise GuardWAFConfigurationError("'guardwaf' section must be a YAML mapping.")
        try:
            gw_cfg = PortableGuardWAFConfig(**gw_raw)
        except Exception as e:
            raise GuardWAFConfigurationError(f"Invalid 'guardwaf' configuration: {e!s}") from e

        identity_explicit_enabled = (
            "enabled" in gw_cfg.identity.model_fields_set
            and bool(gw_cfg.identity.enabled)
            and ("strict" not in gw_cfg.identity.model_fields_set or gw_cfg.identity.strict)
        )
        runtime_opts["strict_identity"] = bool(
            gw_cfg.strict_identity or gw_cfg.identity.strict or identity_explicit_enabled
        )
        runtime_opts["audit_enabled"] = bool(gw_cfg.audit.enabled)
        runtime_opts["environment"] = gw_cfg.environment
        runtime_opts["state_store_config"] = gw_cfg.state_store.model_dump()

        # Mode mapping: enforce -> shadow_mode=False, shadow/audit -> shadow_mode=True
        normalized["shadow_mode"] = gw_cfg.mode in ("shadow", "audit")

        presets = list(normalized.get("presets") or [])
        if gw_cfg.preset and gw_cfg.preset not in presets:
            presets.insert(0, gw_cfg.preset)
        for p in gw_cfg.presets:
            if p not in presets:
                presets.append(p)
        if not presets and not gw_cfg.rules and not normalized.get("rules"):
            presets = ["standard"]
        normalized["presets"] = presets

        merged_rules = dict(normalized.get("rules") or {})
        if gw_cfg.rules:
            merged_rules.update(gw_cfg.rules)
        if not gw_cfg.rate_limiting.enabled:
            merged_rules["rate_limits"] = []
        if not gw_cfg.hitl.enabled:
            merged_rules["hitl_rules"] = []
        normalized["rules"] = merged_rules

        if gw_cfg.authorization.default_deny is not None:
            normalized["default_deny"] = gw_cfg.authorization.default_deny
        elif gw_cfg.default_deny is not None:
            normalized["default_deny"] = gw_cfg.default_deny
        elif not gw_cfg.authorization.enabled:
            normalized["default_deny"] = False
            normalized["default_action"] = "allow"

        if gw_cfg.authorization.default_action is not None:
            normalized["default_action"] = gw_cfg.authorization.default_action
        elif gw_cfg.default_action is not None:
            normalized["default_action"] = gw_cfg.default_action

    policy = parse_policy_dict(normalized)
    return policy, runtime_opts


def load_config_from_yaml(filepath_or_content: str) -> Tuple[PolicyConfig, Dict[str, Any]]:
    """
    Loads and strictly validates a portable GuardWAF configuration YAML file or string.
    Raises GuardWAFConfigurationError if file is missing or configuration is invalid.
    """
    if not filepath_or_content or not isinstance(filepath_or_content, str):
        raise GuardWAFConfigurationError("Configuration path or YAML content must be a non-empty string.")

    # Distinguish path-like strings that don't exist from multi-line YAML content
    looks_like_path = "\n" not in filepath_or_content and ":" not in filepath_or_content.split(os.sep)[-1]
    if os.path.exists(filepath_or_content):
        with open(filepath_or_content, "r", encoding="utf-8") as f:
            content = f.read()
    elif looks_like_path or filepath_or_content.endswith((".yaml", ".yml")):
        raise GuardWAFConfigurationError(f"Configuration file not found: '{filepath_or_content}'")
    else:
        content = filepath_or_content

    try:
        data = yaml.safe_load(content)
    except Exception as e:
        raise GuardWAFConfigurationError(f"Invalid YAML syntax in configuration: {e!s}") from e

    return parse_config_dict(data)


def parse_policy_dict(data: Dict[str, Any]) -> PolicyConfig:
    """
    Parses a dictionary representation of a policy into a validated PolicyConfig.
    Expands any configured `presets` cleanly.
    """
    if not isinstance(data, dict):
        raise GuardWAFConfigurationError("Policy configuration must be a dictionary.")

    unknown_top = set(data.keys()) - _ALLOWED_TOP_LEVEL_KEYS
    if unknown_top:
        raise GuardWAFConfigurationError(
            f"Unknown top-level policy key(s): {', '.join(sorted(unknown_top))}."
        )

    try:
        metadata_raw = data.get("metadata", {}) or {}
        metadata = PolicyMetadata(
            policy_name=metadata_raw.get("policy_name", "default_policy"),
            version=str(metadata_raw.get("version", "1.0")),
            description=metadata_raw.get("description", "GuardWAF Security Policy"),
        )
        shadow_mode = bool(data.get("shadow_mode", False))
        presets = list(data.get("presets", []) or [])

        rules_raw = data.get("rules", {}) or {}
        if not isinstance(rules_raw, dict):
            raise GuardWAFConfigurationError("'rules' section must be a dictionary.")

        rate_limits = [RateLimitRule(**item) for item in rules_raw.get("rate_limits", [])]
        sequences = [SequenceRule(**item) for item in rules_raw.get("sequences", [])]
        bulk_thresholds = [BulkThresholdRule(**item) for item in rules_raw.get("bulk_thresholds", [])]
        budget_limits = [BudgetLimitRule(**item) for item in rules_raw.get("budget_limits", [])]
        data_scope = [DataScopeRule(**item) for item in rules_raw.get("data_scope", [])]
        parameter_blocklist = [ParameterBlocklistRule(**item) for item in rules_raw.get("parameter_blocklist", [])]
        parameter_schemas = [ParameterSchemaRule(**item) for item in rules_raw.get("parameter_schemas", [])]
        egress_rules = [EgressRule(**item) for item in rules_raw.get("egress_rules", [])]
        role_permissions = [RolePermissionRule(**item) for item in rules_raw.get("role_permissions", [])]
        hitl_rules = [HITLRule(**item) for item in rules_raw.get("hitl_rules", [])]
        shields = [ShieldRule(**item) for item in rules_raw.get("shields", [])]
        cb_raw = rules_raw.get("circuit_breaker")
        circuit_breaker = CircuitBreakerConfig(**cb_raw) if isinstance(cb_raw, dict) else cb_raw

        allowed_tools = rules_raw.get("allowed_tools", []) or []

        rules = PolicyRules(
            rate_limits=rate_limits,
            sequences=sequences,
            bulk_thresholds=bulk_thresholds,
            budget_limits=budget_limits,
            data_scope=data_scope,
            parameter_blocklist=parameter_blocklist,
            parameter_schemas=parameter_schemas,
            egress_rules=egress_rules,
            role_permissions=role_permissions,
            hitl_rules=hitl_rules,
            shields=shields,
            circuit_breaker=circuit_breaker,
            allowed_tools=allowed_tools,
        )

        # If presets like "standard" are used without explicit default_deny, respect preset default
        if "default_deny" in data:
            default_deny = bool(data["default_deny"])
        elif presets and "strict" not in [p.lower() for p in presets]:
            default_deny = False
        else:
            default_deny = True

        default_action = data.get("default_action", "block" if default_deny else "allow")

        policy = PolicyConfig(
            metadata=metadata,
            shadow_mode=shadow_mode,
            presets=presets,
            rules=rules,
            default_deny=default_deny,
            default_action=default_action,
        )
        return merge_presets_into_policy(policy)
    except Exception as e:
        if isinstance(e, GuardWAFConfigurationError):
            raise
        raise GuardWAFConfigurationError(f"Failed to parse policy configuration: {e!s}") from e


def load_policy_from_yaml(filepath_or_content: str) -> PolicyConfig:
    """
    Loads and validates policy configuration from a YAML file path or raw YAML string.
    Supports both declarative policy YAML and portable `guardwaf:` configuration YAML.
    """
    if not filepath_or_content or not isinstance(filepath_or_content, str):
        raise GuardWAFConfigurationError("Policy path or YAML content must be a non-empty string.")

    if os.path.exists(filepath_or_content):
        with open(filepath_or_content, "r", encoding="utf-8") as f:
            content = f.read()
    elif filepath_or_content.endswith((".yaml", ".yml")) and "\n" not in filepath_or_content:
        raise GuardWAFConfigurationError(f"Policy file not found: '{filepath_or_content}'")
    else:
        content = filepath_or_content

    try:
        data = yaml.safe_load(content)
        if not isinstance(data, dict):
            raise GuardWAFConfigurationError("YAML content must evaluate to a dictionary.")
        if "guardwaf" in data:
            policy, _ = parse_config_dict(data)
            return policy
        return parse_policy_dict(data)
    except Exception as e:
        if isinstance(e, GuardWAFConfigurationError):
            raise e
        raise GuardWAFConfigurationError(f"Invalid YAML syntax in policy: {e!s}") from e
