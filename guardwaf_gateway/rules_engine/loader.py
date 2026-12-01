import os

import yaml

from guardwaf.presets import get_preset_policy
from guardwaf_gateway.models import PolicyConfig, ShieldRule


def _expand_gateway_presets(policy: PolicyConfig) -> PolicyConfig:
    if not policy.presets:
        return policy
    existing = {s.name for s in policy.rules.shields}
    for preset_name in policy.presets:
        preset_pol = get_preset_policy(preset_name)
        for s in preset_pol.rules.shields:
            if s.name not in existing:
                policy.rules.shields.append(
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
    return policy


def load_policy_from_yaml(filepath: str) -> PolicyConfig:
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"Policy file not found at path: {filepath}")
    with open(filepath, "r", encoding="utf-8") as f:
        raw_data = yaml.safe_load(f)
        if isinstance(raw_data, dict) and raw_data.get("presets") and "default_deny" not in raw_data:
            if "strict" not in [p.lower() for p in raw_data["presets"]]:
                raw_data["default_deny"] = False
                raw_data.setdefault("default_action", "allow")
        policy = PolicyConfig.model_validate(raw_data)
        return _expand_gateway_presets(policy)


def parse_policy_yaml(yaml_content: str) -> PolicyConfig:
    raw_data = yaml.safe_load(yaml_content)
    if isinstance(raw_data, dict) and raw_data.get("presets") and "default_deny" not in raw_data:
        if "strict" not in [p.lower() for p in raw_data["presets"]]:
            raw_data["default_deny"] = False
            raw_data.setdefault("default_action", "allow")
    policy = PolicyConfig.model_validate(raw_data)
    return _expand_gateway_presets(policy)
