"""
Built-In Zero-Config Security Presets for GuardWAF.
Allows developers to activate multi-layered agent protection in one line:
    waf = GuardWAF.from_preset("standard")
"""

from __future__ import annotations

from typing import Dict, List

from guardwaf.core.models import (
    BulkThresholdRule,
    CircuitBreakerConfig,
    HITLRule,
    PolicyConfig,
    PolicyMetadata,
    PolicyRules,
    ShieldRule,
)

PRESET_CATALOG: Dict[str, Dict[str, str]] = {
    "standard": {
        "title": "Standard Agent Shield (Zero-Config)",
        "description": (
            "Enables all 6 threat shields (SQLi, Command Injection, Path Traversal, SSRF, DLP/Secrets, "
            "Prompt Injection) plus Loop Circuit Breaker with default_deny=False so any tool works immediately."
        ),
    },
    "strict": {
        "title": "Strict Zero-Trust Enterprise",
        "description": (
            "Enables all 6 threat shields, strict circuit breaker, and default_deny=True requiring explicit tool allowlisting."
        ),
    },
    "fintech": {
        "title": "Financial & Payments Guardrail",
        "description": (
            "Protects financial agents with strict DLP (payment cards & secrets), negative-amount blocking, "
            "bulk caps, HITL escalation on high-value operations, and circuit breaking."
        ),
    },
    "devops": {
        "title": "DevOps / Coding Agent Sandbox",
        "description": (
            "Hardens coding, shell, and infrastructure agents against command injection, path traversal (.env/.ssh), "
            "cloud metadata SSRF, and credential exfiltration."
        ),
    },
    "rag": {
        "title": "RAG & Web Research Agent",
        "description": (
            "Protects retrieval and browsing agents from SSRF against internal networks, indirect prompt injection, "
            "Unicode steganography, and secret leakage."
        ),
    },
}


def _all_shields(read_only_sql: bool = False) -> List[ShieldRule]:
    return [
        ShieldRule(
            name="sqli",
            enabled=True,
            action="block",
            options={"read_only_only": read_only_sql, "block_unbounded_mutations": True},
        ),
        ShieldRule(name="command_injection", enabled=True, action="block"),
        ShieldRule(name="path_traversal", enabled=True, action="block"),
        ShieldRule(
            name="ssrf",
            enabled=True,
            action="block",
            options={"block_private_ips": True, "require_https": False},
        ),
        ShieldRule(
            name="dlp",
            enabled=True,
            action="block",
            options={"detect_secrets": True, "detect_pii": True},
        ),
        ShieldRule(name="prompt_injection", enabled=True, action="block"),
    ]


def get_preset_policy(name: str) -> PolicyConfig:
    """Returns a complete PolicyConfig for the named built-in preset."""
    key = name.strip().lower()
    if key not in PRESET_CATALOG:
        raise ValueError(f"Unknown GuardWAF preset '{name}'. Available presets: {', '.join(PRESET_CATALOG.keys())}")

    if key == "standard":
        return PolicyConfig(
            metadata=PolicyMetadata(
                policy_name="preset_standard",
                version="2.0.0",
                description=PRESET_CATALOG["standard"]["description"],
            ),
            presets=["standard"],
            rules=PolicyRules(
                shields=_all_shields(),
                circuit_breaker=CircuitBreakerConfig(
                    enabled=True,
                    max_consecutive_blocks=5,
                    max_blocks_in_window=12,
                    window_seconds=60,
                    cooldown_seconds=300,
                ),
            ),
            default_deny=False,
            default_action="allow",
        )

    if key == "strict":
        return PolicyConfig(
            metadata=PolicyMetadata(
                policy_name="preset_strict",
                version="2.0.0",
                description=PRESET_CATALOG["strict"]["description"],
            ),
            presets=["strict"],
            rules=PolicyRules(
                shields=_all_shields(),
                circuit_breaker=CircuitBreakerConfig(
                    enabled=True,
                    max_consecutive_blocks=3,
                    max_blocks_in_window=6,
                    window_seconds=60,
                    cooldown_seconds=600,
                ),
            ),
            default_deny=True,
            default_action="block",
        )

    if key == "fintech":
        return PolicyConfig(
            metadata=PolicyMetadata(
                policy_name="preset_fintech",
                version="2.0.0",
                description=PRESET_CATALOG["fintech"]["description"],
            ),
            presets=["fintech"],
            rules=PolicyRules(
                shields=_all_shields(),
                bulk_thresholds=[
                    BulkThresholdRule(tool="issue_refund", param_name="amount", max_value=1000.0, allow_negative=False),
                    BulkThresholdRule(tool="process_refund", param_name="amount", max_value=1000.0, allow_negative=False),
                    BulkThresholdRule(tool="transfer_funds", param_name="amount", max_value=5000.0, allow_negative=False),
                ],
                hitl_rules=[
                    HITLRule(tool="issue_refund", condition_param="amount", greater_than=250.0),
                    HITLRule(tool="process_refund", condition_param="amount", greater_than=250.0),
                    HITLRule(tool="transfer_funds", condition_param="amount", greater_than=500.0),
                    HITLRule(tool="*", min_risk_score=70.0),
                ],
                circuit_breaker=CircuitBreakerConfig(
                    enabled=True,
                    max_consecutive_blocks=3,
                    max_blocks_in_window=6,
                    window_seconds=60,
                    cooldown_seconds=600,
                ),
            ),
            default_deny=False,
            default_action="allow",
        )

    if key == "devops":
        shields = [
            ShieldRule(name="command_injection", enabled=True, action="block"),
            ShieldRule(
                name="path_traversal",
                enabled=True,
                action="block",
                options={"blocked_extensions": [".pem", ".key", ".p12", ".pfx", ".env"]},
            ),
            ShieldRule(name="ssrf", enabled=True, action="block", options={"block_private_ips": True}),
            ShieldRule(name="dlp", enabled=True, action="block", options={"detect_secrets": True, "detect_pii": False}),
            ShieldRule(name="sqli", enabled=True, action="block", options={"block_unbounded_mutations": True}),
            ShieldRule(name="prompt_injection", enabled=True, action="block"),
        ]
        return PolicyConfig(
            metadata=PolicyMetadata(
                policy_name="preset_devops",
                version="2.0.0",
                description=PRESET_CATALOG["devops"]["description"],
            ),
            presets=["devops"],
            rules=PolicyRules(
                shields=shields,
                circuit_breaker=CircuitBreakerConfig(
                    enabled=True,
                    max_consecutive_blocks=4,
                    max_blocks_in_window=8,
                    window_seconds=60,
                    cooldown_seconds=300,
                ),
            ),
            default_deny=False,
            default_action="allow",
        )

    # "rag"
    return PolicyConfig(
        metadata=PolicyMetadata(
            policy_name="preset_rag",
            version="2.0.0",
            description=PRESET_CATALOG["rag"]["description"],
        ),
        presets=["rag"],
        rules=PolicyRules(
            shields=[
                ShieldRule(name="ssrf", enabled=True, action="block", options={"block_private_ips": True}),
                ShieldRule(name="prompt_injection", enabled=True, action="block"),
                ShieldRule(name="dlp", enabled=True, action="block", options={"detect_secrets": True, "detect_pii": True}),
                ShieldRule(name="path_traversal", enabled=True, action="block"),
            ],
            circuit_breaker=CircuitBreakerConfig(
                enabled=True,
                max_consecutive_blocks=5,
                max_blocks_in_window=10,
                window_seconds=60,
                cooldown_seconds=300,
            ),
        ),
        default_deny=False,
        default_action="allow",
    )


def merge_presets_into_policy(policy: PolicyConfig) -> PolicyConfig:
    """
    Expands any preset names listed in `policy.presets` into `policy.rules`
    without overwriting explicit user-defined shields or rules.
    """
    if not policy.presets:
        return policy

    existing_shield_names = {s.name for s in policy.rules.shields}
    for preset_name in policy.presets:
        preset_pol = get_preset_policy(preset_name)
        for shield in preset_pol.rules.shields:
            if shield.name not in existing_shield_names:
                policy.rules.shields.append(shield.model_copy())
                existing_shield_names.add(shield.name)
        if policy.rules.circuit_breaker is None and preset_pol.rules.circuit_breaker is not None:
            policy.rules.circuit_breaker = preset_pol.rules.circuit_breaker.model_copy()

    return policy


def list_presets() -> List[Dict[str, str]]:
    """Returns metadata for all built-in security presets."""
    return [{"name": k, **v} for k, v in PRESET_CATALOG.items()]
