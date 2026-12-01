"""
GuardWAF Built-In Threat Shields Registry & Execution Runner.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from guardwaf.shields.base import BaseShield, ShieldFinding
from guardwaf.shields.command_shield import CommandInjectionShield
from guardwaf.shields.dlp_shield import DLPSecretShield, redact_dlp_findings_in_params
from guardwaf.shields.path_shield import PathTraversalShield
from guardwaf.shields.prompt_shield import PromptInjectionShield
from guardwaf.shields.sql_shield import SQLInjectionShield
from guardwaf.shields.ssrf_shield import SSRFShield, check_url_egress

SHIELD_REGISTRY: Dict[str, BaseShield] = {
    "sqli": SQLInjectionShield(),
    "command_injection": CommandInjectionShield(),
    "path_traversal": PathTraversalShield(),
    "ssrf": SSRFShield(),
    "dlp": DLPSecretShield(),
    "prompt_injection": PromptInjectionShield(),
}

ALL_SHIELD_NAMES = list(SHIELD_REGISTRY.keys())


def run_shields(
    tool_name: str,
    parameters: Dict[str, Any],
    shield_names: Optional[List[str]] = None,
    shield_options: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[ShieldFinding]:
    """
    Executes the specified threat shields (or all shields if None) over tool parameters.
    Returns findings ordered by severity (CRITICAL -> HIGH -> MEDIUM -> LOW).
    """
    names = shield_names if shield_names is not None else ALL_SHIELD_NAMES
    opts_map = shield_options or {}
    all_findings: List[ShieldFinding] = []

    for sname in names:
        shield = SHIELD_REGISTRY.get(sname)
        if shield:
            findings = shield.inspect(tool_name, parameters, options=opts_map.get(sname))
            all_findings.extend(findings)

    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    all_findings.sort(key=lambda f: severity_rank.get(f.severity.upper(), 4))
    return all_findings


__all__ = [
    "ALL_SHIELD_NAMES",
    "BaseShield",
    "CommandInjectionShield",
    "DLPSecretShield",
    "PathTraversalShield",
    "PromptInjectionShield",
    "SHIELD_REGISTRY",
    "SQLInjectionShield",
    "SSRFShield",
    "ShieldFinding",
    "check_url_egress",
    "redact_dlp_findings_in_params",
    "run_shields",
]
