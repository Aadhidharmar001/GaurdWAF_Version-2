"""
Path Traversal & Sensitive File Access Shield.
Detects directory traversal (../, ..\\, URL/double-encoded variants), UNC shares,
and sensitive OS/application credential file targets (.env, ~/.ssh, /etc/passwd, SAM).
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional

from guardwaf.shields.base import (
    BaseShield,
    ShieldFinding,
    decode_url_layers,
    iter_parameter_strings,
    strip_invisible_unicode,
)

_TRAVERSAL_RE = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")
_UNC_PATH_RE = re.compile(r"^\\\\[^\\\s]+\\[^\\\s]+")
_SENSITIVE_FILE_PATTERNS = [
    (
        re.compile(r"(?:^|[\\/])etc[\\/](?:passwd|shadow|sudoers|hosts|ssh[\\/]sshd_config)\b", re.IGNORECASE),
        "CRITICAL",
        "Access to sensitive Linux system file detected",
    ),
    (
        re.compile(r"(?:^|[\\/])proc[\\/](?:self|\d+)[\\/](?:environ|cmdline|maps|mem)\b", re.IGNORECASE),
        "CRITICAL",
        "Access to Linux /proc process secrets detected",
    ),
    (
        re.compile(r"(?:^|[\\/])\.ssh(?:[\\/]|$)|(?:^|[\\/])(?:id_rsa|id_ed25519|id_ecdsa|authorized_keys)\b", re.IGNORECASE),
        "CRITICAL",
        "Access to SSH private key or configuration detected",
    ),
    (
        re.compile(r"(?:^|[\\/])\.aws[\\/]credentials\b|(?:^|[\\/])\.kube[\\/]config\b|(?:^|[\\/])\.docker[\\/]config\.json\b", re.IGNORECASE),
        "CRITICAL",
        "Access to cloud/container credentials file detected",
    ),
    (
        re.compile(r"(?:^|[\\/])\.env(?:\.[a-z0-9_-]+)?$|(?:^|[\\/])\.git[\\/](?:config|credentials)\b", re.IGNORECASE),
        "HIGH",
        "Access to environment secret (.env) or git credential file detected",
    ),
    (
        re.compile(r"windows[\\/]system32[\\/]config[\\/](?:sam|system|security)\b", re.IGNORECASE),
        "CRITICAL",
        "Access to Windows SAM/registry credential hive detected",
    ),
]


class PathTraversalShield(BaseShield):
    """Detects directory traversal and unauthorized sensitive file system access."""

    name = "path_traversal"
    owasp_code = "LLM02"

    def inspect(
        self,
        tool_name: str,
        parameters: Dict[str, Any],
        options: Optional[Dict[str, Any]] = None,
    ) -> List[ShieldFinding]:
        opts = options or {}
        allowed_base_paths: List[str] = opts.get("allowed_base_paths") or []
        blocked_extensions: List[str] = [ext.lower() for ext in (opts.get("blocked_extensions") or [])]

        findings: List[ShieldFinding] = []
        for path, raw_val in iter_parameter_strings(parameters):
            if not raw_val or len(raw_val) < 2:
                continue

            # Replace overlong UTF-8 dot/slash encodings if present
            decoded = strip_invisible_unicode(decode_url_layers(raw_val, passes=3))
            decoded_norm = decoded.replace("%c0%af", "/").replace("%c1%9c", "\\")

            if _TRAVERSAL_RE.search(decoded_norm):
                findings.append(
                    ShieldFinding(
                        shield=self.name,
                        category="Path Traversal",
                        severity="CRITICAL",
                        owasp_code=self.owasp_code,
                        param_path=path,
                        detail="Directory traversal sequence (../ or ..\\) detected",
                        evidence=decoded_norm[:120],
                    )
                )
                continue

            if _UNC_PATH_RE.match(decoded_norm):
                findings.append(
                    ShieldFinding(
                        shield=self.name,
                        category="UNC Network Share Access",
                        severity="HIGH",
                        owasp_code=self.owasp_code,
                        param_path=path,
                        detail="Windows UNC network share path detected",
                        evidence=decoded_norm[:120],
                    )
                )
                continue

            matched_sensitive = False
            for pat, sev, detail in _SENSITIVE_FILE_PATTERNS:
                if pat.search(decoded_norm):
                    findings.append(
                        ShieldFinding(
                            shield=self.name,
                            category="Sensitive File Access",
                            severity=sev,
                            owasp_code=self.owasp_code,
                            param_path=path,
                            detail=detail,
                            evidence=decoded_norm[:120],
                        )
                    )
                    matched_sensitive = True
                    break
            if matched_sensitive:
                continue

            # Check extension and allowed base path rules if path-like parameter
            is_path_param = any(
                tok in path.lower() for tok in ("path", "file", "dir", "folder", "filename", "filepath")
            )
            if is_path_param:
                if blocked_extensions:
                    lower_val = decoded_norm.lower().strip()
                    if any(lower_val.endswith(ext) for ext in blocked_extensions):
                        findings.append(
                            ShieldFinding(
                                shield=self.name,
                                category="Blocked File Extension",
                                severity="HIGH",
                                owasp_code=self.owasp_code,
                                param_path=path,
                                detail=f"Blocked file extension in path '{decoded_norm[:80]}'",
                                evidence=decoded_norm[:120],
                            )
                        )
                        continue

                if allowed_base_paths:
                    norm_target = os.path.normpath(decoded_norm)
                    if not any(
                        norm_target.startswith(os.path.normpath(base)) for base in allowed_base_paths
                    ):
                        findings.append(
                            ShieldFinding(
                                shield=self.name,
                                category="Path Outside Allowed Sandbox",
                                severity="HIGH",
                                owasp_code=self.owasp_code,
                                param_path=path,
                                detail=f"Path '{norm_target}' is outside allowed directories",
                                evidence=norm_target[:120],
                            )
                        )

        return findings
