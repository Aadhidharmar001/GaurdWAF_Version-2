"""
SSRF (Server-Side Request Forgery) & Network Egress Shield.
Blocks dangerous URI schemes (file://, gopher://, dict://), cloud metadata endpoints
(169.254.169.254, metadata.google.internal), loopback/private RFC1918 IP ranges,
and obfuscated integer/hex/octal IPs. Also provides domain allow/block validation.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from guardwaf.shields.base import (
    BaseShield,
    ShieldFinding,
    decode_url_layers,
    iter_parameter_strings,
    strip_invisible_unicode,
)

_URL_EXTRACT_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^\s'\"<>]+)", re.IGNORECASE)
_DANGEROUS_SCHEMES = {"file", "gopher", "dict", "ldap", "ldaps", "ftp", "ftps", "jar", "php", "expect", "tftp"}
_LOCAL_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
    "metadata.azure.internal",
    "169.254.169.254",
    "100.100.100.200",
    "0.0.0.0",
}


def _parse_obfuscated_ip(hostname: str) -> Optional[ipaddress._BaseAddress]:
    """Parses standard IPv4/IPv6 as well as integer, hex (0x7f000001), or octal IP obfuscations."""
    host = hostname.strip("[]").lower()
    if not host:
        return None
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass

    # Decimal integer IP (e.g. 2130706433 -> 127.0.0.1) or hex integer IP (0x7f000001)
    try:
        if host.startswith("0x") and re.fullmatch(r"0x[0-9a-f]+", host):
            val = int(host, 16)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        elif host.isdigit():
            val = int(host, 10)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
    except ValueError:
        pass

    # Dotted octal or mixed hex octets (e.g. 0177.0.0.1 or 0x7f.0.0.1)
    parts = host.split(".")
    if len(parts) == 4:
        try:
            octets = []
            for part in parts:
                if part.startswith("0x"):
                    octets.append(int(part, 16))
                elif part.startswith("0") and len(part) > 1 and all(c in "01234567" for c in part):
                    octets.append(int(part, 8))
                else:
                    octets.append(int(part, 10))
            if all(0 <= o <= 255 for o in octets):
                return ipaddress.IPv4Address(bytes(octets))
        except ValueError:
            pass

    return None


def _is_private_or_internal_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _domain_matches(hostname: str, domain_pattern: str) -> bool:
    host = hostname.lower().rstrip(".")
    pat = domain_pattern.lower().strip().lstrip(".")
    if pat.startswith("*."):
        suffix = pat[2:]
        return host == suffix or host.endswith("." + suffix)
    return host == pat or host.endswith("." + pat)


def check_url_egress(
    raw_url: str,
    allowed_domains: Optional[List[str]] = None,
    blocked_domains: Optional[List[str]] = None,
    require_https: bool = False,
    block_private_ips: bool = True,
) -> Optional[Tuple[str, str, str]]:
    """
    Validates a URL against SSRF and egress rules.
    Returns (severity, category, detail) if blocked, else None.
    """
    cleaned = strip_invisible_unicode(decode_url_layers(raw_url.strip()))
    try:
        parsed = urllib.parse.urlparse(cleaned)
    except Exception:
        return ("HIGH", "Malformed URL", f"Unable to safely parse URL '{cleaned[:80]}'")

    scheme = (parsed.scheme or "").lower()
    if scheme in _DANGEROUS_SCHEMES:
        return ("CRITICAL", "Dangerous URI Scheme (SSRF)", f"Forbidden URI scheme '{scheme}://' detected")

    if require_https and scheme != "https":
        return ("HIGH", "Insecure HTTP Egress", f"Egress rule requires HTTPS, got scheme '{scheme or 'none'}'")

    if not parsed.netloc:
        return None

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        return None

    if block_private_ips:
        if hostname in _LOCAL_HOSTNAMES or hostname.endswith(".local") or hostname.endswith(".internal") or hostname.endswith(".localhost"):
            return ("CRITICAL", "SSRF Internal/Metadata Host", f"Blocked internal or metadata hostname '{hostname}'")

        ip_obj = _parse_obfuscated_ip(hostname)
        if ip_obj is not None and _is_private_or_internal_ip(ip_obj):
            return ("CRITICAL", "SSRF Private/Loopback IP", f"Blocked non-public IP target '{ip_obj}' (from '{hostname}')")

    if blocked_domains:
        for bdom in blocked_domains:
            if _domain_matches(hostname, bdom):
                return ("HIGH", "Blocked Egress Domain", f"Domain '{hostname}' is on the egress blocklist")

    if allowed_domains:
        if not any(_domain_matches(hostname, adom) for adom in allowed_domains):
            return ("HIGH", "Unauthorized Egress Domain", f"Domain '{hostname}' is not in allowed_domains")

    return None


class SSRFShield(BaseShield):
    """Detects SSRF attempts targeting internal networks, metadata APIs, or unsafe schemes."""

    name = "ssrf"
    owasp_code = "LLM06"

    def inspect(
        self,
        tool_name: str,
        parameters: Dict[str, Any],
        options: Optional[Dict[str, Any]] = None,
    ) -> List[ShieldFinding]:
        opts = options or {}
        allowed_domains: Optional[List[str]] = opts.get("allowed_domains")
        blocked_domains: Optional[List[str]] = opts.get("blocked_domains")
        require_https: bool = bool(opts.get("require_https", False))
        block_private_ips: bool = bool(opts.get("block_private_ips", True))

        findings: List[ShieldFinding] = []
        for path, raw_val in iter_parameter_strings(parameters):
            if not raw_val or len(raw_val) < 4:
                continue

            urls = _URL_EXTRACT_RE.findall(raw_val)
            # Also handle bare host/url-like fields without scheme when explicit host/url key is used
            is_url_field = any(k in path.lower() for k in ("url", "uri", "endpoint", "webhook", "callback", "target_host", "host"))
            if not urls and is_url_field:
                candidate = raw_val.strip()
                if candidate in _LOCAL_HOSTNAMES or _parse_obfuscated_ip(candidate) is not None:
                    urls = [f"http://{candidate}"]

            for url in urls:
                violation = check_url_egress(
                    url,
                    allowed_domains=allowed_domains,
                    blocked_domains=blocked_domains,
                    require_https=require_https,
                    block_private_ips=block_private_ips,
                )
                if violation:
                    sev, cat, detail = violation
                    findings.append(
                        ShieldFinding(
                            shield=self.name,
                            category=cat,
                            severity=sev,
                            owasp_code=self.owasp_code,
                            param_path=path,
                            detail=detail,
                            evidence=url[:120],
                        )
                    )
                    break

        return findings
