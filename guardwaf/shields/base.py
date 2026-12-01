"""
Base abstractions, recursive parameter extraction, and normalization utilities for GuardWAF Threat Shields.
"""

from __future__ import annotations

import re
import urllib.parse
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Dict, Iterator, List, Optional, Tuple


@dataclass
class ShieldFinding:
    """Represents a security detection produced by a GuardWAF threat shield."""

    shield: str
    category: str
    severity: str  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    owasp_code: str
    param_path: str
    detail: str
    evidence: Optional[str] = None

    @property
    def severity_score(self) -> float:
        return {
            "CRITICAL": 45.0,
            "HIGH": 30.0,
            "MEDIUM": 18.0,
            "LOW": 8.0,
        }.get(self.severity.upper(), 15.0)


def iter_parameter_strings(
    params: Any,
    prefix: str = "",
    max_depth: int = 8,
    max_items: int = 256,
) -> Iterator[Tuple[str, str]]:
    """
    Recursively yields (dotted_path, string_value) across nested dicts, lists, and tuples.
    Bounded by max_depth and max_items to stay deterministic and DoS-safe on hot paths.
    """
    visited = 0

    def _walk(node: Any, path: str, depth: int) -> Iterator[Tuple[str, str]]:
        nonlocal visited
        if depth > max_depth or visited >= max_items:
            return
        if isinstance(node, str):
            visited += 1
            yield (path or "value", node)
        elif isinstance(node, dict):
            for k, v in node.items():
                if visited >= max_items:
                    break
                key_str = str(k)
                child_path = f"{path}.{key_str}" if path else key_str
                yield from _walk(v, child_path, depth + 1)
        elif isinstance(node, (list, tuple, set)):
            for idx, item in enumerate(node):
                if visited >= max_items:
                    break
                child_path = f"{path}[{idx}]" if path else f"[{idx}]"
                yield from _walk(item, child_path, depth + 1)

    yield from _walk(params, prefix, 0)


def extract_parameter_value(params: Dict[str, Any], param_name: str) -> Tuple[bool, Any]:
    """
    Retrieves a parameter value supporting:
    1. Exact top-level key lookup
    2. Dotted nested path lookup (e.g. "user.customer_id")
    3. Recursive key fallback for nested dicts if top-level is absent
    Returns (found, value).
    """
    if not isinstance(params, dict):
        return False, None

    if param_name in params:
        return True, params[param_name]

    if "." in param_name:
        curr: Any = params
        parts = param_name.split(".")
        found = True
        for part in parts:
            if isinstance(curr, dict) and part in curr:
                curr = curr[part]
            else:
                found = False
                break
        if found:
            return True, curr

    # Breadth-first recursive fallback for nested dicts
    queue: List[Any] = list(params.values())
    depth = 0
    while queue and depth < 6:
        next_queue: List[Any] = []
        for item in queue:
            if isinstance(item, dict):
                if param_name in item:
                    return True, item[param_name]
                next_queue.extend(item.values())
            elif isinstance(item, (list, tuple)):
                next_queue.extend(x for x in item if isinstance(x, (dict, list, tuple)))
        queue = next_queue
        depth += 1

    return False, None


def iter_matching_values(params: Any, target_key: str, max_depth: int = 8) -> Iterator[Tuple[str, Any]]:
    """
    Yields all (path, value) pairs matching target_key anywhere in nested structures,
    or all scalar leaves if target_key == "*".
    """

    def _walk(node: Any, path: str, depth: int) -> Iterator[Tuple[str, Any]]:
        if depth > max_depth:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                key_str = str(k)
                child_path = f"{path}.{key_str}" if path else key_str
                if target_key == "*" and not isinstance(v, (dict, list, tuple)):
                    yield (child_path, v)
                elif key_str == target_key or child_path == target_key:
                    yield (child_path, v)
                if isinstance(v, (dict, list, tuple)):
                    yield from _walk(v, child_path, depth + 1)
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                child_path = f"{path}[{idx}]"
                if target_key == "*" and not isinstance(item, (dict, list, tuple)):
                    yield (child_path, item)
                elif isinstance(item, (dict, list, tuple)):
                    yield from _walk(item, child_path, depth + 1)

    yield from _walk(params, "", 0)


_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")


def decode_url_layers(text: str, passes: int = 2) -> str:
    """Safely decodes up to N layers of URL percent-encoding."""
    curr = text
    for _ in range(passes):
        if "%" not in curr:
            break
        decoded = urllib.parse.unquote(curr)
        if decoded == curr:
            break
        curr = decoded
    return curr


def strip_invisible_unicode(text: str) -> str:
    """Removes zero-width and directional override characters used for obfuscation."""
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    return "".join(ch for ch in cleaned if not (0xE0000 <= ord(ch) <= 0xE007F))


class BaseShield(ABC):
    """Abstract base class for built-in GuardWAF threat shields."""

    name: str = "base_shield"
    owasp_code: str = "LLM06"

    @abstractmethod
    def inspect(
        self,
        tool_name: str,
        parameters: Dict[str, Any],
        options: Optional[Dict[str, Any]] = None,
    ) -> List[ShieldFinding]:
        """Inspects tool parameters and returns any detected threat findings."""
