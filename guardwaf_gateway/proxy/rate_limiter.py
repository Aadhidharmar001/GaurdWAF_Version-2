import fnmatch
from typing import Optional

from sqlalchemy.orm import Session

from guardwaf_gateway.models import RateLimitRule, RuleResult, ToolCallRequest
from guardwaf_gateway.proxy.quota import QuotaSpec, resolve_gateway_scope_key, try_consume_quota_batch


def _tool_matches(pattern: str, tool_name: str) -> bool:
    if pattern == "*" or pattern == tool_name:
        return True
    if any(ch in pattern for ch in ("*", "?", "[")):
        return fnmatch.fnmatchcase(tool_name, pattern)
    return False


def evaluate_rate_limit(
    req: ToolCallRequest,
    rule: RateLimitRule,
    db: Session,
    global_shadow: bool = False,
    consume: bool = True,
) -> Optional[RuleResult]:
    """Evaluates and atomically consumes a single RateLimitRule via DB-backed quota transactions."""
    if not _tool_matches(rule.tool, req.tool):
        return None

    scope_name = (getattr(rule, "scope", "session") or "session").strip().lower()
    window_seconds = int(getattr(rule, "window_seconds", 60) or 60)
    scope_key = resolve_gateway_scope_key(scope_name, req)
    spec = QuotaSpec(
        kind="rate",
        quota_key=f"gw:rate:{scope_key}:{req.tool}",
        tool_name=req.tool,
        scope=scope_name,
        window_seconds=window_seconds,
        limit=float(rule.max_calls_per_minute),
        increment=1.0,
        shadow=bool(rule.shadow_mode or global_shadow),
        matched_rule=f"rate_limits: max {rule.max_calls_per_minute}/{window_seconds}s ({scope_name})",
    )
    return try_consume_quota_batch(db, [spec], req, consume=consume)
