import threading
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.db.orm_models import AuditLog
from app.models import RateLimitRule, RuleResult, ToolCallRequest

_RATE_LOCK = threading.Lock()
_RATE_CALLS: Dict[Tuple[str, str], List[datetime]] = defaultdict(list)


def evaluate_rate_limit(req: ToolCallRequest, rule: RateLimitRule, db: Session, global_shadow: bool = False) -> Optional[RuleResult]:
    if rule.tool != req.tool:
        return None

    now = datetime.now(timezone.utc)
    one_minute_ago = now - timedelta(seconds=60)
    key = (req.session_id, req.tool)

    with _RATE_LOCK:
        # Prune expired timestamps
        _RATE_CALLS[key] = [ts for ts in _RATE_CALLS[key] if ts >= one_minute_ago]
        local_count = len(_RATE_CALLS[key])

        # Also query database for any historical/cross-process calls
        db_count = (
            db.query(AuditLog)
            .filter(
                AuditLog.tool == req.tool,
                AuditLog.session_id == req.session_id,
                AuditLog.timestamp >= one_minute_ago,
                AuditLog.status.in_(["allowed", "shadow_blocked"]),
            )
            .count()
        )

        effective_count = max(local_count, db_count)

        if effective_count >= rule.max_calls_per_minute:
            is_shadow = rule.shadow_mode or global_shadow
            status = "shadow_blocked" if is_shadow else "blocked"
            return RuleResult(
                status=status,
                outcome=f"Rate limit exceeded: Max {rule.max_calls_per_minute} calls/min for tool '{req.tool}' (Current: {effective_count})",
                matched_rule=f"rate_limits: max {rule.max_calls_per_minute}/min",
            )

        # Atomically record this call reservation
        _RATE_CALLS[key].append(now)

    return None
