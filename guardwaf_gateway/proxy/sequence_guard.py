import fnmatch
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from guardwaf_gateway.db.orm_models import SequenceState
from guardwaf_gateway.models import RuleResult, SequenceRule, ToolCallRequest


def _tool_matches(pattern: str, tool_name: str) -> bool:
    if pattern == "*" or pattern == tool_name:
        return True
    if any(ch in pattern for ch in ("*", "?", "[")):
        return fnmatch.fnmatchcase(tool_name, pattern)
    return False


def evaluate_sequence(req: ToolCallRequest, rule: SequenceRule, db: Session, global_shadow: bool = False) -> Optional[RuleResult]:
    if not _tool_matches(rule.tool, req.tool):
        return None

    is_shadow = rule.shadow_mode or global_shadow
    status = "shadow_blocked" if is_shadow else "blocked"
    max_age = getattr(rule, "max_age_seconds", None)

    for pred in rule.get_predecessors():
        record = (
            db.query(SequenceState)
            .filter(
                SequenceState.session_id == req.session_id,
                SequenceState.tool_name == pred,
            )
            .order_by(SequenceState.id.desc())
            .first()
        )
        valid = record is not None
        if valid and max_age is not None and record.executed_at is not None:
            exec_dt = record.executed_at
            if exec_dt.tzinfo is None:
                exec_dt = exec_dt.replace(tzinfo=timezone.utc)
            if (datetime.now(timezone.utc) - exec_dt).total_seconds() > max_age:
                valid = False

        if not valid:
            ttl_note = f" within last {max_age}s" if max_age else ""
            return RuleResult(
                status=status,
                outcome=f"Sequence Violation: Tool '{req.tool}' requires prior execution of '{pred}'{ttl_note} in session '{req.session_id}'",
                matched_rule=f"sequences: required '{pred}'",
            )

    for forbid_pred in getattr(rule, "forbidden_predecessors", []):
        forbid_rec = (
            db.query(SequenceState)
            .filter(
                SequenceState.session_id == req.session_id,
                SequenceState.tool_name == forbid_pred,
            )
            .first()
        )
        if forbid_rec is not None:
            return RuleResult(
                status=status,
                outcome=f"Sequence Conflict: Tool '{req.tool}' cannot execute after '{forbid_pred}' in session '{req.session_id}'",
                matched_rule=f"sequences: forbidden '{forbid_pred}'",
            )

    return None


def record_sequence_state(session_id: str, tool_name: str, db: Session):
    state = SequenceState(session_id=session_id, tool_name=tool_name, executed_at=datetime.now(timezone.utc))
    db.add(state)
    db.commit()
