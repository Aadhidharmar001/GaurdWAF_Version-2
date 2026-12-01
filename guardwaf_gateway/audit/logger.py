import hashlib
import json
import threading
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from guardwaf.observability.audit_chain import GENESIS_HASH
from guardwaf_gateway.db.orm_models import AuditLog
from guardwaf_gateway.security.sanitizer import sanitize_parameters

_AUDIT_CHAIN_LOCK = threading.Lock()


def _normalize_ts(dt: datetime) -> str:
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _compute_db_entry_hash(
    prev_hash: str,
    timestamp_str: str,
    agent_id: str,
    session_id: str,
    tool: str,
    parameters_json: str,
    evaluation_outcome: str,
    matched_rule: Optional[str],
    status: str,
) -> str:
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "timestamp": timestamp_str,
            "agent_id": agent_id,
            "session_id": session_id,
            "tool": tool,
            "parameters": parameters_json,
            "outcome": evaluation_outcome,
            "matched_rule": matched_rule or "",
            "status": status,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def log_audit_event(
    db: Session,
    agent_id: str,
    session_id: str,
    tool: str,
    parameters: Dict[str, Any],
    outcome: str,
    matched_rule: Optional[str],
    status: str,
    latency_ms: float = 0.0,
) -> AuditLog:
    sanitized_parameters = sanitize_parameters(parameters)
    params_json = json.dumps(sanitized_parameters, sort_keys=True)
    now_dt = datetime.now(timezone.utc)
    ts_str = _normalize_ts(now_dt)

    with _AUDIT_CHAIN_LOCK:
        last_entry = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
        prev_hash = last_entry.entry_hash if (last_entry and last_entry.entry_hash) else GENESIS_HASH

        entry_hash = _compute_db_entry_hash(
            prev_hash=prev_hash,
            timestamp_str=ts_str,
            agent_id=agent_id,
            session_id=session_id,
            tool=tool,
            parameters_json=params_json,
            evaluation_outcome=outcome,
            matched_rule=matched_rule,
            status=status,
        )

        entry = AuditLog(
            timestamp=now_dt,
            agent_id=agent_id,
            session_id=session_id,
            tool=tool,
            parameters=params_json,
            evaluation_outcome=outcome,
            matched_rule=matched_rule,
            status=status,
            latency_ms=latency_ms,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        db.add(entry)
        db.commit()
        db.refresh(entry)
        return entry


def verify_db_audit_chain(db: Session) -> Dict[str, Any]:
    """
    Verifies the SHA-256 hash chain across all persisted AuditLog rows.
    """
    rows = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    if not rows:
        return {"valid": True, "checked_entries": 0, "error": None, "head_hash": GENESIS_HASH}

    expected_prev = GENESIS_HASH
    checked = 0
    for row in rows:
        # Legacy rows created before hash chaining lack entry_hash
        if not row.entry_hash:
            continue
        checked += 1
        if row.prev_hash != expected_prev:
            return {
                "valid": False,
                "checked_entries": checked,
                "error": f"Chain break at audit_log id={row.id}: expected prev_hash={expected_prev[:12]}, got={str(row.prev_hash)[:12]}",
                "head_hash": expected_prev,
            }
        recomputed = _compute_db_entry_hash(
            prev_hash=row.prev_hash,
            timestamp_str=_normalize_ts(row.timestamp),
            agent_id=row.agent_id,
            session_id=row.session_id,
            tool=row.tool,
            parameters_json=row.parameters,
            evaluation_outcome=row.evaluation_outcome,
            matched_rule=row.matched_rule,
            status=row.status,
        )
        if recomputed != row.entry_hash:
            return {
                "valid": False,
                "checked_entries": checked,
                "error": f"Tampering detected at audit_log id={row.id}",
                "head_hash": expected_prev,
            }
        expected_prev = row.entry_hash

    return {
        "valid": True,
        "checked_entries": checked,
        "error": None,
        "head_hash": expected_prev,
    }
