"""
Atomic Database-Backed Quota Engine for Gateway Rate Limits and Cumulative Budgets.

Supports SQLite (file-backed WAL with BEGIN IMMEDIATE and :memory: fallback) and
PostgreSQL (INSERT ... ON CONFLICT DO NOTHING + SELECT ... FOR UPDATE) so
concurrent threads and multi-worker gateway processes cannot bypass limits via TOCTOU races.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Literal, Optional

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from guardwaf.shields.base import extract_parameter_value
from guardwaf_gateway.db.orm_models import AuditLog, PolicyQuotaState, QuotaEvent
from guardwaf_gateway.models import RuleResult, ToolCallRequest

_MEMORY_LOCK = threading.RLock()


@dataclass(frozen=True)
class QuotaSpec:
    kind: Literal["rate", "budget"]
    quota_key: str
    tool_name: str
    scope: str
    window_seconds: int
    limit: float
    increment: float
    shadow: bool
    param_name: Optional[str] = None
    matched_rule: str = ""


def resolve_gateway_scope_key(scope: str, req: ToolCallRequest) -> str:
    """Resolves rate/budget quota scope identifier for a Gateway ToolCallRequest."""
    norm = (scope or "session").strip().lower()
    if norm == "global":
        return "global"
    if norm == "tenant":
        tenant_id = getattr(req, "tenant_id", None) or "default"
        return f"tenant:{tenant_id}"
    if norm == "agent":
        return f"agent:{req.agent_id}"
    return f"session:{req.session_id}"


def _audit_fallback_usage(
    qdb: Session,
    spec: QuotaSpec,
    req: ToolCallRequest,
    cutoff_naive: datetime,
) -> float:
    """Computes committed AuditLog usage matching scope/tool/window for legacy direct AuditLog tests."""
    scope_norm = (spec.scope or "session").strip().lower()
    if scope_norm == "tenant":
        # AuditLog schema does not isolate tenant_id column; rely cleanly on QuotaEvent for tenant scope.
        return 0.0

    q = qdb.query(AuditLog).filter(
        AuditLog.tool == req.tool,
        AuditLog.timestamp >= cutoff_naive,
        AuditLog.status.in_(["allowed", "shadow_blocked"]),
    )
    if scope_norm == "session":
        q = q.filter(AuditLog.session_id == req.session_id)
    elif scope_norm == "agent":
        q = q.filter(AuditLog.agent_id == req.agent_id)

    if spec.kind == "rate":
        return float(q.count())

    total = 0.0
    for row in q.all():
        try:
            p_dict = json.loads(row.parameters)
            found, old_val = extract_parameter_value(p_dict, spec.param_name or "")
            if found and isinstance(old_val, (int, float)) and not isinstance(old_val, bool):
                total += float(old_val)
        except Exception:
            pass
    return total


def _ensure_quota_anchor_rows(qdb: Session, keys: List[str], dialect: str, now_naive: datetime) -> None:
    """Upserts PolicyQuotaState lock rows in canonical key order."""
    for key in keys:
        if dialect == "postgresql":
            stmt = (
                pg_insert(PolicyQuotaState)
                .values(quota_key=key, updated_at=now_naive)
                .on_conflict_do_nothing(index_elements=["quota_key"])
            )
            qdb.execute(stmt)
        elif dialect == "sqlite":
            stmt = (
                sqlite_insert(PolicyQuotaState)
                .values(quota_key=key, updated_at=now_naive)
                .on_conflict_do_nothing(index_elements=["quota_key"])
            )
            qdb.execute(stmt)
        else:
            existing = qdb.get(PolicyQuotaState, key)
            if existing is None:
                qdb.add(PolicyQuotaState(quota_key=key, updated_at=now_naive))


def _evaluate_specs_under_lock(
    qdb: Session,
    specs: List[QuotaSpec],
    req: ToolCallRequest,
    consume: bool,
    now_naive: datetime,
) -> Optional[RuleResult]:
    staged_deltas: Dict[str, float] = {}
    events_to_insert: Dict[str, QuotaEvent] = {}
    shadow_hit: Optional[RuleResult] = None

    for spec in specs:
        cutoff = now_naive - timedelta(seconds=spec.window_seconds)
        if spec.kind == "rate":
            quota_used = float(
                qdb.execute(
                    select(func.count(QuotaEvent.id)).where(
                        QuotaEvent.quota_key == spec.quota_key,
                        QuotaEvent.created_at >= cutoff,
                    )
                ).scalar()
                or 0
            )
        else:
            quota_used = float(
                qdb.execute(
                    select(func.coalesce(func.sum(QuotaEvent.amount), 0.0)).where(
                        QuotaEvent.quota_key == spec.quota_key,
                        QuotaEvent.created_at >= cutoff,
                    )
                ).scalar()
                or 0.0
            )

        audit_used = _audit_fallback_usage(qdb, spec, req, cutoff)
        effective_used = max(quota_used, audit_used) + staged_deltas.get(spec.quota_key, 0.0)

        if effective_used + spec.increment > spec.limit + 1e-9:
            status = "shadow_blocked" if spec.shadow else "blocked"
            if spec.kind == "rate":
                outcome = (
                    f"Rate limit exceeded: Max {int(spec.limit)} calls in {spec.window_seconds}s "
                    f"(scope: {spec.scope}) for tool '{req.tool}' (Current: {int(effective_used)})"
                )
            else:
                outcome = (
                    f"Cumulative Budget Exceeded: {effective_used} used + {spec.increment} > "
                    f"{spec.limit} in {spec.window_seconds}s (scope: {spec.scope})"
                )
            result = RuleResult(
                status=status,
                outcome=outcome,
                matched_rule=spec.matched_rule,
            )
            if not spec.shadow:
                return result
            if shadow_hit is None:
                shadow_hit = result
            if consume and spec.quota_key not in events_to_insert:
                events_to_insert[spec.quota_key] = QuotaEvent(
                    quota_key=spec.quota_key,
                    amount=spec.increment,
                    created_at=now_naive,
                    status="shadow_blocked",
                )
                staged_deltas[spec.quota_key] = staged_deltas.get(spec.quota_key, 0.0) + spec.increment
            continue

        if consume and spec.quota_key not in events_to_insert:
            events_to_insert[spec.quota_key] = QuotaEvent(
                quota_key=spec.quota_key,
                amount=spec.increment,
                created_at=now_naive,
                status="allowed",
            )
            staged_deltas[spec.quota_key] = staged_deltas.get(spec.quota_key, 0.0) + spec.increment

    if consume and events_to_insert:
        for ev in events_to_insert.values():
            qdb.add(ev)

    return shadow_hit


def try_consume_quota_batch(
    db: Session,
    specs: List[QuotaSpec],
    req: ToolCallRequest,
    consume: bool = True,
) -> Optional[RuleResult]:
    """
    Atomically evaluates and (if permitted and consume=True) records all rate and budget
    quotas in `specs` inside a single serialized database transaction.

    Returns None when all quotas pass (and usage is committed), or a blocking/shadow
    RuleResult (rolling back non-shadow rejections so zero partial consumption leaks).
    """
    if not specs:
        return None

    bind = db.get_bind()
    dialect = bind.dialect.name
    url_str = str(getattr(bind, "url", ""))
    is_memory = ":memory:" in url_str
    now_naive = datetime.now(timezone.utc).replace(tzinfo=None)
    sorted_keys = sorted({s.quota_key for s in specs})

    if is_memory:
        with _MEMORY_LOCK:
            res = _evaluate_specs_under_lock(db, specs, req, consume=consume, now_naive=now_naive)
            if consume and (res is None or res.status == "shadow_blocked"):
                db.commit()
            return res

    qdb = Session(bind=bind, expire_on_commit=False)
    try:
        if dialect == "sqlite":
            # Acquire RESERVED write lock immediately before any SELECT to avoid SHARED->RESERVED deadlocks
            qdb.connection().exec_driver_sql("PRAGMA busy_timeout=30000")
            qdb.connection().exec_driver_sql("BEGIN IMMEDIATE")
        else:
            _ensure_quota_anchor_rows(qdb, sorted_keys, dialect, now_naive)
            qdb.flush()
            qdb.execute(
                select(PolicyQuotaState)
                .where(PolicyQuotaState.quota_key.in_(sorted_keys))
                .order_by(PolicyQuotaState.quota_key)
                .with_for_update()
            ).scalars().all()

        res = _evaluate_specs_under_lock(qdb, specs, req, consume=consume, now_naive=now_naive)
        if res is not None and res.status != "shadow_blocked":
            qdb.rollback()
            return res

        if consume:
            qdb.commit()
        else:
            qdb.rollback()
        return res
    except Exception:
        qdb.rollback()
        raise
    finally:
        qdb.close()
