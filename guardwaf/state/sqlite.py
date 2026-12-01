"""
SQLite Persistent Implementation of StateStore.
Provides durable, file-backed state persistence for local development and single-node deployments.
"""

import json
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from guardwaf.core.models import ActionState, PendingAction
from guardwaf.state.base import StateStore


class SQLiteStateStore(StateStore):
    def __init__(self, db_path: str = "guardwaf_state.db"):
        self.db_path = db_path
        self._lock = threading.Lock()
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()
                if self.db_path != ":memory:":
                    cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS tool_calls (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_id TEXT NOT NULL,
                        tool_name TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        status TEXT NOT NULL,
                        record_id TEXT
                    )
                """)
                tc_cols = {row[1] for row in cursor.execute("PRAGMA table_info(tool_calls)").fetchall()}
                if "record_id" not in tc_cols:
                    cursor.execute("ALTER TABLE tool_calls ADD COLUMN record_id TEXT")
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS sequence_state (
                        session_id TEXT NOT NULL,
                        tool_name TEXT NOT NULL,
                        executed_at TEXT,
                        PRIMARY KEY (session_id, tool_name)
                    )
                """)
                # Migrate legacy sequence_state missing executed_at
                cols = {row[1] for row in cursor.execute("PRAGMA table_info(sequence_state)").fetchall()}
                if "executed_at" not in cols:
                    cursor.execute("ALTER TABLE sequence_state ADD COLUMN executed_at TEXT")

                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS budget_usage (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        scope_key TEXT NOT NULL,
                        tool_name TEXT NOT NULL,
                        param_name TEXT NOT NULL,
                        amount REAL NOT NULL,
                        timestamp TEXT NOT NULL,
                        record_id TEXT
                    )
                """)
                bu_cols = {row[1] for row in cursor.execute("PRAGMA table_info(budget_usage)").fetchall()}
                if "record_id" not in bu_cols:
                    cursor.execute("ALTER TABLE budget_usage ADD COLUMN record_id TEXT")
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS circuit_breaker_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        scope_key TEXT NOT NULL,
                        tool_name TEXT NOT NULL,
                        timestamp REAL NOT NULL
                    )
                """)
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS circuit_breaker_state (
                        scope_key TEXT PRIMARY KEY,
                        consecutive_blocks INTEGER NOT NULL DEFAULT 0,
                        tripped_until REAL
                    )
                """)
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS pending_actions (
                        pending_action_id TEXT PRIMARY KEY,
                        agent_id TEXT NOT NULL,
                        delegating_principal TEXT,
                        session_id TEXT NOT NULL,
                        tool_name TEXT NOT NULL,
                        canonical_parameters TEXT NOT NULL,
                        parameters_json TEXT NOT NULL,
                        parameter_digest TEXT NOT NULL,
                        action_intent_digest TEXT NOT NULL,
                        policy_decision TEXT NOT NULL,
                        matched_rule TEXT,
                        created_at TEXT NOT NULL,
                        expires_at TEXT NOT NULL,
                        status TEXT NOT NULL,
                        approver_id TEXT,
                        approved_at TEXT,
                        denied_reason TEXT,
                        execution_status TEXT NOT NULL,
                        idempotency_key TEXT NOT NULL,
                        approval_token TEXT
                    )
                """)
                conn.commit()
            finally:
                conn.close()

    def record_tool_call(self, session_id: str, tool_name: str, status: str = "allowed") -> None:
        if status not in ["allowed", "shadow_blocked"]:
            return
        with self._lock:
            conn = self._get_connection()
            try:
                now_str = datetime.now(timezone.utc).isoformat()
                conn.execute(
                    "INSERT INTO tool_calls (session_id, tool_name, timestamp, status) VALUES (?, ?, ?, ?)",
                    (session_id, tool_name, now_str, status),
                )
                conn.commit()
            finally:
                conn.close()

    def get_tool_call_count(self, session_id: str, tool_name: str, window_seconds: int) -> int:
        with self._lock:
            conn = self._get_connection()
            try:
                cutoff = (datetime.now(timezone.utc) - timedelta(seconds=window_seconds)).isoformat()
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT COUNT(*) FROM tool_calls WHERE session_id = ? AND tool_name = ? AND timestamp >= ?",
                    (session_id, tool_name, cutoff),
                )
                row = cursor.fetchone()
                return row[0] if row else 0
            finally:
                conn.close()

    def has_executed_predecessor(
        self,
        session_id: str,
        predecessor_tool: str,
        max_age_seconds: Optional[int] = None,
    ) -> bool:
        with self._lock:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT executed_at FROM sequence_state WHERE session_id = ? AND tool_name = ?",
                    (session_id, predecessor_tool),
                )
                row = cursor.fetchone()
                if not row:
                    return False
                if max_age_seconds is not None and row["executed_at"]:
                    executed_at = datetime.fromisoformat(row["executed_at"])
                    if (datetime.now(timezone.utc) - executed_at).total_seconds() > max_age_seconds:
                        return False
                return True
            finally:
                conn.close()

    def record_sequence_state(self, session_id: str, tool_name: str) -> None:
        with self._lock:
            conn = self._get_connection()
            try:
                now_str = datetime.now(timezone.utc).isoformat()
                conn.execute(
                    "INSERT OR REPLACE INTO sequence_state (session_id, tool_name, executed_at) VALUES (?, ?, ?)",
                    (session_id, tool_name, now_str),
                )
                conn.commit()
            finally:
                conn.close()

    def clear_session(self, session_id: str) -> None:
        with self._lock:
            conn = self._get_connection()
            try:
                conn.execute("DELETE FROM tool_calls WHERE session_id = ?", (session_id,))
                conn.execute("DELETE FROM sequence_state WHERE session_id = ?", (session_id,))
                conn.execute("DELETE FROM budget_usage WHERE scope_key = ?", (session_id,))
                conn.execute("DELETE FROM circuit_breaker_events WHERE scope_key = ?", (session_id,))
                conn.execute("DELETE FROM circuit_breaker_state WHERE scope_key = ?", (session_id,))
                conn.commit()
            finally:
                conn.close()

    # --- Cumulative Budget SQLite Methods ---

    def record_budget_usage(self, scope_key: str, tool_name: str, param_name: str, amount: float) -> None:
        with self._lock:
            conn = self._get_connection()
            try:
                now_str = datetime.now(timezone.utc).isoformat()
                conn.execute(
                    "INSERT INTO budget_usage (scope_key, tool_name, param_name, amount, timestamp) VALUES (?, ?, ?, ?, ?)",
                    (scope_key, tool_name, param_name, float(amount), now_str),
                )
                conn.commit()
            finally:
                conn.close()

    def get_budget_usage(self, scope_key: str, tool_name: str, param_name: str, window_seconds: int) -> float:
        with self._lock:
            conn = self._get_connection()
            try:
                cutoff = (datetime.now(timezone.utc) - timedelta(seconds=window_seconds)).isoformat()
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT COALESCE(SUM(amount), 0.0) FROM budget_usage WHERE scope_key = ? AND tool_name = ? AND param_name = ? AND timestamp >= ?",
                    (scope_key, tool_name, param_name, cutoff),
                )
                row = cursor.fetchone()
                return float(row[0]) if row and row[0] is not None else 0.0
            finally:
                conn.close()

    def try_consume_rate_limits(
        self,
        scope_key: str,
        tool_name: str,
        limits: List[Tuple[int, int]],
        status: str = "allowed",
        record_id: Optional[str] = None,
    ) -> Tuple[bool, int, Optional[Tuple[int, int]]]:
        with self._lock:
            conn = self._get_connection()
            try:
                conn.execute("BEGIN IMMEDIATE")
                now_dt = datetime.now(timezone.utc)
                now_str = now_dt.isoformat()
                cursor = conn.cursor()
                max_cnt = 0
                for max_calls, window_seconds in limits:
                    cutoff = (now_dt - timedelta(seconds=window_seconds)).isoformat()
                    cursor.execute(
                        "SELECT COUNT(*) FROM tool_calls WHERE session_id = ? AND tool_name = ? AND timestamp >= ?",
                        (scope_key, tool_name, cutoff),
                    )
                    row = cursor.fetchone()
                    cnt = int(row[0]) if row else 0
                    if cnt >= max_calls:
                        conn.rollback()
                        return False, cnt, (max_calls, window_seconds)
                    if cnt > max_cnt:
                        max_cnt = cnt
                if status in ("allowed", "shadow_blocked"):
                    cursor.execute(
                        "INSERT INTO tool_calls (session_id, tool_name, timestamp, status, record_id) VALUES (?, ?, ?, ?, ?)",
                        (scope_key, tool_name, now_str, status, record_id),
                    )
                    max_cnt += 1
                conn.commit()
                return True, max_cnt, None
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def refund_rate_limit_record(self, scope_key: str, tool_name: str, record_id: str) -> None:
        if not record_id:
            return
        with self._lock:
            conn = self._get_connection()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM tool_calls WHERE record_id = ?", (record_id,))
                conn.commit()
            finally:
                conn.close()

    def try_consume_budgets(
        self,
        scope_key: str,
        tool_name: str,
        param_name: str,
        amount: float,
        limits: List[Tuple[float, int]],
        record_id: Optional[str] = None,
    ) -> Tuple[bool, float, Optional[Tuple[float, int]]]:
        with self._lock:
            conn = self._get_connection()
            try:
                conn.execute("BEGIN IMMEDIATE")
                now_dt = datetime.now(timezone.utc)
                now_str = now_dt.isoformat()
                amt = float(amount)
                cursor = conn.cursor()
                max_used = 0.0
                for max_total, window_seconds in limits:
                    cutoff = (now_dt - timedelta(seconds=window_seconds)).isoformat()
                    cursor.execute(
                        "SELECT COALESCE(SUM(amount), 0.0) FROM budget_usage WHERE scope_key = ? AND tool_name = ? AND param_name = ? AND timestamp >= ?",
                        (scope_key, tool_name, param_name, cutoff),
                    )
                    row = cursor.fetchone()
                    used = float(row[0]) if row and row[0] is not None else 0.0
                    if used + amt > float(max_total) + 1e-9:
                        conn.rollback()
                        return False, used, (float(max_total), window_seconds)
                    if used > max_used:
                        max_used = used
                cursor.execute(
                    "INSERT INTO budget_usage (scope_key, tool_name, param_name, amount, timestamp, record_id) VALUES (?, ?, ?, ?, ?, ?)",
                    (scope_key, tool_name, param_name, amt, now_str, record_id),
                )
                conn.commit()
                return True, max_used + amt, None
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def refund_budget_record(
        self, scope_key: str, tool_name: str, param_name: str, amount: float, record_id: str
    ) -> None:
        if not record_id:
            return
        with self._lock:
            conn = self._get_connection()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM budget_usage WHERE record_id = ?", (record_id,))
                conn.commit()
            finally:
                conn.close()

    # --- Circuit Breaker SQLite Methods ---

    def record_block_event(self, scope_key: str, tool_name: str, reason: str) -> None:
        with self._lock:
            conn = self._get_connection()
            try:
                now_ts = time.time()
                conn.execute(
                    "INSERT INTO circuit_breaker_events (scope_key, tool_name, timestamp) VALUES (?, ?, ?)",
                    (scope_key, tool_name, now_ts),
                )
                conn.execute(
                    """
                    INSERT INTO circuit_breaker_state (scope_key, consecutive_blocks, tripped_until)
                    VALUES (?, 1, NULL)
                    ON CONFLICT(scope_key) DO UPDATE SET consecutive_blocks = consecutive_blocks + 1
                    """,
                    (scope_key,),
                )
                conn.commit()
            finally:
                conn.close()

    def record_allow_event(self, scope_key: str) -> None:
        with self._lock:
            conn = self._get_connection()
            try:
                conn.execute(
                    """
                    INSERT INTO circuit_breaker_state (scope_key, consecutive_blocks, tripped_until)
                    VALUES (?, 0, NULL)
                    ON CONFLICT(scope_key) DO UPDATE SET consecutive_blocks = 0
                    """,
                    (scope_key,),
                )
                conn.commit()
            finally:
                conn.close()

    def get_circuit_breaker_stats(self, scope_key: str, window_seconds: int) -> Dict[str, Any]:
        with self._lock:
            conn = self._get_connection()
            try:
                now_ts = time.time()
                cutoff = now_ts - window_seconds
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT COUNT(*) FROM circuit_breaker_events WHERE scope_key = ? AND timestamp >= ?",
                    (scope_key, cutoff),
                )
                window_blocks = int(cursor.fetchone()[0])

                cursor.execute(
                    "SELECT consecutive_blocks, tripped_until FROM circuit_breaker_state WHERE scope_key = ?",
                    (scope_key,),
                )
                row = cursor.fetchone()
                consecutive = int(row["consecutive_blocks"]) if row else 0
                tripped_until = row["tripped_until"] if row else None
                if tripped_until is not None and now_ts >= tripped_until:
                    conn.execute(
                        "UPDATE circuit_breaker_state SET tripped_until = NULL WHERE scope_key = ?",
                        (scope_key,),
                    )
                    conn.commit()
                    tripped_until = None
                return {
                    "consecutive_blocks": consecutive,
                    "window_blocks": window_blocks,
                    "tripped_until": tripped_until,
                }
            finally:
                conn.close()

    def trip_circuit_breaker(self, scope_key: str, cooldown_seconds: int) -> None:
        with self._lock:
            conn = self._get_connection()
            try:
                tripped_until = time.time() + cooldown_seconds
                conn.execute(
                    """
                    INSERT INTO circuit_breaker_state (scope_key, consecutive_blocks, tripped_until)
                    VALUES (?, 0, ?)
                    ON CONFLICT(scope_key) DO UPDATE SET tripped_until = excluded.tripped_until
                    """,
                    (scope_key, tripped_until),
                )
                conn.commit()
            finally:
                conn.close()

    # --- PendingAction SQLite Methods ---

    def save_pending_action(self, pending_action: PendingAction) -> None:
        with self._lock:
            conn = self._get_connection()
            try:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO pending_actions (
                        pending_action_id, agent_id, delegating_principal, session_id, tool_name,
                        canonical_parameters, parameters_json, parameter_digest, action_intent_digest,
                        policy_decision, matched_rule, created_at, expires_at, status,
                        approver_id, approved_at, denied_reason, execution_status, idempotency_key, approval_token
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                    (
                        pending_action.pending_action_id,
                        pending_action.agent_id,
                        pending_action.delegating_principal,
                        pending_action.session_id,
                        pending_action.tool_name,
                        pending_action.canonical_parameters,
                        json.dumps(pending_action.parameters),
                        pending_action.parameter_digest,
                        pending_action.action_intent_digest,
                        pending_action.policy_decision,
                        pending_action.matched_rule,
                        pending_action.created_at.isoformat(),
                        pending_action.expires_at.isoformat(),
                        pending_action.status.value,
                        pending_action.approver_id,
                        pending_action.approved_at.isoformat() if pending_action.approved_at else None,
                        pending_action.denied_reason,
                        pending_action.execution_status,
                        pending_action.idempotency_key,
                        pending_action.approval_token,
                    ),
                )
                conn.commit()
            finally:
                conn.close()

    def _row_to_pending_action(self, row: sqlite3.Row) -> PendingAction:
        created_at = datetime.fromisoformat(row["created_at"])
        expires_at = datetime.fromisoformat(row["expires_at"])
        approved_at = datetime.fromisoformat(row["approved_at"]) if row["approved_at"] else None

        status_val = ActionState(row["status"])
        now = datetime.now(timezone.utc)
        if status_val == ActionState.PENDING and now > expires_at:
            status_val = ActionState.EXPIRED

        return PendingAction(
            pending_action_id=row["pending_action_id"],
            agent_id=row["agent_id"],
            delegating_principal=row["delegating_principal"],
            session_id=row["session_id"],
            tool_name=row["tool_name"],
            canonical_parameters=row["canonical_parameters"],
            parameters=json.loads(row["parameters_json"]),
            parameter_digest=row["parameter_digest"],
            action_intent_digest=row["action_intent_digest"],
            policy_decision=row["policy_decision"],
            matched_rule=row["matched_rule"],
            created_at=created_at,
            expires_at=expires_at,
            status=status_val,
            approver_id=row["approver_id"],
            approved_at=approved_at,
            denied_reason=row["denied_reason"],
            execution_status=row["execution_status"],
            idempotency_key=row["idempotency_key"],
            approval_token=row["approval_token"],
        )

    def get_pending_action(self, pending_action_id: str) -> Optional[PendingAction]:
        with self._lock:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT * FROM pending_actions WHERE pending_action_id = ?",
                    (pending_action_id,),
                )
                row = cursor.fetchone()
                if not row:
                    return None
                return self._row_to_pending_action(row)
            finally:
                conn.close()

    def update_pending_action_status(
        self,
        pending_action_id: str,
        new_status: ActionState,
        expected_old_status: ActionState,
        approver_id: Optional[str] = None,
        denied_reason: Optional[str] = None,
        approval_token: Optional[str] = None,
    ) -> bool:
        with self._lock:
            conn = self._get_connection()
            try:
                conn.execute("BEGIN IMMEDIATE")
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT * FROM pending_actions WHERE pending_action_id = ?",
                    (pending_action_id,),
                )
                row = cursor.fetchone()
                if not row:
                    conn.rollback()
                    return False

                action = self._row_to_pending_action(row)
                if action.status != expected_old_status:
                    conn.rollback()
                    return False

                now_iso = datetime.now(timezone.utc).isoformat()
                exec_status = action.execution_status
                if new_status == ActionState.EXECUTED:
                    exec_status = "EXECUTED"
                elif new_status == ActionState.EXECUTING:
                    exec_status = "EXECUTING"

                appr_time = now_iso if approver_id else (action.approved_at.isoformat() if action.approved_at else None)

                cursor.execute(
                    """
                    UPDATE pending_actions SET
                        status = ?,
                        approver_id = COALESCE(?, approver_id),
                        approved_at = COALESCE(?, approved_at),
                        denied_reason = COALESCE(?, denied_reason),
                        approval_token = COALESCE(?, approval_token),
                        execution_status = ?
                    WHERE pending_action_id = ? AND status = ?
                """,
                    (
                        new_status.value,
                        approver_id,
                        appr_time,
                        denied_reason,
                        approval_token,
                        exec_status,
                        pending_action_id,
                        expected_old_status.value,
                    ),
                )
                conn.commit()
                return cursor.rowcount > 0
            finally:
                conn.close()

    def list_pending_actions(self, status: Optional[ActionState] = None) -> List[PendingAction]:
        with self._lock:
            conn = self._get_connection()
            try:
                cursor = conn.cursor()
                if status:
                    cursor.execute(
                        "SELECT * FROM pending_actions WHERE status = ?",
                        (status.value,),
                    )
                else:
                    cursor.execute("SELECT * FROM pending_actions")
                rows = cursor.fetchall()
                return [self._row_to_pending_action(r) for r in rows]
            finally:
                conn.close()
