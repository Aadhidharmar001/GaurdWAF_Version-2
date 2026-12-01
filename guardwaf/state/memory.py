"""
In-Memory Thread-Safe State Store with Sliding-Window Rate Limit Counters,
Sequence State with TTL, Cumulative Budgets, Circuit Breakers, and Durable Pending Actions.
"""

import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from guardwaf.core.models import ActionState, PendingAction
from guardwaf.state.base import StateStore


class MemoryStateStore(StateStore):
    def __init__(self):
        self._lock = threading.Lock()
        # session_id -> list of (tool_name, timestamp)
        self._call_history: Dict[str, List[Tuple[str, datetime]]] = {}
        # session_id -> {tool_name: last_executed_datetime}
        self._sequence_history: Dict[str, Dict[str, datetime]] = {}
        # (scope_key, tool_name, param_name) -> list of (amount, timestamp)
        self._budget_history: Dict[Tuple[str, str, str], List[Tuple[float, datetime]]] = {}
        # scope_key -> consecutive block count
        self._cb_consecutive: Dict[str, int] = {}
        # scope_key -> list of block timestamps (epoch float)
        self._cb_blocks: Dict[str, List[float]] = {}
        # scope_key -> tripped_until epoch float
        self._cb_tripped_until: Dict[str, float] = {}
        # pending_action_id -> PendingAction
        self._pending_actions: Dict[str, PendingAction] = {}
        # Optional record_id index for atomic multi-rule rollback
        self._rate_records: Dict[str, Tuple[str, Tuple[str, datetime]]] = {}
        self._budget_records: Dict[str, Tuple[Tuple[str, str, str], Tuple[float, datetime]]] = {}

    def record_tool_call(self, session_id: str, tool_name: str, status: str = "allowed") -> None:
        with self._lock:
            now = datetime.now(timezone.utc)
            if session_id not in self._call_history:
                self._call_history[session_id] = []
            if status in ["allowed", "shadow_blocked"]:
                self._call_history[session_id].append((tool_name, now))

    def get_tool_call_count(self, session_id: str, tool_name: str, window_seconds: int) -> int:
        with self._lock:
            if session_id not in self._call_history:
                return 0
            cutoff = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
            matching = [ts for tool, ts in self._call_history[session_id] if tool == tool_name and ts >= cutoff]
            return len(matching)

    def has_executed_predecessor(
        self,
        session_id: str,
        predecessor_tool: str,
        max_age_seconds: Optional[int] = None,
    ) -> bool:
        with self._lock:
            session_seq = self._sequence_history.get(session_id)
            if not session_seq or predecessor_tool not in session_seq:
                return False
            if max_age_seconds is not None:
                executed_at = session_seq[predecessor_tool]
                if (datetime.now(timezone.utc) - executed_at).total_seconds() > max_age_seconds:
                    return False
            return True

    def record_sequence_state(self, session_id: str, tool_name: str) -> None:
        with self._lock:
            if session_id not in self._sequence_history:
                self._sequence_history[session_id] = {}
            self._sequence_history[session_id][tool_name] = datetime.now(timezone.utc)

    def clear_session(self, session_id: str) -> None:
        with self._lock:
            self._call_history.pop(session_id, None)
            self._sequence_history.pop(session_id, None)
            for key in [k for k in self._budget_history if k[0] == session_id]:
                self._budget_history.pop(key, None)
            self._cb_consecutive.pop(session_id, None)
            self._cb_blocks.pop(session_id, None)
            self._cb_tripped_until.pop(session_id, None)

    # --- Cumulative Budget Methods ---

    def record_budget_usage(self, scope_key: str, tool_name: str, param_name: str, amount: float) -> None:
        with self._lock:
            key = (scope_key, tool_name, param_name)
            if key not in self._budget_history:
                self._budget_history[key] = []
            self._budget_history[key].append((float(amount), datetime.now(timezone.utc)))

    def get_budget_usage(self, scope_key: str, tool_name: str, param_name: str, window_seconds: int) -> float:
        with self._lock:
            key = (scope_key, tool_name, param_name)
            entries = self._budget_history.get(key)
            if not entries:
                return 0.0
            cutoff = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
            active = [(amt, ts) for amt, ts in entries if ts >= cutoff]
            self._budget_history[key] = active
            return sum(amt for amt, _ in active)

    def try_consume_rate_limits(
        self,
        scope_key: str,
        tool_name: str,
        limits: List[Tuple[int, int]],
        status: str = "allowed",
        record_id: Optional[str] = None,
    ) -> Tuple[bool, int, Optional[Tuple[int, int]]]:
        with self._lock:
            now = datetime.now(timezone.utc)
            history = self._call_history.get(scope_key, [])
            max_cnt = 0
            for max_calls, window_seconds in limits:
                cutoff = now - timedelta(seconds=window_seconds)
                cnt = sum(1 for tool, ts in history if tool == tool_name and ts >= cutoff)
                if cnt >= max_calls:
                    return False, cnt, (max_calls, window_seconds)
                if cnt > max_cnt:
                    max_cnt = cnt
            if status in ("allowed", "shadow_blocked"):
                entry = (tool_name, now)
                if scope_key not in self._call_history:
                    self._call_history[scope_key] = []
                self._call_history[scope_key].append(entry)
                if record_id:
                    self._rate_records[record_id] = (scope_key, entry)
                max_cnt += 1
            return True, max_cnt, None

    def refund_rate_limit_record(self, scope_key: str, tool_name: str, record_id: str) -> None:
        with self._lock:
            rec = self._rate_records.pop(record_id, None)
            if not rec:
                return
            rec_scope, entry = rec
            lst = self._call_history.get(rec_scope)
            if lst and entry in lst:
                lst.remove(entry)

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
            now = datetime.now(timezone.utc)
            key = (scope_key, tool_name, param_name)
            entries = self._budget_history.get(key, [])
            amt = float(amount)
            max_used = 0.0
            for max_total, window_seconds in limits:
                cutoff = now - timedelta(seconds=window_seconds)
                active_used = sum(a for a, ts in entries if ts >= cutoff)
                if active_used + amt > float(max_total) + 1e-9:
                    return False, active_used, (float(max_total), window_seconds)
                if active_used > max_used:
                    max_used = active_used
            if entries:
                max_win = max(w for _, w in limits) if limits else 3600
                max_cutoff = now - timedelta(seconds=max_win)
                entries = [(a, ts) for a, ts in entries if ts >= max_cutoff]
            else:
                entries = []
            new_entry = (amt, now)
            entries.append(new_entry)
            self._budget_history[key] = entries
            if record_id:
                self._budget_records[record_id] = (key, new_entry)
            return True, max_used + amt, None

    def refund_budget_record(
        self, scope_key: str, tool_name: str, param_name: str, amount: float, record_id: str
    ) -> None:
        with self._lock:
            rec = self._budget_records.pop(record_id, None)
            if not rec:
                return
            key, entry = rec
            entries = self._budget_history.get(key)
            if entries and entry in entries:
                entries.remove(entry)

    # --- Circuit Breaker Methods ---

    def record_block_event(self, scope_key: str, tool_name: str, reason: str) -> None:
        with self._lock:
            now_ts = time.time()
            self._cb_consecutive[scope_key] = self._cb_consecutive.get(scope_key, 0) + 1
            blocks = self._cb_blocks.setdefault(scope_key, [])
            blocks.append(now_ts)
            if len(blocks) > 500:
                self._cb_blocks[scope_key] = blocks[-500:]

    def record_allow_event(self, scope_key: str) -> None:
        with self._lock:
            self._cb_consecutive[scope_key] = 0

    def get_circuit_breaker_stats(self, scope_key: str, window_seconds: int) -> Dict[str, Any]:
        with self._lock:
            now_ts = time.time()
            cutoff = now_ts - window_seconds
            blocks = [ts for ts in self._cb_blocks.get(scope_key, []) if ts >= cutoff]
            self._cb_blocks[scope_key] = blocks
            tripped_until = self._cb_tripped_until.get(scope_key)
            if tripped_until is not None and now_ts >= tripped_until:
                self._cb_tripped_until.pop(scope_key, None)
                tripped_until = None
            return {
                "consecutive_blocks": self._cb_consecutive.get(scope_key, 0),
                "window_blocks": len(blocks),
                "tripped_until": tripped_until,
            }

    def trip_circuit_breaker(self, scope_key: str, cooldown_seconds: int) -> None:
        with self._lock:
            self._cb_tripped_until[scope_key] = time.time() + cooldown_seconds

    # --- PendingAction Methods ---

    def save_pending_action(self, pending_action: PendingAction) -> None:
        with self._lock:
            self._pending_actions[pending_action.pending_action_id] = pending_action.model_copy()

    def get_pending_action(self, pending_action_id: str) -> Optional[PendingAction]:
        with self._lock:
            action = self._pending_actions.get(pending_action_id)
            if not action:
                return None

            # Check expiration
            if action.status == ActionState.PENDING and datetime.now(timezone.utc) > action.expires_at:
                action.status = ActionState.EXPIRED

            return action.model_copy()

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
            action = self._pending_actions.get(pending_action_id)
            if not action:
                return False

            # Check expiration before transition
            if action.status == ActionState.PENDING and datetime.now(timezone.utc) > action.expires_at:
                action.status = ActionState.EXPIRED
                return False

            # Verify current status matches expected_old_status
            if action.status != expected_old_status:
                return False

            # Update status atomically
            action.status = new_status
            if approver_id:
                action.approver_id = approver_id
                action.approved_at = datetime.now(timezone.utc)
            if denied_reason:
                action.denied_reason = denied_reason
            if approval_token:
                action.approval_token = approval_token
            if new_status == ActionState.EXECUTED:
                action.execution_status = "EXECUTED"
            elif new_status == ActionState.EXECUTING:
                action.execution_status = "EXECUTING"

            self._pending_actions[pending_action_id] = action
            return True

    def list_pending_actions(self, status: Optional[ActionState] = None) -> List[PendingAction]:
        with self._lock:
            now = datetime.now(timezone.utc)
            results = []
            for action in self._pending_actions.values():
                act_copy = action.model_copy()
                if act_copy.status == ActionState.PENDING and now > act_copy.expires_at:
                    act_copy.status = ActionState.EXPIRED
                if status is None or act_copy.status == status:
                    results.append(act_copy)
            return results
