"""
Abstract Base Class for GuardWAF State Storage.
Supports Rate Limiting, Sequence State (with optional TTL), Cumulative Budgets,
Circuit Breaker velocity tracking, and Durable Pending Action Management.
"""

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple

from guardwaf.core.models import ActionState, PendingAction


class StateStore(ABC):
    @abstractmethod
    def record_tool_call(self, session_id: str, tool_name: str, status: str = "allowed") -> None:
        """Records an executed tool invocation for rate limiting and sequence tracking."""

    @abstractmethod
    def get_tool_call_count(self, session_id: str, tool_name: str, window_seconds: int) -> int:
        """Returns the number of times a tool was called in a session within window_seconds."""

    @abstractmethod
    def has_executed_predecessor(
        self,
        session_id: str,
        predecessor_tool: str,
        max_age_seconds: Optional[int] = None,
    ) -> bool:
        """Checks if a predecessor tool was previously executed in the active session (optionally within max_age_seconds)."""

    @abstractmethod
    def record_sequence_state(self, session_id: str, tool_name: str) -> None:
        """Records a successful tool execution into the session sequence state."""

    @abstractmethod
    def clear_session(self, session_id: str) -> None:
        """Clears sequence state and counters for a given session."""

    # --- Optional Cumulative Budget Tracking (Concrete defaults for subclass compatibility) ---

    def record_budget_usage(self, scope_key: str, tool_name: str, param_name: str, amount: float) -> None:
        """Records cumulative numeric resource/financial consumption for budget enforcement."""

    def get_budget_usage(self, scope_key: str, tool_name: str, param_name: str, window_seconds: int) -> float:
        """Returns cumulative numeric usage within window_seconds."""
        return 0.0

    # --- Atomic Rate Limit & Cumulative Budget Consumption (CRIT-04) ---

    def try_consume_rate_limits(
        self,
        scope_key: str,
        tool_name: str,
        limits: List[Tuple[int, int]],
        status: str = "allowed",
        record_id: Optional[str] = None,
    ) -> Tuple[bool, int, Optional[Tuple[int, int]]]:
        """
        Atomically checks all `(max_calls, window_seconds)` constraints for `(scope_key, tool_name)`
        and records at most ONE invocation if all pass.
        Returns `(allowed, effective_count, failed_limit_or_None)`.
        """
        for max_calls, win in limits:
            cnt = self.get_tool_call_count(scope_key, tool_name, win)
            if cnt >= max_calls:
                return False, cnt, (max_calls, win)
        if status in ("allowed", "shadow_blocked"):
            self.record_tool_call(scope_key, tool_name, status)
        first_win = limits[0][1] if limits else 60
        return True, self.get_tool_call_count(scope_key, tool_name, first_win), None

    def try_consume_rate_limit(
        self,
        scope_key: str,
        tool_name: str,
        max_calls: int,
        window_seconds: int,
        status: str = "allowed",
        record_id: Optional[str] = None,
    ) -> Tuple[bool, int]:
        """Convenience single-limit atomic rate limit check-and-consume."""
        ok, cnt, _ = self.try_consume_rate_limits(
            scope_key=scope_key,
            tool_name=tool_name,
            limits=[(max_calls, window_seconds)],
            status=status,
            record_id=record_id,
        )
        return ok, cnt

    def refund_rate_limit_record(self, scope_key: str, tool_name: str, record_id: str) -> None:
        """Compensating rollback if a subsequent quota rule blocks inside the same evaluation."""
        return None

    def try_consume_budgets(
        self,
        scope_key: str,
        tool_name: str,
        param_name: str,
        amount: float,
        limits: List[Tuple[float, int]],
        record_id: Optional[str] = None,
    ) -> Tuple[bool, float, Optional[Tuple[float, int]]]:
        """
        Atomically checks all `(max_total, window_seconds)` constraints for `(scope_key, tool_name, param_name)`
        and records `amount` once if all pass.
        Returns `(allowed, effective_used, failed_limit_or_None)`.
        """
        amt = float(amount)
        for max_total, win in limits:
            used = self.get_budget_usage(scope_key, tool_name, param_name, win)
            if used + amt > float(max_total) + 1e-9:
                return False, used, (float(max_total), win)
        self.record_budget_usage(scope_key, tool_name, param_name, amt)
        first_win = limits[0][1] if limits else 3600
        return True, self.get_budget_usage(scope_key, tool_name, param_name, first_win), None

    def try_consume_budget(
        self,
        scope_key: str,
        tool_name: str,
        param_name: str,
        amount: float,
        max_total: float,
        window_seconds: int,
        record_id: Optional[str] = None,
    ) -> Tuple[bool, float]:
        """Convenience single-limit atomic cumulative budget check-and-consume."""
        ok, used, _ = self.try_consume_budgets(
            scope_key=scope_key,
            tool_name=tool_name,
            param_name=param_name,
            amount=amount,
            limits=[(max_total, window_seconds)],
            record_id=record_id,
        )
        return ok, used

    def refund_budget_record(
        self, scope_key: str, tool_name: str, param_name: str, amount: float, record_id: str
    ) -> None:
        """Compensating rollback if a subsequent quota rule blocks inside the same evaluation."""
        return None

    # --- Optional Circuit Breaker Tracking ---

    def record_block_event(self, scope_key: str, tool_name: str, reason: str) -> None:
        """Records a policy block for circuit-breaker velocity detection."""

    def record_allow_event(self, scope_key: str) -> None:
        """Resets consecutive block streak on successful allowed action."""

    def get_circuit_breaker_stats(self, scope_key: str, window_seconds: int) -> Dict[str, Any]:
        """Returns consecutive_blocks, window_blocks, and tripped_until timestamp (float or None)."""
        return {"consecutive_blocks": 0, "window_blocks": 0, "tripped_until": None}

    def trip_circuit_breaker(self, scope_key: str, cooldown_seconds: int) -> None:
        """Trips the circuit breaker for cooldown_seconds."""

    # --- Durable PendingAction Methods ---

    @abstractmethod
    def save_pending_action(self, pending_action: PendingAction) -> None:
        """Saves an immutable PendingAction record."""

    @abstractmethod
    def get_pending_action(self, pending_action_id: str) -> Optional[PendingAction]:
        """Retrieves a PendingAction record by ID."""

    @abstractmethod
    def update_pending_action_status(
        self,
        pending_action_id: str,
        new_status: ActionState,
        expected_old_status: ActionState,
        approver_id: Optional[str] = None,
        denied_reason: Optional[str] = None,
        approval_token: Optional[str] = None,
    ) -> bool:
        """
        Atomically updates the status of a PendingAction if current status matches expected_old_status.
        Returns True if successful, False if state transition failed (e.g. state mismatch).
        """

    @abstractmethod
    def list_pending_actions(self, status: Optional[ActionState] = None) -> List[PendingAction]:
        """Lists PendingAction records, optionally filtered by status."""
