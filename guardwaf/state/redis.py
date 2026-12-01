"""
Redis Implementation of StateStore for Distributed Runtime Deployments.
Provides atomic rate-limit counters, sequence state with TTL, cumulative budgets,
circuit breaker tracking, and distributed pending action locks.
"""

import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from guardwaf.core.models import ActionState, PendingAction
from guardwaf.state.base import StateStore

try:
    import redis

    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False
    redis = None


class RedisStateStore(StateStore):
    def __init__(self, redis_url: str = "redis://localhost:6379/0", client=None):
        if not REDIS_AVAILABLE and client is None:
            self._client = None
        else:
            self._client = client or redis.Redis.from_url(redis_url, decode_responses=True)

    def is_available(self) -> bool:
        return self._client is not None

    def record_tool_call(self, session_id: str, tool_name: str, status: str = "allowed") -> None:
        if status not in ["allowed", "shadow_blocked"]:
            return
        if not self._client:
            return
        key = f"gw:rate:{session_id}:{tool_name}"
        now_ts = datetime.now(timezone.utc).timestamp()
        member = f"{now_ts}:{uuid.uuid4().hex[:8]}"
        pipe = self._client.pipeline()
        pipe.zadd(key, {member: now_ts})
        pipe.expire(key, 3600)
        pipe.execute()

    def get_tool_call_count(self, session_id: str, tool_name: str, window_seconds: int) -> int:
        if not self._client:
            return 0
        key = f"gw:rate:{session_id}:{tool_name}"
        now_ts = datetime.now(timezone.utc).timestamp()
        cutoff = now_ts - window_seconds
        pipe = self._client.pipeline()
        pipe.zremrangebyscore(key, "-inf", cutoff)
        pipe.zcard(key)
        results = pipe.execute()
        return results[1] if len(results) > 1 else 0

    def has_executed_predecessor(
        self,
        session_id: str,
        predecessor_tool: str,
        max_age_seconds: Optional[int] = None,
    ) -> bool:
        if not self._client:
            return False
        hash_key = f"gw:seq_ts:{session_id}"
        ts_raw = self._client.hget(hash_key, predecessor_tool)
        if ts_raw is not None:
            if max_age_seconds is not None:
                if (time.time() - float(ts_raw)) > max_age_seconds:
                    return False
            return True
        # Legacy set fallback
        legacy_key = f"gw:seq:{session_id}"
        return bool(self._client.sismember(legacy_key, predecessor_tool))

    def record_sequence_state(self, session_id: str, tool_name: str) -> None:
        if not self._client:
            return
        hash_key = f"gw:seq_ts:{session_id}"
        legacy_key = f"gw:seq:{session_id}"
        pipe = self._client.pipeline()
        pipe.hset(hash_key, tool_name, str(time.time()))
        pipe.expire(hash_key, 86400)
        pipe.sadd(legacy_key, tool_name)
        pipe.expire(legacy_key, 86400)
        pipe.execute()

    def clear_session(self, session_id: str) -> None:
        if not self._client:
            return
        keys = self._client.keys(f"gw:*:{session_id}*")
        if keys:
            self._client.delete(*keys)

    # --- Cumulative Budget Redis Methods ---

    def record_budget_usage(self, scope_key: str, tool_name: str, param_name: str, amount: float) -> None:
        if not self._client:
            return
        key = f"gw:budget:{scope_key}:{tool_name}:{param_name}"
        now_ts = time.time()
        member = f"{float(amount)}:{now_ts}:{uuid.uuid4().hex[:8]}"
        pipe = self._client.pipeline()
        pipe.zadd(key, {member: now_ts})
        pipe.expire(key, 86400)
        pipe.execute()

    def get_budget_usage(self, scope_key: str, tool_name: str, param_name: str, window_seconds: int) -> float:
        if not self._client:
            return 0.0
        key = f"gw:budget:{scope_key}:{tool_name}:{param_name}"
        cutoff = time.time() - window_seconds
        pipe = self._client.pipeline()
        pipe.zremrangebyscore(key, "-inf", cutoff)
        pipe.zrange(key, 0, -1)
        results = pipe.execute()
        members = results[1] if len(results) > 1 else []
        total = 0.0
        for m in members:
            try:
                total += float(str(m).split(":", 1)[0])
            except Exception:
                pass
        return total

    _RATE_CONSUME_LUA = """
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', tonumber(ARGV[2]))
local i = 6
local worst_cnt = 0
while i <= #ARGV do
    local max_c = tonumber(ARGV[i])
    local win_cut = tonumber(ARGV[i + 1])
    local win_s = tonumber(ARGV[i + 2])
    local cnt = redis.call('ZCOUNT', KEYS[1], win_cut, '+inf')
    if cnt >= max_c then
        return {0, cnt, max_c, win_s}
    end
    if cnt > worst_cnt then worst_cnt = cnt end
    i = i + 3
end
if ARGV[5] == '1' then
    redis.call('ZADD', KEYS[1], tonumber(ARGV[1]), ARGV[3])
    redis.call('EXPIRE', KEYS[1], tonumber(ARGV[4]))
    worst_cnt = worst_cnt + 1
end
return {1, worst_cnt, 0, 0}
"""

    _BUDGET_CONSUME_LUA = """
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', tonumber(ARGV[2]))
local members = redis.call('ZRANGE', KEYS[1], 0, -1, 'WITHSCORES')
local amount = tonumber(ARGV[3])
local i = 6
local max_used = 0
while i <= #ARGV do
    local max_tot = tonumber(ARGV[i])
    local win_cut = tonumber(ARGV[i + 1])
    local win_s = tonumber(ARGV[i + 2])
    local used = 0
    for j = 1, #members, 2 do
        local sc = tonumber(members[j + 1])
        if sc >= win_cut then
            local sep = string.find(members[j], ':', 1, true)
            if sep then
                local v = tonumber(string.sub(members[j], 1, sep - 1))
                if v then used = used + v end
            end
        end
    end
    if used + amount > max_tot + 1e-9 then
        return {0, tostring(used), tostring(max_tot), tostring(win_s)}
    end
    if used > max_used then max_used = used end
    i = i + 3
end
redis.call('ZADD', KEYS[1], tonumber(ARGV[1]), ARGV[4])
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[5]))
return {1, tostring(max_used + amount), '0', '0'}
"""

    def try_consume_rate_limits(
        self,
        scope_key: str,
        tool_name: str,
        limits: List[Tuple[int, int]],
        status: str = "allowed",
        record_id: Optional[str] = None,
    ) -> Tuple[bool, int, Optional[Tuple[int, int]]]:
        if not self._client:
            raise RuntimeError("Redis client is not initialized; cannot enforce distributed rate limits safely.")
        key = f"gw:rate:{scope_key}:{tool_name}"
        now_ts = time.time()
        max_win = max((w for _, w in limits), default=60)
        max_cutoff = now_ts - max_win
        member = record_id or f"{now_ts}:{uuid.uuid4().hex[:8]}"
        ttl = max(3600, max_win + 60)
        insert_flag = "1" if status in ("allowed", "shadow_blocked") else "0"
        flat_args: List[str] = []
        for max_c, win_s in limits:
            flat_args.extend([str(int(max_c)), str(now_ts - win_s), str(int(win_s))])
        res = self._client.eval(
            self._RATE_CONSUME_LUA,
            1,
            key,
            str(now_ts),
            str(max_cutoff),
            member,
            str(ttl),
            insert_flag,
            *flat_args,
        )
        ok = bool(int(res[0]))
        cnt = int(res[1])
        if ok:
            return True, cnt, None
        return False, cnt, (int(res[2]), int(res[3]))

    def refund_rate_limit_record(self, scope_key: str, tool_name: str, record_id: str) -> None:
        if not self._client or not record_id:
            return
        key = f"gw:rate:{scope_key}:{tool_name}"
        self._client.zrem(key, record_id)

    def try_consume_budgets(
        self,
        scope_key: str,
        tool_name: str,
        param_name: str,
        amount: float,
        limits: List[Tuple[float, int]],
        record_id: Optional[str] = None,
    ) -> Tuple[bool, float, Optional[Tuple[float, int]]]:
        if not self._client:
            raise RuntimeError("Redis client is not initialized; cannot enforce distributed budget limits safely.")
        key = f"gw:budget:{scope_key}:{tool_name}:{param_name}"
        now_ts = time.time()
        amt = float(amount)
        max_win = max((w for _, w in limits), default=3600)
        max_cutoff = now_ts - max_win
        member = f"{amt}:{record_id or uuid.uuid4().hex[:10]}"
        ttl = max(86400, max_win + 60)
        flat_args: List[str] = []
        for max_tot, win_s in limits:
            flat_args.extend([str(float(max_tot)), str(now_ts - win_s), str(int(win_s))])
        res = self._client.eval(
            self._BUDGET_CONSUME_LUA,
            1,
            key,
            str(now_ts),
            str(max_cutoff),
            str(amt),
            member,
            str(ttl),
            *flat_args,
        )
        ok = bool(int(res[0]))
        used = float(res[1])
        if ok:
            return True, used, None
        return False, used, (float(res[2]), int(float(res[3])))

    def refund_budget_record(
        self, scope_key: str, tool_name: str, param_name: str, amount: float, record_id: str
    ) -> None:
        if not self._client or not record_id:
            return
        key = f"gw:budget:{scope_key}:{tool_name}:{param_name}"
        self._client.zrem(key, f"{float(amount)}:{record_id}")

    # --- Circuit Breaker Redis Methods ---

    def record_block_event(self, scope_key: str, tool_name: str, reason: str) -> None:
        if not self._client:
            return
        now_ts = time.time()
        pipe = self._client.pipeline()
        pipe.incr(f"gw:cb_consec:{scope_key}")
        pipe.expire(f"gw:cb_consec:{scope_key}", 3600)
        pipe.zadd(f"gw:cb_blocks:{scope_key}", {f"{now_ts}:{uuid.uuid4().hex[:6]}": now_ts})
        pipe.expire(f"gw:cb_blocks:{scope_key}", 3600)
        pipe.execute()

    def record_allow_event(self, scope_key: str) -> None:
        if not self._client:
            return
        self._client.set(f"gw:cb_consec:{scope_key}", "0", ex=3600)

    def get_circuit_breaker_stats(self, scope_key: str, window_seconds: int) -> Dict[str, Any]:
        if not self._client:
            return {"consecutive_blocks": 0, "window_blocks": 0, "tripped_until": None}
        now_ts = time.time()
        cutoff = now_ts - window_seconds
        pipe = self._client.pipeline()
        pipe.get(f"gw:cb_consec:{scope_key}")
        pipe.zremrangebyscore(f"gw:cb_blocks:{scope_key}", "-inf", cutoff)
        pipe.zcard(f"gw:cb_blocks:{scope_key}")
        pipe.get(f"gw:cb_trip:{scope_key}")
        res = pipe.execute()
        consec = int(res[0]) if res[0] else 0
        win_blocks = int(res[2]) if res[2] else 0
        tripped_until = float(res[3]) if res[3] else None
        if tripped_until is not None and now_ts >= tripped_until:
            self._client.delete(f"gw:cb_trip:{scope_key}")
            tripped_until = None
        return {
            "consecutive_blocks": consec,
            "window_blocks": win_blocks,
            "tripped_until": tripped_until,
        }

    def trip_circuit_breaker(self, scope_key: str, cooldown_seconds: int) -> None:
        if not self._client:
            return
        self._client.set(f"gw:cb_trip:{scope_key}", str(time.time() + cooldown_seconds), ex=max(1, cooldown_seconds))

    # --- PendingAction Redis Methods ---

    def save_pending_action(self, pending_action: PendingAction) -> None:
        if not self._client:
            return
        key = f"gw:pending:{pending_action.pending_action_id}"
        data = pending_action.model_dump_json()
        self._client.set(key, data, ex=86400)

    def get_pending_action(self, pending_action_id: str) -> Optional[PendingAction]:
        if not self._client:
            return None
        key = f"gw:pending:{pending_action_id}"
        raw = self._client.get(key)
        if not raw:
            return None
        action = PendingAction.model_validate_json(raw)
        now = datetime.now(timezone.utc)
        if action.status == ActionState.PENDING and now > action.expires_at:
            action.status = ActionState.EXPIRED
        return action

    def update_pending_action_status(
        self,
        pending_action_id: str,
        new_status: ActionState,
        expected_old_status: ActionState,
        approver_id: Optional[str] = None,
        denied_reason: Optional[str] = None,
        approval_token: Optional[str] = None,
    ) -> bool:
        if not self._client:
            return False
        key = f"gw:pending:{pending_action_id}"

        with self._client.pipeline() as pipe:
            try:
                pipe.watch(key)
                raw = pipe.get(key)
                if not raw:
                    pipe.unwatch()
                    return False
                action = PendingAction.model_validate_json(raw)
                if action.status != expected_old_status:
                    pipe.unwatch()
                    return False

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

                pipe.multi()
                pipe.set(key, action.model_dump_json(), ex=86400)
                pipe.execute()
                return True
            except Exception:
                return False

    def list_pending_actions(self, status: Optional[ActionState] = None) -> List[PendingAction]:
        if not self._client:
            return []
        keys = self._client.keys("gw:pending:*")
        results = []
        for key in keys:
            raw = self._client.get(key)
            if raw:
                act = PendingAction.model_validate_json(raw)
                if status is None or act.status == status:
                    results.append(act)
        return results
