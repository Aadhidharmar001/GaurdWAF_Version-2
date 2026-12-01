"""
Tamper-Evident Cryptographic Hash-Chained Audit Log for GuardWAF.
Every security event is linked sequentially via SHA-256 over (seq, prev_hash, event fields),
allowing O(n) cryptographic integrity verification against log tampering or deletion.
"""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field

GENESIS_HASH = "0" * 64


class AuditChainEntry(BaseModel):
    sequence: int
    timestamp: str
    event_id: str
    event_type: str
    tenant_id: str
    agent_id: str
    session_id: str
    tool_name: str
    status: str
    outcome: str
    matched_rule: Optional[str] = None
    parameter_digest: Optional[str] = None
    parameters_redacted: Dict[str, Any] = Field(default_factory=dict)
    latency_ms: float = 0.0
    prev_hash: str
    entry_hash: str


def compute_audit_entry_hash(
    sequence: int,
    prev_hash: str,
    timestamp: str,
    event_id: str,
    event_type: str,
    tenant_id: str,
    agent_id: str,
    session_id: str,
    tool_name: str,
    status: str,
    outcome: str,
    matched_rule: Optional[str],
    parameter_digest: Optional[str],
) -> str:
    """Computes the deterministic SHA-256 hash linking an audit record to its predecessor."""
    canonical = json.dumps(
        {
            "seq": sequence,
            "prev_hash": prev_hash,
            "timestamp": timestamp,
            "event_id": event_id,
            "event_type": event_type,
            "tenant_id": tenant_id,
            "agent_id": agent_id,
            "session_id": session_id,
            "tool_name": tool_name,
            "status": status,
            "outcome": outcome,
            "matched_rule": matched_rule or "",
            "parameter_digest": parameter_digest or "",
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class TamperEvidentAuditLog:
    """Thread-safe, append-only hash-chained audit trail with cryptographic chain verification."""

    def __init__(self, max_entries: int = 10000):
        self._lock = threading.Lock()
        self._entries: List[AuditChainEntry] = []
        self._max_entries = max_entries
        self._head_hash: str = GENESIS_HASH
        self._anchor_hash: str = GENESIS_HASH
        self._next_seq: int = 1

    def append_event(self, telemetry_event: Any) -> AuditChainEntry:
        """Appends a TelemetryEvent to the hash chain."""
        with self._lock:
            seq = self._next_seq
            self._next_seq += 1
            prev_hash = self._head_hash
            ts = (
                telemetry_event.timestamp.isoformat()
                if hasattr(telemetry_event.timestamp, "isoformat")
                else str(getattr(telemetry_event, "timestamp", datetime.now(timezone.utc).isoformat()))
            )
            tenant_id = getattr(telemetry_event, "tenant_id", None) or "default"
            agent_id = getattr(telemetry_event, "agent_id", "unknown")
            session_id = getattr(telemetry_event, "session_id", "unknown")
            tool_name = getattr(telemetry_event, "tool_name", "unknown")
            status = getattr(telemetry_event, "status", "unknown")
            outcome = getattr(telemetry_event, "outcome", "")
            matched_rule = getattr(telemetry_event, "matched_rule", None)
            param_digest = getattr(telemetry_event, "parameter_digest", None)
            params_redacted = getattr(telemetry_event, "parameters_redacted", None) or {}
            latency_ms = float(getattr(telemetry_event, "latency_ms", 0.0) or 0.0)
            event_id = getattr(telemetry_event, "event_id", f"evt_{seq}")
            event_type = getattr(telemetry_event, "event_type", "ACTION_EVENT")

            entry_hash = compute_audit_entry_hash(
                sequence=seq,
                prev_hash=prev_hash,
                timestamp=ts,
                event_id=event_id,
                event_type=event_type,
                tenant_id=tenant_id,
                agent_id=agent_id,
                session_id=session_id,
                tool_name=tool_name,
                status=status,
                outcome=outcome,
                matched_rule=matched_rule,
                parameter_digest=param_digest,
            )

            entry = AuditChainEntry(
                sequence=seq,
                timestamp=ts,
                event_id=event_id,
                event_type=event_type,
                tenant_id=tenant_id,
                agent_id=agent_id,
                session_id=session_id,
                tool_name=tool_name,
                status=status,
                outcome=outcome,
                matched_rule=matched_rule,
                parameter_digest=param_digest,
                parameters_redacted=params_redacted,
                latency_ms=latency_ms,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
            self._entries.append(entry)
            self._head_hash = entry_hash

            if len(self._entries) > self._max_entries:
                evicted = self._entries.pop(0)
                self._anchor_hash = evicted.entry_hash

            return entry

    def get_entries(self, limit: Optional[int] = None) -> List[AuditChainEntry]:
        with self._lock:
            if limit is None:
                return list(self._entries)
            return list(self._entries[-limit:])

    def verify_chain(self) -> Tuple[bool, Optional[str]]:
        """
        Verifies the full cryptographic integrity of the audit log chain.
        Returns (True, None) if valid, or (False, reason) if tampering is detected.
        """
        with self._lock:
            expected_prev = self._anchor_hash
            for entry in self._entries:
                if entry.prev_hash != expected_prev:
                    return (
                        False,
                        f"Chain link broken at sequence {entry.sequence}: expected prev_hash={expected_prev[:12]}, got={entry.prev_hash[:12]}",
                    )
                recomputed = compute_audit_entry_hash(
                    sequence=entry.sequence,
                    prev_hash=entry.prev_hash,
                    timestamp=entry.timestamp,
                    event_id=entry.event_id,
                    event_type=entry.event_type,
                    tenant_id=entry.tenant_id,
                    agent_id=entry.agent_id,
                    session_id=entry.session_id,
                    tool_name=entry.tool_name,
                    status=entry.status,
                    outcome=entry.outcome,
                    matched_rule=entry.matched_rule,
                    parameter_digest=entry.parameter_digest,
                )
                if recomputed != entry.entry_hash:
                    return (
                        False,
                        f"Payload hash tampering detected at sequence {entry.sequence} (event_id={entry.event_id})",
                    )
                expected_prev = entry.entry_hash
            return True, None

    def export_json(self, indent: int = 2) -> str:
        """Exports the verifiable hash-chained audit trail as JSON."""
        valid, err = self.verify_chain()
        with self._lock:
            payload = {
                "chain_valid": valid,
                "verification_error": err,
                "entry_count": len(self._entries),
                "head_hash": self._head_hash,
                "entries": [e.model_dump() for e in self._entries],
            }
            return json.dumps(payload, indent=indent)
