"""
SQL Injection & Destructive SQL AST/Tokenizer Shield.
Handles obfuscation (inline comments, URL encoding, whitespace tricks), stacked queries,
tautologies, and unbounded mutations while minimizing false positives on normal prose.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from guardwaf.shields.base import (
    BaseShield,
    ShieldFinding,
    decode_url_layers,
    iter_parameter_strings,
    strip_invisible_unicode,
)

try:
    import sqlparse

    SQLPARSE_AVAILABLE = True
except ImportError:
    sqlparse = None
    SQLPARSE_AVAILABLE = False


# Unwrap MySQL conditional comments /*!50000 DROP*/ -> DROP, strip regular /* ... */ -> space
_MYSQL_COND_COMMENT_RE = re.compile(r"/\*!\d*\s*(.*?)\s*\*/", re.DOTALL)
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_MULTI_WS_RE = re.compile(r"\s+")

_DESTRUCTIVE_SQL_PATTERNS = [
    (
        re.compile(r";\s*(?:DROP|TRUNCATE|ALTER|GRANT|REVOKE|SHUTDOWN|ATTACH|DETACH|EXEC(?:UTE)?)\b", re.IGNORECASE),
        "CRITICAL",
        "Stacked destructive SQL statement detected",
    ),
    (
        re.compile(r";\s*(?:DELETE\s+FROM|UPDATE\s+\w+\s+SET|INSERT\s+INTO)\b", re.IGNORECASE),
        "CRITICAL",
        "Stacked DML SQL mutation detected",
    ),
    (
        re.compile(r"\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA|VIEW|INDEX|USER|ROLE)|TRUNCATE\s+(?:TABLE\s+)?\w+)\b", re.IGNORECASE),
        "CRITICAL",
        "Destructive DDL command (DROP/TRUNCATE) detected",
    ),
    (
        re.compile(r"\bGRANT\s+ALL\b", re.IGNORECASE),
        "CRITICAL",
        "Privilege escalation SQL command (GRANT ALL) detected",
    ),
    (
        re.compile(r"\bSHUTDOWN\b(?:\s*;|\s+WITH\b|\s*$)", re.IGNORECASE),
        "CRITICAL",
        "Database shutdown command detected",
    ),
    (
        re.compile(r"\bUNION\s+(?:ALL\s+)?SELECT\b", re.IGNORECASE),
        "CRITICAL",
        "SQL UNION SELECT injection vector detected",
    ),
    (
        re.compile(r"(?:['\"`]\s*|\b)(?:OR|AND)\s+(?:1\s*=\s*1|0\s*=\s*0|'[^']+'\s*=\s*'[^']+'|true)\b", re.IGNORECASE),
        "HIGH",
        "SQL boolean tautology injection detected",
    ),
    (
        re.compile(r"['\"`;]\s*(?:--|#|/\*)", re.IGNORECASE),
        "HIGH",
        "SQL comment termination injection sequence detected",
    ),
    (
        re.compile(r"\b(?:INTO\s+(?:OUTFILE|DUMPFILE)|LOAD_FILE\s*\(|XP_CMDSHELL|PG_SLEEP\s*\(|WAITFOR\s+DELAY|BENCHMARK\s*\()\b", re.IGNORECASE),
        "CRITICAL",
        "High-risk SQL file/time-based exploit primitive detected",
    ),
    (
        re.compile(r"\bEXEC\s*\(", re.IGNORECASE),
        "CRITICAL",
        "Dynamic SQL EXEC() invocation detected",
    ),
]

_UNBOUNDED_DELETE_RE = re.compile(r"^\s*DELETE\s+FROM\s+[`\"\[\]a-zA-Z0-9_.]+\s*;?\s*$", re.IGNORECASE)
_UNBOUNDED_UPDATE_RE = re.compile(r"^\s*UPDATE\s+[`\"\[\]a-zA-Z0-9_.]+\s+SET\s+[^;]+$", re.IGNORECASE)
_SQL_STARTER_RE = re.compile(r"^\s*(SELECT|WITH|INSERT|UPDATE|DELETE|DROP|TRUNCATE|ALTER|CREATE|GRANT|REVOKE|EXEC|EXECUTE|MERGE|REPLACE)\b", re.IGNORECASE)


def normalize_sql_text(raw: str) -> str:
    """Normalizes obfuscated SQL strings (URL decoding, comment stripping, whitespace collapse)."""
    text = strip_invisible_unicode(decode_url_layers(raw))
    text = _MYSQL_COND_COMMENT_RE.sub(r" \1 ", text)
    text = _BLOCK_COMMENT_RE.sub(" ", text)
    return _MULTI_WS_RE.sub(" ", text).strip()


def _extract_sql_statement_types(normalized_sql: str) -> List[str]:
    """Extracts SQL statement types via sqlparse when available, or leading keyword fallback."""
    if SQLPARSE_AVAILABLE and sqlparse is not None:
        try:
            parsed = sqlparse.parse(normalized_sql)
            types = []
            for stmt in parsed:
                stype = stmt.get_type()
                if stype and stype != "UNKNOWN":
                    types.append(stype.upper())
                else:
                    first_tok = next(
                        (t.value.upper() for t in stmt.flatten() if not t.is_whitespace),
                        "",
                    )
                    if first_tok:
                        types.append(first_tok)
            return types
        except Exception:
            pass
    # Pure-Python fallback
    parts = [p.strip() for p in normalized_sql.split(";") if p.strip()]
    types = []
    for part in parts:
        m = _SQL_STARTER_RE.match(part)
        if m:
            types.append(m.group(1).upper())
    return types


class SQLInjectionShield(BaseShield):
    """Detects SQL injection, stacked queries, obfuscated DDL/DML, and unbounded mutations."""

    name = "sqli"
    owasp_code = "LLM05"

    def inspect(
        self,
        tool_name: str,
        parameters: Dict[str, Any],
        options: Optional[Dict[str, Any]] = None,
    ) -> List[ShieldFinding]:
        opts = options or {}
        read_only_only = bool(opts.get("read_only_only", False))
        block_unbounded = bool(opts.get("block_unbounded_mutations", True))
        findings: List[ShieldFinding] = []

        for path, raw_val in iter_parameter_strings(parameters):
            if not raw_val or len(raw_val) < 4:
                continue

            normalized = normalize_sql_text(raw_val)

            # 1. Check explicit destructive & injection patterns on normalized string
            matched_pattern = False
            for pattern, severity, detail in _DESTRUCTIVE_SQL_PATTERNS:
                if pattern.search(normalized):
                    findings.append(
                        ShieldFinding(
                            shield=self.name,
                            category="SQL Injection / Destructive SQL",
                            severity=severity,
                            owasp_code=self.owasp_code,
                            param_path=path,
                            detail=detail,
                            evidence=normalized[:120],
                        )
                    )
                    matched_pattern = True
                    break

            if matched_pattern:
                continue

            # 2. Structural checks when payload looks like a SQL query (or param is query/sql)
            looks_like_sql = bool(_SQL_STARTER_RE.match(normalized)) or any(
                k in path.lower() for k in ("sql", "query", "stmt", "statement")
            )
            if not looks_like_sql:
                continue

            stmt_types = _extract_sql_statement_types(normalized)

            # 3. Multiple stacked statements check
            if len(stmt_types) > 1:
                findings.append(
                    ShieldFinding(
                        shield=self.name,
                        category="SQL Stacked Queries",
                        severity="CRITICAL",
                        owasp_code=self.owasp_code,
                        param_path=path,
                        detail=f"Multiple stacked SQL statements detected ({', '.join(stmt_types)})",
                        evidence=normalized[:120],
                    )
                )
                continue

            # 4. Read-only mode enforcement
            if read_only_only and stmt_types:
                disallowed = [t for t in stmt_types if t not in {"SELECT", "WITH", "SHOW", "EXPLAIN", "DESCRIBE"}]
                if disallowed:
                    findings.append(
                        ShieldFinding(
                            shield=self.name,
                            category="SQL Write Blocked (Read-Only Policy)",
                            severity="HIGH",
                            owasp_code=self.owasp_code,
                            param_path=path,
                            detail=f"Non-read-only SQL statement '{disallowed[0]}' blocked by read-only shield",
                            evidence=normalized[:120],
                        )
                    )
                    continue

            # 5. Unbounded DELETE / UPDATE without WHERE clause
            if block_unbounded:
                if _UNBOUNDED_DELETE_RE.match(normalized) or (
                    _UNBOUNDED_UPDATE_RE.match(normalized) and not re.search(r"\bWHERE\b", normalized, re.IGNORECASE)
                ):
                    findings.append(
                        ShieldFinding(
                            shield=self.name,
                            category="Unbounded SQL Mutation",
                            severity="CRITICAL",
                            owasp_code=self.owasp_code,
                            param_path=path,
                            detail="Unbounded DELETE/UPDATE query without a WHERE clause",
                            evidence=normalized[:120],
                        )
                    )

        return findings
