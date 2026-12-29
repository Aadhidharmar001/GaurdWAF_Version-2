"""
GuardWAF Automated Repository Secret Scanner.
Scans codebase and config files for hardcoded production secrets, API tokens, AWS keys,
private keys, database URI credentials, and Compose/YAML/env secret assignments.
Fails CI build if any hardcoded secrets are detected.
"""

import os
import re
import sys
from typing import List, Tuple

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


INLINE_SUPPRESSION_RE = re.compile(r"#\s*(?:nosecret|pragma:\s*allowlist\s+secret)\b", re.IGNORECASE)

# Patterns representing suspicious hardcoded credentials
SECRET_PATTERNS = [
    (
        re.compile(r'(?i)aws_access_key_id\s*[:=]\s*["\']?(AKIA[0-9A-Z]{16})["\']?'),
        "AWS Access Key ID",
    ),
    (
        re.compile(r'(?i)aws_secret_access_key\s*[:=]\s*["\']?([0-9a-zA-Z/+]{40})["\']?'),
        "AWS Secret Access Key",
    ),
    (
        re.compile(r"-----BEGIN (RSA|EC|DSA|OPENSSH|PRIVATE) KEY-----"),
        "Private Key Header",
    ),
    (
        re.compile(r"gw_live_[0-9a-f]{32}"),
        "Plaintext GuardWAF Production API Credential",
    ),
]

POSTGRES_URI_RE = re.compile(
    r"""(?i)postgres(?:ql)?(?:\+[a-z0-9_]+)?://(?:\$\{[^}]+\}|[^:\s/'"]+):((?:\$\{[^}]+\}|[^\s@'"]+))@"""
)
REDIS_URI_RE = re.compile(
    r"""(?i)redis://(?:(?:\$\{[^}]+\}|[^:\s/'"]+)*:)?((?:\$\{[^}]+\}|[^\s@'"]+))@"""
)

SENSITIVE_ENV_VARS = (
    "POSTGRES_PASSWORD",
    "PGPASSWORD",
    "REDIS_PASSWORD",
    "GUARDWAF_SECRET_KEY",
    "GUARDWAF_ADMIN_KEY",
    "GUARDWAF_GATEWAY_KEY",
    "GUARDWAF_DOWNSTREAM_SECRET",
    "DB_PASSWORD",
    "DATABASE_PASSWORD",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
)

SENSITIVE_ASSIGNMENT_RE = re.compile(
    rf"^\s*(?:-\s*|export\s+)?(?P<key>{'|'.join(SENSITIVE_ENV_VARS)})\s*(?P<sep>[:=])\s*(?P<val>.*)$"
)

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    ".temp_test_venv",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "node_modules",
    "dist",
    "build",
}
EXCLUDED_FILES = {"scan_secrets.py", "test_p0_security_fixes.py"}
EXCLUDED_EXTENSIONS = (
    ".pyc",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".zip",
    ".whl",
    ".tar.gz",
    ".png",
    ".jpg",
)


def _extract_value(raw_val: str) -> str:
    s = raw_val.strip()
    if not s:
        return ""
    if s.startswith('"'):
        m = re.match(r'^"([^"]*)"(?:\s+#.*)?$', s)
        if m:
            return m.group(1).strip()
        return s.strip('"').strip()
    if s.startswith("'"):
        m = re.match(r"^'([^']*)'(?:\s+#.*)?$", s)
        if m:
            return m.group(1).strip()
        return s.strip("'").strip()
    return re.sub(r"\s+#.*$", "", s).strip()


def _is_safe_secret_value(val: str) -> bool:
    if val in ("", "null", "Null", "NULL", "~"):
        return True
    if re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", val):
        return True
    if re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}", val):
        return True
    # Allow ${VAR:?error} and ${VAR:-} (empty default), but flag ${VAR:-literal_default}
    if re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*:(?:\?[^}]*|-)\}", val):
        return True
    if re.fullmatch(r"\$\{\{\s*(?:secrets|vars)\.[^}]+\}\}", val):
        return True
    # Allow shell command substitutions like $(python -c 'import secrets; ...')
    if val.startswith("$(") and val.endswith(")"):
        return True
    # Allow explicit angle-bracket placeholders like <STRONG_PASSWORD>
    if re.fullmatch(r"<[A-Za-z0-9_.-]+>", val):
        return True
    return False


def scan_file(filepath: str) -> List[Tuple[int, str, str]]:
    findings = []
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f, 1):
                if INLINE_SUPPRESSION_RE.search(line):
                    continue

                matched_line = False
                for pattern, secret_type in SECRET_PATTERNS:
                    if pattern.search(line):
                        findings.append((idx, secret_type, line.strip()))
                        matched_line = True

                for m in POSTGRES_URI_RE.finditer(line):
                    pw = m.group(1).strip()
                    if not _is_safe_secret_value(pw):
                        findings.append((idx, "Postgres Connection Password", line.strip()))
                        matched_line = True

                for m in REDIS_URI_RE.finditer(line):
                    pw = m.group(1).strip()
                    if not _is_safe_secret_value(pw):
                        findings.append((idx, "Redis Password", line.strip()))
                        matched_line = True

                if not matched_line:
                    assign_match = SENSITIVE_ASSIGNMENT_RE.match(line)
                    if assign_match:
                        key = assign_match.group("key")
                        val = _extract_value(assign_match.group("val"))
                        if not _is_safe_secret_value(val):
                            findings.append((idx, f"Hardcoded {key} Assignment", line.strip()))
    except Exception:
        pass
    return findings


def main() -> int:
    print("=================================================================")
    print("🛡️  GUARDWAF AUTOMATED SECRET SCANNER")
    print("=================================================================")
    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    total_findings = 0

    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [
            d
            for d in dirnames
            if d not in EXCLUDED_DIRS and not d.startswith(".venv") and not d.endswith(".egg-info")
        ]
        for fname in filenames:
            if fname in EXCLUDED_FILES or fname.endswith(EXCLUDED_EXTENSIONS):
                continue
            fpath = os.path.join(dirpath, fname)
            findings = scan_file(fpath)
            if findings:
                rel_path = os.path.relpath(fpath, root_dir)
                for line_num, secret_type, _snippet in findings:
                    print(f"❌ CRITICAL SECRET DETECTED in [{rel_path}:L{line_num}]: {secret_type}")
                    total_findings += 1

    if total_findings > 0:
        print(f"\n❌ BUILD FAILED: {total_findings} secret finding(s) detected.")
        return 1

    print("✅ SECRET SCAN PASSED: Zero hardcoded secrets detected across repository.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
