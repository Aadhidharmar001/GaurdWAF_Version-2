"""
JWT Token Generation, Verification, Password Hashing, and Security Context Manager.
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from typing import Any, Dict, Optional

from guardwaf.exceptions import GuardWAFConfigurationError, GuardWAFSecurityError

logger = logging.getLogger(__name__)
_EPHEMERAL_JWT_SECRET: Optional[str] = None


def _get_jwt_secret(explicit_secret: Optional[str] = None) -> str:
    """Resolves JWT signing key without hardcoded production secrets."""
    global _EPHEMERAL_JWT_SECRET
    if explicit_secret:
        return explicit_secret

    env_secret = os.getenv("GUARDWAF_SECRET_KEY")
    if env_secret:
        return env_secret

    env_name = (os.getenv("GUARDWAF_ENV") or os.getenv("ENVIRONMENT") or "development").lower()
    if env_name == "production":
        raise GuardWAFConfigurationError(
            "GUARDWAF_SECRET_KEY is required in production for Control Plane JWT signing."
        )

    if _EPHEMERAL_JWT_SECRET is None:
        logger.warning(
            "GUARDWAF_SECRET_KEY not set for Control Plane JWT; generating ephemeral per-process key."
        )
        _EPHEMERAL_JWT_SECRET = secrets.token_hex(32)
    return _EPHEMERAL_JWT_SECRET


def hash_password(password: str) -> str:
    """Computes salted PBKDF2-HMAC-SHA256 password hash."""
    salt_bytes = secrets.token_bytes(16)
    digest_hex = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 100000).hex()
    return f"pbkdf2_sha256$100000${salt_bytes.hex()}${digest_hex}"


def verify_password(password: str, hashed: str) -> bool:
    """Verifies password against salted PBKDF2-HMAC-SHA256 hash."""
    if not hashed:
        return False
    if hashed.startswith("pbkdf2_sha256$"):
        try:
            _, iter_str, salt_hex, expected_hex = hashed.split("$", 3)
            iterations = int(iter_str)
            salt_bytes = bytes.fromhex(salt_hex)
            actual_hex = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt_bytes, iterations
            ).hex()
            return hmac.compare_digest(actual_hex, expected_hex)
        except Exception:
            return False
    # Legacy unsalted fallback hash check
    legacy_digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), b"guardwaf_secure_salt_v1", 100000).hex()
    return hmac.compare_digest(legacy_digest, hashed)


def create_jwt_token(
    user_id: str,
    email: str,
    organization_id: str,
    role: str,
    expires_in_seconds: int = 86400,
    secret_key: Optional[str] = None,
) -> str:
    """Creates signed JWT token with payload."""
    signing_key = _get_jwt_secret(secret_key)
    header = {"alg": "HS256", "typ": "JWT"}
    now = int(time.time())
    payload = {
        "sub": user_id,
        "email": email,
        "org_id": organization_id,
        "role": role,
        "iat": now,
        "exp": now + expires_in_seconds,
    }

    h_bytes = base64.urlsafe_b64encode(json.dumps(header).encode("utf-8")).rstrip(b"=")
    p_bytes = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).rstrip(b"=")
    signing_input = h_bytes + b"." + p_bytes

    sig = hmac.new(signing_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    sig_bytes = base64.urlsafe_b64encode(sig).rstrip(b"=")

    return (signing_input + b"." + sig_bytes).decode("utf-8")


def verify_jwt_token(token: str, secret_key: Optional[str] = None) -> Dict[str, Any]:
    """Verifies JWT token signature and expiration. Returns payload dict."""
    signing_key = _get_jwt_secret(secret_key)
    try:
        parts = token.split(".")
        if len(parts) != 3:
            raise GuardWAFSecurityError("Malformed JWT token format.", tool_name="jwt_auth")

        signing_input = (parts[0] + "." + parts[1]).encode("utf-8")
        expected_sig = hmac.new(signing_key.encode("utf-8"), signing_input, hashlib.sha256).digest()

        # Pad signature back
        sig_str = parts[2]
        rem = len(sig_str) % 4
        if rem > 0:
            sig_str += "=" * (4 - rem)
        provided_sig = base64.urlsafe_b64decode(sig_str.encode("utf-8"))

        if not hmac.compare_digest(expected_sig, provided_sig):
            raise GuardWAFSecurityError("Invalid JWT signature.", tool_name="jwt_auth")

        # Decode payload
        payload_str = parts[1]
        rem_p = len(payload_str) % 4
        if rem_p > 0:
            payload_str += "=" * (4 - rem_p)
        payload = json.loads(base64.urlsafe_b64decode(payload_str.encode("utf-8")).decode("utf-8"))

        if payload.get("exp", 0) < time.time():
            raise GuardWAFSecurityError("Expired JWT session token.", tool_name="jwt_auth")

        return payload
    except Exception as e:
        if isinstance(e, GuardWAFSecurityError):
            raise e
        raise GuardWAFSecurityError(f"JWT Verification Failed: {e}", tool_name="jwt_auth")
