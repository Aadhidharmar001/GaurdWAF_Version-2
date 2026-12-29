"""
Cryptographic Key Management & Production Key Rotation Module.
Provides secure secret key resolution, environment checks, and multi-key keyring management.
"""

import json
import logging
import os
import secrets
from typing import Dict, Optional, Tuple

from guardwaf.exceptions import GuardWAFConfigurationError

logger = logging.getLogger(__name__)
DEFAULT_DEV_KEY = "gw_secret_default_development_key"


def _fetch_aws_secrets_manager_key(secret_id: str, region_name: Optional[str] = None) -> str:
    """Fetches a persistent HMAC secret from AWS Secrets Manager without logging secret material."""
    try:
        import boto3  # type: ignore[import-not-found]
    except ImportError as exc:
        raise GuardWAFConfigurationError(
            "GUARDWAF_AWS_SECRET_ID is configured, but 'boto3' is not installed. "
            "Install boto3 to load signing keys from AWS Secrets Manager."
        ) from exc

    try:
        client = boto3.client("secretsmanager", region_name=region_name or os.getenv("AWS_REGION"))
        response = client.get_secret_value(SecretId=secret_id)
    except Exception as exc:
        raise GuardWAFConfigurationError(
            f"Failed to retrieve GuardWAF signing secret '{secret_id}' from AWS Secrets Manager: {exc}"
        ) from exc

    secret_string = response.get("SecretString")
    if not secret_string or not str(secret_string).strip():
        raise GuardWAFConfigurationError(
            f"AWS Secrets Manager secret '{secret_id}' is empty or missing SecretString."
        )

    raw = str(secret_string).strip()
    if raw.startswith("{"):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                extracted = parsed.get("GUARDWAF_SECRET_KEY") or parsed.get("secret_key")
                if extracted and str(extracted).strip():
                    return str(extracted).strip()
        except Exception:
            pass
    return raw


class KeyManager:
    """
    Manages secret keys and keyring dictionaries for signing and verifying Action Grants and HITL tokens.
    Supports key rotation via key_ids (e.g., 'k1', 'k2'), GUARDWAF_SECRET_KEY env var,
    and AWS Secrets Manager (via aws_secret_id / GUARDWAF_AWS_SECRET_ID).
    """

    def __init__(
        self,
        secret_key: Optional[str] = None,
        key_id: str = "k1",
        keyring: Optional[Dict[str, str]] = None,
        environment: Optional[str] = None,
        aws_secret_id: Optional[str] = None,
        aws_region: Optional[str] = None,
    ):
        self.active_key_id = key_id
        env = (
            environment
            or os.getenv("GUARDWAF_ENV")
            or os.getenv("ENVIRONMENT")
            or os.getenv("GUARDWAF_ENVIRONMENT")
            or "development"
        ).strip().lower()

        # 1. Resolve primary secret key (explicit arg -> env var -> optional AWS Secrets Manager)
        resolved_primary = secret_key or os.getenv("GUARDWAF_SECRET_KEY")
        configured_aws_id = aws_secret_id or os.getenv("GUARDWAF_AWS_SECRET_ID")
        if not resolved_primary and configured_aws_id:
            resolved_primary = _fetch_aws_secrets_manager_key(configured_aws_id, region_name=aws_region)

        # 2. Production Fail-Fast Enforcement
        if env in ("prod", "production"):
            if not resolved_primary or resolved_primary == DEFAULT_DEV_KEY:
                raise GuardWAFConfigurationError(
                    "CRITICAL SECURITY ERROR: GUARDWAF_SECRET_KEY environment variable, GUARDWAF_AWS_SECRET_ID, "
                    "or explicit secret_key is required in production environment. Refusing to initialize with an ephemeral or default key."
                )

        # In non-production when no key is provided, generate a cryptographically random
        # ephemeral per-process key rather than a static world-readable secret.
        if not resolved_primary:
            logger.warning(
                "GUARDWAF_SECRET_KEY not configured; generating ephemeral per-process HMAC key. "
                "Tokens and signed bundles created in this process will not persist across restarts."
            )
        primary_key = resolved_primary or secrets.token_hex(32)

        # 3. Construct Keyring
        self._keyring: Dict[str, bytes] = {}

        if keyring:
            for k_id, k_val in keyring.items():
                self._keyring[k_id] = k_val.encode("utf-8")

        # Ensure active key_id is registered in keyring
        self._keyring[self.active_key_id] = primary_key.encode("utf-8")

    def get_active_key(self) -> Tuple[str, bytes]:
        """Returns (active_key_id, secret_key_bytes)."""
        return self.active_key_id, self._keyring[self.active_key_id]

    def get_key(self, key_id: str) -> Optional[bytes]:
        """Looks up a secret key by key_id from the keyring."""
        return self._keyring.get(key_id)

    def rotate_key(self, new_key_id: str, new_secret_key: str) -> None:
        """Rotates active signing key to a new key_id while maintaining backward keyring lookup."""
        self._keyring[new_key_id] = new_secret_key.encode("utf-8")
        self.active_key_id = new_key_id
