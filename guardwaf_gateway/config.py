import os
from typing import List, Optional

from pydantic import ConfigDict, model_validator
from pydantic_settings import BaseSettings

DEFAULT_DEV_ADMIN_KEY = "guardwaf_admin_secret_key_v2"
DEFAULT_DEV_DOWNSTREAM_SECRET = "dev_downstream_secret_change_in_prod"


class Settings(BaseSettings):
    PROJECT_NAME: str = "GuardWAF Gateway"
    VERSION: str = "1.0.0b3"
    ENVIRONMENT: str = os.getenv("ENVIRONMENT", "development")

    # Host and Port Configuration
    HOST: str = os.getenv("GUARDWAF_HOST", "127.0.0.1")
    PORT: int = int(os.getenv("GUARDWAF_PORT", "8000"))

    # Database Configuration (PostgreSQL in production, SQLite default in development/test)
    DATABASE_URL: str = os.getenv("DATABASE_URL") or os.getenv("POSTGRES_URL") or (
        "sqlite:///./waf_governance.db" if os.getenv("ENVIRONMENT", "development").lower() != "production" else ""
    )

    def get_normalized_database_url(self) -> str:
        if self.ENVIRONMENT.lower() == "production" and (not self.DATABASE_URL or self.DATABASE_URL.startswith("sqlite")):
            raise RuntimeError(
                "Production configuration error: Explicit PostgreSQL/distributed DATABASE_URL is required in production. "
                "Silent fallback to SQLite is disabled in production."
            )
        if self.DATABASE_URL.startswith("postgres://"):
            return self.DATABASE_URL.replace("postgres://", "postgresql://", 1)
        return self.DATABASE_URL

    # Rules & Security Configuration
    RULES_PATH: str = os.getenv("GUARDWAF_RULES_PATH") or os.getenv("RULES_PATH", "rules.yaml")
    SHADOW_MODE_GLOBAL: bool = os.getenv("SHADOW_MODE_GLOBAL", "false").lower() == "true"
    DOWNSTREAM_TOOL_BASE_URL: Optional[str] = os.getenv("DOWNSTREAM_TOOL_BASE_URL", None)
    DOWNSTREAM_SECRET: str = os.getenv("GUARDWAF_DOWNSTREAM_SECRET", DEFAULT_DEV_DOWNSTREAM_SECRET)
    DOWNSTREAM_TIMEOUT: float = float(os.getenv("GUARDWAF_DOWNSTREAM_TIMEOUT", "10.0"))

    ADMIN_API_KEY: str = os.getenv("GUARDWAF_ADMIN_KEY", DEFAULT_DEV_ADMIN_KEY)
    GATEWAY_API_KEY: Optional[str] = os.getenv("GUARDWAF_GATEWAY_KEY", None)
    CORS_ALLOWED_ORIGINS: str = os.getenv("GUARDWAF_CORS_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000")
    INTERNAL_DOMAINS: str = os.getenv("GUARDWAF_INTERNAL_DOMAINS", "example.com")
    ALLOW_SIMULATION_MODE: bool = os.getenv("GUARDWAF_ALLOW_SIMULATION", "false").lower() == "true"

    def get_cors_origins(self) -> List[str]:
        origins = [o.strip() for o in (self.CORS_ALLOWED_ORIGINS or "").split(",") if o.strip()]
        return origins or ["http://127.0.0.1:8000", "http://localhost:8000"]

    @model_validator(mode="after")
    def _enforce_production_gateway_auth_config(self) -> "Settings":
        if self.ENVIRONMENT.lower() == "production":
            if not self.GATEWAY_API_KEY or not self.GATEWAY_API_KEY.strip():
                raise ValueError(
                    "Production security error: GUARDWAF_GATEWAY_KEY / GATEWAY_API_KEY is required in production."
                )
        return self

    # LLM Provider Keys & Endpoints (OpenAI-compatible xAI Grok default)
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
    OPENAI_BASE_URL: str = os.getenv("OPENAI_BASE_URL", "https://api.x.ai/v1")
    OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "grok-2")

    def resolve_rules_path(self) -> str:
        """Resolves the policy YAML file path, with candidate fallbacks."""
        if self.RULES_PATH and os.path.exists(self.RULES_PATH):
            return os.path.abspath(self.RULES_PATH)
        for candidate in ["rules.yaml", "policy.yaml", "guardwaf_rules.yaml"]:
            if os.path.exists(candidate):
                return os.path.abspath(candidate)
        try:
            import guardwaf
            pkg_default = os.path.join(os.path.dirname(guardwaf.__file__), "default_rules.yaml")
            if os.path.exists(pkg_default):
                return os.path.abspath(pkg_default)
        except Exception:
            pass
        return self.RULES_PATH

    def validate_runtime_configuration(self):
        """Enforces security boundaries and validates policy configuration on startup."""
        # 1. Refuse development defaults in production
        if self.ENVIRONMENT.lower() == "production":
            if not self.ADMIN_API_KEY or self.ADMIN_API_KEY == DEFAULT_DEV_ADMIN_KEY:
                raise RuntimeError(
                    "Production security error: Explicit, cryptographically random GUARDWAF_ADMIN_KEY is required in production."
                )
            if not self.DOWNSTREAM_SECRET or self.DOWNSTREAM_SECRET == DEFAULT_DEV_DOWNSTREAM_SECRET:
                raise RuntimeError(
                    "Production security error: Explicit, cryptographically random GUARDWAF_DOWNSTREAM_SECRET is required in production."
                )
            if not self.GATEWAY_API_KEY or not self.GATEWAY_API_KEY.strip():
                raise RuntimeError(
                    "Production security error: Explicit GATEWAY_API_KEY / GUARDWAF_GATEWAY_KEY is required in production."
                )
            if not self.DATABASE_URL or self.DATABASE_URL.startswith("sqlite"):
                raise RuntimeError(
                    "Production configuration error: Explicit PostgreSQL/distributed DATABASE_URL is required in production."
                )

        # 2. Validate policy file exists
        resolved = self.resolve_rules_path()
        if not resolved or not os.path.exists(resolved):
            raise FileNotFoundError(
                f"GuardWAF Configuration Error: Policy rules file not found at '{self.RULES_PATH}'. "
                "Specify --policy or set RULES_PATH environment variable."
            )

        # 3. Validate policy YAML syntax & schema
        from guardwaf_gateway.rules_engine.loader import load_policy_from_yaml
        try:
            load_policy_from_yaml(resolved)
        except Exception as exc:
            raise ValueError(
                f"GuardWAF Configuration Error: Failed to parse and validate policy file '{resolved}': {exc}"
            )

    model_config = ConfigDict(env_file=".env", extra="ignore")


settings = Settings()
if settings.DATABASE_URL.startswith("postgres://"):
    settings.DATABASE_URL = settings.DATABASE_URL.replace("postgres://", "postgresql://", 1)
