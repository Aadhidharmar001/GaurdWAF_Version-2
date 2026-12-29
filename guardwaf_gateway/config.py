import importlib
import os
import sys
from typing import Any, List, Optional

from pydantic import AliasChoices, ConfigDict, Field, field_validator, model_validator
from pydantic_settings import BaseSettings

DEFAULT_DEV_ADMIN_KEY = "guardwaf_admin_secret_key_v2"
DEFAULT_DEV_DOWNSTREAM_SECRET = "dev_downstream_secret_change_in_prod"


def _first_non_empty_env(*names: str, default: Optional[str] = None) -> Optional[str]:
    for name in names:
        val = os.getenv(name)
        if val is not None and val.strip() != "":
            return val
    return default


def _can_import(module_name: str) -> bool:
    if module_name in sys.modules:
        return sys.modules[module_name] is not None
    try:
        importlib.import_module(module_name)
        return True
    except ImportError:
        return False


def _is_production_env(env: str) -> bool:
    return (env or "").strip().lower() in ("prod", "production")


class Settings(BaseSettings):
    PROJECT_NAME: str = "GuardWAF Gateway"
    VERSION: str = "1.0.0b3"
    ENVIRONMENT: str = Field(
        default_factory=lambda: _first_non_empty_env("ENVIRONMENT", "GUARDWAF_ENV", "GUARDWAF_ENVIRONMENT") or "development",
        validation_alias=AliasChoices("ENVIRONMENT", "GUARDWAF_ENV", "GUARDWAF_ENVIRONMENT"),
    )

    # Host and Port Configuration
    HOST: str = Field(
        default_factory=lambda: _first_non_empty_env("GUARDWAF_HOST", "HOST") or "127.0.0.1",
        validation_alias=AliasChoices("GUARDWAF_HOST", "HOST"),
    )
    PORT: int = Field(
        default_factory=lambda: int(_first_non_empty_env("GUARDWAF_PORT", "PORT") or "8000"),
        validation_alias=AliasChoices("GUARDWAF_PORT", "PORT"),
    )

    # Database Configuration (PostgreSQL in production, SQLite default in development/test)
    DATABASE_URL: str = Field(
        default_factory=lambda: _first_non_empty_env("DATABASE_URL", "POSTGRES_URL") or "",
        validation_alias=AliasChoices("DATABASE_URL", "POSTGRES_URL"),
    )

    @field_validator("ENVIRONMENT", mode="before")
    @classmethod
    def _normalize_environment(cls, v: Any) -> str:
        if v is None or (isinstance(v, str) and not v.strip()):
            v = _first_non_empty_env("ENVIRONMENT", "GUARDWAF_ENV", "GUARDWAF_ENVIRONMENT") or "development"
        val = str(v).strip()
        if val.lower() == "prod":
            return "production"
        return val

    @field_validator("HOST", mode="before")
    @classmethod
    def _normalize_host(cls, v: Any) -> str:
        if v is None or (isinstance(v, str) and not v.strip()):
            return _first_non_empty_env("GUARDWAF_HOST", "HOST") or "127.0.0.1"
        return str(v).strip()

    @field_validator("PORT", mode="before")
    @classmethod
    def _normalize_port(cls, v: Any) -> Any:
        if v is None or (isinstance(v, str) and not v.strip()):
            return int(_first_non_empty_env("GUARDWAF_PORT", "PORT") or "8000")
        return v

    @field_validator("DATABASE_URL", mode="before")
    @classmethod
    def _normalize_database_url_input(cls, v: Any) -> str:
        if v is None or (isinstance(v, str) and not v.strip()):
            return _first_non_empty_env("DATABASE_URL", "POSTGRES_URL") or ""
        return str(v).strip()

    def get_normalized_database_url(self) -> str:
        if _is_production_env(self.ENVIRONMENT) and (not self.DATABASE_URL or self.DATABASE_URL.startswith("sqlite")):
            raise RuntimeError(
                "Production configuration error: Explicit PostgreSQL/distributed DATABASE_URL is required in production. "
                "Silent fallback to SQLite is disabled in production."
            )
        url = self.DATABASE_URL
        if url.startswith("postgres://"):
            url = url.replace("postgres://", "postgresql://", 1)
        if url.startswith("postgresql://") and not _can_import("psycopg2") and _can_import("psycopg"):
            url = url.replace("postgresql://", "postgresql+psycopg://", 1)
        return url

    # Rules & Security Configuration
    RULES_PATH: str = Field(
        default_factory=lambda: _first_non_empty_env("GUARDWAF_RULES_PATH", "RULES_PATH") or "rules.yaml",
        validation_alias=AliasChoices("GUARDWAF_RULES_PATH", "RULES_PATH"),
    )
    SHADOW_MODE_GLOBAL: bool = Field(
        default_factory=lambda: (_first_non_empty_env("SHADOW_MODE_GLOBAL") or "false").lower() == "true",
        validation_alias=AliasChoices("SHADOW_MODE_GLOBAL"),
    )
    DOWNSTREAM_TOOL_BASE_URL: Optional[str] = Field(
        default_factory=lambda: _first_non_empty_env("DOWNSTREAM_TOOL_BASE_URL"),
        validation_alias=AliasChoices("DOWNSTREAM_TOOL_BASE_URL"),
    )
    DOWNSTREAM_SECRET: str = Field(
        default_factory=lambda: _first_non_empty_env("GUARDWAF_DOWNSTREAM_SECRET", "DOWNSTREAM_SECRET") or "",
        validation_alias=AliasChoices("GUARDWAF_DOWNSTREAM_SECRET", "DOWNSTREAM_SECRET"),
    )
    DOWNSTREAM_TIMEOUT: float = Field(
        default_factory=lambda: float(_first_non_empty_env("GUARDWAF_DOWNSTREAM_TIMEOUT", "DOWNSTREAM_TIMEOUT") or "10.0"),
        validation_alias=AliasChoices("GUARDWAF_DOWNSTREAM_TIMEOUT", "DOWNSTREAM_TIMEOUT"),
    )

    ADMIN_API_KEY: str = Field(
        default_factory=lambda: _first_non_empty_env("GUARDWAF_ADMIN_KEY", "ADMIN_API_KEY") or "",
        validation_alias=AliasChoices("GUARDWAF_ADMIN_KEY", "ADMIN_API_KEY"),
    )
    GATEWAY_API_KEY: Optional[str] = Field(
        default_factory=lambda: _first_non_empty_env("GUARDWAF_GATEWAY_KEY", "GATEWAY_API_KEY"),
        validation_alias=AliasChoices("GUARDWAF_GATEWAY_KEY", "GATEWAY_API_KEY"),
    )
    CORS_ALLOWED_ORIGINS: str = Field(
        default_factory=lambda: (
            _first_non_empty_env("GUARDWAF_CORS_ORIGINS", "CORS_ALLOWED_ORIGINS")
            or "http://127.0.0.1:8000,http://localhost:8000"
        ),
        validation_alias=AliasChoices("GUARDWAF_CORS_ORIGINS", "CORS_ALLOWED_ORIGINS"),
    )
    INTERNAL_DOMAINS: str = Field(
        default_factory=lambda: _first_non_empty_env("GUARDWAF_INTERNAL_DOMAINS", "INTERNAL_DOMAINS") or "example.com",
        validation_alias=AliasChoices("GUARDWAF_INTERNAL_DOMAINS", "INTERNAL_DOMAINS"),
    )
    ALLOW_SIMULATION_MODE: bool = Field(
        default_factory=lambda: (
            _first_non_empty_env("GUARDWAF_ALLOW_SIMULATION", "ALLOW_SIMULATION_MODE") or "false"
        ).lower() == "true",
        validation_alias=AliasChoices("GUARDWAF_ALLOW_SIMULATION", "ALLOW_SIMULATION_MODE"),
    )

    @field_validator("RULES_PATH", mode="before")
    @classmethod
    def _normalize_rules_path(cls, v: Any) -> str:
        if v is None or (isinstance(v, str) and not v.strip()):
            return _first_non_empty_env("GUARDWAF_RULES_PATH", "RULES_PATH") or "rules.yaml"
        return str(v).strip()

    @field_validator("SHADOW_MODE_GLOBAL", mode="before")
    @classmethod
    def _normalize_shadow_mode(cls, v: Any) -> Any:
        if v is None or (isinstance(v, str) and not v.strip()):
            return (_first_non_empty_env("SHADOW_MODE_GLOBAL") or "false").lower() == "true"
        return v

    @field_validator("DOWNSTREAM_TOOL_BASE_URL", mode="before")
    @classmethod
    def _normalize_downstream_url(cls, v: Any) -> Optional[str]:
        if v is None or (isinstance(v, str) and not v.strip()):
            return _first_non_empty_env("DOWNSTREAM_TOOL_BASE_URL")
        return str(v).strip()

    @field_validator("DOWNSTREAM_SECRET", mode="before")
    @classmethod
    def _normalize_downstream_secret(cls, v: Any) -> str:
        if v is None or (isinstance(v, str) and not v.strip()):
            return _first_non_empty_env("GUARDWAF_DOWNSTREAM_SECRET", "DOWNSTREAM_SECRET") or ""
        return str(v)

    @field_validator("DOWNSTREAM_TIMEOUT", mode="before")
    @classmethod
    def _normalize_downstream_timeout(cls, v: Any) -> Any:
        if v is None or (isinstance(v, str) and not v.strip()):
            return float(_first_non_empty_env("GUARDWAF_DOWNSTREAM_TIMEOUT", "DOWNSTREAM_TIMEOUT") or "10.0")
        return v

    @field_validator("ADMIN_API_KEY", mode="before")
    @classmethod
    def _normalize_admin_key(cls, v: Any) -> str:
        if v is None or (isinstance(v, str) and not v.strip()):
            return _first_non_empty_env("GUARDWAF_ADMIN_KEY", "ADMIN_API_KEY") or ""
        return str(v)

    @field_validator("GATEWAY_API_KEY", mode="before")
    @classmethod
    def _normalize_gateway_key(cls, v: Any) -> Optional[str]:
        if v is None or (isinstance(v, str) and not v.strip()):
            return _first_non_empty_env("GUARDWAF_GATEWAY_KEY", "GATEWAY_API_KEY")
        return str(v)

    @field_validator("CORS_ALLOWED_ORIGINS", mode="before")
    @classmethod
    def _normalize_cors_origins(cls, v: Any) -> str:
        if v is None or (isinstance(v, str) and not v.strip()):
            return (
                _first_non_empty_env("GUARDWAF_CORS_ORIGINS", "CORS_ALLOWED_ORIGINS")
                or "http://127.0.0.1:8000,http://localhost:8000"
            )
        return str(v).strip()

    @field_validator("INTERNAL_DOMAINS", mode="before")
    @classmethod
    def _normalize_internal_domains(cls, v: Any) -> str:
        if v is None or (isinstance(v, str) and not v.strip()):
            return _first_non_empty_env("GUARDWAF_INTERNAL_DOMAINS", "INTERNAL_DOMAINS") or "example.com"
        return str(v).strip()

    @field_validator("ALLOW_SIMULATION_MODE", mode="before")
    @classmethod
    def _normalize_allow_simulation(cls, v: Any) -> Any:
        if v is None or (isinstance(v, str) and not v.strip()):
            return (_first_non_empty_env("GUARDWAF_ALLOW_SIMULATION", "ALLOW_SIMULATION_MODE") or "false").lower() == "true"
        return v

    def get_cors_origins(self) -> List[str]:
        origins = [o.strip() for o in (self.CORS_ALLOWED_ORIGINS or "").split(",") if o.strip()]
        return origins or ["http://127.0.0.1:8000", "http://localhost:8000"]

    @model_validator(mode="after")
    def _enforce_production_gateway_auth_config(self) -> "Settings":
        is_prod = _is_production_env(self.ENVIRONMENT)
        if not is_prod:
            if not self.DATABASE_URL:
                self.DATABASE_URL = "sqlite:///./waf_governance.db"
            if not self.ADMIN_API_KEY:
                self.ADMIN_API_KEY = DEFAULT_DEV_ADMIN_KEY
            if not self.DOWNSTREAM_SECRET:
                self.DOWNSTREAM_SECRET = DEFAULT_DEV_DOWNSTREAM_SECRET

        if self.DATABASE_URL.startswith("postgres://"):
            self.DATABASE_URL = self.DATABASE_URL.replace("postgres://", "postgresql://", 1)

        if is_prod:
            if not self.GATEWAY_API_KEY or not self.GATEWAY_API_KEY.strip():
                raise ValueError(
                    "Production security error: GUARDWAF_GATEWAY_KEY / GATEWAY_API_KEY is required in production."
                )
        return self

    # LLM Provider Keys & Endpoints (OpenAI-compatible xAI Grok default)
    OPENAI_API_KEY: str = Field(
        default_factory=lambda: _first_non_empty_env("OPENAI_API_KEY") or "",
        validation_alias=AliasChoices("OPENAI_API_KEY"),
    )
    OPENAI_BASE_URL: str = Field(
        default_factory=lambda: _first_non_empty_env("OPENAI_BASE_URL") or "https://api.x.ai/v1",
        validation_alias=AliasChoices("OPENAI_BASE_URL"),
    )
    OPENAI_MODEL: str = Field(
        default_factory=lambda: _first_non_empty_env("OPENAI_MODEL") or "grok-2",
        validation_alias=AliasChoices("OPENAI_MODEL"),
    )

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
        if _is_production_env(self.ENVIRONMENT):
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
