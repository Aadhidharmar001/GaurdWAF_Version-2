"""
Regression and Static Invariant Tests for R1:
- Dynamic Settings environment resolution and production-mode activation
- PostgreSQL URL normalization (postgres:// -> postgresql:// -> postgresql+psycopg://)
- CLI run_doctor() and KeyManager ENVIRONMENT / GUARDWAF_ENV / GUARDWAF_ENVIRONMENT parity
- Dockerfile, docker-compose.yml, docker-compose.production.yml, and infra/ecs-task-def.json invariants
"""

import json
import sys
import types
from pathlib import Path

import pytest
import yaml

from guardwaf.cli import run_doctor
from guardwaf.core.keys import KeyManager
from guardwaf.exceptions import GuardWAFConfigurationError
from guardwaf_gateway.config import (
    DEFAULT_DEV_ADMIN_KEY,
    DEFAULT_DEV_DOWNSTREAM_SECRET,
    Settings,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

_ENV_KEYS = [
    "ENVIRONMENT",
    "GUARDWAF_ENV",
    "GUARDWAF_ENVIRONMENT",
    "DATABASE_URL",
    "POSTGRES_URL",
    "GUARDWAF_ADMIN_KEY",
    "ADMIN_API_KEY",
    "GUARDWAF_GATEWAY_KEY",
    "GATEWAY_API_KEY",
    "GUARDWAF_DOWNSTREAM_SECRET",
    "DOWNSTREAM_SECRET",
    "DOWNSTREAM_TOOL_BASE_URL",
    "GUARDWAF_RULES_PATH",
    "RULES_PATH",
    "GUARDWAF_HOST",
    "HOST",
    "GUARDWAF_PORT",
    "PORT",
    "GUARDWAF_CORS_ORIGINS",
    "CORS_ALLOWED_ORIGINS",
    "GUARDWAF_SECRET_KEY",
]


def _clear_gateway_env(monkeypatch):
    for key in _ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def test_settings_dynamic_env_loading_and_production_activation(monkeypatch):
    _clear_gateway_env(monkeypatch)

    dev_settings = Settings()
    assert dev_settings.ENVIRONMENT == "development"
    assert dev_settings.DATABASE_URL == "sqlite:///./waf_governance.db"
    assert dev_settings.ADMIN_API_KEY == DEFAULT_DEV_ADMIN_KEY
    assert dev_settings.DOWNSTREAM_SECRET == DEFAULT_DEV_DOWNSTREAM_SECRET
    assert dev_settings.GATEWAY_API_KEY is None

    # Empty Compose-style env vars in development still fall back cleanly
    monkeypatch.setenv("GUARDWAF_ADMIN_KEY", "")
    monkeypatch.setenv("GUARDWAF_GATEWAY_KEY", "")
    monkeypatch.setenv("GUARDWAF_DOWNSTREAM_SECRET", "")
    monkeypatch.setenv("DOWNSTREAM_TOOL_BASE_URL", "")
    compose_dev = Settings()
    assert compose_dev.ADMIN_API_KEY == DEFAULT_DEV_ADMIN_KEY
    assert compose_dev.DOWNSTREAM_SECRET == DEFAULT_DEV_DOWNSTREAM_SECRET
    assert compose_dev.GATEWAY_API_KEY is None
    assert compose_dev.DOWNSTREAM_TOOL_BASE_URL is None

    # GUARDWAF_ENV=production activates production mode dynamically
    _clear_gateway_env(monkeypatch)
    monkeypatch.setenv("GUARDWAF_ENV", "production")
    monkeypatch.setenv("GUARDWAF_ADMIN_KEY", "prod_admin_key_min_32_bytes_123456")
    monkeypatch.setenv("GUARDWAF_GATEWAY_KEY", "prod_gateway_key_min_32_bytes_1234")
    monkeypatch.setenv("GUARDWAF_DOWNSTREAM_SECRET", "prod_downstream_secret_32_bytes_12")
    monkeypatch.setenv("DOWNSTREAM_TOOL_BASE_URL", "https://tools.internal.example")
    monkeypatch.setenv("DATABASE_URL", "postgresql://guardwaf:prod_pw@db:5432/guardwaf_prod")  # nosecret
    monkeypatch.setenv("GUARDWAF_HOST", "0.0.0.0")
    monkeypatch.setenv("GUARDWAF_PORT", "9000")

    prod_settings = Settings()
    assert prod_settings.ENVIRONMENT == "production"
    assert prod_settings.ADMIN_API_KEY == "prod_admin_key_min_32_bytes_123456"
    assert prod_settings.GATEWAY_API_KEY == "prod_gateway_key_min_32_bytes_1234"
    assert prod_settings.DOWNSTREAM_SECRET == "prod_downstream_secret_32_bytes_12"
    assert prod_settings.DOWNSTREAM_TOOL_BASE_URL == "https://tools.internal.example"
    assert prod_settings.HOST == "0.0.0.0"
    assert prod_settings.PORT == 9000
    prod_settings.validate_runtime_configuration()

    # GUARDWAF_ENVIRONMENT=production fallback activates production and rejects missing gateway key
    _clear_gateway_env(monkeypatch)
    monkeypatch.setenv("GUARDWAF_ENVIRONMENT", "production")
    with pytest.raises(ValueError, match="GUARDWAF_GATEWAY_KEY"):
        Settings()

    # Production refuses missing/SQLite DB and refuses dev default admin key
    monkeypatch.setenv("GUARDWAF_GATEWAY_KEY", "prod_gateway_key_min_32_bytes_1234")
    incomplete_prod = Settings()
    assert incomplete_prod.ADMIN_API_KEY == ""
    assert incomplete_prod.DOWNSTREAM_SECRET == ""
    with pytest.raises(RuntimeError, match="DATABASE_URL"):
        incomplete_prod.get_normalized_database_url()
    with pytest.raises(RuntimeError, match="GUARDWAF_ADMIN_KEY"):
        incomplete_prod.validate_runtime_configuration()


def test_settings_database_url_normalization_psycopg3(monkeypatch):
    _clear_gateway_env(monkeypatch)
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("GUARDWAF_GATEWAY_KEY", "prod_gateway_key_min_32_bytes_1234")
    monkeypatch.setenv("DATABASE_URL", "postgres://user:pass@db.internal:5432/waf")  # nosecret

    s = Settings()
    assert s.DATABASE_URL == "postgresql://user:pass@db.internal:5432/waf"  # nosecret

    # When psycopg2 is unavailable and psycopg (v3) is available, rewrite to postgresql+psycopg://
    monkeypatch.setitem(sys.modules, "psycopg2", None)
    monkeypatch.setitem(sys.modules, "psycopg", types.ModuleType("psycopg"))
    assert s.get_normalized_database_url() == "postgresql+psycopg://user:pass@db.internal:5432/waf"  # nosecret

    # When psycopg2 is importable, preserve standard postgresql://
    monkeypatch.setitem(sys.modules, "psycopg2", types.ModuleType("psycopg2"))
    assert s.get_normalized_database_url() == "postgresql://user:pass@db.internal:5432/waf"  # nosecret


def test_cli_doctor_and_key_manager_env_precedence(monkeypatch, capsys):
    _clear_gateway_env(monkeypatch)
    monkeypatch.setenv("ENVIRONMENT", "production")

    run_doctor()
    out = capsys.readouterr().out
    assert "Environment: production" in out
    assert "GUARDWAF_SECRET_KEY is missing in production environment" in out

    for env_var, env_val in [
        ("ENVIRONMENT", "production"),
        ("GUARDWAF_ENVIRONMENT", "production"),
        ("GUARDWAF_ENV", "prod"),
    ]:
        _clear_gateway_env(monkeypatch)
        monkeypatch.setenv(env_var, env_val)
        with pytest.raises(GuardWAFConfigurationError):
            KeyManager()


def test_compose_ecs_and_dockerfile_invariants():
    dev_compose_text = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    prod_compose_text = (REPO_ROOT / "docker-compose.production.yml").read_text(encoding="utf-8")

    for forbidden in ("postgrespassword", "securepassword", "prod_super_secret_master_key_9988776655"):
        assert forbidden not in dev_compose_text
        assert forbidden not in prod_compose_text

    dev_compose = yaml.safe_load(dev_compose_text)
    gw_dev_env = "\n".join(dev_compose["services"]["waf-gateway"]["environment"])
    for expected_var in (
        "ENVIRONMENT=",
        "GUARDWAF_HOST=0.0.0.0",
        "GUARDWAF_ADMIN_KEY=",
        "GUARDWAF_GATEWAY_KEY=",
        "GUARDWAF_DOWNSTREAM_SECRET=",
        "DOWNSTREAM_TOOL_BASE_URL=",
    ):
        assert expected_var in gw_dev_env

    prod_compose = yaml.safe_load(prod_compose_text)
    assert "POSTGRES_URL" not in prod_compose_text
    gw_prod = prod_compose["services"]["guardwaf-control-plane"]
    gw_prod_env = "\n".join(gw_prod["environment"])
    assert "ENVIRONMENT=production" in gw_prod_env
    assert "GUARDWAF_ENV=production" in gw_prod_env
    for required_var in (
        "GUARDWAF_SECRET_KEY=${GUARDWAF_SECRET_KEY:?",
        "GUARDWAF_ADMIN_KEY=${GUARDWAF_ADMIN_KEY:?",
        "GUARDWAF_GATEWAY_KEY=${GUARDWAF_GATEWAY_KEY:?",
        "GUARDWAF_DOWNSTREAM_SECRET=${GUARDWAF_DOWNSTREAM_SECRET:?",
        "DOWNSTREAM_TOOL_BASE_URL=${DOWNSTREAM_TOOL_BASE_URL:?",
        "DATABASE_URL=postgresql://",
    ):
        assert required_var in gw_prod_env
    assert "healthcheck" in prod_compose["services"]["postgres"]
    assert gw_prod["depends_on"]["postgres"]["condition"] == "service_healthy"

    ecs_text = (REPO_ROOT / "infra" / "ecs-task-def.json").read_text(encoding="utf-8")
    assert "123456789012" not in ecs_text
    assert ":latest" not in ecs_text
    assert "GUARDWAF_ENVIRONMENT" not in ecs_text
    assert "DATABASE_DRIVER" not in ecs_text

    ecs = json.loads(ecs_text)
    container = ecs["containerDefinitions"][0]
    env_map = {item["name"]: item["value"] for item in container["environment"]}
    assert env_map["ENVIRONMENT"] == "production"
    assert env_map["GUARDWAF_ENV"] == "production"
    assert env_map["GUARDWAF_HOST"] == "0.0.0.0"
    assert "DOWNSTREAM_TOOL_BASE_URL" in env_map

    secret_names = {item["name"] for item in container["secrets"]}
    assert {
        "GUARDWAF_SECRET_KEY",
        "DATABASE_URL",
        "REDIS_URL",
        "GUARDWAF_ADMIN_KEY",
        "GUARDWAF_GATEWAY_KEY",
        "GUARDWAF_DOWNSTREAM_SECRET",
    }.issubset(secret_names)

    dockerfile_text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "README.md" in dockerfile_text
    assert "pyproject.toml" in dockerfile_text
    assert "pyproject.gateway.toml" in dockerfile_text
    assert "guardwaf_gateway" in dockerfile_text
    assert "guardwaf-gateway[postgres]" in dockerfile_text
    assert "requirements.txt" not in dockerfile_text
    assert "psycopg2" not in dockerfile_text
    assert "app.main:app" not in dockerfile_text
    assert '"guardwaf_gateway.main:app"' in dockerfile_text
    assert (REPO_ROOT / ".dockerignore").exists()
