"""
Regression and Static Invariant Tests for R2, R3, and R4:
- R2: Release version alignment to 1.0.0b3 across docs and RELEASE.md dual-package instructions
- R3: scripts/scan_secrets.py synthetic Compose/URI detection & safe interpolation checks,
      scripts/verify_package_install.py isolated venv flags, and .github/workflows/ci_cd.yml gates
- R4: Root rules.yaml domain/allowlist cleanup and .gitignore build output exclusions
"""

from pathlib import Path

import yaml

from scripts.scan_secrets import scan_file

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_r2_release_version_alignment():
    changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [1.0.0b3]" in changelog

    for rel_path in (
        "docs/getting_started/installation.md",
        "docs/release_instructions.md",
        "security/remediation/FINAL_RELEASE_READINESS.md",
        "RELEASE.md",
    ):
        text = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        assert "1.0.0b3" in text, f"{rel_path} missing 1.0.0b3"
        assert "1.0.0b2" not in text, f"{rel_path} contains stale 1.0.0b2"

    release_md = (REPO_ROOT / "RELEASE.md").read_text(encoding="utf-8")
    assert "guardwaf-gateway" in release_md
    assert "pyproject.gateway.toml" in release_md
    assert 'version = "1.0.0"' not in release_md


def test_r3_scan_secrets_detects_compose_and_uri_secrets_while_allowing_interpolations(tmp_path):
    bad_compose = tmp_path / "bad-compose.yml"
    pw_val = "super_secret_pw"
    key_val = "hardcoded_master_key_123456"
    bad_compose.write_text(
        "\n".join(
            [
                "services:",
                "  db:",
                "    environment:",
                "      POSTGRES_" + f"PASSWORD: {pw_val}",
                "  app:",
                "    environment:",
                "      - GUARDWAF_SECRET_" + f"KEY={key_val}",
                "      - DATABASE_URL=postgres" + f"ql://guardwaf:{pw_val}@db:5432/app",
                "      - GUARDWAF_ADMIN_" + "KEY=${GUARDWAF_ADMIN_KEY:-literal_fallback_secret}",
            ]
        ),
        encoding="utf-8",
    )
    findings = scan_file(str(bad_compose))
    assert len(findings) == 4

    good_compose = tmp_path / "good-compose.yml"
    good_compose.write_text(
        "\n".join(
            [
                "services:",
                "  db:",
                "    environment:",
                "      POSTGRES_" + "PASSWORD: ${POSTGRES_PASSWORD:?POSTGRES_PASSWORD must be set}",
                "  app:",
                "    environment:",
                "      - GUARDWAF_SECRET_" + "KEY=${GUARDWAF_SECRET_KEY:?required}",
                "      - GUARDWAF_ADMIN_" + "KEY=${GUARDWAF_ADMIN_KEY:-}",
                "      - DATABASE_URL=postgres" + "ql://${POSTGRES_USER:-pg}:${POSTGRES_PASSWORD:?req}@db:5432/app",
            ]
        ),
        encoding="utf-8",
    )
    assert scan_file(str(good_compose)) == []

    # Real repo Compose and CI files must pass scan_file cleanly
    assert scan_file(str(REPO_ROOT / "docker-compose.yml")) == []
    assert scan_file(str(REPO_ROOT / "docker-compose.production.yml")) == []
    assert scan_file(str(REPO_ROOT / ".github" / "workflows" / "ci_cd.yml")) == []


def test_r3_verify_package_install_and_cicd_hardening():
    verify_script = (REPO_ROOT / "scripts" / "verify_package_install.py").read_text(encoding="utf-8")
    assert "system_site_packages=False" in verify_script
    assert "system_site_packages=True" not in verify_script
    assert "guardwaf_gateway.main" in verify_script
    assert "finally:" in verify_script

    ci_text = (REPO_ROOT / ".github" / "workflows" / "ci_cd.yml").read_text(encoding="utf-8")
    assert "|| echo" not in ci_text
    assert "Scanning Docker image" not in ci_text
    assert "Deploying container image to ECS Staging Cluster" not in ci_text
    assert "Manual Approval Verified. Deploying image to ECS Production Cluster" not in ci_text
    assert "trivy-action" in ci_text
    assert "--target-url" in ci_text

    ci_yaml = yaml.safe_load(ci_text)
    jobs = ci_yaml["jobs"]
    assert "pip-audit" in jobs["stage3_supply_chain"]["steps"][3]["run"]
    assert jobs["stage7_staging_deploy"]["if"] == "github.event_name == 'push'"
    assert jobs["stage8_production_deploy"]["if"] == "github.event_name == 'push'"


def test_r4_rules_yaml_and_gitignore_cleanup():
    rules_text = (REPO_ROOT / "rules.yaml").read_text(encoding="utf-8")
    assert "aivar" not in rules_text.lower()
    rules_data = yaml.safe_load(rules_text)
    allowed_tools = rules_data["rules"]["allowed_tools"]
    for removed in ("fetch_url", "read_file", "run_command", "benchmark_tool", "test_tool"):
        assert removed not in allowed_tools
    assert set(allowed_tools) == {"lookup_customer", "verify_recipient", "search_kb"}

    gitignore_text = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
    for pattern in ("dist/", "build/", "*.egg-info/"):
        assert pattern in gitignore_text
