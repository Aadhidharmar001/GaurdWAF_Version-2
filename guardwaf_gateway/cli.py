"""
GuardWAF Gateway CLI Entrypoint.
Provides commands to configure, validate, and launch the GuardWAF reverse proxy gateway independently.
"""

import argparse
import os
import sys
import uvicorn

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
if hasattr(sys.stderr, "reconfigure"):
    try:
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import guardwaf_gateway


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="guardwaf-gateway",
        description="GuardWAF API Gateway — Production runtime governance and action guardrail proxy",
    )
    parser.add_argument(
        "-v", "--version",
        action="version",
        version=f"GuardWAF Gateway {guardwaf_gateway.__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", help="Gateway CLI subcommands")

    # Command: run
    run_parser = subparsers.add_parser("run", help="Start the GuardWAF Gateway server")
    run_parser.add_argument("--host", default=os.getenv("GUARDWAF_HOST", "127.0.0.1"), help="Host address to bind (default: 127.0.0.1)")
    run_parser.add_argument("--port", type=int, default=int(os.getenv("GUARDWAF_PORT", "8000")), help="Port to listen on (default: 8000)")
    run_parser.add_argument("--policy", "-p", default=os.getenv("GUARDWAF_RULES_PATH") or os.getenv("RULES_PATH", "rules.yaml"), help="Path to policy YAML file")
    run_parser.add_argument("--downstream", "-d", default=os.getenv("DOWNSTREAM_TOOL_BASE_URL", None), help="Downstream tool service base URL")
    run_parser.add_argument("--downstream-secret", default=os.getenv("GUARDWAF_DOWNSTREAM_SECRET", None), help="Shared secret for signing downstream requests")
    run_parser.add_argument("--admin-key", default=os.getenv("GUARDWAF_ADMIN_KEY", None), help="Administrative API secret key")
    run_parser.add_argument("--gateway-key", default=os.getenv("GUARDWAF_GATEWAY_KEY", None), help="Optional client gateway authentication key")
    run_parser.add_argument("--db", default=os.getenv("DATABASE_URL", None), help="Database connection URL")
    run_parser.add_argument("--env", choices=["development", "production", "test"], default=os.getenv("ENVIRONMENT", "development"), help="Deployment environment")
    run_parser.add_argument("--log-level", default="info", choices=["debug", "info", "warning", "error"], help="Uvicorn log level")
    run_parser.add_argument("--reload", action="store_true", help="Enable auto-reload for local development")

    # Command: validate-policy
    val_parser = subparsers.add_parser("validate-policy", help="Validate a policy YAML file against schema")
    val_parser.add_argument("policy_file", help="Path to policy YAML file")

    # Command: version
    subparsers.add_parser("version", help="Print GuardWAF Gateway version")

    return parser


def run_gateway(args: argparse.Namespace):
    # Set environment variables from CLI args prior to importing / loading settings
    os.environ["ENVIRONMENT"] = args.env
    os.environ["GUARDWAF_HOST"] = args.host
    os.environ["GUARDWAF_PORT"] = str(args.port)
    os.environ["RULES_PATH"] = args.policy
    os.environ["GUARDWAF_RULES_PATH"] = args.policy

    if args.downstream:
        os.environ["DOWNSTREAM_TOOL_BASE_URL"] = args.downstream
    if args.downstream_secret:
        os.environ["GUARDWAF_DOWNSTREAM_SECRET"] = args.downstream_secret
    if args.admin_key:
        os.environ["GUARDWAF_ADMIN_KEY"] = args.admin_key
    if args.gateway_key:
        os.environ["GUARDWAF_GATEWAY_KEY"] = args.gateway_key
    if args.db:
        os.environ["DATABASE_URL"] = args.db

    # Validate configuration prior to launching uvicorn
    from guardwaf_gateway.config import settings

    settings.HOST = args.host
    settings.PORT = args.port
    settings.RULES_PATH = args.policy
    settings.ENVIRONMENT = args.env
    if args.downstream:
        settings.DOWNSTREAM_TOOL_BASE_URL = args.downstream
    if args.downstream_secret:
        settings.DOWNSTREAM_SECRET = args.downstream_secret
    if args.admin_key:
        settings.ADMIN_API_KEY = args.admin_key
    if args.gateway_key:
        settings.GATEWAY_API_KEY = args.gateway_key
    if args.db:
        settings.DATABASE_URL = args.db

    try:
        settings.validate_runtime_configuration()
    except Exception as exc:
        print(f"\n[FATAL] GuardWAF Gateway Configuration Error:\n  {exc}\n", file=sys.stderr)
        sys.exit(1)

    print("=" * 72)
    print(f"[GUARDWAF] GuardWAF Gateway v{guardwaf_gateway.__version__} [{args.env.upper()}]")
    print("=" * 72)
    print(f"  Bind Address:       http://{args.host}:{args.port}")
    print(f"  Policy Rules:       {settings.resolve_rules_path()}")
    print(f"  Downstream Target:  {settings.DOWNSTREAM_TOOL_BASE_URL or 'None (Simulation Mode)'}")
    print(f"  Downstream Auth:    {'HMAC-SHA256 Signed' if settings.DOWNSTREAM_TOOL_BASE_URL else 'N/A'}")
    print(f"  Database:           {settings.DATABASE_URL.split('://')[0]}")
    print("=" * 72)

    uvicorn.run(
        "guardwaf_gateway.main:app",
        host=args.host,
        port=args.port,
        log_level=args.log_level,
        reload=args.reload,
    )


def validate_policy_cmd(args: argparse.Namespace):
    from guardwaf_gateway.rules_engine.loader import load_policy_from_yaml

    if not os.path.exists(args.policy_file):
        print(f"[ERROR] Policy file not found: {args.policy_file}", file=sys.stderr)
        sys.exit(1)

    try:
        policy = load_policy_from_yaml(args.policy_file)
        print(f"[VALID] Policy '{policy.metadata.policy_name}' (v{policy.metadata.version}) syntax and schema passed.")
        print(f"  Rate Limits:          {len(policy.rules.rate_limits)}")
        print(f"  Sequences:            {len(policy.rules.sequences)}")
        print(f"  Bulk Thresholds:      {len(policy.rules.bulk_thresholds)}")
        print(f"  Data Scope Rules:     {len(policy.rules.data_scope)}")
        print(f"  Parameter Blocklists: {len(policy.rules.parameter_blocklist)}")
        print(f"  HITL Rules:           {len(policy.rules.hitl_rules)}")
        print(f"  Allowed Tools:        {len(policy.rules.allowed_tools)}")
        print(f"  Default Deny:         {policy.default_deny}")
    except Exception as exc:
        print(f"[INVALID] Policy validation failed:\n  {exc}", file=sys.stderr)
        sys.exit(1)


def main():
    parser = create_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    if args.command == "run":
        run_gateway(args)
    elif args.command == "validate-policy":
        validate_policy_cmd(args)
    elif args.command == "version":
        print(f"guardwaf-gateway {guardwaf_gateway.__version__}")


if __name__ == "__main__":
    main()
