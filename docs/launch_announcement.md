# Introducing GuardWAF (Public Beta, Apache 2.0): Deterministic Pre-Execution Tool Firewalls for AI Agents

Autonomous AI agents are moving from passive chatbots to active software clients that query databases, call payment APIs, send emails, and run shell commands.

That shift creates a security gap that output text filters cannot close.

Most existing LLM guardrail libraries inspect **natural-language prompts and completions**. They help detect toxic language or conversational jailbreaks, but once an agent decides to invoke a tool, probabilistic text checks do not govern **structured arguments, spend budgets, call ordering, or human authorization before execution**. Traditional web application firewalls (Cloudflare, AWS WAF) sit at the external HTTP perimeter and have no visibility into tool calls generated inside your agent loop.

Today we are opening **GuardWAF** as a **Public Developer Beta** under the **Apache License 2.0**.

---

## What GuardWAF Actually Does

GuardWAF intercepts tool calls immediately **before** downstream backend code executes:

1. **In-Process Python SDK (`guardwaf`):** Wrap tool functions with `@waf.protect` or `OpenAIToolGuard` / `MCPGatewayProxy` with zero external services required (`pydantic`, `pyyaml`, `pyjwt` only).
2. **Self-Hosted HTTP Gateway (`guardwaf-gateway`):** Optional FastAPI reverse proxy (`POST /proxy/tool`) that isolates policy evaluation into a separate process and signs allowed downstream requests with parameter-bound HMAC-SHA256 headers.

When a tool call violates policy—such as a SQL `DROP TABLE` injection, SSRF targeting `169.254.169.254`, path traversal toward `.env`, an unexpected parameter, a negative refund amount, a rate/budget cap, or a sequence violation—GuardWAF raises `GuardWAFSecurityError` and **the underlying tool function is never entered**. High-risk calls can suspend for single-use, parameter-bound HMAC Human-in-the-Loop (HITL) approval (`GuardWAFHITLRequiredError`) and resume via `waf.resume_sync()`.

---

## Honest Scope & Public Beta Expectations

We want developers evaluating GuardWAF to have complete clarity on what works today and what is still maturing in beta:

- **What works well today:**
  - 100% offline in-process SDK enforcement (`@waf.protect`, `GuardWAF.from_config`, `GuardWAF.from_preset`, `OpenAIToolGuard`, `MCPGatewayProxy`, CLI `guardwaf check` / `redteam`).
  - 6 recursive payload shields (`sqli`, `command_injection`, `path_traversal`, `ssrf`, `dlp`, `prompt_injection`) + 12 deterministic policy rule types + SHA-256 hash-chained audit logs.
  - Self-hosted HTTP reverse-proxy gateway with downstream HMAC request verification.
- **Known Public Beta gaps we are actively fixing before 1.0 GA:**
  - Concurrency locking for `SQLiteStateStore` and Gateway HITL/budget operations under parallel bursts.
  - Real `langchain_core.tools.StructuredTool` wrapper compatibility and preserving function signatures/docstrings in `LangGraphAdapter`.
  - Tightening `strict_identity` enforcement across unverified dev sessions and Gateway management route auth defaults.

---

## Open-Source Commitment (Apache License 2.0)

Every runtime enforcement feature—core SDK, policy engine, presets, built-in shields, HITL tokens, audit hash chain, state stores, framework adapters, and the self-hosted gateway—is open source under **Apache 2.0**. No account, cloud dependency, or telemetry is required.

---

## Try It in 60 Seconds

```python
from guardwaf import GuardWAF, GuardWAFSecurityError

waf = GuardWAF.from_preset("standard")

@waf.protect
def run_query(sql: str) -> str:
    return f"Executed: {sql}"

print(run_query(sql="SELECT id, name FROM orders LIMIT 5"))

try:
    run_query(sql="SELECT 1; DROP TABLE orders;--")
except GuardWAFSecurityError as err:
    print(f"Blocked before execution: {err}")
```

Check out the [Five-Minute Quickstart](getting_started/quickstart.md), [Threat Model](threat_model.md), and [Issue Tracker](https://github.com/Aadhidharmar001/GaurdWAF_Version-2/issues) to share feedback or report bugs!
