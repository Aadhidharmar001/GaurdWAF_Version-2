# GuardWAF Security Model & Trust Boundaries

For the complete threat analysis, guarantees, non-goals, and active Public Beta security limitations, see **[GuardWAF Threat Model & Guarantees](../threat_model.md)**.

## Core Trust Boundaries Summary

| Boundary | Local SDK (`guardwaf`) | Self-Hosted Gateway (`guardwaf-gateway`) |
| :--- | :--- | :--- |
| **Execution Boundary** | In-process Python call interception (`@waf.protect`, adapters). Protects downstream targets from untrusted agent arguments, **not** against rogue Python code running in the same memory space. | Separate OS/network process boundary (`POST /proxy/tool`). Protects downstream HTTP microservices even if the agent runtime is untrusted. |
| **Downstream Authenticity** | `ActionGrant` HMAC-SHA256 objects within process (`GrantSigner`). | Short-lived HMAC-SHA256 HTTP headers (`X-GuardWAF-Auth-Token`, `X-GuardWAF-Param-Hash`) verified via `verify_downstream_authorization()`. |
| **Secret Material** | Ephemeral per-process CSPRNG key in dev if omitted; **requires** explicit `GUARDWAF_SECRET_KEY` when `environment="production"`. | **Requires** explicit `GUARDWAF_ADMIN_KEY`, `GUARDWAF_DOWNSTREAM_SECRET`, and non-SQLite `DATABASE_URL` when `ENVIRONMENT="production"`. |
