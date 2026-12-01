# GuardWAF Cloud — Future Optional Hosted Architecture Proposal

> **Status:** Architectural Design Proposal (Not Implemented in Public Beta)
> **Core Guarantee:** Neither `guardwaf` (SDK) nor `guardwaf-gateway` requires a GuardWAF Cloud account, external API key, control plane connection, or telemetry upload to function. All local enforcement works offline indefinitely under the Apache License 2.0.

---

## 1. Purpose & Design Philosophy

While an individual developer or single application works best with an offline in-process SDK (`pip install guardwaf`) or self-hosted proxy (`pip install guardwaf-gateway`), organizations running dozens of autonomous agent services across multiple teams eventually run into operational coordination problems:
- Distributing reviewed, signed policy updates across fleets without redeploying agent code.
- Allowing compliance/security reviewers to approve or deny HITL requests in a shared web inbox.
- Viewing a unified tamper-evident audit timeline across distributed services.
- Revoking a compromised agent credential immediately across all running workers.

**GuardWAF Cloud** is proposed as an **optional managed control plane** layered cleanly above the open-source data planes (`guardwaf` and `guardwaf-gateway`).

---

## 2. Proposed Architecture (Control Plane vs. Open-Source Data Plane)

```text
┌────────────────────────────────────────────────────────────────────────────┐
│                   OPTIONAL MANAGED GUARDWAF CLOUD (Future)                 │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌───────────────────┐  │
│  │ Org & Team   │ │ Signed Policy│ │ Shared HITL  │ │ Fleet Audit       │  │
│  │ SSO / RBAC   │ │ Bundle Store │ │ Approval UI  │ │ & Health Monitor  │  │
│  └──────┬───────┘ └──────┬───────┘ └──────┬───────┘ └─────────▲─────────┘  │
└─────────┼────────────────┼────────────────┼───────────────────┼────────────┘
          │                │ (Signed Pull / │ (Webhook /        │ (Async Batch
          │                │  SSE Push)     │  Callback)        │  Audit Export)
          ▼                ▼                ▼                   │
┌───────────────────────────────────────────────────────────────┴────────────┐
│              SELF-HOSTED / LOCAL OPEN-SOURCE DATA PLANE (OSS)              │
│   ┌────────────────────────────────┐   ┌───────────────────────────────┐   │
│   │  Python App + `guardwaf` SDK   │   │  Self-Hosted `guardwaf-gateway`│   │
│   │  • 100% local hot path (<1 ms) │   │  • Reverse proxy / HTTP isolation│  │
│   │  • Offline LKG cached policies │   │  • Self-managed DB & secrets   │   │
│   └────────────────────────────────┘   └───────────────────────────────┘   │
└────────────────────────────────────────────────────────────────────────────┘
```

### Key Non-Negotiable Invariants
1. **Zero Hot-Path Cloud Coupling:** Protected tool invocations evaluate locally in the SDK or self-hosted Gateway using cached signed policy bundles (`SignedPolicyBundle`). A Cloud outage never blocks local agent availability (respecting explicit local Last-Known-Good / fail-closed configuration).
2. **Optional Telemetry & Opt-In Audit Sync:** Audit export to Cloud is strictly opt-in; by default, logs stay strictly inside local memory/files/DB.
3. **No Secret Exfiltration:** Signing keys, database credentials, and customer payloads remain within the customer's execution boundary (or configurable client-side redaction rules before audit upload).

---

## 3. Proposed Managed Capabilities vs. Open-Source Boundary

| Capability Domain | Apache 2.0 Open Source (`guardwaf` + `guardwaf-gateway`) | GuardWAF Cloud *(Future Optional SaaS)* |
| :--- | :--- | :--- |
| **Runtime Tool Interception & Blocking** | Full engine (`@protect`, adapters, gateway proxy) | Uses the exact same open-source runtime engines |
| **Policy Rules & Threat Shields** | All 12 rule types, all 6 shields, all YAML presets | Central policy versioning UI, approval workflows, rollback history |
| **Organization & Team Access Control** | Policy-level `role_permissions` & custom `IdentityProvider` | Multi-org workspaces, SAML/OIDC SSO login, reviewer RBAC teams |
| **Policy Distribution** | Local `guardwaf.yaml` / `SignedPolicyBundle` verification | Hosted KMS/HSM bundle signing, fleet rollout channels (canary -> prod) |
| **Human-in-the-Loop (HITL)** | Programmatic API + Gateway `/hitl/queue` & `/hitl/decide` | Hosted Slack / Teams / Email / Web approval inbox with audit linkage |
| **Audit Visibility & Compliance** | Local tamper-evident SHA-256 chain & JSON/compliance export | Cross-service audit retention, search, alerting, compliance reports |
| **Fleet Revocation & Kill Switches** | Local `RevocationClient` & signed `SignedRevocationEvent` API | Managed SSE push fan-out across global agent clusters |
| **Infrastructure Management** | Customer deploys/manages Postgres, Redis, & Uvicorn | Managed HA gateway endpoints, Redis/Postgres, & upgrades |

---

## 4. Open-Source Guarantee

Developers who never sign up for GuardWAF Cloud lose **zero** runtime security rules, **zero** threat shields, **zero** HITL token verification, and **zero** self-hosting rights. Every capability required to secure an agent locally or inside your own VPC ships under Apache License 2.0.
