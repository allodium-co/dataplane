# Target Architecture

Canonical architecture for the platform. This document describes the **target** — what we are building toward — not necessarily what is built today. It is the reference the validation suite (`docs/architecture-validation/`) and the implementation work items are derived from.

Decisions marked **[DEFAULT — confirm]** are the chosen design with a sensible default in place, pending a named sign-off (security, finance). They are decisive enough to build against; the flag marks where confirmation is still owed.

---

## Vision

A **managed, sovereign** data platform that brings Databricks/Snowflake-class functionality to customers who cannot — or will not — put their data in a public cloud.

The experience is a managed cloud product: the vendor hosts the UI, identity, and orchestration, and the customer signs up, gets a workspace URL, and runs warehouses on demand. The difference is **where the data lives and what the vendor can see**: the compute and all data run in the *customer's own* environment, and the vendor's control plane never sees query data, query results, or table/catalog metadata — only the compute usage needed to operate and bill the service.

Target customers: regulated industries (finance, defence, healthcare, government) and companies with strict data-residency requirements that want cloud-native tooling without the compliance exposure.

The product is **managed**. A fully self-hosted, no-control-plane build is not a goal we are striving for (a future/niche option at most); the architecture is optimised for the managed case.

---

## The boundary invariant — the load-bearing guarantee

This is *the* central guarantee of the product. It is an explicit, testable invariant, not a slogan. The trust boundary is defined by **what data is allowed to cross into the vendor control plane (`allodium-controlplane`)**, not by availability.

**MAY cross into / be held by `allodium-controlplane`:**
- Tenant/workspace config, the per-tenant URL, and customer-chosen workspace/warehouse **names**
- Warehouse desired state — **compute shape only** (size, KEDA autoscaling bounds, replica counts); no table references
- Compute usage telemetry → billing
- **Customer user identities** (usernames/emails, via the broker login flow) and **management actions** (who started/stopped/scaled what — the audit log)

**MUST NEVER cross into `allodium-controlplane`:**
- Query text, query data, or query results
- Table/schema/column metadata — the Polaris catalog stays wholly in the data plane (stricter than Databricks Unity Catalog)
- Catalog grants
- Credentials to customer storage or data

The data/table boundary is the **hard** guarantee, enforced structurally: the query data path is browser/BI → data plane direct, the catalog never leaves the data plane, and the agent streams upward only compute usage + observed state.

**Honest framing:** "the vendor sees only compute usage" is too strong. Because identity and management are vendor-hosted, the control plane necessarily holds user identities and management actions — that is **PII**, making the vendor a data *processor* (DPA, subprocessor list, retention/deletion, and residency all apply). The correct statement is: *no query data, no query results, no table/catalog metadata, no storage credentials — but yes, identities and management actions, as any managed control plane must.*

---

## Deployment topology

`allodium-controlplane` deploys from the same software along two axes — **region** and **tenancy**:

- **Per-region control plane (always).** A control plane is deployed per operating region; each tenant is pinned to its region, and control-plane metadata/PII residency follows the region. Day one is a single region — `region-se1` on Bahnhof OpenStack (Sweden) — but the model assumes more follow (EU expansion), so region is a **first-class dimension, not a retrofit**: tenant→region pinning, regional URLs, no cross-region tenant data movement.
- **Shared multi-tenant** (default within a region) — one regional `allodium-controlplane` overseeing many tenants' data planes; lowest cost, fastest onboarding.
- **Dedicated single-tenant** (sovereignty SKU) — the same software deployed once for one customer, in a region/jurisdiction of their choosing, for customers who reject *any* shared control plane on principle.

The data plane is identical and the boundary invariant is identical across all of these; only the control plane's region and tenancy change.

---

## Whole-system architecture

Managed, Databricks-style: the vendor hosts the control plane (UI, identity, orchestration); the customer runs the data plane via `terraform apply`. The boundary is about **what data crosses into `allodium-controlplane`**, annotated on the `allodium-controlplane` box.

```mermaid
---
config:
  layout: elk
---
flowchart TB

%% ============================================================
%% CONTROL PLANE — vendor-hosted, the managed product surface
%% ============================================================
subgraph cp["allodium-controlplane — Vendor-hosted Control Plane (managed product) · REGIONAL, one per region\nMAY hold: tenant config · compute desired state · usage · audit · user identities + management actions (PII)\nMUST NEVER hold: query data/results · table metadata · catalog grants · storage credentials\nTopology: per-region multi-tenant SaaS (day 1: region-se1, Bahnhof OpenStack) OR dedicated single-tenant (sovereignty SKU)"]
    direction TB
    UI["Customer-facing UI + API\nper-tenant URL (e.g. customer.lakehouse.vendor)\nserves the SPA; handles management actions only"]
    KCB["Keycloak — BROKER\nfederates to the customer's own IdP\nissues tokens · publishes JWKS"]
    PROV["Tenant Provisioning Service\none-time: TF variables + enrollment credential"]
    GW["Agent Gateway + Connection Registry\nterminates agent gRPC · pub/sub across replicas"]
    BILL["Metering & Billing Service"]
    AUDIT["Action Audit Log · customer-exportable"]
    PGWH[("Postgres — METADATA ONLY\ntenant registry · compute desired state\nbilling ledger · audit log")]
end

%% ============================================================
%% DATA PLANE — customer environment, deployed via terraform apply
%% ============================================================
subgraph customer["Customer Environment — Data Plane · customer-owned\nALL data and ALL table/catalog metadata stay here"]
    direction TB
    IDP["Customer's own IdP / IAM\n(AD · OIDC · SAML) — identity source of truth"]

    subgraph k8s["Kubernetes Cluster (provisioned by terraform apply)"]
        CTRL["Data Plane Agent\nReconciler + Connector (outbound gRPC)\nUsage Reporter · namespace-scoped Role"]
        CRD[("ClusterSpec CRD\ncompute desired state")]

        subgraph compute["allodium-dataplane-compute"]
            ING["Stable wildcard Ingress"]
            TR["Trino\nCoordinator + Workers (KEDA)"]
            SC["Spark Connect"]
            PL["Apache Polaris — Iceberg REST Catalog\ncustomer-managed RBAC · table metadata never leaves"]
        end

        subgraph storagens["allodium-dataplane-storage"]
            PDB[(Postgres: polaris_db)]
        end
    end

    OBJ["MinIO / Ceph / S3"]
end

USER["Customer user / admin (browser)"]
BI["BI Tools / dbt"]

%% ---- management path: through the vendor control plane ----
USER -->|"login + manage compute"| UI
UI -->|"OIDC login"| KCB
KCB -->|"federate"| IDP
UI -->|"compute desired state"| PGWH
PGWH --> GW
GW <-->|"outbound gRPC, enrollment-cred auth\ndesired state down · usage up"| CTRL
CTRL -->|"reconcile"| CRD
GW --> BILL --> PGWH
GW --> AUDIT --> PGWH

%% ---- query DATA path: browser/BI -> data plane DIRECT, never through allodium-controlplane ----
USER -->|"SELECT ... · results render in browser\nbrowser ⇄ data plane DIRECT"| ING
BI -->|"SQL + JWT, direct"| ING
ING --> TR
TR --> PL --> PDB
TR --> OBJ
SC --> PL
SC --> OBJ

%% ---- query-path auth is data-plane-local (cached JWKS public keys) ----
TR -. "validate JWT via cached JWKS" .-> KCB
SC -. "validate JWT via cached JWKS" .-> KCB

%% ---- onboarding: one-time terraform apply ----
PROV -.->|"one-time: TF variables + enrollment credential"| CTRL
```

**Flows:**
- **Management path** — the customer logs into the vendor UI (per-tenant URL), authenticated via the Keycloak broker federating to their own IdP. Management actions write *compute desired state* to `allodium-controlplane`, which pushes it to the agent over the gRPC stream.
- **Query data path** — browsers and BI/dbt connect to Trino in the data plane **directly**; results render in the browser. This path never traverses `allodium-controlplane`.
- **Auth on the query path** — Trino/Polaris validate JWTs against cached JWKS public keys, so steady-state query auth needs no live call to the vendor.
- **Vendor link** — a single outbound gRPC stream from the agent: desired state down, usage/observed-state/audit up. The vendor never reaches inbound into the customer environment except the one-time onboarding bootstrap.

---

## Identity & tokens

- **Keycloak is a broker in the control plane**, federating per-tenant to the customer's own corporate IdP/IAM (AD/OIDC/SAML). It has no user store; the customer's IdP is the identity source of truth.
- **Login/token issuance is control-plane; validation is data-plane-local.** Trino/Polaris cache the broker's JWKS, so only login touches the vendor.
- **Token trust chain** — **[DEFAULT — confirm with security]** the data plane validates tokens **chained back to the customer's own IdP**, so a control-plane/broker compromise alone cannot mint data access (the attacker would also need the customer's IdP). This bounds the blast radius of a control-plane compromise.

## Data-access authorization

Who can read which catalog/schema/table is **customer-managed, in Polaris**, via Polaris' own RBAC (group- or user-based grants). The control plane never participates and never sees catalog structure, table data, or grants. Data governance has zero dependency on the vendor being reachable.

---

> **Control plane internals** (component diagram) and the **UI current state diagram**
> have been moved to the private `controlplane` repo (`docs/controlplane/cp-internals.md`)
> at repo-split time — they expose control-plane component internals and the full UI
> route map, which do not ship in a public repo.

## Data plane agent internals

```mermaid
flowchart TB

subgraph agent["Data Plane Agent"]
    direction TB

    CONN["Connector\npresents enrollment credential\nreconnect + backoff · heartbeat\nsole egress to the control plane"]
    APPLY["Spec Applier\nwrites compute desired-state updates from allodium-controlplane\ninto the ClusterSpec CRD\nacks once the CRD write is durable"]
    REC["Reconciler\nwatches ClusterSpec CRD\nconverges actual -> desired\nwarehouses · Spark sessions\n30s resync + event-driven\nidempotent by construction; keeps running when allodium-controlplane is unreachable"]
    STATUS["Status Reporter\nobserves actual k8s state\nrunning-workload IDs + liveness/readiness\nfull resync on reconnect"]
    USAGE["Usage Reporter\nperiodic resource snapshot\nvCPU / RAM / replica count per workload"]
    K8SAPI["Kubernetes API Client\nleast-privilege, namespace-scoped Role\nno cluster-wide or cross-namespace access"]
    CRD[("ClusterSpec CRD\nlocal desired state — source of truth for the data plane")]
end

GATEWAY["allodium-controlplane Agent Gateway"]

GATEWAY <-->|"bidirectional gRPC stream\nenrollment-credential authenticated"| CONN
CONN -->|"desired-state update"| APPLY --> CRD
APPLY -->|"ack (CRD persisted)"| CONN
REC -->|"watch"| CRD
REC --> K8SAPI
STATUS --> K8SAPI
STATUS -->|"observed state + health\n(heartbeat, resync on reconnect)"| CONN
USAGE --> K8SAPI
USAGE -->|"telemetry frame"| CONN
```

**Notes:**
- **Declarative, not imperative.** The control plane sends *desired state*. `Spec Applier` is the only writer of the `ClusterSpec` CRD; `Reconciler` is the only thing that mutates real workloads. Re-sending desired state is idempotent by construction.
- **The CRD is the data plane's source of truth.** The reconciler converges against the local spec, so the data plane keeps maintaining running workloads even when `allodium-controlplane` is unreachable; the control plane is needed to *change* desired state, not to *maintain* it.
- **The agent is uncompromisable by its input** (see Security model) — `Spec Applier` accepts only a constrained compute schema, never raw manifests.
- `Connector` is the only component that talks to the control plane, keeping the trust boundary narrow.
- `K8SAPI` is scoped to a `Role`, not a `ClusterRole` — the agent structurally cannot reach `allodium-dataplane-storage` or act outside its own namespace.

---

## Onboarding — one-time `terraform apply`

1. **Customer signs up** → the Tenant Provisioning Service creates the tenant: a workspace record, the per-tenant URL, a Keycloak broker connection to the customer's IdP, and generates **Terraform variables + a one-time enrollment credential**.
2. **Customer runs `terraform apply`** against the vendor-published data-plane module, passing those variables. It provisions the data plane in *their* environment — k8s namespaces, the agent (seeded with the enrollment credential), Polaris, storage, the stable wildcard ingress.
3. **The agent dials home** (outbound gRPC), presents the credential, and is registered — trust established once.

The TF variables carry the control-plane endpoint, tenant ID, enrollment token, and broker/OIDC settings.

**Ingress** is a single, stable, wildcard ingress per customer cluster, provisioned once at onboarding (`*.lakehouse.<customer-internal>`); the agent routes to the active warehouse by path/SNI rather than provisioning a hostname per warehouse. The customer does DNS/cert setup once, ever.

---

## Reconcile-to-converge — the failure model

Every operation can fail at every step, so nothing is fire-and-forget. AWS-style: express desired state and retry until reality matches.
- **Desired state, not commands.** The control plane records what *should* be true; the agent makes it true and keeps it true.
- **Idempotent + retried.** Every step — pushing desired state, applying it to the CRD, reconciling k8s, reporting usage, writing audit — is safe to repeat and retried with backoff until it succeeds or the desired state changes.
- **Eventually consistent, never assumed-consistent.** Disconnects, crashes, half-applied changes, lost acks all converge on reconnect/resync — never a stuck or duplicated resource.
- **Observable convergence.** Observed-vs-desired flows back continuously; the gap is a first-class, monitorable signal.

---

## Engineering principles

All services we build — the **agent**, the **control-plane UI/API**, **billing/metering**, and **provisioning** — follow **Clean Architecture** (ports & adapters / hexagonal): dependencies point inward, the domain depends on nothing external, and frameworks/IO live at the edges behind interfaces.

Layering:
- **Domain (entities + business rules)** — pure logic, no framework imports: the compute desired-state model and its validation, billing computation, the tenant model, and the boundary-invariant rules themselves. This is where the rules that protect the product live.
- **Application (use cases)** — orchestration: "start warehouse", "reconcile to desired state", "compute charges", "provision tenant". Depends only on the domain + port interfaces.
- **Interface adapters** — gRPC handlers, the Kubernetes client, Postgres repositories, the Keycloak/broker client, HTTP/SPA delivery. Translate between the outside world and the use cases.
- **Frameworks & drivers (edges)** — Kubernetes, Postgres, gRPC, Keycloak, Trino/Polaris — plugged in via ports and swappable without touching the domain.

Why this is architecture, not just style:
- **Change isolation / scalability over time** — a business-rule change (new billing formula, a new desired-state field) touches the domain, not the IO; an infra change (swap a store, change the k8s client) touches an adapter, not the rules. Fewer lines change per requirement change.
- **Testability** — the security-critical invariants (agent input constraint, boundary invariant, tenant checks — see `docs/architecture-validation/08-architecture-tests.md`, T1/T2/T9) become **pure domain unit tests**, runnable without k8s/Postgres/network. The properties the product depends on are cheap to test exhaustively because the domain has no IO.
- **Invariants become code, not convention** — "compute shape only, no table refs" and "reject non-schema input" are domain rules with their own tests, not incidental behaviour of a handler.

This applies to new code; existing code migrates toward it.

---

## Security model

- **Agent uncompromisable by input.** The agent accepts only a **constrained JSON desired state** (cores, RAM, replica counts, …) and builds the k8s objects itself — never raw manifests, images, commands, volumes, or env. This is a *tested guarantee*: "malicious/malformed agent input" is an explicit threat, with architecture/security tests asserting the agent rejects anything outside the schema.
  - **Spark package installs** are the exception that needs care — a free-form, code-pulling vector. Constrain via allowlisted sources, pinned/verified checksums or signatures, and/or treat the package list as **customer-authored only**.
- **Data-plane egress controls (NetworkPolicy).** Even a legitimate workload must not be able to ship data to the internet; the agent's gRPC channel is the only permitted egress and is schema- and size-limited so it cannot be a tunnel.
- **Token trust chain.** See Identity & tokens — **[DEFAULT — confirm with security]** validate customer-IdP-chained tokens.
- **Supply chain — accepted, made verifiable.** The vendor ships software that runs in a sovereign environment; the customer verifies what they install. Provide signed images, published SBOMs, reproducible builds, customer-pinnable versions, and an inspectable TF module.
- **Least privilege.** Agent k8s `Role` is namespace-scoped; no cluster-wide or cross-namespace access.

---

## Billing & metering

- A `Usage Reporter` in the agent periodically (≈60s) summarises resource allocation per running warehouse/Spark session, riding the existing outbound stream. It feeds a `Metering & Billing Service` → `Billing Ledger`, with a usage API the customer can see.
- **Billing model** — **[DEFAULT — confirm with finance]** reserved capacity (replica count × resource request × active time): cheap, matches what the agent already knows. Measured consumption (actual usage) is a larger build (needs a metrics pipeline) that can be opted into later.
- **Connection-gap policy** — reserved-capacity billing can be *reconstructed* from desired state the control plane already holds; measured consumption needs the data plane to buffer metrics locally and replay on reconnect.

---

## Accepted failure modes

- **Control plane unreachable** ⇒ new logins and new warehouse starts fail; **already-running warehouses keep serving queries** (query auth is data-plane-local). Runtime independence is explicitly *not* a goal beyond this.
- **Agent down** ⇒ running warehouses keep running, but no start/stop/scale and usage reporting pauses (a billing gap, handled per the gap policy). Agent runs HA (Deployment + leader election) and re-reads desired state from the CRD on restart, losing nothing from memory.
- **Warehouse wake** — **[DEFAULT — confirm]** a scaled-to-zero warehouse is woken by the control plane setting desired state to "running"; autonomous traffic-driven wake is a possible future enhancement (it would also soften the control-plane-down failure mode).

---

## Decisions

### Resolved

1. **Data-access authorization** → customer-managed in Polaris (group/user grants); the control plane never sees catalog structure or grants.
2. **Mutation model** → declarative. The control plane authors compute desired state; the agent reconciles a local `ClusterSpec` CRD. No imperative per-action command delivery.
3. **Identity** → Keycloak broker in the control plane, federated to the customer's own IdP; login is control-plane, query-path validation is data-plane-local via cached JWKS.
4. **Product packaging** → managed is the product. Vendor-hosted control plane + customer-run data plane via Terraform. Self-hosted is not a goal; sovereignty handled by the data boundary + optional dedicated single-tenant SKU.
5. **UI data path** → browser-direct (Pattern A). The control plane serves the SPA, but query connections go browser → data-plane Trino directly; results never pass through `allodium-controlplane`. Hardened with strict CSP and an auditable/version-pinned bundle.
6. **Catalog placement** → Polaris stays wholly in the data plane; the vendor never holds table/catalog metadata.

### Open — defaults baked, confirmation owed

1. **Token trust chain** — default: customer-IdP-chained validation. **[confirm with security]**
2. **Billing model** — default: reserved capacity. **[confirm with finance]**
3. **Warehouse wake** — default: control-plane-set desired state. **[confirm]**
4. **Dedicated single-tenant SKU** — offer it? (cost/ops of N control planes vs. closing regulated deals). If yes: who operates/patches it, and over what channel.
5. **Audit-log custody** — also write a tamper-evident copy into the customer's environment, so they hold an independent record of vendor actions?
6. **Enrollment-credential lifecycle** — secured TF state covers leakage when used correctly; consider single-use short-TTL bootstrap → renewable mTLS as defense-in-depth. Decide rotation/expiry/revocation.
7. **Data-access audit (data plane)** — how much "who queried what" (Trino event listener + Polaris logs) we provide vs. leave to the customer. Always surfaced in the data plane, never to `allodium-controlplane`.
8. **Control-plane↔agent version compatibility** — versioned, backward-compatible gRPC contract + desired-state schema with capability negotiation. Verify existing implementation against this architecture.
9. **Customer-self-hosted UI bundle** — offer as a high-assurance tier for customers who won't trust a vendor-served SPA even with CSP + auditable bundle.


## New Tenant Access Request Flow

```mermaid
flowchart LR

    Public[Public Site]
    Admin[Platform Admin]
    Accounts[Accounts Site]
    Workspace[Workspace]

    Public -->|"Request Access"| Request[Access Request]

    Request --> Gate{Gated onboarding?}

    Gate -->|Yes| Admin
    Admin -->|Approve| Account[Create account]
    Admin -->|Reject| Reject[Notify rejection]

    Gate -->|No| Account

    Account --> Email[Send login instructions]
    Email --> Accounts

    subgraph Accounts["Accounts Site"]
        Dashboard[Account Dashboard]
        Billing[Monitor billing]
        Workspaces[List workspaces]
        IAM[Configure IdP / IAM]

        Workspaces --> Provisioning[View Terraform variables<br/>and deployment instructions]
    end

    Accounts --> Dashboard
    Dashboard --> Billing
    Dashboard --> Workspaces
    Dashboard --> IAM

    Provisioning --> Deploy[Deploy data plane]

    Deploy --> Workspace
```

> The **UI current state diagram** (full HTTP route map with `/admin/*`, `/api/tenants`,
> onboarding endpoints and per-route role gates) lives in the private `controlplane` repo
> (`docs/controlplane/cp-internals.md`) — it is control-plane application surface and does
> not ship publicly.
