# Target Architecture

This document describes the **target** architecture of the **data-plane component only** —
the compute/storage engines a tenant runs and the agent that reconciles them to desired
state. It is not necessarily what is built today; it is the reference the validation suite
(`docs/architecture-validation/`) and the implementation work items are derived from.

For the trust boundary between this data plane and the vendor control plane, see
[docs/TRUST-BOUNDARY.md](docs/TRUST-BOUNDARY.md). For the full system architecture,
including the vendor control plane, see `docs/architecture/target-architecture.md` in the
private controlplane repo.

Decisions marked **[DEFAULT — confirm]** are the chosen design with a sensible default in
place, pending a named sign-off (security, finance). They are decisive enough to build
against; the flag marks where confirmation is still owed.

---

## Identity — validation is data-plane-local

Trino and Polaris validate request JWTs against the broker's cached JWKS public keys, so
query-path authentication needs no live call back to the control plane. Token issuance and
login happen in the control plane; the data plane only ever validates.

## Data-access authorization

Who can read which catalog/schema/table is **customer-managed, in Polaris**, via Polaris' own RBAC (group- or user-based grants). The control plane never participates and never sees catalog structure, table data, or grants. Data governance has zero dependency on the vendor being reachable.

---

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

Usage Reporter telemetry feeds control-plane billing — see Data plane agent internals above.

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

The **agent** follows **Clean Architecture** (ports & adapters / hexagonal): dependencies point inward, the domain depends on nothing external, and frameworks/IO live at the edges behind interfaces.

Layering:
- **Domain (entities + business rules)** — pure logic, no framework imports: the compute desired-state model and its validation, and the agent-input-constraint rule that protects the boundary invariant.
- **Application (use cases)** — orchestration: "reconcile to desired state". Depends only on the domain + port interfaces.
- **Interface adapters** — the gRPC connector, the Kubernetes client, the CRD reconciler. Translate between the outside world and the use cases.
- **Frameworks & drivers (edges)** — Kubernetes, gRPC — plugged in via ports and swappable without touching the domain.

Why this is architecture, not just style:
- **Change isolation / scalability over time** — a business-rule change (a new desired-state field) touches the domain, not the IO; an infra change (swap the k8s client) touches an adapter, not the rules. Fewer lines change per requirement change.
- **Testability** — the security-critical invariants (agent input constraint, boundary invariant, tenant checks — see `docs/architecture-validation/08-architecture-tests.md`, T1/T2/T9) become **pure domain unit tests**, runnable without k8s/Postgres/network. The properties the product depends on are cheap to test exhaustively because the domain has no IO.
- **Invariants become code, not convention** — "compute shape only, no table refs" and "reject non-schema input" are domain rules with their own tests, not incidental behaviour of a handler.

This applies to new code; existing code migrates toward it. See [CONTRIBUTING.md](CONTRIBUTING.md) for the concrete package layout (`internal/app`, `internal/executor`, `internal/reconciler`).

---

## Security model

- **Agent uncompromisable by input.** The agent accepts only a **constrained JSON desired state** (cores, RAM, replica counts, …) and builds the k8s objects itself — never raw manifests, images, commands, volumes, or env. This is a *tested guarantee*: "malicious/malformed agent input" is an explicit threat, with architecture/security tests asserting the agent rejects anything outside the schema.
  - **Spark package installs** are the exception that needs care — a free-form, code-pulling vector. Constrain via allowlisted sources, pinned/verified checksums or signatures, and/or treat the package list as **customer-authored only**.
- **Data-plane egress controls (NetworkPolicy).** Even a legitimate workload must not be able to ship data to the internet; the agent's gRPC channel is the only permitted egress and is schema- and size-limited so it cannot be a tunnel.
- **Supply chain — accepted, made verifiable.** The vendor ships software that runs in a sovereign environment; the customer verifies what they install. Provide signed images, published SBOMs, reproducible builds, customer-pinnable versions, and an inspectable TF module.
- **Least privilege.** Agent k8s `Role` is namespace-scoped; no cluster-wide or cross-namespace access.
