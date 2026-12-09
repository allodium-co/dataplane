# Contributing to Allodium dataplane

This is the data plane you run in your **own** environment — the Kubernetes
agent, the Helm charts, and the Terraform module. It is open source so you
can **audit it, run it, and fork it**. Contributions that improve auditability,
security, and operability are very welcome.

## Before you start

- For anything beyond a typo or a docs fix, **open an issue first** so we can
  agree on the approach.
- Read [docs/TRUST-BOUNDARY.md](docs/TRUST-BOUNDARY.md). Every change is
  reviewed against the boundary invariant.

## The boundary invariant is not negotiable

The whole point of the data plane is that **query data, query results,
table/catalog metadata, catalog grants, and storage credentials never leave the
customer environment.** A change that could send any of those to the control
plane — directly, or by widening what the agent reads or what the gRPC channel
carries — will be rejected regardless of other merits. The agent reconciles a
**compute-shape desired state**; it does not execute arbitrary control-plane
instructions.

## Swapping or extending compute engines

The supported compute engines (Trino, Spark) are **curated and named in the
agent** (see `internal/app/port.go` and `internal/executor/`).
There is intentionally **no plugin/registry system** — swapping or adding an
engine means **forking and building from source**. That fork surface is
documented in [docs/EXTENSION.md](docs/EXTENSION.md). If you want your engine
supported upstream rather than in a fork, open an issue to discuss it before
writing code.

## Making a change

1. **Open an issue** describing the change and its boundary/security impact.
2. **Implement it.** For the agent (Go): keep use cases in `internal/app`
   depending only on domain types and ports; put IO in adapters
   (`internal/executor`, `internal/reconciler`). For charts: expose new behaviour
   through **values**, never hard-coded secrets or environment-specific config.
3. **Test:**
   - Go: `go build ./...`, `go vet ./...`, `go test ./...` (including the
     boundary/isolation tests, e.g. the "no k8s call in domain" and
     tenant-isolation tests).
   - Charts: `helm lint` and a template render; verify no secret is defaulted to
     a real value and NetworkPolicies/RBAC stay least-privilege.
   - Allodium's own loop against a full local stack is in
     [docs/local-development.md](docs/local-development.md). It needs the
     private control-plane repository.
4. **Update docs** (`docs/`, chart `values.yaml` comments) for anything
   user-facing.
5. **Open a PR** referencing the issue. By submitting, you agree your
   contribution is licensed under Apache-2.0 (see `LICENSE`).

## What reviewers check

- Boundary invariant preserved (nothing new crosses into the control plane).
- Tenant isolation and least-privilege RBAC / NetworkPolicy preserved.
- No secrets in charts; all config externalized to values.
- Images are pinnable/tagged; no reliance on `pullPolicy: Never` for production.
- Tests and lint green.
