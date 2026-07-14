# Extending the data plane — swapping or adding a compute engine

This guide explains **how to change what compute the data plane runs** — for
example to add a new query engine, or to replace how Trino or Spark is
provisioned. It is the documented **fork surface** of the agent.

## Read this first: there is no plugin system (by design)

The supported compute engines — **Trino** and **Spark** — are a *curated,
named roster* baked into the agent. This is a deliberate architectural decision
for v1, not an omission:

> The agent keeps an engine-named port and an imperative Go executor. Swapping
> a component means **forking and building from source**. We did **not** build a
> generic component-registry / plugin abstraction, because per-tenant zero-fork
> engine swapping provides little value at small scale and would be a large
> refactor of the agent core. A source-available data plane already delivers the
> audit, trust, and fork path without it.

So: **to swap or add an engine, you fork this repository and build your own
agent image.** That is a supported, first-class path. This document tells you
exactly which seam to work at so your fork stays small and survives upgrades.

> **Scope caveat.** Managed Trino/Spark are *synthesized by the agent*. A
> data plane installed **without** an Allodium control plane driving desired
> state gives you Polaris + object storage only — not managed compute. Adding an
> engine changes what the agent *can* synthesize; it does not remove the need
> for something to supply desired state.

## The seam: the `WorkloadManager` port

The agent is written in a ports-and-adapters style. Its use cases
(`internal/app`) depend only on domain types and **port interfaces** — they
never talk to Kubernetes directly. The engine seam is one interface:

```go
// internal/app/port.go
type WorkloadManager interface {
    RunningWarehouseIDs(ctx context.Context) []string
    WarehousePhase(ctx context.Context, warehouseID string) (domain.Phase, error)
    EnsureWarehouseRunning(ctx context.Context, spec domain.WarehouseSpec) error
    EnsureWarehouseStopped(ctx context.Context, warehouseID string) error

    RunningSparkClusterIDs(ctx context.Context) []string
    SparkClusterPhase(ctx context.Context, clusterID string) (domain.Phase, error)
    EnsureSparkClusterRunning(ctx context.Context, spec domain.SparkClusterSpec) error
    EnsureSparkClusterStopped(ctx context.Context, clusterID string) error
}
```

- The interface is **engine-named** on purpose (`Warehouse` == a Trino
  warehouse today; `SparkCluster` == a Spark cluster). This is the roster.
- The **only** implementation lives in `internal/executor/`. It talks to
  Kubernetes via `internal/k8sclient` and synthesizes the actual workloads
  (`executor.go`, `warehouse.go`, `spark_cluster.go`).
- It is wired to the use cases in the composition root,
  `cmd/agent/main.go`.

Everything the executor needs to be told about the environment (images,
namespace, catalog URL, per-engine least-privilege catalog credentials, S3
settings) arrives through `executor.Config` — no hard-coded engine config.

## Recipe A — change how an existing engine is provisioned

You want Trino or Spark deployed differently (different manifests, different
autoscaling, a different image).

1. Edit the relevant executor file (`warehouse.go` for Trino warehouses,
   `spark_cluster.go` for Spark) — this is where Kubernetes objects are
   synthesized.
2. If you need new inputs, add fields to `executor.Config` and thread them from
   `cmd/agent/main.go` (and the chart values that feed it). **Do not** hard-code
   environment-specific values.
3. Keep the `WorkloadManager` method contracts intact: `Ensure...Running` must
   be **idempotent** (reconcile-to-converge calls it repeatedly), and
   `...Phase` must report observed state honestly.
4. Run the tests (see *Guardrails* below).

No interface changes, no wire-contract changes — the smallest possible fork.

## Recipe B — add a new engine to the roster

You want a third engine (e.g. a new query or processing engine).

1. **Decide the domain shape.** Add a spec/phase to `internal/domain` describing
   the engine's compute shape (mirror `WarehouseSpec` / `SparkClusterSpec` —
   **compute shape only**, never table/query references).
2. **Extend the port.** Add the `Ensure<Engine>Running/Stopped`,
   `Running<Engine>IDs`, and `<Engine>Phase` methods to `WorkloadManager` in
   `internal/app/port.go`, and handle them in the reconcile use case so desired
   state for the new engine converges.
3. **Implement in the executor.** Add an `internal/executor/<engine>.go` that
   synthesizes the Kubernetes objects, using `executor.Config` for inputs and a
   **per-engine least-privilege catalog principal** (never root — see how Trino
   and Spark each get their own scoped credential).
4. **Extend desired state.** The engine must appear in the desired-state
   contract so a driver can ask for it. That contract lives in the separate
   **`allodium-co/contract`** repo and is **additive-only**; add your engine's
   spec there and regenerate. (If you keep the engine private to your fork, you
   can carry a fork of the contract too — but additive-only still keeps you
   upgrade-compatible.)
5. **Chart it.** Add the images/credentials/values your executor reads to the
   `allodium-agent` chart values so the new engine is configurable, not baked in.
6. **Wire it** in `cmd/agent/main.go`.

## Guardrails your fork must keep

Whatever you change, these properties are load-bearing and are enforced by
tests you should keep green:

- **The boundary invariant** (see [TRUST-BOUNDARY.md](TRUST-BOUNDARY.md)). Your
  engine may read the catalog and customer data *inside the data plane*, but it
  must never route query data, results, catalog metadata/grants, or storage
  credentials back to the control plane. The agent reports **compute shape and
  observed status only**.
- **The agent input constraint** — the domain must not perform Kubernetes/network
  IO (`t2_no_k8s_call_test.go`). Keep synthesis in the executor adapter.
- **Tenant isolation** — one tenant's agent operates only in its own namespace
  with a namespace-scoped Role (`t9_tenant_isolation_test.go`).
- **Idempotent reconcile** — `Ensure...` calls converge when repeated.

Run `go build ./...`, `go vet ./...`, and `go test ./...` in the agent module
before shipping your image, and pin your fork to a released tag of the contract.
