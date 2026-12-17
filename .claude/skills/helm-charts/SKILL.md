---
name: helm-charts
description: How this repo's Helm charts are built, layered and tested — subcharts under charts/, the three published umbrellas under deployments/common/, their render fixtures, helm-unittest, and the security checklist every chart change is reviewed against. Use before changing any chart, values file or chart test in the dataplane repo.
---

# Helm charts in dataplane

## Layout

| Path | What | Published? |
|---|---|---|
| `charts/polaris`, `allodium-agent`, `allodium-dataplane-postgres` | Subcharts. The agent spawns Trino warehouses and Spark Connect clusters at runtime; neither has a chart | Yes, to GHCR, standalone and inside an umbrella |
| `charts/keda` | Cluster infra | No |
| `deployments/common/allodium-dataplane-compute` | Umbrella: polaris + agent, auth gateway and query log, plus pod-to-pod NetworkPolicies | Yes — every release installs it |
| `deployments/common/allodium-dataplane-storage` | Umbrella: postgres | Yes |
| `deployments/common/allodium-dataplane-issuer` | The token issuer and its Valkey, no subcharts | Yes |
| `deployments/common/<umbrella>/ci/*-values.yaml` | Fixtures the gate and CI render the umbrella with, one render each. `render-values.yaml`: what the module always sets and the chart requires. `agent-only-values.yaml`: what the release smoke test renders | No — `.helmignore`d, never installed |

The umbrellas pull subcharts with `file://../../../charts/<name>`. The
dependency pins in the umbrella `Chart.yaml` must match each subchart's
`version`. At release, `scripts/publish-charts.sh` rewrites every version to
the tag's version (see `release-pipeline`), so between releases the pins only
need to agree with each other.

Nothing installs the umbrellas with `helm`. The updater in the customer's cluster
renders them from a signed release, at a customer and after `make up-tenant`
alike, and applies the objects itself. So a chart can't rely on what only Helm
does: hooks, `lookup`, `crds/`, or the release revision. The updater writes only
the kinds its Role allows (`files/updater-rbac.json` in the module) and refuses a
release that renders another kind: RBAC, Secrets, Ingresses and the NetworkPolicies
that open an address belong in the Terraform module. CRDs come from the module's
`modules/crds`. Every Job needs its step in the umbrella's `release-steps.json`.

## A value lives in up to three places

When you add or rename a value, follow it through every layer that sets it:

1. `charts/<sub>/values.yaml` — the default, with a comment explaining it.
2. `deployments/common/<umbrella>/values.yaml` — under the subchart's key
   (`polaris:`, `allodium-agent:`…). `fullnameOverride` is set here so service
   names stay stable across release names; don't remove it.
3. `local.install_config` in `terraform/modules/data-plane/install_config.tf` —
   the install's settings, which the updater passes to every chart as `install`
   and `global.install` (`internal/installconfig`). The templates read them there.
   If customers should be able to set it, it also needs a variable in
   `variables.tf` (see `terraform-module`).

A rename that misses one layer still renders: the templates ignore unknown keys. So the
gate can't catch it, and you have to grep for the old key yourself:

```bash
grep -rn 'oldKey' charts deployments terraform
```

## Template conventions

- Every environment-specific thing (registry, hostname, CIDR, storage class,
  credentials) is a value. No hard-coded secrets: a password value defaults to
  empty or to an existing-secret reference, never a real string.
- Image references are `repository` + `tag`, with the tag defaulting to
  `.Chart.AppVersion`, as in `charts/allodium-agent/templates/deployment.yaml`.
  `pullPolicy: Never` exists only for local kind; never make it a default.
- Optional blocks use `{{- with }}` / `{{- if }}`, so an empty value renders
  nothing instead of `null`.
- Comment the *why* next to non-obvious values, with the Linear issue key
  (`ALL-150`) when there is one. Keep those comments true when behaviour changes.

## Security checklist (reviewed on every chart PR)

From [CONTRIBUTING.md](../../../CONTRIBUTING.md) and
[docs/TRUST-BOUNDARY.md](../../../docs/TRUST-BOUNDARY.md):

- Default-deny egress stays. The agent may dial the control plane only at
  `networkPolicy.controlPlane.cidrs`; an empty list falls back to an in-cluster
  selector and is valid only for co-located harnesses.
- RBAC stays least-privilege. The agent's Role is verified live by
  `scripts/verify-agent-rbac.sh` (needs a cluster, so don't run it from an
  agent). Adding a verb or resource has to be justified in the PR.
- Nothing new mounts or exposes catalog/storage credentials to the agent.
- The agent Deployment keeps `strategy: Recreate` (ALL-150: the RWO usage PVC
  and SampleID make overlapping pods double-bill). There's a unittest pinning
  this.

## Testing

`helm-unittest` (plugin v1.1.x) is installed. Tests live in
`charts/<chart>/tests/*_test.yaml`:

```yaml
suite: deployment
templates:
  - templates/deployment.yaml
tests:
  - it: renders the published image when no tag is set
    set:
      image.repository: ghcr.io/allodium-co/dataplane/allodium-agent
    asserts:
      - equal:
          path: spec.template.spec.containers[0].image
          value: ghcr.io/allodium-co/dataplane/allodium-agent:latest
```

Put a test on behaviour you'd hate to see regress, not on every field. When a
chart has no `tests/` dir, create one for the behaviour you add.

Run the checks:

```bash
.claude/scripts/gate.sh helm            # lint all, unittest, render both umbrellas
helm unittest charts/allodium-agent     # one chart, fast
helm template t deployments/common/allodium-dataplane-compute \
  -f deployments/common/allodium-dataplane-compute/ci/render-values.yaml \
  | less                                # eyeball a render
```

The agent subchart is disabled by default in the umbrella. `render-values.yaml`
enables it, together with the auth gateway and the identity the gateway
requires. For the agent alone, render with `ci/agent-only-values.yaml`, the
file the release smoke test renders.
