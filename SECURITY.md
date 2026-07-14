# Security Policy

## Scope

This repository is the **data plane** you run in your own environment: the
Kubernetes agent, the Helm charts that deploy it and its managed compute
(Apache Polaris, Trino, Spark, MinIO, KEDA, PostgreSQL), and the Terraform
module that installs the whole thing.

Because the data plane is **customer-owned and customer-audited**, its security
is a shared, public concern. The property that matters most is the
[boundary invariant](docs/TRUST-BOUNDARY.md): **no query data, no query
results, no table/catalog metadata, and no storage credentials ever leave your
environment for the Allodium control plane.** A defect that could cause any of
those to cross the boundary is the highest-severity class of bug in this repo.

We especially welcome reports about:

- anything that would let the agent read query data, catalog metadata, catalog
  grants, or storage credentials, or send them upstream over the gRPC channel;
- the agent accepting instructions that exceed its documented input constraint
  (it should only reconcile a compute-shape desired state, never execute
  arbitrary control-plane-supplied commands);
- privilege escalation across tenant namespaces, or an RBAC Role/NetworkPolicy
  that is broader than the workload requires;
- secrets committed to charts or defaulted to well-known values in a way that
  reaches a production install.

## Reporting a vulnerability

**Do not open a public GitHub issue for a security report.**

Use GitHub's private vulnerability reporting ("Report a vulnerability" under
the **Security** tab), or email **security@allodium.se**.

Please include:

- affected component (agent / a named chart / Terraform module) and version,
- the boundary or isolation property you believe is violated,
- reproduction steps or a manifest/values snippet that triggers it,
- and impact (what crosses the boundary, or what escalates).

## Our commitment

- We acknowledge reports within **3 business days**.
- We provide an initial assessment within **10 business days**.
- We coordinate disclosure with you and credit reporters who wish to be named.

## Supported versions

Charts and the agent image are released together under semver on tag. Security
fixes land on the current minor line; backports to prior minor lines follow the
published version-compatibility policy. Always pin to a released tag — never run
`pullPolicy: Never` / floating images in production.

## Third-party components

The charts deploy upstream projects (Polaris, Trino, Spark, MinIO, KEDA,
PostgreSQL). Vulnerabilities in those projects should be reported to their
respective maintainers; if the issue is in **how our chart configures or
exposes** them, report it here.
