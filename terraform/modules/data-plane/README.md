# Allodium data plane — Terraform module

Installs the Allodium data plane into a Kubernetes cluster you control: the
storage and compute Helm charts (published to a public OCI registry), the
namespaces they live in, and the Secret that seeds the reconciler agent's
control-plane credential.

## What it installs

- Three namespaces: `storage_namespace` (default
  `allodium-dataplane-storage`), `compute_namespace` (default
  `allodium-dataplane-compute`) and `issuer_namespace` (default
  `allodium-dataplane-issuer`). They must all differ. All three are labelled
  `allodium.io/data-plane: "true"`, and Kubernetes' Pod Security Admission
  enforces a level on each: `restricted` in the issuer namespace, `baseline`
  in the storage and compute namespaces. The level's version is pinned to
  `v1.30`, so a cluster upgrade doesn't change what is refused.
- The `allodium-dataplane-storage` chart (Postgres) into the storage
  namespace, with a setup Job that runs on every install and upgrade to
  create and update its roles and databases, a daily CronJob that
  expires old query history, and the query-log reader, which serves the
  history back to browsers through the auth gateway. See "Query history"
  below.
- The `allodium-dataplane-compute` chart (the Polaris catalog and the
  reconciler agent) into the compute namespace. The agent runs the Trino
  warehouses your users create, and their Spark Connect clusters when
  `spark_enabled` is true; none are installed by default. See "Spark or row
  and column rules" below.
- The `allodium-dataplane-issuer` chart into `issuer_namespace`: two issuer
  replicas with a `PodDisruptionBudget` (`maxUnavailable: 1`), soft node
  spread, and a 10-second graceful drain window; its dedicated single-replica
  TLS Valkey backed by a `1Gi` `ReadWriteOnce` PersistentVolumeClaim
  (`issuer-valkey-data`, on `storage_class`) with AOF persistence
  (`appendfsync always`) so refresh families, single-use codes, break-glass
  links and DPoP replay keys survive restarts without reopening replay; its
  ES256 signing key and private-CA internal endpoint (`:8443`). Issuer pod
  readiness checks signing, internal TLS and the service-account snapshot
  independently of Valkey, so `/jwks.json` and `/internal/machine-token` stay
  available during a Valkey restart while Valkey-backed OAuth endpoints return
  `503` with `Retry-After` and expose `issuer_valkey_up`.
- The browser auth gateway, part of the compute chart: an Envoy proxy with a
  token verifier beside it, a Valkey replay cache for its DPoP proofs, and a
  wildcard Ingress for `*.<dataplane_domain>` and `*.<tools_domain>`. It is
  the single entry point for browser traffic: it checks each request's
  access token and DPoP proof against the in-cluster data-plane issuer
  (`https://login.<dataplane_domain>`, `jwt_audience`, and its internal JWKS
  endpoint) and routes it by hostname:
  `wh-<id>.<dataplane_domain>` to that warehouse,
  `catalog.<dataplane_domain>` to Polaris, and `t-<id>.<tools_domain>` to a
  user's notebook. It is always installed.
- NetworkPolicies that keep the engines behind the gateway: Trino warehouse
  coordinators admit traffic only from the gateway and from warehouse pods,
  Polaris only from the gateway, the warehouse coordinators and, while Spark
  is on, Spark drivers, and Valkey only from the gateway. See "Network
  policies" below.
- The query log, part of the compute chart: an OpenTelemetry Collector that
  records every finished Trino query as one log record, with a
  PersistentVolumeClaim (`query-log-collector-queue`) for its disk queue,
  and the query-log service, which stores each record in the data plane's
  Postgres. Always installed; by default the record goes nowhere outside the
  cluster. See "Query log" below.
- No object store. You bring an S3-compatible store and a bucket; the
  catalog's warehouse location is `s3://<s3_bucket>`.
- A ValidatingAdmissionPolicy and binding (cluster-scoped, named after the
  compute namespace) that let Spark drivers, which run your users' code,
  create only Spark executor pods: no API token, no Secrets, no host access,
  and nothing that could pass as the gateway.
- A ValidatingAdmissionPolicy and binding
  `allodium-updater-pod-fence.<updater_namespace>` (cluster-scoped) that check
  every pod created or changed in the three namespaces, whoever creates it.
  A pod may take the token-signing key, or run under a ServiceAccount that
  holds permissions or identifies a platform component, only with the image
  digests that signed releases list for it, which are in the `ImageAllowList`
  resource under `spec.verified`; digests captured from running pods
  (`spec.baseline`) or set in `updater_extra_allowed_digests` don't count.
  A pod that takes the signing key, or runs under one of those
  ServiceAccounts in the issuer namespace, may not override its containers'
  command or use exec hooks or probes, may set only `ISSUER_` environment
  variables and no service links, and may mount only Secrets, ConfigMaps and
  projected volumes, under `/etc/issuer/` or at the ServiceAccount token path.
  A webhook that injects a sidecar or variables into these pods breaks those
  rules; exclude the issuer namespace from it. The policy warns and writes audit
  annotations; it doesn't refuse pods yet. `spec.verified` is empty until a
  release is promoted or is verified as installed; the default `manual`
  policy promotes only the version you name in `release_version`. Until then the policy warns about
  the platform's own pods too, and that is not a sign of misuse.
- A ValidatingAdmissionPolicy and binding
  `allodium-updater-state-fence.<updater_namespace>` (cluster-scoped) that
  protect the release applier's record, the `PlatformState` in
  `updater_namespace`. Only the applier's ServiceAccount may create it or write
  its status, and nobody may delete it except together with its namespace. See
  "Repairing the applier's record" in `docs/RELEASE-SIGNING.md` in the
  dataplane repository.
- A ValidatingAdmissionPolicy and binding
  `allodium-updater-self-digest.<updater_namespace>` (cluster-scoped) that
  refuse every pod in `updater_namespace` that runs anything but the module's
  pinned updater image, whoever creates it. Init and debug containers count
  too. A webhook that injects a sidecar or an init container must exclude this
  namespace, or Kubernetes refuses the updater's pods.
- A ServiceAccount `release-applier` in `updater_namespace`, with a Role of the
  same name there and in each of the three platform namespaces, and a
  NetworkPolicy `allow-applier-egress`. Nothing uses this account: the module
  runs no pod as it. In the platform namespaces it may create, change and
  delete Deployments, StatefulSets, Jobs, CronJobs, Services, ConfigMaps,
  PodDisruptionBudgets and NetworkPolicies, and create
  PersistentVolumeClaims but not change or delete them. In
  `updater_namespace` it reads releases, approvals, the image list and the
  install settings, and writes only its own `PlatformState` and Events. It has
  no access to Secrets, Roles, ServiceAccounts or Ingresses, and can't create
  pods directly or open a shell in one. `files/updater-rbac.json` has the exact
  rules.
- A ClusterRole and ClusterRoleBinding `allodium-gateway-tokenreview-<compute
  namespace>` (cluster-scoped) that let the auth gateway create TokenReviews
  and nothing else. The gateway uses them to check the token each warehouse
  presents when it fetches its access rules. The warehouses run as a
  ServiceAccount, `allodium-warehouse`, that holds no permissions.
- A ClusterRole and ClusterRoleBinding `allodium-issuer-tokenreview-<issuer
  namespace>` (cluster-scoped) that let the data-plane issuer create
  TokenReviews and nothing else, to verify the gateway's projected
  ServiceAccount token on `/internal/machine-token`. Service-account secrets
  are generated in-cluster by the issuer chart's pre-install/pre-upgrade hook
  Job, which writes only salted hashes into `Secret/issuer-service-accounts`
  in `issuer_namespace` and creates a one-time `Secret/issuer-sa-secret-<client_id>`
  for the operator to read once and delete (never entering Terraform state).
- A namespaced Role and RoleBinding `issuer-event-writer` in
  `issuer_namespace` on the same `issuer` ServiceAccount that let the
  data-plane issuer create Kubernetes `Event` objects in `issuer_namespace`
  (for break-glass Warning Events) and nothing else.
- A PriorityClass `allodium-spark-executor.<compute namespace>`
  (cluster-scoped, value 0, never preempts other pods, not a global default)
  that every Spark executor must carry, and a ResourceQuota in the compute
  namespace, scoped to that class, that caps the executors
  (`spark_executor_quota`).
- A Kubernetes Secret holding the one-time enrollment token the agent uses to
  register with your control-plane workspace.
- Generated passwords for the Postgres roles Polaris, the query log and the
  gateway's access-rule store connect as, each created once inside the cluster
  by the storage chart's pre-install/pre-upgrade hook (using its own
  narrowly-scoped ServiceAccount `postgres-role-secrets` in the storage
  namespace, never in Terraform state), each in a Secret (key `password`):
  `polaris-db-password`, `query-log-writer-password` and
  `access-rules-verifier-password` in both namespaces,
  `query-log-reader-password` and `query-log-maintainer-password` in the
  storage namespace only. Those Secrets are kept across upgrades and Helm
  uninstalls (like the Postgres PVC) and deleted when the namespaces are
  destroyed. The admin password (`postgres_password`) is only in the storage
  namespace.
- A Secret `object-store-credentials` in the compute namespace holding
  `s3_access_key` and `s3_secret_key`. Polaris reads them from it, and so
  does Trino in `catalog_only` mode; Spark never does. See "Storage
  credentials" below.
- Only when `spark_s3_access_key` is set: a Secret
  `spark-object-store-credentials` in the compute namespace holding
  `spark_s3_access_key` and `spark_s3_secret_key`. With `spark_enabled`
  true, only the Spark clusters read it. With `spark_enabled` false it holds
  Spark's retired key, and only the auth gateway reads it, to check that
  the object store refuses it. See "Spark or row and column rules" below.
- Only when `control_plane_ca_bundle` is set: a Secret `control-plane-ca`
  (key `ca.crt`) holding that CA bundle in the compute namespace for the
  agent's gRPC connection to the control plane. The agent reads it once at
  start, so after you change the bundle, restart the agent in the compute
  namespace.
- A Secret `issuer-jwks-ca-cert` (key `ca.crt`, public CA certificate only)
  mirrored in-cluster into both the compute and storage namespaces by the
  issuer release's pre-install/pre-upgrade hook Job (Terraform never reads
  the issuer's CA or Secrets). Every token verifier (the gateway, Polaris, the
  Trino warehouses, the Spark Connect drivers, and the query-log reader)
  trusts only this private CA when fetching the issuer's key set.
- Only when `tool_gateway_ca_bundle` is set: a ConfigMap `tool-gateway-ca`
  (key `ca.crt`) in the compute namespace holding that CA bundle, mounted
  read-only into the tool containers only. A ConfigMap, not a Secret: it
  holds public certificates only.
- Only when `image_registry_credentials` is set: a Secret `image-pull` of
  type `kubernetes.io/dockerconfigjson` in each namespace, holding those
  pull credentials. See "Using a private mirror" below.
- Not the cluster's CRDs (`clusterspecs.lakehouse.allodium.dev` and
  `tenantspecs.lakehouse.allodium.dev`) after the first install. They are
  shared by every tenant on the cluster; the `modules/crds` submodule applies
  and upgrades them. See "Cluster CRDs and upgrades" below.

Both charts are pulled from an OCI registry (`chart_registry`) at a pinned
version (`chart_version`) — never a local chart tree, so this module has no
filesystem dependency on anything outside itself.

## Requirements

- Terraform 1.7 or newer.
- Kubernetes 1.30 or newer. The compute and agent charts declare
  `kubeVersion: ">=1.30.0-0"`, because the Spark admission policy is a
  ValidatingAdmissionPolicy (`admissionregistration.k8s.io/v1`), GA in 1.30.
  On an older cluster Helm refuses the compute release, so the apply fails
  before anything runs, rather than running Spark without the policy.
- If your cluster injects sidecars or init containers into pods (a service
  mesh, for example), exclude the issuer namespace: its pods may run nothing
  that is injected (see `allodium-updater-pod-fence` above). Exclude the
  storage and compute namespaces too, or make sure what it injects meets their
  Pod Security level: Kubernetes refuses a pod that doesn't.
  Always exclude `updater_namespace`: a pod there that runs any image but the
  pinned updater image is refused.
- The credentials Terraform's Helm and Kubernetes providers use must be able
  to create namespaces, ValidatingAdmissionPolicies and their bindings, and
  ClusterRoles and ClusterRoleBindings, all cluster-scoped. To bind the
  gateway's role, Kubernetes also requires those credentials to hold what it
  grants (`create` on `tokenreviews.authentication.k8s.io`), or the `bind`
  verb on it. The same holds for the gateway's ClusterSpec role (`get`,
  `list` and `watch` on `clusterspecs.lakehouse.allodium.dev`), which the
  credentials already hold when they can create the agent's Role.
  It holds for the Roles of the two updater ServiceAccounts too: the
  credentials need the rights in `files/updater-rbac.json`, or the `escalate`
  verb on Roles and the `bind` verb on these. A cluster administrator has all
  of this.
- No operator in the cluster that may create pods, Deployments, tokens or
  Secrets in every namespace, unless you trust it like a cluster
  administrator. The module gives nobody else access to the updater's
  accounts, but such an operator can act as them. The External Secrets
  Operator's chart gives it these rights by default; limit it to the
  namespaces and accounts it needs.
- The credentials the Kubernetes provider uses must be able to list
  `customresourcedefinitions` (`apiextensions.k8s.io`), cluster-wide, for the
  CRD schema check (see "Cluster CRDs and upgrades" below).
- A CNI that enforces NetworkPolicy, including egress policy on traffic from
  a pod to its own node. Without that, every pod in the data plane can reach
  any service listening on its node's address, such as the kubelet, and the
  Kubernetes API server and etcd on a control-plane node. Calico and Cilium
  enforce it (Cilium with a self-managed control plane needs one setting; see
  "Network policies" below); check your CNI's documentation otherwise.
- A CNI that applies policy from a new pod's first packet. A tool session or
  Spark pod runs your users' code as soon as it starts, and one connection
  that gets out before its policy applies is enough to send data away. In
  our tests, the default installs of Calico 3.30 (iptables dataplane, through
  the Tigera operator) and Cilium 1.18 blocked egress from a fresh pod under
  default-deny from its first packet, for pods started one at a time and
  twelve at once. Other versions, dataplanes (such as Calico's eBPF
  dataplane) and managed variants (such as GKE Dataplane V2) were not
  tested: check them. The Amazon VPC CNI's own network policy lets a new
  pod's traffic through until its policies are configured, unless the
  `aws-node` container runs with `NETWORK_POLICY_ENFORCING_MODE=strict`.
  kind's default CNI (kindnet) holds neither requirement: it doesn't police
  pod-to-own-node traffic, and it let new pods' connections out for about a
  second in our tests. A kind cluster is fine for development but does not
  hold this boundary.
- An S3-compatible object store reachable from the cluster at fixed
  addresses (`object_store_cidrs`), an existing bucket in it, and an access
  key that can read and write that bucket. Clients use path-style addressing.
  By default (`storage_credential_mode = "vended"`) the store must also
  support STS AssumeRole for that key; see "Storage credentials" below.
- An ingress controller that serves `*.<dataplane_domain>` and
  `*.<tools_domain>` over HTTPS on port 443, terminating TLS with the
  certificate from `tls` (and `tools_tls_secret_name`, when set), and sets
  `X-Forwarded-Proto: https` on what it forwards to the gateway. No other
  port is supported. The client's source address must survive any load
  balancer in front of it, or the gateway sees every client as that load
  balancer. See "Ingress controller" and "Domain and TLS" below.
- No service-mesh sidecar injection into the compute namespace. Istio and
  Linkerd add labels and volumes to every pod, and the Spark admission policy
  admits only plain executor pods, so injected executors are denied and Spark
  clusters never get any.

## Usage

```hcl
# Once per cluster, before any tenant: see "Cluster CRDs and upgrades".
module "crds" {
  source  = "allodium-co/allodium-dataplane/kubernetes//modules/crds"
  version = "0.1.0"
}

module "data_plane" {
  source  = "allodium-co/allodium-dataplane/kubernetes"
  version = "0.1.0"

  depends_on = [module.crds]

  chart_version = "0.1.0"

  s3_endpoint        = "https://s3.eu-west-1.amazonaws.com"
  s3_access_key      = var.s3_access_key
  s3_secret_key      = var.s3_secret_key
  s3_bucket          = "acme-lakehouse"
  s3_role_arn        = "arn:aws:iam::123456789012:role/acme-lakehouse-polaris"
  object_store_cidrs = ["198.51.100.0/24"]

  postgres_password = var.postgres_password

  control_plane_endpoint = var.control_plane_endpoint
  control_plane_cidrs    = ["203.0.113.10/32"]
  api_server_cidrs       = ["10.0.0.12/32"]
  workspace_id           = var.workspace_id
  enrollment_token       = var.enrollment_token

  jwt_audience = var.jwt_audience

  dataplane_domain = "lakehouse.acme.internal"
  tools_domain     = "lakehouse.acme-tools.internal"
  workspace_origin = "https://acme.app.allodium.io"
  tls              = { secret_name = "lakehouse-tls" }
}
```

Each release also publishes the module as an archive on its GitHub Release.
Use that archive as the `source`, in place of the two `source` and `version`
pairs above:

```hcl
module "crds" {
  source = "https://github.com/allodium-co/dataplane/releases/download/vX.Y.Z/allodium-data-plane-module-X.Y.Z.tar.gz//modules/crds?checksum=sha256:<digest>"
}

module "data_plane" {
  source = "https://github.com/allodium-co/dataplane/releases/download/vX.Y.Z/allodium-data-plane-module-X.Y.Z.tar.gz?checksum=sha256:<digest>"

  # ... the inputs above ...
}
```

See "Versioning" for the digest and the signature.

This module does not configure the `helm` or `kubernetes` providers itself —
configure both yourself, pointed at the cluster you want the data plane
installed into, before calling the module. For example:

```hcl
provider "kubernetes" {
  config_path = "~/.kube/config"
}

provider "helm" {
  kubernetes {
    config_path = "~/.kube/config"
  }
}
```

## Cluster CRDs and upgrades

The agent stores the warehouses and Spark Connect clusters your users create
as ClusterSpec resources. Their CRD and the TenantSpec CRD are
cluster-scoped and shared by every tenant on the cluster, so this module
does not own them: destroying one tenant would delete every tenant's
resources. Helm installs them with the compute chart's first install and
never upgrades them, so a cluster keeps the schema of its first install
until something else applies a newer one. A stale schema silently drops the
fields a newer agent writes.

The [`modules/crds`](modules/crds/README.md) submodule applies and upgrades
the CRDs. Apply it **once per cluster**, before the data-plane module of any
tenant, keep it on the same version as this module, and make each tenant
depend on it:

```hcl
module "crds" {
  source  = "allodium-co/allodium-dataplane/kubernetes//modules/crds"
  version = "0.2.0"
}

module "data_plane" {
  source  = "allodium-co/allodium-dataplane/kubernetes"
  version = "0.2.0"

  # ... the tenant's inputs ...

  depends_on = [module.crds]
}
```

If each tenant on a cluster has its own Terraform root, put `modules/crds`
in a separate, cluster-level root instead, and apply it before any tenant's.
Never put it in a root that is applied once per tenant.

Each CRD carries a `lakehouse.allodium.dev/schema-revision` annotation that
increases whenever the CRD changes. At plan time this module reads the
revision on the cluster and compares it with the one it was built against.
When a CRD on the cluster is older (a CRD without the annotation counts as
revision 0), the plan fails before anything is installed, naming each stale
CRD with its installed and required revision: upgrading would run the new
agent against a schema that drops its new fields. Apply `modules/crds` for
the cluster first, or have whoever owns the cluster's CRDs apply them with
`kubectl apply --server-side --force-conflicts --field-manager=allodium-dataplane-crds`.
A CRD that is not on the cluster yet passes the check, since the compute
chart installs the current one on its first install.

With `depends_on = [module.crds]`, when the CRDs change in the same run the
check reads them only after they are applied, so it runs at apply time
rather than at plan time.

The module also writes the sum of the cluster's revisions to the
`install-config` ConfigMap in `updater_namespace`, as `crd_revision`. A signed
release states the sum it needs, and the release verifier shows a release that
needs a higher one, or any at all while the key is missing, as `Blocked`. Its
status names the requirement, what the release needs and what the install
has. To unblock it, apply `modules/crds` and then this module again, both in
the version that comes with the release.

A released module also writes its own version there, as `module_version`. A
signed release can require a minimum module version, and is `Blocked` in the
same way while the install has a lower one or the key is missing. The key is
missing when the module came from a git checkout rather than a release.

The sum is read before the compute chart runs. If you let that chart install
the CRDs instead of applying `modules/crds` first, the key is `0` after the
first apply, and releases stay `Blocked` until you apply this module once more.

### Upgrading from 0.1.0 or a Helm-installed cluster

A cluster installed by module version 0.1.0, or by a plain `helm install` of
the charts, already has the CRDs, without a schema revision. Before the
first apply of `modules/crds`, import each CRD once into the state of the
root that holds it; the submodule's README gives the [import commands](modules/crds/README.md#upgrading-a-cluster-first-installed-by-helm).
Until then, an upgrade of this module on that cluster fails the CRD check.

## Inputs

### Required

| Name | Description |
|---|---|
| `chart_version` | Pinned semver of the published `allodium-dataplane-compute`/`allodium-dataplane-storage` charts to install. Moves together with this module's own `version` — see below. |
| `s3_endpoint` | URL of your S3-compatible object store, `scheme://host[:port]` with no path (e.g. `https://s3.eu-west-1.amazonaws.com`, `http://10.0.20.15:9000`). Use `http` only for a store reached over a private network: credentials and table data then cross it unencrypted. |
| `s3_access_key` | Access key ID for the object store, with read and write access to the bucket. Polaris always uses it; the Trino warehouses only in `catalog_only` mode. The Spark Connect clusters never do: they use `spark_s3_access_key`. In `vended` mode Polaris uses it to request table-scoped credentials, so it must be allowed STS AssumeRole on the store. Changing it restarts Polaris, which interrupts catalog requests for a few seconds. Sensitive; must not be empty. |
| `s3_secret_key` | Secret access key for `s3_access_key`. Sensitive; must not be empty. |
| `s3_bucket` | Existing bucket that holds this data plane's tables; the catalog's warehouse location is `s3://<s3_bucket>`. A valid S3 bucket name: 3-63 characters of `a-z`, `0-9`, `.` and `-`. |
| `object_store_cidrs` | CIDR(s) the `s3_endpoint` host resolves to, each address as `/32` (IPv4) or `/128` (IPv6), or your provider's published ranges. At least one entry. See "Egress" below. |
| `postgres_password` | Password of the Postgres admin (superuser) role, `pgadmin`. Only the storage chart's setup Job connects with it; Polaris and the query-log service connect as their own roles with generated passwords, and nothing in the compute namespace holds this one. Postgres takes it once, when it initialises its volume, and every storage upgrade logs in with it, so changing it later fails the upgrade: first set the new password on the role yourself (`ALTER ROLE pgadmin PASSWORD '…'` as `pgadmin` in the Postgres pod), then apply. Sensitive. |
| `control_plane_endpoint` | gRPC endpoint of your hosted control-plane agent server. |
| `control_plane_cidrs` | CIDR(s) of the control plane's gRPC endpoint (`control_plane_endpoint`). Only the reconciler agent may reach these CIDRs; no compute workload or token verifier does. Required for a cross-cluster install; pass `[]` only for a co-located same-cluster harness. See "Egress" below. |
| `api_server_cidrs` | CIDR(s) of your cluster's Kubernetes API server **endpoints**, which the agent, the Polaris bootstrap Job, Spark Connect drivers, the auth gateway (to check warehouse identity tokens) and the data-plane issuer (to emit break-glass Warning Events in `issuer_namespace`) may reach on ports 6443 and 443. List the endpoint addresses, not the `kubernetes` Service ClusterIP: `kubectl get endpoints kubernetes -n default -o jsonpath='{.subsets[*].addresses[*].ip}'`, each as `/32` (IPv4) or `/128` (IPv6). On a managed cluster whose endpoint addresses can change, list the narrowest range that holds only the API endpoint, such as GKE's control-plane range or, on EKS, subnets you dedicate to the cluster's control-plane network interfaces. Never a range shared with nodes or other workloads: drivers run your users' code, which could then reach anything listening on those ports in it. At least one entry. A wrong value blocks the agent from the API. See "Network policies" below. |
| `workspace_id` | Workspace ID issued by the control plane at provisioning. |
| `enrollment_token` | One-time enrollment credential issued by the control plane. Sensitive. |
| `jwt_audience` | Audience (`aud`) the access tokens minted by the in-cluster issuer must carry for this data plane. Must not be empty. |
| `dataplane_domain` | Parent domain the services are served under (e.g. `lakehouse.acme.internal`); each is reached at `https://<name>.<dataplane_domain>`, on port 443 only, sign-in at `login.<dataplane_domain>` included. Lowercase DNS name of at least two labels, no wildcard, scheme, port, path or trailing dot. See "Domain and TLS" below. |
| `tools_domain` | Parent domain your users' notebooks and other tools are served under (e.g. `lakehouse.acme-tools.internal`), under a different registrable domain from `dataplane_domain`, so the JavaScript notebook output runs is on another site from sign-in. Same format as `dataplane_domain`. A subdomain or parent of `dataplane_domain` fails the plan; equal to it is the opt-out. See "Tools domain" below. |
| `workspace_origin` | Exact origin of your workspace UI in the hosted control plane (e.g. `https://acme.app.allodium.io`), the only origin the gateway accepts cross-origin requests from. `https://host[:port]`, no path or trailing slash. `http` is accepted only for `localhost` and `*.localhost`, which browsers treat as loopback, so it cannot serve a real deployment. |
| `tls` | Source of the certificate for `*.<dataplane_domain>` and `*.<tools_domain>`: exactly one of `secret_name` or `cert_manager = { issuer_kind, issuer_name }`. With `secret_name`, its certificate covers both unless `tools_tls_secret_name` is set. See "Domain and TLS" below. |

### Optional

| Name | Default | Description |
|---|---|---|
| `chart_registry` | `ghcr.io/allodium-co/dataplane/charts` | OCI registry + path hosting the published charts, no `oci://` prefix. One value is right for every install; override only to pull from a private mirror. |
| `s3_region` | `us-east-1` | Region the object store expects in signed requests, e.g. `eu-west-1`. Most S3-compatible stores accept the default. Must not be empty or contain whitespace. |
| `storage_credential_mode` | `vended` | How the Trino warehouses get access to table files. `vended`: the warehouses hold no key, and Polaris vends each query credentials scoped to its tables; needs STS AssumeRole on the store. `catalog_only`: for stores without STS (e.g. Cloudflare R2, Backblaze B2), and weaker: Polaris still decides which tables each user can load, but the warehouses read files with the bucket-wide key, so file reads are not scoped. See "Storage credentials" below. |
| `s3_sts_endpoint` | `""` (on AWS `https://sts.<s3_region>.amazonaws.com`, elsewhere STS at `s3_endpoint`) | STS endpoint Polaris calls in `vended` mode, when the store's STS does not answer at `s3_endpoint`. `scheme://host[:port]`, no path. Its host must resolve within `object_store_cidrs`; its port is opened alongside `s3_endpoint`'s. Refused in `catalog_only` mode. |
| `s3_role_arn` | `""` | IAM role Polaris assumes to vend credentials, e.g. `arn:aws:iam::123456789012:role/acme-lakehouse-polaris`. Required on AWS in `vended` mode; the role must read and write the bucket, and `s3_access_key` must be allowed to assume it. Refused in `catalog_only` mode. |
| `catalog_admin_group` | `""` | **Deprecated**, removed in a later release: leave it empty. Grant `catalog:admin` through `idp_mapping.catalog_admin_subjects` or `idp_mapping.role_bindings` instead. Until then this input is still honoured beside that role: when set, the members of this IdP group also administer the catalog (e.g. `lakehouse-admins`). 1-64 characters of letters, digits, `.`, `_` and `-`, starting with a letter or digit; `service_admin`, `ALL`, `trino-catalog-reader` and `spark-catalog-writer` are refused. See "Catalog administrator" below. |
| `drop_with_purge` | `true` | Whether a `DROP TABLE` may purge, which is the only way SQL engines drop a table: it then deletes the table's files. `false` refuses every `DROP TABLE` sent through a warehouse; views can be dropped either way. See "Dropping tables and views" below. |
| `postgres_storage_size` | `50Gi` | Postgres PVC size. |
| `storage_class` | `""` (cluster default) | Kubernetes StorageClass for PVCs: Postgres, the issuer's Valkey AOF volume, the query-log Collector queue and the per-user tool volumes. |
| `storage_namespace` | `allodium-dataplane-storage` | Namespace created for the storage chart (Postgres). A DNS-1123 label; must differ from `compute_namespace` and `issuer_namespace`. |
| `compute_namespace` | `allodium-dataplane-compute` | Namespace created for the compute chart (Polaris, the agent, the auth gateway and your users' Trino warehouses and Spark Connect clusters). A DNS-1123 label; must differ from `storage_namespace` and `issuer_namespace`. |
| `issuer_namespace` | `allodium-dataplane-issuer` | Namespace created for the issuer chart (the in-cluster token issuer, its ES256 signing key and its private-CA JWKS endpoint). A DNS-1123 label; must differ from `compute_namespace` and `storage_namespace`. |
| `issuer_tls_secret_name` | `""` (`tls.secret_name`) | Optional `kubernetes.io/tls` Secret in `issuer_namespace` holding the certificate for `login.<dataplane_domain>` when using customer-managed TLS (`tls.secret_name`). Empty reuses `tls.secret_name`; leave empty with `tls.cert_manager`. |
| `tools_tls_secret_name` | `""` (`tls.secret_name`) | Optional `kubernetes.io/tls` Secret in `compute_namespace` holding the certificate for `*.<tools_domain>` when using customer-managed TLS (`tls.secret_name`). Empty reuses `tls.secret_name`, whose certificate must then cover `*.<tools_domain>` too. Refused with `tls.cert_manager`, which issues one certificate for both, and when `tools_domain` equals `dataplane_domain`. See "Tools domain" below. |
| `issuer_signing_key_secret_name` | `""` (generated in-cluster) | Optional existing Secret in `issuer_namespace` holding the ES256 signing key under `active.pem` (and optional `*.pub.pem` overlap keys during rotation). Empty lets the issuer generate, preserve and rotate `Secret/issuer-signing-keys` in-cluster with zero private keys in Helm releases or Terraform state. See "Issuer signing key custody and rotation" below. |
| `issuer_signing_key_rotation` | `{ enabled = true, schedule = "*/10 * * * *", max_key_age = "2160h", publish_wait = "20m", retire_wait = "75m" }` | Automatic in-cluster ES256 signing key rotation via CronJob for the issuer-managed key (ignored when `issuer_signing_key_secret_name` is set). Set `enabled = false` to disable scheduled rotation while keeping manual `kubectl exec` rotation available. See "Issuer signing key custody and rotation" below. |
| `issuer_image` | `""` (published image) | Image for the in-cluster token issuer, as one full reference, to pull from a mirror or run a local build: `registry.example.com/allodium/issuer@sha256:<digest>`. Empty uses the image published with this chart version (`ghcr.io/allodium-co/dataplane/issuer`). |
| `idp_mapping` | `{}` (fail closed) | Customer-held mapping from upstream IdP groups and subjects to Allodium Polaris groups (`groups`), data-plane roles (`role_bindings.by_group`, `role_bindings.by_subject`), catalog admin subjects (`catalog_admin_subjects`), and service-account bindings (`service_accounts`). Stored in ConfigMap `issuer-idp-mapping` in `issuer_namespace`, outside the agent's Role. Validated at plan time and on issuer load/reload: Allodium group names must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` and cannot be `service_admin`, `ALL`, `trino-catalog-reader`, or `spark-catalog-writer`; roles must come from the data-plane role enum; and `service_accounts` keys must match `svc-<name>` and cannot grant `workspace:admin` or `catalog:admin`. |
| `idp` | `null` | Upstream OIDC identity provider for the in-cluster issuer: `{ issuer, client_id, client_secret_ref = { name, key }, ca_bundle, preset, hosted_domain, subject_claim, username_claim, groups_claim, scopes, egress_cidrs, egress_ports, egress_proxy }`. `client_secret_ref` names an existing Secret in `issuer_namespace` (never defaulted). `preset` is `generic`, `entra`, `okta`, or `google`; `hosted_domain` is required when `preset = "google"`. Requires `egress_cidrs` or `egress_proxy` under default-deny egress. Null leaves interactive sign-in off (endpoints fail closed). |
| `agent_id` | `""` (defaults to `workspace_id`) | Stable identifier for this agent instance; override only when running multiple agent instances against one workspace. |
| `control_plane_ca_bundle` | `""` | PEM CA certificate(s) the reconciler agent trusts for its gRPC connection to `control_plane_endpoint`. It is trusted **in addition to** the system root CAs for that connection, never instead of them, so it only needs the CAs that are not publicly trusted (a private issuer, or a TLS-intercepting proxy's CA). Leave empty when the control plane uses publicly trusted certificates and no proxy intercepts TLS. |
| `spark_enabled` | `false` | Whether your users may run Spark Connect clusters. A data plane runs Spark or has row and column rules, never both: while `true`, the rules API refuses to create a rule. Setting it to `false` stops every running Spark cluster, losing its running jobs. `true` needs `spark_s3_access_key` and `spark_s3_secret_key`. See "Spark or row and column rules" below. |
| `spark_s3_access_key` | `""` | Spark's own access key ID, with read and write access to the bucket. Required when `spark_enabled` is `true`, and must differ from `s3_access_key`. With `spark_enabled = false`, a key set here is Spark's retired key: rules are refused until the object store refuses it. Sensitive. |
| `spark_s3_secret_key` | `""` | Secret access key for `spark_s3_access_key`. Set both or neither. Sensitive. |
| `spark_executor_quota` | `{ pods = 20, cpu = "40", memory = "160Gi" }` | Cap on the Spark executor pods all of your users' Spark Connect clusters hold at once, as `{ pods, cpu, memory }`. It covers the whole data plane, not each cluster. Your users' code in the Spark drivers starts the executors, so the cap bounds the compute it can claim on your cluster and your cloud bill. When it is reached, further executors are refused, and Spark jobs run with fewer executors or wait for running ones to finish, and the cluster's status says the quota is full. A cluster whose single executor needs more CPU or memory than the whole quota is refused, with a status saying so. Spark drivers, Trino warehouses and tool sessions are not counted. Every executor sets its CPU and memory requests equal to its limits. `cpu` and `memory` are Kubernetes quantities, e.g. `"500m"` or `"12.5"` CPU, `"512Mi"` memory; `pods` is a whole number of at least 1. |
| `agent_image` | `{}` (published image) | Image for the agent, as `{ repository, tag }`. An empty field uses the image published with this chart version (`ghcr.io/allodium-co/dataplane/allodium-agent` at the chart's version). Set `repository` to pull from a mirror (e.g. `registry.example.com/allodium/allodium-agent`), without a tag or digest, and `tag` to pin a different version. |
| `spark_image` | `{}` (published image) | Image for the Spark Connect clusters the agent spawns, as `{ repository, tag }`. An empty field uses the image published with this chart version (`ghcr.io/allodium-co/dataplane/spark-connect` at the chart's version). Set `repository` to pull from a mirror (e.g. `registry.example.com/allodium/spark-connect`), without a tag or digest, and `tag` to pin a different version. |
| `tool_images` | `{}` (published images) | Images for the per-user tool sessions the agent starts, keyed by tool (`marimo` is the one tool today), each pinned by digest: `{ marimo = "registry.example.com/allodium/marimo@sha256:<digest>" }`. A tool left out uses the image published with this chart version (`ghcr.io/allodium-co/dataplane/marimo`, pinned by the digest built from the same tag). Tags are refused: the agent's tool catalog accepts digests only. Keys are DNS labels. |
| `tool_gateway_address` | `"ingress-nginx-controller.ingress-nginx.svc.cluster.local:443"` | `host:port` a notebook kernel dials for the gateway's public names (`wh-<id>.<dataplane_domain>`, `catalog.<dataplane_domain>`), sending the real name as SNI and Host: normally the ingress controller's in-cluster Service on 443, since `*.<dataplane_domain>` usually does not resolve inside the cluster. The port must be 443; the module rejects any other (see "Domain and TLS"). Tool pods may reach only `ingress_controller_namespace`, so the Service must run there: a Service name `<service>.<namespace>.svc[.<cluster domain>]` in any other namespace fails the plan. Set this when your controller's Service has another name or namespace, e.g. `my-ingress-controller.kube-system.svc.cluster.local:443`. An IP or another host name is not checked. Empty: the kernel resolves `*.<dataplane_domain>` itself. See "Ingress controller" below. |
| `tool_gateway_ca_bundle` | `""` | PEM CA certificate(s) that signed the certificate for `*.<dataplane_domain>` (see `tls`), needed only when it does not chain to a public root (a private or self-signed issuer). Mounted read-only into the tool containers only, where the notebook kernel trusts it for its calls to the gateway. Public certificates only; a private key is refused. Empty: system roots. |
| `ingress_controller_namespace` | `ingress-nginx` | Namespace your ingress controller's pods run in, e.g. `kube-system` on RKE2. The gateway admits traffic only from it, and tool pods may reach it on 443, so a wrong value drops every browser request. Both rules cover every pod in the namespace, so prefer one that holds only the controller. A DNS-1123 label. See "Ingress controller" below. |
| `ingress_class_name` | `nginx` | IngressClass of the controller that serves the gateway's wildcard Ingress. The Ingress carries ingress-nginx annotations (timeouts, body size), which another controller ignores and needs equivalents for. A DNS subdomain of at most 253 characters. |
| `ingress_trusted_proxy_hops` | `1` | Number of proxies in front of the gateway that each append to `X-Forwarded-For`, the ingress controller included: `1` for ingress-nginx alone, `2` for an L7 load balancer that appends in front of a controller that also appends. The gateway takes the client address that many entries back. A whole number from 1 to 10. See "Ingress controller" below. |
| `cluster_dns` | `{ namespace = "kube-system", pod_labels = [{ "k8s-app" = "kube-dns" }], cidrs = [], ports = [53] }` | The DNS servers that every pod in the compute namespace, and the query-log reader in the storage namespace, may send lookups to, the one destination their default-deny egress opens to all of them: the pods in `namespace` carrying any one of the label sets in `pod_labels`, and the addresses in `cidrs`, on `ports`, the DNS pods' own port (5353 on OpenShift). Setting `pod_labels` replaces the default list. Add NodeLocal DNSCache here when you run it. The list and each label set in it must not be empty; each CIDR must parse; each port is 1-65535. See "Cluster DNS" below. |
| `require_auth` | `false` | Fail closed: when `true`, agent-spawned Trino warehouse and Spark Connect cluster creation both fail unless a JWT identity is configured. This module always passes one, so the switch is a guard on the agent's side. |
| `query_log_exporters` | `{}` | Extra destinations for the query log, as `{ <exporter ID> = <config> }`: each key an OpenTelemetry Collector exporter ID (`type[/name]`, e.g. `splunk_hec/audit`, `otlp_http/siem`) from the contrib distribution, each config passed as given. Add `sending_queue = { enabled = true, storage = "file_storage/queue" }` to queue on disk. No credentials here: reference `query_log_exporter_env` as `$${env:NAME}`. `debug` and `otlp_http/query-log` are refused. Every destination receives your users' query text. See "Query log" below. |
| `query_log_exporter_env` | `[]` | Environment variables for the Collector, each `{ name, secret_name, secret_key }` read from a Secret you create in the compute namespace, so an exporter's credential never lands in a ConfigMap. |
| `query_log_egress` | `[]` | Egress for the Collector to reach those destinations, as `[{ cidrs, ports }]` (TCP). CIDR-only, like the other egress inputs; each entry needs at least one CIDR and one port. Only the Collector gets it. |
| `query_log_metrics_namespaces` | `[]` | Namespaces whose pods may scrape the Collector's own metrics on port 8888, e.g. your Prometheus's. Needed to alert on dropped events. |
| `query_log_queue_size_gib` | `2` | Size of the Collector's disk-queue PVC in GiB, at least 2. Size it for the destination outage you want to ride out. |
| `query_log_storage_class` | `""` (`storage_class`) | StorageClass for the Collector's disk-queue PVC. Empty uses `storage_class`. |
| `query_history_retention_months` | `12` | Months of query history Postgres keeps, a whole number from 1 to 120. A row is kept at least this long and at most about a month longer, from when it was stored. See "Query history" below. |
| `query_log_image` | `""` (published image) | Image for the query-log service and the storage chart's setup and retention Jobs, as one full reference, to pull from a mirror or run a local build: `registry.example.com/allodium/query-log@sha256:<digest>`. Empty uses the image published with this chart version (`ghcr.io/allodium-co/dataplane/query-log`). |
| `allow_rules_without_network_policy_enforcement` | `false` | **Test clusters only.** The gateway refuses to create row filters and column masks while a canary pod that Polaris must not admit can reach it, since that means the cluster does not enforce NetworkPolicy and the rules could be read around. `true` accepts them anyway, for a cluster whose network plugin does not enforce NetworkPolicy (such as kind's kindnet); any pod in the compute namespace can then reach Polaris and every protected table's files. Never set it on a cluster that holds real data. See "Network policies" below. |
| `image_registry_credentials` | `{}` | Pull credentials for registries that require authentication, as `{ <registry> = { username, password } }`, keyed by the registry host with an optional port exactly as it starts an image reference (`registry.example.com`, `registry.example.com:5000`), with no scheme, path or trailing slash. Used for every image the module installs, or the agent starts, from that registry. Stored in Terraform state and in a Secret `image-pull` in each namespace. Sensitive; username and password must not be empty. See "Using a private mirror" below. |
| `updater_namespace` | `allodium-dataplane-updater` | Namespace created for the read-only release verifier, its `Release` CRs, its pinned TUF root ConfigMap, and its `ImageAllowList` resource. Must differ from `compute_namespace`, `storage_namespace`, and `issuer_namespace`. |
| `updater_image` | `""` (the release's image) | Image for the read-only release verifier, as one digest-pinned reference (`repository@sha256:<64 hex>`), to pull from a mirror or run a local build. Empty uses the image built with this module's release. The module in a git checkout is not a release and has no such image, so there this is required: see "Versioning" below. |
| `updater_pinned_root` | `""` (bundled staging root) | Optional JSON-encoded signed TUF root metadata (`signed._type == "root"`). Empty uses `files/staging-root.json`, the published staging root from `https://allodium-co.github.io/releases/staging/metadata/1.root.json`. See "Release verifier" below. |
| `updater_min_sequence` | `1` | Minimum acceptable release sequence number for rollback protection. Whole number >= 1. |
| `update_policy` | `manual` | Which verified releases are promoted: `manual` (only `release_version`), `approve` (every release needs a `ReleaseApproval`), `patch-auto` (a patch such as 1.2.5 to 1.2.6 promotes itself, any other release needs a `ReleaseApproval`), or `auto` (every release promotes itself). Under every policy, a release with an irreversible or contract migration that the install does not have yet needs a `ReleaseApproval`, a lower version than the installed one is never promoted, and a first install takes only `release_version`. The read-only verifier performs no cluster mutations regardless of mode. |
| `updater_soak` | `72h` | How long a patch, or a release that needs approval, waits after it was first verified before it is promoted, as a Go duration. Not applied under `manual` or to a first install. |
| `updater_minor_soak` | `168h` | The same for every other release. |
| `updater_feed_url` | `""` (offline mode) | Optional HTTP(S) base URL of the signed TUF release feed to poll. Empty keeps the verifier offline (allow-list reconciliation and drift scanning only) so customer installs never silently dial staging. See "Release verifier" below. |
| `updater_feed_cidrs` | `[]` (no feed egress) | Optional IPv4/IPv6 CIDRs the release verifier and the release applier may dial to reach `updater_feed_url` under default-deny egress. For the public staging feed, use `https://allodium-co.github.io/releases/staging/egress-cidrs.json`. |
| `updater_channel` | `stable` | Release channel the verifier tracks: `stable`, `beta`, or `dev`. |
| `updater_image_registry` | `""` (`ghcr.io/allodium-co/dataplane`) | Registry and path first-party images are run from, e.g. `registry.example.com/allodium`. Set it when the image inputs name a mirror, so the verifier does not report every mirrored image as a change. |
| `updater_poll_interval` | `5m` | How often the release verifier polls the feed and scans platform namespaces for image drift, as a positive Go duration. |
| `updater_extra_allowed_digests` | `[]` | Optional list of extra `sha256:<64 hex>` image digests written into the `ImageAllowList` resource under `spec.extra`. |

None of these defaults embed a secret — every credential-shaped input has no
default, or an empty one, and is marked sensitive.

## Outputs

| Name | Description |
|---|---|
| `storage_namespace` | Namespace the storage chart is installed into. |
| `compute_namespace` | Namespace the compute chart (and the agent) is installed into. |
| `issuer_namespace` | Namespace the issuer chart (in-cluster token issuer) is installed into. |
| `storage_release_name` | Helm release name for the storage chart. |
| `compute_release_name` | Helm release name for the compute chart. |
| `issuer_release_name` | Helm release name for the issuer chart. |
| `chart_version` | Chart version actually deployed. |
| `updater_namespace` | Namespace the read-only release verifier is installed into. |
| `updater_allowlist_name` | Name of the `ImageAllowList` resource in `updater_namespace` holding the verified image-digest allow-list. |
| `updater_admission_policy_name` | Name of the cluster-scoped audit-mode ValidatingAdmissionPolicy checking platform image digests for this install. |
| `updater_applier_fence_policy_name` | Name of the cluster-scoped enforcing ValidatingAdmissionPolicy fencing mutations by the release applier for this install. |
| `updater_pod_fence_policy_name` | Name of the cluster-scoped audit-mode ValidatingAdmissionPolicy checking every pod in the platform namespaces of this install. |
| `updater_networkpolicy_fence_policy_name` | Name of the cluster-scoped enforcing ValidatingAdmissionPolicy restricting the release applier to pod-to-pod NetworkPolicies of an allowed shape. |
| `updater_state_fence_policy_name` | Name of the cluster-scoped enforcing ValidatingAdmissionPolicy that lets only the release applier write its PlatformState record, and lets nobody delete it while its namespace stays. |

No secret or credential value is exposed as an output.

## Egress

The data plane runs default-deny egress. Only the agent is allowed to dial out
to the CIDR(s) in `control_plane_cidrs` — the IP block your
`control_plane_endpoint` DNS name resolves to (its ingress / load-balancer).
No compute pod and not the query-log reader may reach the control plane.
Instead, the five token verifiers — the auth gateway, Polaris, Trino warehouse
coordinators, Spark Connect drivers and the query-log reader — fetch the
signing key set solely from the in-cluster issuer (`issuer-jwks` in
`issuer_namespace` on TCP 8443), authenticated with the issuer's private CA
(`issuer-jwks-ca-cert`); tool session pods also reach it on TCP 8443 solely for
kernel `/oauth/token` exchanges and refreshes, while workers, executors and the
agent stay blocked from it. Because the NetworkPolicy this module configures for the agent is
CIDR-only, not FQDN-based, an incorrect or stale CIDR in `control_plane_cidrs`
silently blocks the agent from ever registering. Leaving `control_plane_cidrs`
empty falls back to an in-cluster namespace selector, which only works when the
control plane runs in the same cluster — never in a real cross-cluster install.

The Polaris server, the Trino warehouse pods and, while Spark is on, the
Spark Connect drivers and executors may reach the object store, and only at
`object_store_cidrs`, on the port in `s3_endpoint` (443 for `https` and 80
for `http` when it has none) and, when `s3_sts_endpoint` is set, on its port
too. The auth gateway may reach it too, but only while Spark is off and a
retired Spark key is set, to check that key (see "Spark or row and column
rules"). Nothing else in the data plane can reach it: not the agent. List every
address the `s3_endpoint` host resolves to, and the `s3_sts_endpoint` host's
(on AWS, the region's STS endpoint's); a missing or stale CIDR fails every
query that reads or writes a table.

## Storage credentials

`storage_credential_mode` decides how the Trino warehouses read and write
table files.

- `vended` (the default): the warehouses hold no object-store key. For each
  query, Polaris vends short-lived credentials scoped to the tables it
  reads: read-only for a user with `TABLE_READ_DATA`, read-write with write
  privileges. So a user's catalog grants decide which files they can read,
  not only which tables they can load. The warehouses cache no table files
  in this mode, since a cached file would be served without the credentials
  that scope the read, so a coordinator reads a table's metadata files from
  the store on every query, which adds to query planning time. The first
  upgrade to a version without the cache restarts every running warehouse
  in this mode once, and ends the queries running on it. Polaris gets those credentials
  through STS AssumeRole with `s3_access_key`. S3-compatible stores such as
  MinIO, RustFS and Ceph usually answer STS at `s3_endpoint` itself; if
  yours answers elsewhere, set `s3_sts_endpoint`. On AWS, set `s3_role_arn`
  to a role that can read and write the bucket and that `s3_access_key` may
  assume: the module refuses an AWS `s3_endpoint` in this mode without one.
  AWS answers STS only at its own endpoint, so there the module points
  Polaris at `https://sts.<s3_region>.amazonaws.com` unless
  `s3_sts_endpoint` names another; list its addresses in
  `object_store_cidrs`.
- `catalog_only`: for stores without STS, such as Cloudflare R2 or
  Backblaze B2. Polaris still decides which tables each user can load, but
  the warehouses read files with the bucket-wide `s3_access_key`, so file
  reads are not scoped per table or per user. `s3_sts_endpoint` and
  `s3_role_arn` are refused in this mode.

In either mode, no user can point a table at another table's files through
the auth gateway or a warehouse. The gateway forwards a catalog commit
only when it changes table properties other than where the table writes
its files, and the warehouses enable no procedure that adopts existing
files.

The Spark Connect clusters, when `spark_enabled` is true, read and write
files with a bucket-wide key of their own, `spark_s3_access_key`, in both
modes. They never hold `s3_access_key`, so Spark's key can be retired
without touching Polaris.

Polaris reads `s3_access_key` only when it starts, so changing it or
`s3_secret_key` restarts Polaris on its own during the apply, which
interrupts catalog requests for a few seconds. In `catalog_only` mode the
running warehouses read the key only when they start too: stop and start
each from the workspace after the apply.

Where your object store supports it, add a bucket policy that admits
requests only from your cluster's egress addresses. A key copied out of the
data plane is then of no use anywhere else.

Vended credentials last about an hour. Trino renews them near expiry with
the warehouse's own catalog principal, which holds no grants, so a single
read that runs longer than the credentials' lifetime fails rather than
continuing.

The module owns the catalog's storage configuration. Every install and
upgrade writes it again from these inputs, so a mode change reaches an
existing catalog, and a location or setting added to it by hand through
Polaris's management API is replaced. A change Polaris won't make in place,
such as a warehouse location other than the one the catalog was created
with, fails the apply and names the bootstrap Job.

## Spark or row and column rules

A data plane runs Spark Connect clusters or has row and column rules, never
both. `spark_enabled` chooses, and it defaults to `false`: no Spark, and
rules allowed.

Why: every Spark cluster holds Spark's object-store key, which opens the
whole bucket, and a catalog principal that can write every table. Spark runs
your users' code on its driver, and that code can read both. So while Spark
runs, a row filter or column mask stops nobody who can start a Spark job.
Stopping the clusters does not take back a key someone already copied.
That is why turning rules on also needs Spark's key retired at the object
store, and why the data plane checks that itself.

### Spark on

With `spark_enabled = true` (and `spark_s3_access_key` and
`spark_s3_secret_key` set), your users can start Spark Connect clusters. The
rules API refuses to create, change or import a rule, with `409` and the
code `spark_enabled`. Reading, exporting and deleting rules still work.

### Switching Spark off

Setting `spark_enabled = false` and applying:

- The agent stops every running Spark cluster. The jobs running on them are
  lost. It refuses to start new ones.
- The catalog bootstrap Job removes Spark's catalog principal, its roles
  and its credential, in the same apply.
- Polaris stops admitting connections from Spark drivers.

### Starting to use rules

Do these in order:

1. Set `spark_enabled = false`. Keep `spark_s3_access_key` and
   `spark_s3_secret_key` set: with Spark off, they name Spark's retired
   key. Apply.
2. Rotate or delete Spark's key at your object store.
3. Create rules. On each rule write, the auth gateway signs one request to
   the bucket with the retired key. Once the object store refuses the key,
   the gateway accepts the rule.
4. Remove `spark_s3_access_key` and `spark_s3_secret_key` and apply. The
   module deletes the `spark-object-store-credentials` Secret.

The gateway checks the retired key only while it is set here. If you remove
it before the key is dead at the store, the check is skipped and the key
still works.

### What a 409 from the rules API means

| Code | Meaning | What to do |
|---|---|---|
| `spark_enabled` | Spark is on. | Set `spark_enabled = false` and apply. |
| `spark_principal_present` | Polaris still has Spark's catalog principal. | Apply the module with `spark_enabled = false`; the bootstrap Job removes it. |
| `spark_key_live` | The object store still accepts the retired Spark key. A key that authenticates but is denied the bucket counts as live. | Rotate or delete the key at your object store, then try again. |
| `spark_check_failed` | The gateway could not tell: Polaris or the object store did not answer as expected. | Check that the gateway's verifier can reach Polaris and the object store (`object_store_cidrs`), and its logs, then try again. |

The response's detail says the same, and never contains a key.

### Turning Spark back on

Set `spark_enabled = true` with a Spark key and apply. The rules API then
refuses new rules. Existing rules stay, and while any rule exists in any
catalog, Spark clusters refuse to start. Delete every rule first, from the
workspace. A refused cluster shows the same message whatever the reason, so
the control plane never learns whether Spark is off or rules are in use.

### Upgrading from a release where Spark shared `s3_access_key`

Every data plane before this release gave the Spark clusters the shared
`s3_access_key`, so any Spark user could have copied the key Polaris still
uses. This release also turns Spark off unless you set `spark_enabled`.

To leave Spark off, and use rules:

1. Create a new key for Polaris. Set `s3_access_key` and `s3_secret_key` to
   it.
2. Set the old shared key as `spark_s3_access_key` and
   `spark_s3_secret_key`, with `spark_enabled = false`.
3. Apply. Polaris restarts on its own, for a few seconds. In `catalog_only`
   mode, stop and start the running warehouses too.
4. Retire the old key at the object store, and continue from step 2 of
   "Starting to use rules".

To keep Spark:

1. Delete every row filter and column mask first. While any rule exists, no
   Spark cluster starts, and every running one restarts on this upgrade.
2. Create a new key for Polaris and another for Spark. Set `s3_access_key`
   and `s3_secret_key` to Polaris's, `spark_s3_access_key` and
   `spark_s3_secret_key` to Spark's, and `spark_enabled = true`.
3. Apply. Polaris restarts on its own, for a few seconds. In `catalog_only`
   mode, stop and start the running warehouses too. Running Spark clusters
   restart on their own with Spark's new key.
4. Delete the old shared key at the object store.

## Network policies

The compute chart locks its namespace down with NetworkPolicies: default-deny
egress and ingress, with narrow allows. The agent, the Polaris bootstrap Job,
Spark Connect drivers, the auth gateway and the data-plane issuer (in
`issuer_namespace`) may reach the Kubernetes API, and
only at `api_server_cidrs`: the agent to run your workloads and report usage,
the bootstrap Job to store the catalog's credentials in a Secret, a driver to
start its executors, which it may do only within the Spark admission policy,
the gateway to check the identity token each warehouse presents when it
fetches its access rules, which is all its cluster role allows, and the
data-plane issuer to record break-glass Warning Events in `issuer_namespace`,
which is all its namespaced role allows.
NetworkPolicy sees the API server's endpoint address, not the `kubernetes`
Service ClusterIP, so a CIDR that misses the endpoints blocks the agent.

A driver runs your users' code, so whatever `api_server_cidrs` covers on
6443 and 443 is reachable from that code. List the API server endpoint's own
addresses (`/32`, `/128`), not a node or VPC subnet, where an ingress
controller's host port, another cluster's API server or a load balancer could
be listening on the same ports.

On Cilium, if your API server runs on the cluster's own nodes (a
self-managed control plane, kubeadm or kind), Cilium's `policy-cidr-match-mode`
must include `nodes`. By default Cilium treats a node's address as the node
(the `host` and `kube-apiserver` identities), not as a CIDR, so the ipBlock on
`api_server_cidrs` never matches it, and no standard NetworkPolicy rule can
select it. Without the setting, the Polaris bootstrap Job cannot store the
catalog's credentials, the compute release times out and `terraform apply`
fails. The agent then waits for those credentials and never starts. Spark
Connect drivers reach the API server through the same kind of rule, so they
would be denied too. Set it in Cilium's Helm values:

```yaml
policyCIDRMatchMode:
  - nodes
```

That sets `policy-cidr-match-mode: nodes` in the `cilium-config` ConfigMap.
Restart the Cilium agents afterwards
(`kubectl -n kube-system rollout restart daemonset/cilium`). To check the
current setting (it prints `nodes` when set, nothing by default):

```bash
kubectl -n kube-system get configmap cilium-config \
  -o jsonpath='{.data.policy-cidr-match-mode}'
```

The setting applies to every CIDR rule in the cluster, not only this one: a
node's address then matches any ipBlock that covers it. So list addresses,
not node subnets, in `api_server_cidrs`, `object_store_cidrs` and any other
CIDR input, as above.

We tested this on Cilium 1.19 with the API server on a node. Without the
setting, Cilium dropped connections to the API server from the bootstrap Job
and from a pod with the agent's labels ("Policy denied"). With it, the same
install passed. A managed control plane, whose API server runs off your
nodes, does not need it.

Only the pods that read and write table data may reach the object store
(see "Egress" above).

Storage and compute are separate namespaces by design: the compute namespace
runs your users' code, so Postgres lives elsewhere. From the compute
namespace, Postgres admits connections, on 5432, only from the Polaris
server and its schema bootstrap Job, the query-log service and the auth
gateway (for its rules API), and those are the only compute pods allowed
egress to it.

Row filters and column masks depend on these policies being enforced:
they hold only while nothing but the catalog's own clients reaches
Polaris. So the compute chart runs a small canary pod, which Polaris's
policy does not admit and whose own egress to Polaris is open, and the
gateway asks it whether it can connect. While it can, the cluster is not
enforcing NetworkPolicy, and the gateway refuses to create row filters
and column masks. Only the gateway may reach the canary.
`allow_rules_without_network_policy_enforcement` overrides the refusal,
for test clusters only.

Polaris admits connections only from the auth gateway, the Trino warehouse
coordinators (not their workers), the agent's start-up check of the catalog
credentials, the Polaris bootstrap Job and, only while `spark_enabled` is
true, Spark Connect drivers. The gateway may reach the object store only
while Spark is off and a retired Spark key is set, to check that key; at
any other time it has no route there.

The allows around the auth gateway:

- Trino warehouse coordinators admit traffic on Trino's port only from the
  gateway and from warehouse pods (workers register with their coordinator).
  Trino would accept a DPoP-bound token sent without its proof, so the proof
  binding holds only while the gateway is the one way in. Nothing else in the
  namespace can query a coordinator directly.
- Trino workers admit traffic only from warehouse pods.
- The gateway admits traffic only from the ingress controller's namespace
  (`ingress_controller_namespace`, `ingress-nginx` by default), on its
  request port.
- Valkey admits traffic only from the gateway.

The coordinator and Valkey policies are part of the gateway, not of the
namespace lockdown, so they apply even if the chart's own lockdown is turned
off. A NetworkPolicy can't tell one warehouse from another, so any
warehouse's pods can reach any coordinator in the namespace.

The gateway and Valkey talk TLS only, and the gateway verifies Valkey's
certificate against a CA a pre-install/pre-upgrade hook Job generates in-cluster,
in the Secret `gateway-valkey-tls-cert` in the compute namespace. The CA's
private key is never kept. Both certificates last ten years and rotate by
themselves: any upgrade of the compute chart within a year of their expiry
replaces both. To rotate on demand, delete `gateway-valkey-tls-cert` just before
an upgrade: until it runs, neither a Valkey pod nor a gateway pod that has to
start again can, for want of the Secret.

A rotation costs a short outage, never a replay. The hook Job annotates the
Valkey Deployment so Valkey restarts with the new certificate at once, but the
new CA takes a minute or so to reach the running gateway pods. Until it does,
the gateway can't verify Valkey, takes itself out of service, and every request
through it gets a 503, not only those with a DPoP proof. After that, Valkey's
cache is empty, so requests with a DPoP proof get a 503 for one more replay
window.

The certificates are valid from the moment the hook Job generates them, by the
cluster's clock.

## Cluster DNS

DNS is the one destination the default-deny lockdown opens to every pod in
the compute namespace, and only to your cluster's DNS servers, as
`cluster_dns` names them. The query-log reader, the one pod whose egress is
locked down in the storage namespace, gets the same DNS servers; the storage
namespace has no namespace-wide lockdown, so its other pods (Postgres and its
setup and retention Jobs) keep whatever egress your cluster allows. By default that is the pods labelled `k8s-app=kube-dns` in
`kube-system`, the label CoreDNS and kube-dns carry on most distributions, on
port 53. Check yours with:

```bash
kubectl -n kube-system get pods --show-labels
```

NetworkPolicy sees a lookup after the `kube-dns` Service has sent it on to a
DNS pod, so `ports` is the DNS pods' own port, not the Service's. A wrong
value leaves no pod in the data plane able to resolve a name. Set
`cluster_dns` for:

- **NodeLocal DNSCache.** Pods then send their lookups to a cache on their
  own node. Where your CNI sees the cache as pods, as Cilium does with its
  local redirect policy, add their labels beside the cluster DNS pods' own,
  since `pod_labels` replaces the default list:
  `pod_labels = [{ "k8s-app" = "kube-dns" }, { "k8s-app" = "node-local-dns" }]`.
  Where the cache
  runs on the host network at a link-local address (Calico and the like),
  add that address: `cidrs = ["169.254.20.10/32"]`. With kube-proxy in
  iptables mode the cache usually also answers on the `kube-dns` Service's
  ClusterIP, which it skips translation for, so add that address as well
  (`kubectl -n kube-system get svc kube-dns -o jsonpath='{.spec.clusterIP}'`).
- **OpenShift.** Its DNS pods run in `openshift-dns` and listen on 5353:

  ```hcl
  cluster_dns = {
    namespace  = "openshift-dns"
    pod_labels = [{ "dns.operator.openshift.io/daemonset-dns" = "default" }]
    ports      = [5353]
  }
  ```

List exact addresses in `cidrs`: every pod in the data plane, your users'
code included, may reach whatever they cover on `ports`.

### What it does not stop

The lockdown decides where a lookup may go, not which name it asks for.
Your cluster's resolver answers names in the cluster domain itself and
forwards every other name upstream, towards the internet. So code your
users run, in notebooks and on Spark Connect drivers and executors, can
carry data out of your cluster encoded in the names it looks up, under a
domain whose name servers someone else runs. Default-deny egress does not
stop this, and NetworkPolicy cannot filter names. The module does not close
it. You can, with either of:

- **A CNI with DNS-aware policy.** On Cilium, for example, a
  CiliumNetworkPolicy that selects the pods labelled `app: tool-session`
  (notebooks), `app: spark-cluster` (Spark drivers) and
  `spark-role: executor` (Spark executors) in `compute_namespace`, and
  allows them DNS to your DNS pods only for names under your cluster domain
  (`*.cluster.local` by default) and the exact host names those pods need:
  your object store's (`s3_endpoint`'s host); and for notebooks, the gateway's
  names, when `tool_gateway_address` is empty or names a host outside the
  cluster domain. List exact names, never a wildcard under a domain someone else
  answers for. Watch the lookups these pods make before you narrow them: a
  name you leave out fails every connection that needs it. As we read
  Cilium's documentation, a DNS rule filters names only when no other rule
  admits the same pods to the DNS port without one, and the data plane's own
  NetworkPolicy admits every pod to the DNS servers on `ports` that way.
  Check your CNI's documentation for how its DNS-aware rules combine with
  that policy, and test that a name you did not list fails, before you rely
  on one.
- **A resolver that does not forward**: one that answers the cluster domain
  and the names above, and nothing else. Your pods use the cluster's
  resolver, so this applies to every workload on the cluster, and suits one
  that runs little besides the data plane.

## Query log

Every query a Trino warehouse finishes, successful or failed, is recorded as
one OpenTelemetry log record. The agent configures each warehouse
coordinator to post Trino's query-completed event to an OpenTelemetry
Collector in the compute namespace; the agent itself never receives an
event. The module always installs the Collector, so every query is recorded.

**What a record holds:** the query text, the user, the warehouse ID, the
catalog and schema, the statement type, the query ID, state, start and end
time, the error type, code and message of a failed query, the rows returned,
the rows and bytes read and written, and the tables read (the first 64, with
a flag when there were more) and written. **What it doesn't:** query results,
never; the record's body is emptied, so the query plan and Trino's other
statistics aren't kept either. Queries run in Spark Connect clusters are not
recorded yet.

**Where it goes by default:** nowhere outside your cluster, and never to
Allodium. The Collector has two exporters of its own: the query-log service,
which stores each record in the data plane's Postgres (see "Query history"
below), and `debug`, which writes the number of records it handled to the
Collector's own pod log, never their content.

The Collector accepts events without authentication, so only warehouse
coordinators may reach its event port: a pod that could reach it could forge
records. Like the coordinator and Valkey policies, this one applies even if
the chart's own lockdown is turned off. The Collector itself may reach DNS,
the compute namespace and the destinations you open with
`query_log_egress`, nothing else.

### Sending it somewhere

Query text is your users' data, so a destination is your choice. Adding one
takes three inputs: the exporter (`query_log_exporters`), its credential from
a Secret you create in the compute namespace (`query_log_exporter_env`), and
the egress the data plane's default-deny policy needs to reach it
(`query_log_egress`, CIDR-only like the module's other egress inputs). For a
Splunk HTTP Event Collector, for example:

```hcl
module "data_plane" {
  # ...

  query_log_exporters = {
    "splunk_hec/audit" = {
      endpoint      = "https://splunk.example.com:8088/services/collector"
      token         = "$${env:SPLUNK_HEC_TOKEN}"
      sending_queue = { enabled = true, storage = "file_storage/queue", sizer = "bytes", queue_size = 268435456, block_on_overflow = true }
    }
  }
  query_log_exporter_env = [
    { name = "SPLUNK_HEC_TOKEN", secret_name = "splunk-hec", secret_key = "token" },
  ]
  query_log_egress = [
    { cidrs = ["198.51.100.20/32"], ports = [8088] },
  ]
}
```

- The exporter ID is `type[/name]`, and the type must be an exporter in the
  `opentelemetry-collector-contrib` distribution (`otlp_http`, `splunk_hec`,
  `elasticsearch`, ...). The config is passed to the Collector as given.
- The Collector expands `${env:NAME}` when it starts. In HCL the `$` is
  doubled, as above, so Terraform passes it through instead of interpolating
  it. The config lands in a ConfigMap, so a credential never goes in it
  directly.
- The `splunk-hec` Secret is yours: create it in the compute namespace
  before the apply (for example with a `kubernetes_secret` in your own root
  module). The module neither creates nor reads it, and the Collector's pod
  doesn't start without it.
- The `sending_queue` line queues the exporter's records on the Collector's
  disk, up to `queue_size` bytes, and holds back new events rather than
  dropping them when full, like the chart's own exporters. Leave it out and
  records waiting for the destination are held in memory and lost when the
  Collector restarts. Keep `sizer = "bytes"`: without it the queue counts
  requests, and its disk use has no bound. Every queue shares the one PVC,
  and the chart's own two exporters may fill three quarters of it, so your
  exporters' `queue_size` together must fit in the remaining quarter.

### The disk queue

Records an exporter hasn't delivered yet wait in a queue on a
PersistentVolumeClaim, `query-log-collector-queue` (`query_log_queue_size_gib`,
2 GiB by default, on `query_log_storage_class` or else `storage_class`), so a
Collector restart or a destination outage doesn't lose them. The chart's
own exporters each queue up to three eighths of it, measured in bytes, so
long queries fill it only as fast as their size. A full queue
doesn't drop a record: the Collector stops answering Trino until there is
room, and Trino retries, for about five minutes, then drops the event (see
below). Size the PVC for the outage you want to ride out. The PVC belongs to
the compute release, so destroying the module deletes it, and any record
still in it. Its StorageClass and size are fixed once it exists: changing
`query_log_storage_class` or `storage_class`, or shrinking
`query_log_queue_size_gib`, fails the next apply, and growing it needs a
StorageClass with `allowVolumeExpansion`.

The first upgrade to a version with the query log restarts every running
warehouse once, onto a coordinator that sends its queries to the Collector,
and ends the queries running on it.

An event still waiting in a coordinator's retries is lost when that
coordinator stops, with its warehouse or on a restart; nothing counts it.

When one destination refuses a record that another already took, Trino gets
an error and posts the event again, so a destination can see the same query
twice. Deduplicate on `trino.query.id`.

### Query history

The query-log service, in the compute namespace, stores each query the
Collector sends it as one row of the table `query_log.records`, in the
database `query_history` of the data plane's Postgres. It receives records
only from the Collector, which alone may reach its port, and connects to
Postgres as an insert-only role; no user credential or token reaches
Postgres.

Browsers read the history back through the auth gateway from the query-log
reader, `deployment/query-log-reader` in the storage namespace, beside
Postgres. It connects as a role that may only read, and checks every
request's access token against the same in-cluster issuer, audience and
internal JWKS endpoint as the gateway. Only the gateway may reach it, and it
may reach only Postgres, DNS and the in-cluster issuer (`issuer-jwks` in
`issuer_namespace`, TCP 8443). It runs in the
storage namespace so the compute namespace, where the agent and your users'
code run, holds only the insert-only role's credential, never one that can
read the history.

**Roles.** The storage chart's setup Job, the only thing that connects as the
admin `pgadmin`, creates these roles, none of them a superuser, and sets the
passwords of those that log in from the Secrets this module generates:

| Role | May |
|---|---|
| `query_log_writer` | Connect to `query_history` and insert into `query_log.records`; nothing else, not even read it. The query-log service connects as it. |
| `query_log_reader` | Connect to `query_history` and read `query_log.records`. The query-log reader, in the storage namespace, connects as it. |
| `query_log_maintainer` | Owns `query_history`, its `query_log` schema, the table and its partitions; creates and drops partitions. The retention CronJob connects as it. |
| `polaris` | Owns `polaris_db` and everything in it. Polaris connects as it. |
| `access_rules_owner` | Owns `access_rules`, the database of the catalogs' row filters and column masks, its tables and the trigger that records every change. Cannot log in. |
| `access_rules_verifier` | Connect to `access_rules`, read and change rules, and read their history; never write, change or delete a history row, which the trigger writes with who made the change and when. The gateway's verifier, in the compute namespace, connects as it to serve the rules API. |

**Polaris no longer connects as the superuser.** It connects as `polaris`.
The first upgrade to a version with the query history moves `polaris_db`
and every object in it from `pgadmin` to `polaris`, once, then restarts
Polaris once onto its new role.

**Every database loses `PUBLIC`'s CONNECT.** The setup Job revokes it on
every database that allows connections, so each role reaches only its own
database. A role of your own that relied on `PUBLIC` to connect, rather
than a grant of its own, can no longer connect: grant it `CONNECT` on its
database explicitly.

**Retention.** Rows go into one partition per calendar month (UTC) of when
they were stored, and a daily CronJob drops a month's partition whole once
all of it is older than `query_history_retention_months` (12 by default, at
most 120). So a row is kept at least that many months and at most about one
more, counted from when it was stored, not from when its query ran: a record
the Collector delivers late still lands in a partition that is kept. Nothing
else deletes rows. Lowering the input deletes data during that apply: the
storage release's setup Job runs retention as part of the upgrade, so going
from 12 to 3 drops the nine oldest months' partitions before the apply
finishes. Raise it before history you want to keep falls out of the new
period, never after.

**At-least-once.** The service commits each batch before it answers the
Collector, and the Collector retries a batch it got no answer for, from its
disk queue, so the same record can arrive twice. The table keeps one row per
query all the same: a record identical to a stored one (the same
`query_id`, `warehouse_id`, query text, user, state, and start and end
times) is skipped, in whichever monthly partition the first copy is.
Records without a `query_id` are all kept. A trigger on the table does the
check, running as `query_log_maintainer`, so `query_log_writer` stays
insert-only. Once retention has dropped a query's partition, a late copy of
it would be stored again.

**Rotating a password.** Each role's password is generated inside the cluster
and never enters Terraform state. To rotate one, delete its Secret in the
storage namespace (`polaris-db-password`, `query-log-writer-password`,
`query-log-reader-password`, `query-log-maintainer-password` or
`access-rules-verifier-password`), upgrade the storage release (for example
with `helm upgrade --reuse-values` or `terraform apply -replace='module.data_plane.helm_release.pl_storage'` — or on the next chart upgrade), and restart the workload that reads it at start:

```bash
kubectl -n <storage-namespace> delete secret query-log-writer-password
helm upgrade allodium-dataplane-storage ... --reuse-values
kubectl -n <compute-namespace> rollout restart deployment/query-log
```

The storage release's pre-upgrade hook creates a fresh password in the storage
Secret and syncs the matching Secret in the compute namespace (for `polaris`,
`query_log_writer` and `access_rules_verifier`), and its post-upgrade setup
Job sets the new password on the Postgres role. Restart `deployment/polaris`
for `polaris-db-password`, `deployment/query-log` for
`query-log-writer-password`, or `deployment/query-log-reader` in the storage
namespace for `query-log-reader-password`. The retention CronJob picks up
`query-log-maintainer-password` on its next run, and the gateway reads
`access-rules-verifier-password` on every new connection without a restart.

### Alerting on dropped events

Trino retries an event the Collector doesn't accept for about five minutes
(10 retries, with an exponential backoff capped at one minute) and then drops
it. So a Collector that is down for longer than that loses queries, and so
does one whose queue stays full that long. Alert on both.

The Collector serves its own metrics at port 8888, port name `metrics`, on
its pods (label `app.kubernetes.io/name: query-log-collector`) and its
Service, `query-log-collector`. Only the namespaces in
`query_log_metrics_namespaces` may scrape them, so add your Prometheus's.
These metrics are the Collector's health, not records: they carry no query
data.

| Metric | Means |
|---|---|
| `otelcol_receiver_refused_log_records{receiver="webhook_event/trino"}` | Events the Collector refused: a malformed body, or the memory limiter under load. Trino retries them, then drops them. |
| `otelcol_exporter_enqueue_failed_log_records` | Records that couldn't enter an exporter's queue: dropped. An exporter without `block_on_overflow` drops here when its queue is full. |
| `otelcol_exporter_send_failed_log_records` | Records an exporter failed to send. |
| `otelcol_exporter_queue_size`, `otelcol_exporter_queue_capacity` | How full each exporter's queue is, and how much it holds. |

The counters have no `_total` suffix. The module doesn't install any alert:
your monitoring stack is yours. With the Prometheus Operator, a PodMonitor
and a PrometheusRule like these cover it (replace `monitoring` with your
Prometheus's namespace and `allodium-dataplane-compute` with
`compute_namespace`). Any dropped event is an incident, so that alert is
critical:

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PodMonitor
metadata:
  name: query-log-collector
  namespace: monitoring
spec:
  namespaceSelector:
    matchNames: [allodium-dataplane-compute]
  selector:
    matchLabels:
      app.kubernetes.io/name: query-log-collector
  podMetricsEndpoints:
    - port: metrics
---
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  name: allodium-query-log
  namespace: monitoring
spec:
  groups:
    - name: allodium-query-log
      rules:
        - alert: QueryLogEventsDropped
          expr: |
            sum by (namespace) (increase(otelcol_receiver_refused_log_records{namespace="allodium-dataplane-compute", receiver="webhook_event/trino"}[5m])) > 0
            or
            sum by (namespace) (increase(otelcol_exporter_enqueue_failed_log_records{namespace="allodium-dataplane-compute"}[5m])) > 0
          labels:
            severity: critical
          annotations:
            summary: The query log refused or dropped events; finished queries may be missing from it.
        - alert: QueryLogExportFailing
          expr: |
            sum by (namespace, exporter) (rate(otelcol_exporter_send_failed_log_records{namespace="allodium-dataplane-compute"}[5m])) > 0
          for: 10m
          labels:
            severity: warning
          annotations:
            summary: "Query-log exporter {{ $labels.exporter }} has failed to send records for 10 minutes; they wait in its queue."
        - alert: QueryLogQueueFilling
          expr: |
            max by (namespace, exporter) (otelcol_exporter_queue_size{namespace="allodium-dataplane-compute"})
              / max by (namespace, exporter) (otelcol_exporter_queue_capacity{namespace="allodium-dataplane-compute"})
              > 0.8
          for: 10m
          labels:
            severity: warning
          annotations:
            summary: "Query-log exporter {{ $labels.exporter }}'s queue is over 80% full; once it is full, Trino's events wait and are dropped after about five minutes."
        - alert: QueryLogCollectorDown
          expr: |
            up{namespace="allodium-dataplane-compute", pod=~"query-log-collector-.*"} == 0
            or
            absent(up{namespace="allodium-dataplane-compute", pod=~"query-log-collector-.*"})
          for: 2m
          labels:
            severity: critical
          annotations:
            summary: The query-log Collector is down; Trino drops events it can't deliver after about five minutes.
```

`absent` also fires while no Collector pod is scraped at all, such as while
its pod is Pending on its volume.

## Domain and TLS

Your browser reaches each data-plane service directly at
`https://<name>.<dataplane_domain>`, and each notebook at
`https://t-<id>.<tools_domain>` (see "Tools domain" below), so the data plane
needs wildcard certificates for `*.<dataplane_domain>` and
`*.<tools_domain>`. TLS is mandatory: there is no plaintext option. Provide
the certificate in one of two ways through `tls`:

- `secret_name`: an existing `kubernetes.io/tls` Secret in the compute
  namespace (`compute_namespace`) that holds a certificate (and key)
  for `*.<dataplane_domain>` and `*.<tools_domain>`. You create and rotate
  it. To keep the two in separate certificates, put the one for
  `*.<tools_domain>` in a second Secret in the same namespace and name it in
  `tools_tls_secret_name`.
- `cert_manager`: the name and kind (`ClusterIssuer`, the default, or
  `Issuer`) of a cert-manager issuer in your cluster that issues one
  certificate for both. An ACME issuer such as Let's Encrypt issues
  wildcards only through a DNS-01 solver, which must be able to answer for
  both domains.

```hcl
tls = { secret_name = "lakehouse-tls" }
# or
tls = { cert_manager = { issuer_kind = "ClusterIssuer", issuer_name = "letsencrypt" } }
```

Point DNS for `*.<dataplane_domain>` and `*.<tools_domain>` at your
cluster's ingress. The gateway's wildcard Ingress serves every name under
both domains with these certificates. `workspace_origin` is the only origin
it accepts cross-origin browser requests from.

**The domain is served on port 443 only.** Point it at an ingress that
listens on 443, not on 8443 or a NodePort. The workspace and the data
plane build every data-plane URL as `https://<name>.<dataplane_domain>` with
no port: the workspace's links into notebooks, its Content-Security-Policy,
the IdP redirect URI for a notebook kernel's sign-in, and the DPoP proofs
that bind a token to a URL. The gateway ignores the port a request arrives
on, and on a notebook's host it requires a state-changing request's or a
websocket's `Origin` to be exactly `https://<host>`, and redirects there
after sign-in. An ingress on another port fails closed: such requests get a
403 and the sign-in redirect lands on 443. The port is never taken from the
request, because cookies are not isolated by port: a page on another port of
a notebook's host would carry its session cookie. `tool_gateway_address`, the
in-cluster address notebook kernels dial for the gateway, must use 443 as
well, and the module rejects any other port.

## Tools domain

Notebooks, and every other tool your users open from the workspace, are
served under their own domain, `tools_domain`: each session at
`t-<id>.<tools_domain>`, its kernel's sign-in at `k-<id>.<tools_domain>`
and `tools-callback.<tools_domain>`. Everything else stays under
`dataplane_domain`: the warehouses (`wh-<id>`), the catalog, the query log
and sign-in (`login`).

**Why.** A notebook page runs JavaScript from your users' content: cell
outputs, widgets and the libraries they load. Browsers group hosts into
sites by registrable domain, the part of a name bought from a registrar or
defined by your internal DNS (`acme.com`, `acme.internal`), and share
cookies and `SameSite` decisions, and sometimes a process, across a site.
A separate registrable domain keeps that script on a different site from
sign-in, so nothing it does in the browser can reach sign-in's cookies or
pages through being same-site.

**What you need.** A second wildcard DNS record, `*.<tools_domain>`,
pointing at the same ingress, and a certificate for it (see "Domain and
TLS" above): one certificate covering both wildcards, or a second Secret in
`tools_tls_secret_name`. With an ACME issuer, wildcards need DNS-01 for the
second domain too. On internal DNS a second domain costs nothing:
`acme-tools.internal` is a different site from `acme.internal`, so
`lakehouse.acme-tools.internal` beside `lakehouse.acme.internal` works.

**What is the same site, and refused or not.** The site is the registrable
domain, not the whole name:

- A subdomain or parent of `dataplane_domain`, such as
  `tools.lakehouse.acme.com` beside `lakehouse.acme.com`, is the **same**
  site. The plan refuses it.
- A sibling under the same registrable domain, such as `tools.acme.com`
  beside `lakehouse.acme.com`, is the same site too. Telling it apart needs
  the Public Suffix List, so the plan **cannot** refuse it: choose a
  different registrable domain yourself, such as `acme-tools.com`.

Two protections hold whatever the domain: every session cookie the gateway
sets is a `__Host-` cookie, bound to its exact host, and a notebook host
accepts a state-changing request or a websocket only when its `Origin` is
exactly `https://<that host>`. The tools domain is what keeps notebook
script off sign-in's site on top of those.

**Opting out.** Setting `tools_domain = dataplane_domain` serves notebooks
beside sign-in, under the one wildcard certificate for
`*.<dataplane_domain>`. It is accepted, so an install that can't get a
second domain still works, but by taking it you accept that:

- notebook JavaScript can break sign-in for that browser, by filling the
  cookie jar the two hosts then share, until the browser evicts sign-in's
  cookies or sends more cookie data than sign-in accepts;
- a notebook page can share a browser process with sign-in: browsers
  isolate processes by site, so only that boundary would keep a browser bug
  or a side channel in notebook script from reading sign-in's pages;
- a cookie that isn't `__Host-`, on any host under the domain, has no second
  line of defence against notebook script that sets or overwrites it;
- notebooks become same-site with any management console served under the
  data-plane domain in future, and that console then has to defend against
  them.

To leave the opt-out, add the DNS record and certificate for the new
domain first, then set `tools_domain` to it and apply. Notebook sessions
already running keep their old origin and stop working until they are
stopped and started again, so ask users to restart open notebooks, or
switch when none are running. The same holds for any later change to
`tools_domain`.

## Break-glass sign-in

When your upstream OIDC identity provider is unavailable or misconfigured, or
`idp_mapping` locks administrators out, recover data-plane access using your
Kubernetes cluster credentials alone. **There is no vendor recovery path**:
Allodium cannot mint a break-glass link or bypass your data-plane issuer.

### Minting a single-use link

Run the command inside the issuer Deployment (requires `pods/exec` RBAC in
`issuer_namespace`):

```bash
kubectl exec -n <issuer_namespace> deploy/issuer -- \
  issuer break-glass --operator <name> --reason "<text>"
```

The command talks only to the issuer pod's loopback-only admin listener
(`127.0.0.1:8082`) and prints a single-use URL on
`https://login.<dataplane_domain>/break-glass?token=<secret>`:

- **Single use and 15-minute expiry.** The token hash is stored in the issuer's
  Valkey with a 15-minute TTL and consumed atomically (`GETDEL`) on the first
  redemption attempt. A second attempt or an expired link is refused.
- **Reuses the normal token flow.** Redeeming the link skips only the upstream
  IdP leg and completes the standard OAuth 2.0 PKCE (`S256`) + DPoP redirect to
  `<workspace_origin>/auth/dataplane/callback`, yielding an authorization code
  exchanged at `POST /oauth/token`.
- **Reserved identity.** Tokens carry `sub` and `preferred_username` set to
  `break-glass:<invocation_id>`. The issuer refuses any upstream IdP ID token
  whose subject starts with `break-glass:`.
- **Fixed human roles, no mapping lookup.** Break-glass tokens carry every human
  data-plane role (`workspace:admin`, `workspace:viewer`, `compute:manager`,
  `compute:monitor`, `compute:user`, `spark:user`, `catalog:admin`), bypassing
  `idp_mapping` so a broken mapping cannot block recovery. Break-glass sessions
  cannot mint notebook kernel or service-account tokens.
- **Hard 1-hour session cap.** Access tokens live for 5 minutes with rotating
  DPoP-bound refresh tokens, capped at 1 hour from link redemption. Refresh
  never extends the cap, and access token `exp` is clamped to it. To continue
  after an hour, run `issuer break-glass` again for a new audited invocation.

### Audit records

Every minting, redemption and refusal (including a refused upstream
`break-glass:` subject) emits three independent records. The link's secret is
never written to any log, Event or error response:

1. **Structured JSON audit log on stdout** (`kubectl logs -n <issuer_namespace> deploy/issuer`):
   a `WARN` JSON record with `audit: "break_glass"`, `action` (`minted`,
   `redeemed` or `refused`), `invocation_id`, `subject`, `operator`, `reason`,
   `roles`, `expires_at`, `redeeming_addr` and (on refusal) `refusal_reason`.
2. **Kubernetes Warning Event** in `issuer_namespace` attached to
   `Deployment/issuer` (`kubectl get events -n <issuer_namespace> --field-selector type=Warning`),
   with reason `BreakGlassMinted`, `BreakGlassRedeemed` or `BreakGlassRefused`.
   Minting and redemption emit one Event per occurrence; refusal Events are
   rate-limited to at most one per minute (carrying the aggregated count) so
   unauthenticated traffic to `login.<dataplane_domain>` cannot flood the
   Kubernetes API, while every refusal still writes its JSON stdout record and
   increments the metric. The issuer's `ServiceAccount` (`issuer`) holds a
   namespaced Role (`issuer-event-writer`) permitting only `create` on `events`
   in `issuer_namespace`.
3. **Prometheus counter** on the issuer's `:8081/metrics` endpoint:
   `allodium_issuer_break_glass_events_total{action="minted"|"redeemed"|"refused"}`.
   Alert on any increase of this counter (and on Kubernetes API server audit
   logs for `pods/exec` in `issuer_namespace`).

Recovery through a browser UI without vendor involvement is not part of the
hosted workspace UI (which signs in through Allodium's realm); it arrives with
the in-cluster data-plane console using the same break-glass link unchanged.

## Ingress controller

The gateway's wildcard Ingress is served by an ingress controller you run;
the module doesn't install one. It needs:

- **TLS for `*.<dataplane_domain>` and `*.<tools_domain>`.** The controller
  terminates TLS on port 443 with the certificate from `tls` (and
  `tools_tls_secret_name`, when set), which the Ingress names.
- **`X-Forwarded-Proto: https`** on every request it forwards to the
  gateway. Trino builds the `nextUri` it hands the browser, the URL the
  browser fetches each query's next page of results from, from that header;
  without it, the browser is sent `http://` URLs it won't fetch from an
  `https` page. ingress-nginx sets it by default. The gateway passes it on
  as it arrives, so it must be the controller's, not the client's.
- **The client's source address, and the number of proxies that report
  it.** The gateway takes the client address from `X-Forwarded-For`,
  `ingress_trusted_proxy_hops` entries back from the peer that connected
  (default `1`: the ingress controller alone reports the address it
  received the request from, last in the header, as ingress-nginx does),
  and records it in its decisions and access
  log. Count every proxy that appends, the controller included: an L7 load
  balancer that appends in front of a controller that also appends is `2`.
  Too low a count records a proxy as every client; too high lets a client
  choose its own address. The source address must also survive every load
  balancer up to the controller, or every client appears as a load-balancer
  or node address (the access log's `downstream_remote_address`, with the
  connecting peer in `downstream_direct_remote_address`):
  - An AWS NLB with IP targets needs client IP preservation, or PROXY
    protocol v2 with the controller configured to read it.
  - A passthrough `LoadBalancer` Service in front of the controller needs
    `externalTrafficPolicy: Local`.
  - An L7 load balancer in front of ingress-nginx needs ingress-nginx's
    `use-forwarded-headers`, with `proxy-real-ip-cidr` narrowed to the load
    balancer's addresses: its default, `0.0.0.0/0`, lets any client set
    `X-Forwarded-For`. ingress-nginx then forwards only the client address
    it read, so the count stays `1` unless its
    `compute-full-forwarded-for` is on.
  - Through AWS PrivateLink every client appears as the NLB.

  The client address and scheme are trustworthy only with the data plane's
  default-deny policies enforced: the gateway then admits traffic only from
  `ingress_controller_namespace`, and takes both from whatever connects. A
  hop count cannot tell the controller from another pod that connects
  directly, so with the policies off, or on a CNI that doesn't enforce
  them, any pod that reaches the gateway can set its own client address
  and scheme. Every pod in that namespace is trusted like the controller
  (see below).
- **Its namespace and class**, in `ingress_controller_namespace` (default
  `ingress-nginx`) and `ingress_class_name` (default `nginx`). Under the
  data plane's default-deny policies the gateway admits traffic only from
  that namespace, so a wrong one drops every browser request.
- **Equivalents of the Ingress's annotations** on a controller other than
  ingress-nginx. The Ingress carries ingress-nginx's annotations for request
  timeouts and body size, whatever its class; another controller ignores
  them, so configure the same on it.

Notebook kernels in tool sessions reach the gateway through the same
controller, at `tool_gateway_address`, and tool pods may connect only to
`ingress_controller_namespace`. So when you change the namespace, point
`tool_gateway_address` at the controller's Service in it. When its host is
an in-cluster Service name, `<service>.<namespace>.svc[.<cluster domain>]`,
the plan fails unless that namespace is `ingress_controller_namespace`; an
IP or any other host name can't be checked. For a controller in
`kube-system` (where RKE2 runs its own), for example:

```hcl
ingress_controller_namespace = "kube-system"
tool_gateway_address         = "my-ingress-controller.kube-system.svc.cluster.local:443"
```

Some distributions run the controller on host ports with no Service in
front of it (RKE2 does by default). Then create a ClusterIP Service for the
controller pods on 443 in that namespace and name it here, or set
`tool_gateway_address = ""` when `*.<dataplane_domain>` resolves inside the
cluster.

Both of those NetworkPolicy rules select the whole namespace, not the
controller's pods: the gateway admits traffic from every pod in it, and tool
pods, which run your users' notebook code, may connect to every pod in it on
443. So prefer a namespace that holds only the ingress controller, as the
default `ingress-nginx` does. In a shared namespace such as `kube-system`,
notebook code can also reach anything else there that listens on 443.

## Using a private mirror

To pull Allodium's images from a registry of your own, copy them there and
point the image inputs at it:

- `agent_image`: the agent.
- `spark_image`: the Spark Connect clusters the agent starts.
- `tool_images`: the tool sessions the agent starts, each pinned by digest.
- `query_log_image`: the query-log service, and the storage chart's setup
  Job, retention CronJob and query-log reader.

When the registry requires authentication, also set
`image_registry_credentials`, keyed by the registry exactly as it starts the
image references:

```hcl
agent_image     = { repository = "registry.example.com/allodium/allodium-agent" }
spark_image     = { repository = "registry.example.com/allodium/spark-connect" }
tool_images     = { marimo = "registry.example.com/allodium/marimo@sha256:<digest>" }
query_log_image = "registry.example.com/allodium/query-log@sha256:<digest>"

image_registry_credentials = {
  "registry.example.com" = { username = "allodium-pull", password = var.registry_token }
}
```

The module then creates a `kubernetes.io/dockerconfigjson` Secret named
`image-pull` in each namespace and gives it to every pod that runs one of
these images; the agent hands it on to the Trino, Spark and tool pods it
starts. The credentials are stored in Terraform state and in those two
Secrets, so use a token that can only pull. They stay in your cluster: the
control plane never receives them.

The other images the data plane runs, such as Polaris, Postgres, Trino,
Envoy, Valkey and the OpenTelemetry Collector, come from their public
registries, and these inputs don't repoint them. The charts themselves come
from `chart_registry`; Terraform's Helm provider pulls them, so credentials
for a private chart registry go in that provider's configuration, not here.

## Catalog administrator

What each user can see and do in the catalog is decided by Polaris RBAC.
Polaris starts with no role for your users, so the platform role
`catalog:admin` makes its holders administer the catalog from the first
install, like a Databricks metastore admin. Grant it to a user in the
accounts app. It reaches the data plane in the user's access token, in the
`allodium_roles` claim the gateway and Polaris already verify, and nothing
about the catalog is sent back to the control plane.

On every install and upgrade the Polaris bootstrap Job makes sure that:

- a Polaris principal role named exactly `catalog:admin` exists, with the
  property `allodium.platform-role=catalog:admin`. If a principal role of
  that name already exists without the property, the Job fails rather than
  hand that role's grants to every holder: check its grants, then delete it
  or mark it yourself. No IdP group's role can take the name, since group
  names have no colon.
- that principal role holds the catalog's `catalog_admin` catalog role.
  `catalog_admin` can create and drop namespaces and tables, read and write
  them, and grant privileges on the catalog to catalog roles and catalog
  roles to existing principal roles.

The auth gateway assigns the `catalog:admin` principal role to a user whose
token carries `catalog:admin`, and revokes it from a user whose workspace
token (every signed-in user's names `workspace:viewer`) does not; it never
creates or deletes the role itself. A notebook kernel's token carries at most
a compute role, so it leaves the assignment as it is, and Polaris never
activates the role for it. A user granted the
role in the accounts app gets it at their first request after signing in
again, once their new token carries it, and a user whose role is revoked
loses it the same way. Polaris activates the role only for a token that
carries `catalog:admin`.

Catalog administrators administer the catalog, not Polaris: they cannot
create principals. The only principal roles they can create are the ones
that stand for IdP groups, through the gateway's `/api/allodium/v1/groups`:
each is created with the property `allodium.idp-group=true` and no grants,
so administrators can then grant it catalog roles. A name already taken by a
principal role without that property is refused, never marked. The gateway
creates each user's principal when the user signs in.

### The deprecated `catalog_admin_group`

`catalog_admin_group` is the earlier way to name the catalog's
administrators: one IdP group. It is still honoured beside `catalog:admin`
and will be removed in a later release, so list catalog administrators in
`idp_mapping.catalog_admin_subjects` (or grant `catalog:admin` via
`idp_mapping.role_bindings`) and then leave `catalog_admin_group` empty, its
default. While it is set, the bootstrap Job also makes sure that:

- a Polaris principal role named exactly `catalog_admin_group` exists, with
  the property `allodium.idp-group=true`. The auth gateway gives a signed-in
  user every principal role with that property whose name is in the
  `groups` claim of the user's access token, so members of the group get
  this role. If a principal role of that name already exists without the
  property, the Job fails rather than hand that role's grants to the group:
  mark it yourself, or choose another group.
- that principal role holds the catalog's `catalog_admin` catalog role.

The gateway assigns that role to the group's members on their next request
after the Job has marked it: a replica that has not yet seen it marked
finds out when it goes to create the group's role and Polaris reports that
a marked one exists.

The Job never revokes or deletes a group's role. When you change or clear
`catalog_admin_group`, the old group keeps its role until you delete its
principal role through the Polaris management API
(`DELETE /api/management/v1/principal-roles/<old group>`) as Polaris's root
principal: port-forward the `polaris` Service in the compute namespace and
use the root credential in the `polaris-catalog-credentials` Secret.

An apply that fails with `job is failed: <compute namespace>/polaris-bootstrap-<version>`,
with `-r<revision>` after the version on an upgrade, means this Job failed.
`kubectl logs -n <compute namespace> -l app.kubernetes.io/component=bootstrap --prefix --tail=-1`
shows why, one pod per attempt; a failed Job and its pods are kept for a day,
so the output can include an earlier apply's attempts.

## Creating views others can read

Create views with `SECURITY INVOKER`:

```sql
CREATE VIEW lakehouse.sales.v_orders SECURITY INVOKER AS
SELECT id, item FROM lakehouse.sales.orders;
```

In dbt, set it once for the whole project in `dbt_project.yml`:

```yaml
models:
  +view_security: invoker
```

An invoker view runs with the reader's own Polaris grants. Anyone whose
grants cover the view (`VIEW_READ_PROPERTIES`) and the tables it reads
(`TABLE_READ_DATA`) can query it, and no one sees more through it than
they could read directly.

Trino makes a view `SECURITY DEFINER` when the statement leaves the clause
out, and dbt-trino does the same unless `view_security` is set. A warehouse
reads the catalog with each user's own token. Trino runs a definer view as
its owner but without a token, so Polaris refuses the view's catalog calls,
and every reader except the owner gets `INVALID_VIEW: Failed analyzing
stored view`. This is deliberate: a definer view would otherwise lend its
readers the owner's grants. To fix such a view, recreate it with
`SECURITY INVOKER`.

## Dropping tables and views

A SQL engine can drop a table only by asking Polaris to **purge** it: Trino
asks to purge on every `DROP TABLE`. A purge of a table removes its catalog
entry and then, in the background, deletes the table's data and metadata
files with Polaris's own access to the bucket. They are gone for good: a
dropped table cannot be restored from Iceberg snapshots or time travel.

Dropping a view does not depend on purging. Polaris removes the view's
catalog entry and deletes its current metadata file. Metadata files left by
earlier replacements of the view (`CREATE OR REPLACE VIEW` on an existing
view) stay in the bucket; they hold the view's SQL text, never table data.

`drop_with_purge` (default `true`) allows purging tables for every catalog
in the data plane. Who may drop what is still decided by Polaris grants
(`TABLE_DROP`, `VIEW_DROP`, or `catalog_admin`). Set it to `false` if
dropped table data must never be deleted by the catalog. Polaris then
refuses every `DROP TABLE` sent through a warehouse, including the ones dbt
sends whenever it rebuilds a table, so tables can only be removed by an
operator. Views can still be dropped through a warehouse.

A purge deletes every file the dropped table's metadata lists, wherever
it lies. With `storage_credential_mode = "vended"`, Polaris deletes with
credentials scoped to that table's location, so the object store refuses
to delete any other table's files. With `catalog_only`, it deletes with
the bucket-wide key, so it relies on no table listing another table's
files. The auth gateway and the warehouses refuse to let a user commit
such a table (see "Storage credentials" above); with `spark_enabled`
true, the Spark Connect clusters hold a bucket-wide key of their own and
can.

To make one catalog differ from the rest, set its property
`polaris.config.drop-with-purge.enabled` to `true` or `false` through the
Polaris management API. It overrides `drop_with_purge` for that catalog, and
upgrades leave it alone: the bootstrap Job writes only a catalog's storage
config.

## Issuer signing key custody and rotation

The data-plane token issuer signs every access token with an ES256 (ECDSA P-256)
private key held exclusively in `issuer_namespace`, outside the agent's
namespace and RBAC. Neither Helm nor Terraform ever renders or reads the
private key:

- **Default (in-cluster custody):** when `issuer_signing_key_secret_name` is
  empty, the issuer chart's pre-install/pre-upgrade hook Job
  (`issuer-signing-key-init`) runs `issuer init-signing-key` inside the cluster
  to ensure `Secret/issuer-signing-keys` exists. On a fresh install it
  generates a P-256 key in-cluster; on an upgrade from an existing install that
  holds a legacy `Secret/issuer-signing-key`, it adopts the existing key
  verbatim with no key change and no outage; on subsequent upgrades it leaves
  the active key and any in-progress rotation untouched.
- **Customer-managed (`issuer_signing_key_secret_name`):** when set, the chart
  mounts that Secret read-only and skips the init Job, rotator RBAC and
  rotation CronJob. Keep the key in a Secret of its own: the plan refuses one
  that `idp.client_secret_ref` also names.

### Rotation procedure and timings

Every rotation follows six idempotent, crash-resumable steps driven by state
persisted in `Secret/issuer-signing-keys` (`rotation.json`):

1. **Generate** a fresh P-256 key in-cluster (`next.pem`).
2. **Publish** its public key (`next.pub.pem`) in the Secret so `/jwks.json`
   serves both the active key and the next key together.
3. **Wait** (`publish_wait`, default `20m`) until every verifier's key-set
   cache has refreshed:
   - **Trino coordinator** (`JwkService`): polls `/jwks.json` every **15m**
     with no forced refresh on unknown `kid` (the longest interval).
   - **Polaris** (Quarkus OIDC): forces a refresh on unknown `kid` with a
     **10m** cooldown (`quarkus.oidc.token.forced-jwk-refresh-interval`).
   - **Trino OPA sidecar**: `force_cache_duration_seconds = 300` (**5m**, no
     forced refresh).
   - **Spark Connect Envoy**: `cache_duration = 300s` (**5m**, async fetch).
   - **Auth gateway & query-log reader**: `cacheTTL = 5m` with a **30s**
     forced-refresh cooldown on unknown `kid`.
   - Kubelet Secret volume sync (~1m) plus issuer reload (`15s`) account for
     the remaining propagation time before verifiers see the new key.
4. **Switch** signing to the new key: promote `next.pem` to `active.pem`,
   discard the old private key, and keep only the old public key in
   `previous.pub.pem`. Both keys stay published in `/jwks.json`.
5. **Wait** (`retire_wait`, default `75m`) until every token signed by the old
   key has expired:
   - **Service-account / machine Bearer tokens:** **65m** lifetime (longest
     signed JWT).
   - **Browser, notebook kernel and break-glass DPoP access tokens:** **5m**
     lifetime.
   - **Refresh tokens:** opaque random tokens stored hashed in Valkey (not
     signed by the ES256 key), so refreshing immediately mints an access token
     with the active key.
   - Kubelet propagation (~1m), issuer reload (`15s`) and clock-skew leeway
     (`10s`) fit comfortably inside the remaining 10m margin.
6. **Retire** the old public key by removing `previous.pub.pem`.

### Scheduled and on-demand rotation

By default (`issuer_signing_key_rotation.enabled = true`), a CronJob
(`issuer-signing-key-rotate`, running every 10 minutes with a dedicated
ServiceAccount holding only `get`/`update` on `Secret/issuer-signing-keys`)
calls `issuer rotate-key advance`. When the active key reaches `max_key_age`
(default `2160h` / 90 days), successive ticks advance `publish` → `switch` →
`retire` automatically. Set `issuer_signing_key_rotation = { enabled = false }`
to disable the CronJob.

Operators with cluster credentials in `issuer_namespace` can also inspect or
drive rotation on demand (each command is safe to re-run and resumes from the
persisted phase if interrupted):

```bash
# Inspect current phase, key IDs, and step deadlines:
kubectl -n <issuer-namespace> exec deploy/issuer -- issuer rotate-key status

# Step-by-step manual rotation:
kubectl -n <issuer-namespace> exec deploy/issuer -- issuer rotate-key publish
# Wait at least publish_wait (20m), then switch signing:
kubectl -n <issuer-namespace> exec deploy/issuer -- issuer rotate-key switch
# Wait at least retire_wait (75m), then retire the old public key:
kubectl -n <issuer-namespace> exec deploy/issuer -- issuer rotate-key retire

# Or run the entire resumable workflow in one command:
kubectl -n <issuer-namespace> exec deploy/issuer -- issuer rotate-key run
```

### Observability

Every step emits a structured JSON log naming `step`, `phase`, `active_kid`,
`next_kid`, `previous_kid`, `retired_kid` and `at`. The issuer pod also
reloads `rotation.json` from the mounted Secret and exposes Prometheus metrics
on `:8081/metrics`:

- `allodium_issuer_key_rotation_steps_total{step="init|adopt|publish|switch|retire"}`
- `allodium_issuer_key_rotation_step_timestamp_seconds{step="init|adopt|publish|switch|retire"}`
- `allodium_issuer_key_rotation_phase{phase="idle|staged|switched"}`
- `allodium_issuer_key_rotation_active_key_since_timestamp_seconds`
- `allodium_issuer_keyset_changes_total`, `allodium_issuer_keyset_keys`,
  `allodium_issuer_keyset_last_change_timestamp_seconds`

Both the auth gateway and query-log reader log `jwks: issuer key set changed`
at `WARN` level whenever keys are published or retired, and the auth gateway
additionally increments `allodium_authz_jwks_keyset_changes_total`.

### Rotating an externally managed signing key (`issuer_signing_key_secret_name`)

When you supply `issuer_signing_key_secret_name` (for example via External
Secrets Operator or your own KMS pipeline), `issuer rotate-key` refuses to
modify the Secret and you drive the same overlap sequence against your Secret:

1. Generate a new ECDSA P-256 key pair in your KMS or secret manager.
2. Add its PKIX public key PEM to your Secret under `next.pub.pem` while
   keeping the current private key in `active.pem`.
3. Wait at least **20 minutes** (so Trino's 15m JWK poll, Polaris's 10m
   cooldown, OPA, Spark Envoy, gateway and query-log reader all cache the new
   public key).
4. Replace `active.pem` with the new private key PEM, write the old key's PKIX
   public key PEM to `previous.pub.pem`, and remove `next.pub.pem`.
5. Wait at least **75 minutes** (until every 65m service-account token and 5m
   access token signed by the old key has expired).
6. Remove `previous.pub.pem` from the Secret.

## Release verifier

The module installs a read-only release verifier in `updater_namespace`
(default `allodium-dataplane-updater`), isolated from the compute, storage and
issuer namespaces under default-deny ingress and egress. It reconciles the
running image-digest allow-list (`ImageAllowList/image-digest-allowlist`) for
audit-mode admission policies, reports pod image drift on `Release/current`,
and — when pointed at a signed TUF feed — verifies available releases and
reports them as `Release` objects without mutating cluster workloads.

- **Offline by default:** `updater_feed_url` defaults to `""` and
  `updater_feed_cidrs` defaults to `[]`, so customer installs never silently
  contact a staging feed or open outbound feed egress.
- **Bundled root:** when `updater_pinned_root` is empty, the verifier mounts
  `files/staging-root.json`, the published staging TUF root from
  `https://allodium-co.github.io/releases/staging/metadata/1.root.json`
  (SHA-256
  `d40f58e79c25878983fbfe8ea287667cc7a4985fc55e775f646309177766b09a`).
- **Opting into the public staging feed:** set `updater_feed_url` to
  `https://allodium-co.github.io/releases/staging` and pass the published
  GitHub Pages egress CIDRs from
  `https://allodium-co.github.io/releases/staging/egress-cidrs.json`:

```hcl
module "data_plane" {
  # ...

  updater_feed_url = "https://allodium-co.github.io/releases/staging"
  updater_feed_cidrs = [
    "185.199.108.153/32",
    "185.199.109.153/32",
    "185.199.110.153/32",
    "185.199.111.153/32",
    "192.30.252.153/32",
    "192.30.252.154/32",
    "2606:50c0:8000::153/128",
    "2606:50c0:8001::153/128",
    "2606:50c0:8002::153/128",
    "2606:50c0:8003::153/128",
  ]
}
```

## Versioning

This module and the charts it installs are released together under one
version number: module `0.1.0` is built and tested against charts `0.1.0`.
Set `chart_version` to the same value as the module's `version`, and bump
both together when you upgrade. Upgrade the cluster's `modules/crds` to the
same version first (see "Cluster CRDs and upgrades").

The released module is the archive
`allodium-data-plane-module-X.Y.Z.tar.gz` on the GitHub Release `vX.Y.Z`. It
states its own version and the digest of the release verifier image built with
it, in `files/release.json`. The copy in git, at a tag too, is not a release:
it states neither, and a plan of it is refused unless you set `updater_image`.

### Verifying the module archive

`terraform init` compares the archive with the `?checksum=sha256:` in its
`source`, so the download can't change after you pinned it. It does not verify
the signature. Do that once, when you pick a release, with
[Cosign](https://docs.sigstore.dev/) 3:

```bash
VERSION="X.Y.Z"
ARCHIVE="allodium-data-plane-module-$VERSION.tar.gz"
URL="https://github.com/allodium-co/dataplane/releases/download/v$VERSION"

curl -fsSLO "$URL/$ARCHIVE"
curl -fsSLO "$URL/$ARCHIVE.sigstore.json"

cosign verify-blob \
  --bundle "$ARCHIVE.sigstore.json" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \
  --certificate-identity="https://github.com/allodium-co/dataplane/.github/workflows/publish-charts.yml@refs/tags/v$VERSION" \
  "$ARCHIVE"

# The digest for ?checksum=sha256:
shasum -a 256 "$ARCHIVE"
```

Every container image a published release renders — Allodium's images
(`allodium-agent`, `spark-connect`, `marimo`, `query-log`) and third-party
images (Trino, Polaris, Postgres, Envoy, Valkey, OPA, OpenTelemetry Collector,
alpine/curl, busybox) — is pinned by `sha256` digest.

### Verifying published images

Every Allodium-published image in a release `vX.Y.Z` is signed keyless with
Cosign via GitHub Actions OIDC and carries signed SPDX JSON SBOM (`spdxjson`)
and SLSA v1.0 build provenance (`slsaprovenance1`) attestations in GHCR under
one signing identity:

- **OIDC issuer:** `https://token.actions.githubusercontent.com`
- **Certificate identity:** `https://github.com/allodium-co/dataplane/.github/workflows/publish-charts.yml@refs/tags/vX.Y.Z`

```bash
IMAGE="ghcr.io/allodium-co/dataplane/allodium-agent@sha256:<digest>"
IDENTITY="https://github.com/allodium-co/dataplane/.github/workflows/publish-charts.yml@refs/tags/vX.Y.Z"
ISSUER="https://token.actions.githubusercontent.com"

cosign verify \
  --certificate-oidc-issuer="$ISSUER" \
  --certificate-identity="$IDENTITY" \
  "$IMAGE"

cosign verify-attestation \
  --type spdxjson \
  --certificate-oidc-issuer="$ISSUER" \
  --certificate-identity="$IDENTITY" \
  "$IMAGE"

cosign verify-attestation \
  --type slsaprovenance1 \
  --certificate-oidc-issuer="$ISSUER" \
  --certificate-identity="$IDENTITY" \
  "$IMAGE"
```

### Polaris upgrades

The compute chart runs Polaris 1.9.1, whose catalog tables in Postgres are
at schema version 6. Polaris does not migrate its own tables, so on every
install and upgrade the chart's schema-bootstrap Job brings them to the
version the new Polaris needs before the Polaris Deployment is rolled. The
migration runs as Polaris's own Postgres role and in one transaction: if it
fails, the tables stay as they were and the old Polaris keeps running. An
apply that fails with `job is failed: <compute namespace>/polaris-schema-bootstrap-<version>`,
with `-r<revision>` after the version on an upgrade, means this Job failed;
`kubectl logs -n <compute namespace> -l app.kubernetes.io/component=schema-bootstrap --all-containers --prefix`
shows why, for a day: then the failed Job is deleted. Two states refuse the
upgrade on purpose:

- tables older than schema version 4 (Polaris before 1.4), which this chart
  cannot migrate;
- tables newer than this Polaris uses, written by a newer Polaris: going
  back to an older module version is not supported once a newer one has
  run. Restore Postgres from a backup taken before that upgrade instead.

Polaris refuses a user's request with `401` when the user's access token
names a group that Polaris does not know as one of the user's principal
roles. The auth gateway therefore gives every signed-in user a principal
role for each group in their token whose name follows the group-name rule
(1 to 64 letters, digits, `.`, `_` and `-`, starting with a letter or
digit, and none of `service_admin`, `ALL`, `trino-catalog-reader`,
`spark-catalog-writer`), and Polaris ignores every other group in the
token. Of the platform roles in the token's `allodium_roles` claim, Polaris
reads only `catalog:admin` (see "Catalog administrator"); the others all
contain a colon, which no group name has, and are ignored the same way. A group whose name falls outside that rule
therefore never carries catalog access: rename it in your IdP to use it in
Polaris grants. A role the gateway creates holds no grants until someone
grants it access. If a principal role of a group's name already exists and
was not made for an IdP group (it lacks the `allodium.idp-group` property),
the gateway never assigns it, since that would hand its grants to the group,
and Polaris then refuses that group's members: rename the role or the group.
