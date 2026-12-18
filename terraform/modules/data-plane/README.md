# Allodium data plane — Terraform module

Installs the Allodium data plane into a Kubernetes cluster you control, and
keeps it up to date. Two things do the work:

- **Terraform** creates what the platform needs around it: the namespaces,
  permissions, network rules, Ingresses, Secrets and admission policies.
- **The updater**, which Terraform installs in your cluster, installs and
  upgrades the platform itself. It reads signed releases from a feed you
  choose, checks each one against a root of trust you pin, and applies it.

The first `terraform apply` ends when the updater has installed a release. See
"First install" below for how to start and what to do when it fails, and "The
updater" for upgrades.

An install made with version `v0.3.0` or older can't be upgraded: install it
again.

## What it installs

Terraform creates every namespace, ServiceAccount, Role, admission policy and
Ingress in this list, and the updater the workloads, Services and
PodDisruptionBudgets. Each creates NetworkPolicies of its own.

- Three namespaces for the platform: `storage_namespace` (default
  `allodium-dataplane-storage`), `compute_namespace` (default
  `allodium-dataplane-compute`) and `issuer_namespace` (default
  `allodium-dataplane-issuer`). They must all differ. All three are labelled
  `allodium.io/data-plane: "true"`, and Kubernetes' Pod Security Admission
  enforces a level on each: `restricted` in the issuer namespace, `baseline`
  in the storage and compute namespaces. The level's version is pinned to
  `v1.30`, so a cluster upgrade doesn't change what is refused.
- A namespace for the updater, `updater_namespace` (default
  `allodium-dataplane-updater`), which must differ from the other three, with
  default-deny ingress and egress. It holds two Deployments of one replica
  each: `release-verifier`, which checks releases and changes nothing in the
  platform, and `release-applier`, which installs the releases the verifier
  promoted. The Job `await-install` makes the first apply wait for them.
- Postgres, in the storage namespace, with a setup Job that runs each time the
  updater installs a release or changed settings, to create and update its
  roles and databases, a daily CronJob that expires old query history, and the
  query-log reader, which serves the history back to browsers through the auth
  gateway. See "Query history" below.
- The Polaris catalog and the reconciler agent, in the compute namespace. The
  agent runs the Trino warehouses your users create, and their Spark Connect
  clusters when `spark_enabled` is true; none are installed by default. See
  "Spark or row and column rules" below.
- The token issuer, in `issuer_namespace`: two issuer replicas with a
  `PodDisruptionBudget` (`maxUnavailable: 1`), soft node spread, and a 10-second
  graceful drain window; its dedicated single-replica TLS Valkey backed by a
  `1Gi` `ReadWriteOnce` PersistentVolumeClaim (`issuer-valkey-data`, on
  `storage_class`) with AOF persistence (`appendfsync always`) so refresh
  families, single-use codes, break-glass links and DPoP replay keys survive
  restarts without reopening replay; its ES256 signing key and private-CA
  internal endpoint (`:8443`). Issuer pod readiness checks signing, internal TLS
  and the service-account snapshot independently of Valkey, so `/jwks.json` and
  `/internal/machine-token` stay available during a Valkey restart while
  Valkey-backed OAuth endpoints return `503` with `Retry-After` and expose
  `issuer_valkey_up`.
- The browser auth gateway, in the compute namespace: an Envoy proxy with a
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
- The query log, in the compute namespace: an OpenTelemetry Collector that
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
  every pod created or changed in the three namespaces, whoever creates it. A
  pod may take the token-signing key, or run under a ServiceAccount that holds
  permissions or identifies a platform component, only with the image digests
  that signed releases list for it, which are in the `ImageAllowList` resource
  under `spec.verified`; digests set in `updater_extra_allowed_digests`
  (`spec.extra`) don't count. A pod that takes the
  signing key, or runs under one of those ServiceAccounts in the issuer
  namespace, may not override its containers' command or use exec hooks or
  probes, may set only `ISSUER_` environment variables and no service links, and
  may mount only Secrets, ConfigMaps and projected volumes, under `/etc/issuer/`
  or at the ServiceAccount token path. A webhook that injects a sidecar or
  variables into these pods breaks those rules; exclude the issuer namespace
  from it. The policy refuses a pod that breaks these rules; see "Admission
  enforcement" below. Under `spec.verified` it allows only the digests that
  signed releases list for that ServiceAccount's component, plus, for the Spark
  driver's ServiceAccount alone, `updater_spark_allowed_digests`.
- A ValidatingAdmissionPolicy and binding
  `allodium-updater-state-fence.<updater_namespace>` (cluster-scoped) that
  protect the release applier's record, the `PlatformState` in
  `updater_namespace`. Only the applier's ServiceAccount may create it or write
  its status, and nobody may delete it except together with its namespace. See
  "Repairing the applier's record" in `docs/RELEASE-SIGNING.md` in the
  dataplane repository.
- A ValidatingAdmissionPolicy and binding
  `allodium-updater-allowlist-fence.<updater_namespace>` (cluster-scoped) that
  protect the list of allowed images, the `ImageAllowList` in
  `updater_namespace`, from a change by hand. Only the release verifier's
  ServiceAccount may change its spec; anyone may still change its labels and
  annotations. It is created only with an empty spec, and nobody may delete it
  except together with its namespace. This guards against mistakes, not
  against an administrator who removes the policy or a compromised verifier.
- A ValidatingAdmissionPolicy and binding
  `allodium-updater-self-digest.<updater_namespace>` (cluster-scoped) that
  refuse every pod in `updater_namespace` that runs anything but the module's
  pinned updater image, whoever creates it. Init and debug containers count
  too. A webhook that injects a sidecar or an init container must exclude this
  namespace, or Kubernetes refuses the updater's pods.
- Two ValidatingAdmissionPolicies and bindings (cluster-scoped) that refuse
  what the release applier may not write: the applier fence, which lets it
  change only the platform's own objects and run only images that signed
  releases or `updater_extra_allowed_digests` list, and the NetworkPolicy
  fence, which lets it write only rules between pods, never one that names an
  address. Another policy, `allodium-updater-image-digests.<updater_namespace>`,
  refuses a pod in those namespaces whose image is in none of the lists, when
  the pod is created or its spec changes; an update that changes only a pod's
  labels or finalizers isn't checked, so a pod whose image has left the list
  can still be cleaned up. The list holds only the digests signed releases list
  and `updater_extra_allowed_digests`; nothing in it is taken from a running
  pod, so an image that no release lists, such as a sidecar, must be in
  `updater_extra_allowed_digests`, and your own Spark image in
  `updater_spark_allowed_digests`. See "Admission enforcement" below. The
  outputs give their names.
- Three ServiceAccounts in `updater_namespace`, each with only the rights it
  needs. `files/updater-rbac.json` has the exact rules.
  - `release-verifier` reads the platform namespaces, and writes the releases
    it checked and the list of allowed images in its own.
  - `await-install` may read one object, the `PlatformState`.
  - `release-applier` installs the platform. In the platform namespaces it may
    create, change and delete Deployments, StatefulSets, Jobs, CronJobs,
    Services, ConfigMaps, PodDisruptionBudgets and NetworkPolicies, and create
    PersistentVolumeClaims but not change or delete them. In `updater_namespace`
    it reads releases, approvals, the image list and the install settings, and
    writes only its own `PlatformState` and Events. It has no access to Secrets,
    Roles, ServiceAccounts or Ingresses, and can't create pods directly or open
    a shell in one. It can run a workload that mounts a Secret of its namespace,
    as the platform's own workloads do.
- A ClusterRole and ClusterRoleBinding `allodium-gateway-tokenreview-<compute
  namespace>` (cluster-scoped) that let the auth gateway create TokenReviews
  and nothing else. The gateway uses them to check the token each warehouse
  presents when it fetches its access rules. The warehouses run as a
  ServiceAccount, `allodium-warehouse`, that holds no permissions.
- A ClusterRole and ClusterRoleBinding
  `allodium-issuer-tokenreview-<issuer namespace>` (cluster-scoped) that let the
  data-plane issuer create TokenReviews and nothing else, to verify the
  gateway's projected ServiceAccount token on `/internal/machine-token`.
  Service-account secrets are generated in-cluster by a Job of the release,
  which writes only salted hashes into `Secret/issuer-service-accounts` in
  `issuer_namespace` and creates a one-time
  `Secret/issuer-sa-secret-<client_id>` for the operator to read once and delete
  (never entering Terraform state).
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
  by a Job of the release (using its own narrowly-scoped ServiceAccount
  `postgres-role-secrets` in the storage namespace, never in Terraform state),
  each in a Secret (key `password`): `polaris-db-password`,
  `query-log-writer-password` and `access-rules-verifier-password` in both
  namespaces, `query-log-reader-password` and `query-log-maintainer-password` in
  the storage namespace only. Those Secrets are kept across upgrades (like the
  Postgres PVC) and deleted when the namespaces are destroyed. The admin
  password (`postgres_password`) is only in the storage namespace.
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
  mirrored in-cluster into both the compute and storage namespaces by a Job of
  the release (Terraform never reads the issuer's CA or Secrets). Every token
  verifier (the gateway, Polaris, the Trino warehouses, the Spark Connect
  drivers, and the query-log reader) trusts only this private CA when fetching
  the issuer's key set.
- Only when `tool_gateway_ca_bundle` is set: a ConfigMap `tool-gateway-ca`
  (key `ca.crt`) in the compute namespace holding that CA bundle, mounted
  read-only into the tool containers only. A ConfigMap, not a Secret: it
  holds public certificates only.
- Only when `image_registry_credentials` is set: a Secret `image-pull` of type
  `kubernetes.io/dockerconfigjson` in each of the four namespaces, holding those
  pull credentials. See "Using a private mirror" below.
- Not the cluster's CRDs. They are shared by every tenant on the cluster, and
  neither this module nor the updater installs them: the `modules/crds`
  submodule applies and upgrades them. See "Cluster CRDs and upgrades" below.

This module reads no file outside its own directory. The releases come from
`updater_feed_url`, with the charts they consist of, and their images from a
container registry.

## Requirements

- Terraform 1.7 or newer.
- The `kubernetes` provider, `~> 2.27`. The module needs no other.
- Kubernetes 1.30 or newer. The module's admission policies are
  ValidatingAdmissionPolicies (`admissionregistration.k8s.io/v1`), GA in 1.30.
  An older cluster doesn't have that API, so the module can't be planned on it.
- The cluster's CRDs, applied before this module is planned. See "First
  install" below.
- If your cluster injects sidecars or init containers into pods (a service
  mesh, for example), exclude these namespaces from it:
  - `updater_namespace`, always: a pod there that runs any image but the
    pinned updater image is refused.
  - `issuer_namespace`: its pods may run nothing that is injected (see
    `allodium-updater-pod-fence` above).
  - `compute_namespace`: see the last point of this list.

  Exclude `storage_namespace` too, or make sure what is injected there meets
  its Pod Security level, and list the sidecar's image digest in
  `updater_extra_allowed_digests`. Otherwise every pod that gets the sidecar is
  reported as running an image that no release lists.
- The credentials Terraform's Kubernetes provider uses must be able to create,
  change and delete namespaces, ValidatingAdmissionPolicies and their bindings,
  PriorityClasses, and ClusterRoles and ClusterRoleBindings, all cluster-scoped.
  In the four namespaces they must be able to do the same with ServiceAccounts,
  Roles, RoleBindings, Secrets, ConfigMaps, NetworkPolicies, Ingresses,
  ResourceQuotas, Deployments, Jobs and the `ImageAllowList`, and to read and
  list `PlatformStates`. They must be able to list `customresourcedefinitions`
  (`apiextensions.k8s.io`), cluster-wide, for the check of the CRDs. To bind the
  gateway's role, Kubernetes also requires those credentials to hold what it
  grants (`create` on `tokenreviews.authentication.k8s.io`), or the `bind` verb
  on it. The same holds for the gateway's ClusterSpec role (`get`, `list` and
  `watch` on `clusterspecs.lakehouse.allodium.dev`), which the credentials
  already hold when they can create the agent's Role. It holds for the Roles of
  the three updater ServiceAccounts too, and for every other Role the module
  creates: the credentials need the rights those Roles grant (the updater's are
  in `files/updater-rbac.json`), or the `escalate` and `bind` verbs on Roles. A
  cluster administrator has all of this.
- No operator in the cluster that may create pods, Deployments, tokens or
  Secrets in every namespace, unless you trust it like a cluster
  administrator. The module gives nobody else access to the updater's
  accounts, but such an operator can act as them. The External Secrets
  Operator's chart gives it these rights by default; limit it to the
  namespaces and accounts it needs.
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
  source = "https://github.com/allodium-co/dataplane/releases/download/vX.Y.Z/allodium-data-plane-module-X.Y.Z.tar.gz//modules/crds?checksum=sha256:<digest>"
}

module "data_plane" {
  source = "https://github.com/allodium-co/dataplane/releases/download/vX.Y.Z/allodium-data-plane-module-X.Y.Z.tar.gz?checksum=sha256:<digest>"

  depends_on = [module.crds]

  # The release to install first, the feed it comes from, and the root every
  # release is verified against: see "First install".
  release_version     = "X.Y.Z"
  updater_feed_url    = "https://releases.example.com/stable"
  updater_feed_cidrs  = ["198.51.100.10/32"]
  updater_pinned_root = file("${path.module}/root.json")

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

output "installed_release" {
  value = module.data_plane.installed_release
}
```

The `source` is the module archive that each release publishes on its GitHub
Release. Put its version and SHA-256 in both places; "Versioning" says where the
digest comes from and how to check the signature.

This module does not configure the `kubernetes` provider itself. Configure it in
your root module, pointed at the cluster you want the data plane installed into:

```hcl
provider "kubernetes" {
  config_path = "~/.kube/config"
}
```

## First install

You need five things from the release you install and the feed it is published
on:

| Input | Where it comes from |
|---|---|
| `release_version` | The release to install first, such as `1.2.3`. It must be in the feed, on the channel `updater_channel` names (`stable` by default). Use the module archive of that release or of a newer one. |
| `updater_feed_url` | The base URL of the signed release feed. |
| `updater_feed_cidrs` | The addresses the feed's host resolves to. A published feed lists them in `egress-cidrs.json` at its base URL. The updater can reach nothing else outside the cluster, apart from the API server, so an address that is missing here stops installs and upgrades. |
| `updater_pinned_root` | The feed's first root of trust, the file `metadata/1.root.json` under its base URL. Save it as `root.json` beside your root module and pass its content with `file()`. |
| `updater_image` | The updater's own image. Leave it out when you use the module archive of a release, which names the image built with it in `files/release.json`. Set it when you pull that image from a mirror, or use the module from a git checkout, which names none. |

Whoever holds the keys in the pinned root decides what runs in your data plane.
So compare the file's SHA-256 with the one published for the feed, which you get
from another place than the feed itself:

```bash
curl -fsSL -o root.json "<updater_feed_url>/metadata/1.root.json"
shasum -a 256 root.json
curl -fsSL "<updater_feed_url>/egress-cidrs.json"
```

For a test install there is a public staging feed:
`https://allodium-co.github.io/releases/staging`. The SHA-256 of its root is
`d40f58e79c25878983fbfe8ea287667cc7a4985fc55e775f646309177766b09a`. A staging
root doesn't require a proof that each release was logged publicly, so the
updater installs under it only with `updater_allow_unenforced_sigsum = true`.
Leave that at `false` for a data plane that holds real data.

### Two applies on a new cluster

```bash
terraform init
terraform apply -target=module.crds
terraform apply
```

The first apply installs the CRDs. Terraform can't plan the rest before they
exist, because the module creates and reads objects of those kinds. It is needed
once per cluster. Later, with `depends_on = [module.crds]`, one apply is enough,
also when the CRDs change.

Some inputs name a Secret that you create yourself, in a namespace that the
module creates. For those, apply the namespaces together with the CRDs, create
the Secrets, and then run the second apply:

```bash
terraform apply -target=module.crds \
  -target=module.data_plane.kubernetes_namespace.pl_compute \
  -target=module.data_plane.kubernetes_namespace.pl_issuer
```

| Input | Namespace the Secret belongs in |
|---|---|
| `tls.secret_name` | `compute_namespace`, and `issuer_namespace` under the same name, unless `issuer_tls_secret_name` names another one there |
| `tools_tls_secret_name` | `compute_namespace` |
| `idp.client_secret_ref` | `issuer_namespace` |
| `issuer_signing_key_secret_name` | `issuer_namespace` |
| `query_log_exporter_env` | `compute_namespace` |

### What the apply waits for

The second apply ends when a release is installed, or fails with the reason the
updater gives. It waits up to 25 minutes for that answer, and up to 35 when the
pod that waits can't start. A longer `updater_watch_period` adds its extra time
to both. When the updater can't go on and nothing changes for three minutes, the
apply ends early.

The updater installs `release_version` at once, whatever `update_policy` says.
Only with `approve`, or with `updater_cosign_public_keys` set, does it first
wait for a `ReleaseApproval` (see "Approving a release" below). Create it while
the apply waits.

A failed apply says `No release is installed`, then the updater's state:

- **`Blocked`**: something has to change first, such as a feed or an image that
  can't be reached, or a node without room. Fix what the message names. The
  updater tries again by itself every 30 seconds, also after Terraform gave up.
  Apply again to wait for it.
- **`Failed`**: the release didn't install, for example because one of its Jobs
  failed. The updater doesn't try it again by itself. Fix the cause, tell the
  updater to try again, and then apply again:

  ```bash
  kubectl -n <updater_namespace> annotate platformstate platform \
    lakehouse.allodium.dev/retry="$(date +%s)" --overwrite
  ```

  You don't need the annotation when the fix is another `release_version`, or a
  changed input that the platform is installed with.
- **Anything else**, such as `Applying`: it wasn't done in time. Apply again,
  and the apply waits again.

`docs/RELEASE-SIGNING.md` in the dataplane repository explains each reason,
under "When an update does not go well".

## The updater

### Which releases it installs

After the first install the updater reads the feed every
`updater_poll_interval`. `update_policy` decides which newer releases it
installs by itself:

| `update_policy` | A patch, such as 1.2.5 to 1.2.6 | Any other newer release |
|---|---|---|
| `patch-auto` (default) | By itself, after `updater_soak` (72 hours) | After you approve it |
| `auto` | By itself, after `updater_soak` | By itself, after `updater_minor_soak` (168 hours) plus the delay the release sets for `updater_ring` |
| `approve` | After you approve it | After you approve it |
| `manual` | Only when `release_version` names it | Only when `release_version` names it |

So with the default, fixes reach your data plane without you doing anything,
three days after the updater first saw them, at any time of day. An upgrade can
restart parts of the platform. To choose the moment yourself, use `approve` or
`manual`.

Under every policy:

- A release with a migration that can't be undone, which your install doesn't
  have yet, needs your approval.
- A release that needs approval also waits `updater_soak` plus the ring delay,
  counted from when the updater first verified it. `skipSoak` in the approval
  ends that wait. Under `manual` nothing waits.
- A lower version than the installed one is never installed.
- With `updater_cosign_public_keys` set, every release also needs a
  `ReleaseApproval` signed with one of those keys. Keep the one of the installed
  release: it is checked again when you change settings.

`release_version` has no effect after the first install, except under `manual`.

### Approving a release

List the releases the updater has checked, and read what the approval has to
name from the one you want:

```bash
kubectl -n <updater_namespace> get releases.lakehouse.allodium.dev
kubectl -n <updater_namespace> get releases.lakehouse.allodium.dev <name> \
  -o jsonpath='{.status.version}{"\n"}{.status.digest}{"\n"}{.status.pinnedRootFingerprint}{"\n"}'
```

Then create the approval with `kubectl apply`:

```yaml
apiVersion: lakehouse.allodium.dev/v1alpha1
kind: ReleaseApproval
metadata:
  name: approve-1.3.0
  namespace: allodium-dataplane-updater # updater_namespace
spec:
  version: "1.3.0"
  digest: "sha256:<from the release>"
  pinnedRootFingerprint: "sha256:<from the release>"
  # skipSoak: true     # install it without waiting
```

An approval can't be changed after you create it, only deleted. Whoever may
create one decides what is installed, so give that right to administrators only.

### Following an upgrade

Only the first install makes Terraform wait. After that, `terraform apply`
returns when Terraform's own objects are changed, and the updater does the rest
in the cluster. So under `manual`, an apply that raises `release_version`
returns before the upgrade is done. To see how it goes:

```bash
kubectl -n <updater_namespace> get platformstate platform
```

`Applied` is the installed release and `Target` the one being installed. `Phase`
is `Applying` during an upgrade and `Idle` when there is nothing to do.
`Blocked` and `Failed` mean what they mean for a first install;
`.status.message` says what is wrong. To wait for a version:

```bash
kubectl -n <updater_namespace> wait platformstate/platform \
  --for=jsonpath='{.status.applied.version}'=1.3.0 --timeout=30m
```

The output `installed_release` gives the installed version too, as of the last
apply or `terraform apply -refresh-only`. During an upgrade, and after a failed
one, it is the release before it.

After the last step the updater watches the platform for `updater_watch_period`,
five minutes by default, before it records the release as installed. When an
upgrade fails, the updater puts the previous release back, unless the failed one
made a change that the previous one can't run with, or
`updater_automatic_rollback` is `false`. It then waits for a newer release.

### Admission enforcement

Two admission policies check every pod created in the issuer, storage and
compute namespaces, or whose spec changes, whoever asks: a controller, the
agent or an administrator. They refuse a pod whose image is not pinned by
digest, or whose digest no promoted release lists for it in the
`ImageAllowList` in `updater_namespace`. Digests in
`updater_extra_allowed_digests` count for any pod except one that takes the
token-signing key or runs under a platform ServiceAccount; digests in
`updater_spark_allowed_digests` count only under the Spark driver and executor
ServiceAccounts. While the list is missing, they refuse every pod.

- The platform's own pods, the warehouses, the Spark clusters and the tool
  pods your users start are admitted, because the signed releases list their
  images. On a fresh install the verifier lists the release in
  `release_version` before the applier starts any of its pods.
- When a release is revoked, its digests leave the list, and its pods are
  refused at their next restart. A release with a bug gets a hold instead, and
  the release that replaces a revoked one is published before the revocation,
  so the applier has moved on by then.
- A restart keeps working while the verifier is down: the list stays as the
  verifier last wrote it.
- A change to the list by hand is refused; only the verifier writes it.
- The switch to `"Deny"` is guarded: while the policies only warn, a plan
  that would make them refuse stops if a running pod in those namespaces uses
  a digest the list doesn't hold for it, and names the pods, since admission
  would refuse them at their next restart. Wait until the verifier lists the
  installed release (`kubectl get imageallowlist -n <updater_namespace> -o yaml`
  shows it under `spec.verified`), or keep `"Warn"`. Once the policies refuse,
  later plans don't check: a revoked release's pods keep running until their
  next restart.

**Recovery.** When admission refuses pods the platform needs, set
`updater_admission_enforcement = "Warn"` and apply. The two policies then
only warn and write audit annotations, and admit pods even when the list is
missing or broken. Set it back to `"Deny"` once the list holds what runs.

### Changing settings

The same holds for an input that the platform is installed with, such as
`s3_access_key` or `query_history_retention_months`. After the apply, the
updater sees the new value within about half a minute, installs the current
release again with it, setup Jobs included, and watches the platform. When this
document says that something happens after an apply, it is this. A value the
platform can't run with doesn't fail the apply: it shows in the `PlatformState`.

PersistentVolumeClaims are the exception. The updater creates a claim that is
missing and never changes one that exists. So `storage_class`,
`postgres_storage_size`, `query_log_storage_class` and
`query_log_queue_size_gib` have to be right at the first install. Don't change
them afterwards: the volumes stay as they are, and Kubernetes refuses the change
to PostgreSQL's StatefulSet, so the updater can't install anything until you set
the old value back.

### Upgrading the module

The updater's own image, its rights and the admission policies come from this
module, so they change only when you apply a newer version of it. A release can
require a minimum version of the module or of the CRDs. It is then `Blocked`,
and its message says so. Put the newer version in the `source` of both modules
and apply.

### Moving to another feed

Every release is verified against the root you pin, so `updater_feed_url` may
point at your own copy of the feed without a new root. Moving to a feed with an
unrelated root, such as from staging to production, changes
`updater_pinned_root` as well and may need `updater_reset_floor_for_root`: see
"Changing the root an install pins" in `docs/RELEASE-SIGNING.md`.

## Removing the data plane

`terraform destroy` deletes the four namespaces and everything in them: the
platform, your users' warehouses, clusters and notebooks, the PostgreSQL with
the catalog, the access rules and the query history, the issuer's signing key,
and every volume claim. Whether the disks behind the claims are deleted too
depends on the reclaim policy of your StorageClass. Your bucket and the files in
it stay, but without the catalog nothing says which file belongs to which table.
Back up PostgreSQL first when you need any of it.

Stop your users' warehouses, Spark clusters and notebooks before you destroy.
Terraform removes the NetworkPolicies and the permissions before the namespaces
are gone, so for that time your users' code would run without them.

When `modules/crds` is in the same root, `terraform destroy` also deletes the
CRDs, and with them the warehouses and clusters of every tenant on the cluster.
See that module's README for how to keep them.

## Cluster CRDs and upgrades

The agent stores the warehouses and Spark Connect clusters your users create
as ClusterSpec resources, and the updater keeps its releases, approvals, image
list and record in resources of its own. Their CRDs are cluster-scoped and
shared by every tenant on the cluster, so this module does not own them:
destroying one tenant would delete every tenant's resources. The updater has no
rights on them either, and no chart installs them. A stale schema silently drops
the fields a newer agent or updater writes.

The [`modules/crds`](modules/crds/README.md) submodule applies and upgrades
the CRDs. Apply it **once per cluster**, before the data-plane module of any
tenant, keep it on the same version as this module, and make each tenant
depend on it, as in "Usage" above. Whoever owns the cluster's CRDs can apply the
files in `modules/crds/crds` with `kubectl` instead.

If each tenant on a cluster has its own Terraform root, put `modules/crds`
in a separate, cluster-level root instead, and apply it before any tenant's.
Never put it in a root that is applied once per tenant.

Each CRD carries a `lakehouse.allodium.dev/schema-revision` annotation that
increases whenever the CRD changes. At plan time this module reads the revision
on the cluster and compares it with the one it was built against. When a CRD is
missing, or older than that (a CRD without the annotation counts as revision 0),
nothing is installed and the error names each one. Apply `modules/crds` for the
cluster first, or have whoever owns the cluster's CRDs apply them with
`kubectl apply --server-side --force-conflicts --field-manager=allodium-dataplane-crds`.

With `depends_on = [module.crds]`, when the CRDs change in the same run the
check reads them only after they are applied, so it runs at apply time
rather than at plan time.

The module also writes the sum of the cluster's revisions to the
`install-config` ConfigMap in `updater_namespace`, as `crd_revision`. A signed
release states the sum it needs, and the release verifier shows a release that
needs a higher one as `Blocked`. Its status names the requirement, what the
release needs and what the install has. To unblock it, apply `modules/crds` and
then this module again, both in the version that comes with the release.

A released module also writes its own version there, as `module_version`. A
signed release can require a minimum module version, and is `Blocked` in the
same way while the install has a lower one or the key is missing. The key is
missing when the module came from a git checkout rather than a release.

## Inputs

### Required

| Name | Description |
|---|---|
| `release_version` | Version of the release to install first, under every `update_policy`, such as `1.2.3` or `1.2.3-rc.1`, without a leading `v`. It must be published in `updater_feed_url` on `updater_channel`. Under `manual`, raise it to upgrade; under the other policies it has no effect once a release is installed. See "First install" above. |
| `updater_feed_url` | `http(s)` base URL of the signed release feed, without a trailing slash. Every release in it is verified against `updater_pinned_root`, so it may be your own copy of the published feed. |
| `updater_feed_cidrs` | CIDR(s) the feed's host resolves to, the only addresses outside the cluster the updater may reach apart from the API server. A published feed lists its own in `egress-cidrs.json` at its base URL. At least one entry; a wrong or stale one stops installs and upgrades. |
| `updater_pinned_root` | Content of the feed's `metadata/1.root.json`, e.g. `file("${path.module}/root.json")`: the TUF root that every release is verified against. Compare its SHA-256 with the published one first. See "First install" above. |
| `s3_endpoint` | URL of your S3-compatible object store, `scheme://host[:port]` with no path (e.g. `https://s3.eu-west-1.amazonaws.com`, `http://10.0.20.15:9000`). Use `http` only for a store reached over a private network: credentials and table data then cross it unencrypted. |
| `s3_access_key` | Access key ID for the object store, with read and write access to the bucket. Polaris always uses it; the Trino warehouses only in `catalog_only` mode. The Spark Connect clusters never do: they use `spark_s3_access_key`. In `vended` mode Polaris uses it to request table-scoped credentials, so it must be allowed STS AssumeRole on the store. Changing it restarts Polaris, which interrupts catalog requests for a few seconds. Sensitive; must not be empty. |
| `s3_secret_key` | Secret access key for `s3_access_key`. Sensitive; must not be empty. |
| `s3_bucket` | Existing bucket that holds this data plane's tables; the catalog's warehouse location is `s3://<s3_bucket>`. A valid S3 bucket name: 3-63 characters of `a-z`, `0-9`, `.` and `-`. |
| `object_store_cidrs` | CIDR(s) the `s3_endpoint` host resolves to, each address as `/32` (IPv4) or `/128` (IPv6), or your provider's published ranges. At least one entry. See "Egress" below. |
| `postgres_password` | Password of the Postgres admin (superuser) role, `pgadmin`. Only the Postgres setup Job connects with it; Polaris and the query-log service connect as their own roles with generated passwords, and nothing in the compute namespace holds this one. Postgres takes it once, when it initialises its volume, and the setup Job of every install logs in with it, so changing it here alone fails the next one: first set the new password on the role yourself (`ALTER ROLE pgadmin PASSWORD '…'` as `pgadmin` in the Postgres pod), then apply. Sensitive. |
| `control_plane_endpoint` | gRPC endpoint of your hosted control-plane agent server. |
| `control_plane_cidrs` | CIDR(s) of the control plane's gRPC endpoint (`control_plane_endpoint`). Only the reconciler agent may reach these CIDRs; no compute workload or token verifier does. Required for a cross-cluster install; pass `[]` only for a co-located same-cluster harness. See "Egress" below. |
| `api_server_cidrs` | CIDR(s) of your cluster's Kubernetes API server **endpoints**, which the updater, the agent, the Jobs that create Secrets, Spark Connect drivers, the auth gateway (to check warehouse identity tokens) and the data-plane issuer (to emit break-glass Warning Events in `issuer_namespace`) may reach on ports 6443 and 443. List the endpoint addresses, not the `kubernetes` Service ClusterIP: `kubectl get endpoints kubernetes -n default -o jsonpath='{.subsets[*].addresses[*].ip}'`, each as `/32` (IPv4) or `/128` (IPv6). On a managed cluster whose endpoint addresses can change, list the narrowest range that holds only the API endpoint, such as GKE's control-plane range or, on EKS, subnets you dedicate to the cluster's control-plane network interfaces. Never a range shared with nodes or other workloads: drivers run your users' code, which could then reach anything listening on those ports in it. At least one entry. A wrong value blocks the agent from the API. See "Network policies" below. |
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
| `s3_region` | `us-east-1` | Region the object store expects in signed requests, e.g. `eu-west-1`. Most S3-compatible stores accept the default. Must not be empty or contain whitespace. |
| `storage_credential_mode` | `vended` | How the Trino warehouses get access to table files. `vended`: the warehouses hold no key, and Polaris vends each query credentials scoped to its tables; needs STS AssumeRole on the store. `catalog_only`: for stores without STS (e.g. Cloudflare R2, Backblaze B2), and weaker: Polaris still decides which tables each user can load, but the warehouses read files with the bucket-wide key, so file reads are not scoped. See "Storage credentials" below. |
| `s3_sts_endpoint` | `""` (on AWS `https://sts.<s3_region>.amazonaws.com`, elsewhere STS at `s3_endpoint`) | STS endpoint Polaris calls in `vended` mode, when the store's STS does not answer at `s3_endpoint`. `scheme://host[:port]`, no path. Its host must resolve within `object_store_cidrs`; its port is opened alongside `s3_endpoint`'s. Refused in `catalog_only` mode. |
| `s3_role_arn` | `""` | IAM role Polaris assumes to vend credentials, e.g. `arn:aws:iam::123456789012:role/acme-lakehouse-polaris`. Required on AWS in `vended` mode; the role must read and write the bucket, and `s3_access_key` must be allowed to assume it. Refused in `catalog_only` mode. |
| `catalog_admin_group` | `""` | **Deprecated**, removed in a later release: leave it empty. Grant `catalog:admin` through `idp_mapping.catalog_admin_subjects` or `idp_mapping.role_bindings` instead. Until then this input is still honoured beside that role: when set, the members of this IdP group also administer the catalog (e.g. `lakehouse-admins`). 1-64 characters of letters, digits, `.`, `_` and `-`, starting with a letter or digit; `service_admin`, `ALL`, `trino-catalog-reader` and `spark-catalog-writer` are refused. See "Catalog administrator" below. |
| `drop_with_purge` | `true` | Whether a `DROP TABLE` may purge, which is the only way SQL engines drop a table: it then deletes the table's files. `false` refuses every `DROP TABLE` sent through a warehouse; views can be dropped either way. See "Dropping tables and views" below. |
| `postgres_storage_size` | `50Gi` | Size of the volume claim for Postgres. Fixed at the first install: see "Changing settings" above. |
| `storage_class` | `""` (cluster default) | Kubernetes StorageClass for PVCs: Postgres, the issuer's Valkey AOF volume, the query-log Collector queue and the per-user tool volumes. Fixed at the first install: see "Changing settings" above. |
| `storage_namespace` | `allodium-dataplane-storage` | Namespace created for Postgres and the query-log reader. A DNS-1123 label; must differ from `compute_namespace` and `issuer_namespace`. |
| `compute_namespace` | `allodium-dataplane-compute` | Namespace created for the compute part (Polaris, the agent, the auth gateway and your users' Trino warehouses and Spark Connect clusters). A DNS-1123 label; must differ from `storage_namespace` and `issuer_namespace`. |
| `issuer_namespace` | `allodium-dataplane-issuer` | Namespace created for the issuer (the in-cluster token issuer, its ES256 signing key and its private-CA JWKS endpoint). A DNS-1123 label; must differ from `compute_namespace` and `storage_namespace`. |
| `issuer_tls_secret_name` | `""` (`tls.secret_name`) | Optional `kubernetes.io/tls` Secret in `issuer_namespace` holding the certificate for `login.<dataplane_domain>` when using customer-managed TLS (`tls.secret_name`). Empty reuses `tls.secret_name`; leave empty with `tls.cert_manager`. |
| `tools_tls_secret_name` | `""` (`tls.secret_name`) | Optional `kubernetes.io/tls` Secret in `compute_namespace` holding the certificate for `*.<tools_domain>` when using customer-managed TLS (`tls.secret_name`). Empty reuses `tls.secret_name`, whose certificate must then cover `*.<tools_domain>` too. Refused with `tls.cert_manager`, which issues one certificate for both, and when `tools_domain` equals `dataplane_domain`. See "Tools domain" below. |
| `issuer_signing_key_secret_name` | `""` (generated in-cluster) | Optional existing Secret in `issuer_namespace` holding the ES256 signing key under `active.pem` (and optional `*.pub.pem` overlap keys during rotation). Empty lets the issuer generate, preserve and rotate `Secret/issuer-signing-keys` in-cluster, with no private key in Terraform state. See "Issuer signing key custody and rotation" below. |
| `issuer_signing_key_rotation` | `{ enabled = true, schedule = "*/10 * * * *", max_key_age = "2160h", publish_wait = "20m", retire_wait = "75m" }` | Automatic in-cluster ES256 signing key rotation via CronJob for the issuer-managed key (ignored when `issuer_signing_key_secret_name` is set). Set `enabled = false` to disable scheduled rotation while keeping manual `kubectl exec` rotation available. See "Issuer signing key custody and rotation" below. |
| `idp_mapping` | `{}` (fail closed) | Customer-held mapping from upstream IdP groups and subjects to Allodium Polaris groups (`groups`), data-plane roles (`role_bindings.by_group`, `role_bindings.by_subject`), catalog admin subjects (`catalog_admin_subjects`), and service-account bindings (`service_accounts`). Stored in ConfigMap `issuer-idp-mapping` in `issuer_namespace`, outside the agent's Role. Validated at plan time and on issuer load/reload: Allodium group names must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` and cannot be `service_admin`, `ALL`, `trino-catalog-reader`, or `spark-catalog-writer`; roles must come from the data-plane role enum; and `service_accounts` keys must match `svc-<name>` and cannot grant `workspace:admin` or `catalog:admin`. |
| `idp` | `null` | Upstream OIDC identity provider for the in-cluster issuer: `{ issuer, client_id, client_secret_ref = { name, key }, ca_bundle, preset, hosted_domain, subject_claim, username_claim, groups_claim, scopes, egress_cidrs, egress_ports, egress_proxy }`. `client_secret_ref` names an existing Secret in `issuer_namespace` (never defaulted). `preset` is `generic`, `entra`, `okta`, or `google`; `hosted_domain` is required when `preset = "google"`. Requires `egress_cidrs` or `egress_proxy` under default-deny egress. Null leaves interactive sign-in off (endpoints fail closed). |
| `agent_id` | `""` (defaults to `workspace_id`) | Stable identifier for this agent instance; override only when running multiple agent instances against one workspace. |
| `control_plane_ca_bundle` | `""` | PEM CA certificate(s) the reconciler agent trusts for its gRPC connection to `control_plane_endpoint`. It is trusted **in addition to** the system root CAs for that connection, never instead of them, so it only needs the CAs that are not publicly trusted (a private issuer, or a TLS-intercepting proxy's CA). Leave empty when the control plane uses publicly trusted certificates and no proxy intercepts TLS. |
| `spark_enabled` | `false` | Whether your users may run Spark Connect clusters. A data plane runs Spark or has row and column rules, never both: while `true`, the rules API refuses to create a rule. Setting it to `false` stops every running Spark cluster, losing its running jobs. `true` needs `spark_s3_access_key` and `spark_s3_secret_key`. See "Spark or row and column rules" below. |
| `spark_s3_access_key` | `""` | Spark's own access key ID, with read and write access to the bucket. Required when `spark_enabled` is `true`, and must differ from `s3_access_key`. With `spark_enabled = false`, a key set here is Spark's retired key: rules are refused until the object store refuses it. Sensitive. |
| `spark_s3_secret_key` | `""` | Secret access key for `spark_s3_access_key`. Set both or neither. Sensitive. |
| `spark_executor_quota` | `{ pods = 20, cpu = "40", memory = "160Gi" }` | Cap on the Spark executor pods all of your users' Spark Connect clusters hold at once, as `{ pods, cpu, memory }`. It covers the whole data plane, not each cluster. Your users' code in the Spark drivers starts the executors, so the cap bounds the compute it can claim on your cluster and your cloud bill. When it is reached, further executors are refused, and Spark jobs run with fewer executors or wait for running ones to finish, and the cluster's status says the quota is full. A cluster whose single executor needs more CPU or memory than the whole quota is refused, with a status saying so. Spark drivers, Trino warehouses and tool sessions are not counted. Every executor sets its CPU and memory requests equal to its limits. `cpu` and `memory` are Kubernetes quantities, e.g. `"500m"` or `"12.5"` CPU, `"512Mi"` memory; `pods` is a whole number of at least 1. |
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
| `query_log_storage_class` | `""` (`storage_class`) | StorageClass for the Collector's disk-queue PVC. Empty uses `storage_class`. Fixed at the first install. |
| `query_history_retention_months` | `12` | Months of query history Postgres keeps, a whole number from 1 to 120. A row is kept at least this long and at most about a month longer, from when it was stored. See "Query history" below. |
| `allow_rules_without_network_policy_enforcement` | `false` | **Test clusters only.** The gateway refuses to create row filters and column masks while a canary pod that Polaris must not admit can reach it, since that means the cluster does not enforce NetworkPolicy and the rules could be read around. `true` accepts them anyway, for a cluster whose network plugin does not enforce NetworkPolicy (such as kind's kindnet); any pod in the compute namespace can then reach Polaris and every protected table's files. Never set it on a cluster that holds real data. See "Network policies" below. |
| `image_registry_credentials` | `{}` | Pull credentials for registries that require authentication, as `{ <registry> = { username, password } }`, keyed by the registry host with an optional port exactly as it starts an image reference (`registry.example.com`, `registry.example.com:5000`), with no scheme, path or trailing slash. Used for every image the data plane runs, or the agent starts, from that registry, the updater's own included. Stored in Terraform state and in a Secret `image-pull` in each of the four namespaces. Sensitive; username and password must not be empty. See "Using a private mirror" below. |
| `updater_namespace` | `allodium-dataplane-updater` | Namespace created for the updater: the release verifier, the release applier, the pinned root, and the `Release`, `ImageAllowList` and `PlatformState` resources they keep. `ReleaseApprovals` go in it too. Must differ from `compute_namespace`, `storage_namespace`, and `issuer_namespace`. |
| `updater_image` | `""` (the module release's image) | Image of the updater itself, as one digest-pinned reference (`repository@sha256:<64 hex>`), to pull it from a mirror or run a local build. The platform's images come from `updater_image_registry` instead. Empty uses the image built with this module's release. The module in a git checkout is not a release and names no image, so there this is required: see "Versioning" below. |
| `updater_min_sequence` | `1` | Lowest release sequence number the updater accepts, for rollback protection. Whole number >= 1. |
| `update_policy` | `patch-auto` | Which releases the updater installs by itself once the first one is installed: `patch-auto` (a patch such as 1.2.5 to 1.2.6, after `updater_soak`; any other release needs a `ReleaseApproval`), `auto` (a patch after `updater_soak`, any other release after `updater_minor_soak` plus the ring delay), `approve` (every release needs a `ReleaseApproval`), or `manual` (only `release_version`, without a soak). See "Which releases it installs" above for the rules that hold under every policy. |
| `updater_automatic_rollback` | `true` | Whether the updater puts the previous release back when an upgrade fails, as long as the failed release changed nothing that an older one can't run with. `false` leaves the failed upgrade in place for you to look at. |
| `updater_watch_period` | `""` (five minutes) | How long a release must stay healthy after its last step before the updater records it as installed, as a positive Go duration (`10m`). A release that turns unhealthy within it counts as failed. |
| `updater_ring` | `standard` | Rollout ring: `early`, `standard` or `late`. A release may set a delay per ring, which comes on top of the soak for every release that is not a patch. |
| `updater_soak` | `72h` | How long a patch, or a release that needs approval, waits after the updater first verified it before it is installed, as a Go duration. A `ReleaseApproval` with `skipSoak` ends the wait. Not applied under `manual` or to a first install. |
| `updater_minor_soak` | `168h` | The same for a release that is not a patch and needs no approval, which only `auto` has. |
| `updater_cosign_public_keys` | `[]` | PEM-encoded public keys (ECDSA P-256 or P-384, or Ed25519) of your own. When set, every release, the first one too, needs a `ReleaseApproval` whose `cosignature` one of these keys made. Keep the approval of the installed release: it is checked again when settings change. |
| `updater_allow_unenforced_sigsum` | `false` | Accept an `updater_pinned_root` that doesn't require a proof that each release was logged publicly. Only development and staging roots lack the requirement. Leave it `false` for a data plane that holds real data. |
| `updater_reset_floor_for_root` | `""` | Fingerprint of `updater_pinned_root` (`sha256:<64 hex>`), to let a newly pinned, unrelated root start at lower feed versions and release sequences than the updater accepted under other roots. The updater prints the value to set when it needs one. Set it back to `""` once a release is installed under that root. |
| `updater_channel` | `stable` | Release channel the updater follows: `stable`, `beta`, or `dev`. |
| `updater_image_registry` | `""` (`ghcr.io/allodium-co/dataplane`) | Registry and path that Allodium's own images are pulled from, with no scheme or trailing slash, e.g. `registry.example.com/allodium`. Third-party images are not affected. The admission policy gives the issuer's signing key only to images from `<registry>/issuer`, so a mirror must serve the issuer under exactly that name. To change it on an installed platform, see "Using a private mirror" below. |
| `updater_poll_interval` | `5m` | How often the release verifier reads the feed and looks for images that no release lists, as a positive Go duration of at most `15m`. |
| `updater_extra_allowed_digests` | `[]` | Extra image digests (`sha256:<64 hex>`) to allow in the platform namespaces, such as the sidecar of a service mesh. They are kept in the `ImageAllowList` under `spec.extra`. They never count for a pod that takes the token-signing key or runs under a platform ServiceAccount. |
| `updater_spark_allowed_digests` | `[]` | Image digests (`sha256:<64 hex>`) of your own Spark image, which no release lists. Admission allows them only for pods under the Spark driver or Spark executor ServiceAccount in `compute_namespace`, chosen by ServiceAccount and never by pod label, and never for another platform ServiceAccount. This only admits the digest: nothing in the module points the agent at another Spark image, which comes from the signed release. |
| `updater_admission_enforcement` | `"Deny"` | `"Deny"`: admission refuses every pod in the platform namespaces whose image no promoted release lists, and refuses all of them while the image allow-list is missing. `"Warn"`: admission only warns and audits, even with a missing or broken list. Set `"Warn"` and apply to recover; see "Admission enforcement". |

None of these defaults embed a secret — every credential-shaped input has no
default, or an empty one, and is marked sensitive.

## Outputs

| Name | Description |
|---|---|
| `storage_namespace` | Namespace Postgres and the query-log reader run in. |
| `compute_namespace` | Namespace Polaris, the agent, the auth gateway and your users' warehouses, clusters and notebooks run in. |
| `issuer_namespace` | Namespace the in-cluster token issuer runs in. |
| `installed_release` | Version of the release the updater has installed, as of the last apply or refresh. During an upgrade, and after a failed one, the release before it. |
| `updater_namespace` | Namespace the updater (the release verifier and the release applier) runs in. |
| `updater_allowlist_name` | Name of the `ImageAllowList` resource in `updater_namespace` holding the allowed image digests. |
| `updater_install_config_name` | Name of the ConfigMap in `updater_namespace` holding the settings, without secrets, that the updater installs the platform with. |
| `updater_admission_policy_name` | Name of the cluster-scoped ValidatingAdmissionPolicy checking platform image digests for this install. |
| `updater_applier_fence_policy_name` | Name of the cluster-scoped enforcing ValidatingAdmissionPolicy fencing mutations by the release applier for this install. |
| `updater_pod_fence_policy_name` | Name of the cluster-scoped ValidatingAdmissionPolicy checking every pod in the platform namespaces of this install. |
| `updater_networkpolicy_fence_policy_name` | Name of the cluster-scoped enforcing ValidatingAdmissionPolicy restricting the release applier to pod-to-pod NetworkPolicies of an allowed shape. |
| `updater_state_fence_policy_name` | Name of the cluster-scoped enforcing ValidatingAdmissionPolicy that lets only the release applier write its PlatformState record, and lets nobody delete it while its namespace stays. |
| `updater_allowlist_fence_policy_name` | Name of the cluster-scoped enforcing ValidatingAdmissionPolicy that lets only the release verifier change the spec of the image allow-list, and lets nobody delete it while its namespace stays. |
| `privileged_service_accounts` | Map of the platform's privileged ServiceAccounts, keyed by `<namespace>/<service_account>`, with `namespace`, `service_account` and `component`. |
| `issuer_idp_mapping_configmap` | Name of the ConfigMap in `issuer_namespace` holding `idp_mapping`. |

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
  query, Polaris vends short-lived credentials scoped to the tables it reads:
  read-only for a user with `TABLE_READ_DATA`, read-write with write privileges.
  So a user's catalog grants decide which files they can read, not only which
  tables they can load. The warehouses cache no table files in this mode, since
  a cached file would be served without the credentials that scope the read, so
  a coordinator reads a table's metadata files from the store on every query,
  which adds to query planning time. Polaris gets those credentials through STS
  AssumeRole with `s3_access_key`. S3-compatible stores such as MinIO, RustFS
  and Ceph usually answer STS at `s3_endpoint` itself; if yours answers
  elsewhere, set `s3_sts_endpoint`. On AWS, set `s3_role_arn` to a role that can
  read and write the bucket and that `s3_access_key` may assume: the module
  refuses an AWS `s3_endpoint` in this mode without one. AWS answers STS only at
  its own endpoint, so there the module points Polaris at
  `https://sts.<s3_region>.amazonaws.com` unless `s3_sts_endpoint` names
  another; list its addresses in `object_store_cidrs`.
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
`s3_secret_key` restarts Polaris soon after the apply, which interrupts catalog
requests for a few seconds. In `catalog_only` mode the running warehouses read
the key only when they start too: stop and start each from the workspace once
Polaris has restarted.

Where your object store supports it, add a bucket policy that admits
requests only from your cluster's egress addresses. A key copied out of the
data plane is then of no use anywhere else.

Vended credentials last about an hour. Trino renews them near expiry with
the warehouse's own catalog principal, which holds no grants, so a single
read that runs longer than the credentials' lifetime fails rather than
continuing.

The module owns the catalog's storage configuration. Every time the updater
installs a release or changed settings, it writes it again from these inputs, so
a mode change reaches an existing catalog, and a location or setting added to it
by hand through Polaris's management API is replaced. A change Polaris won't
make in place, such as a warehouse location other than the one the catalog was
created with, fails the bootstrap Job: the `PlatformState` is then `Failed` with
the reason `job_failed` and names it.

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
- The catalog bootstrap Job removes Spark's catalog principal, its roles and its
  credential, soon after the apply.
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

## Network policies

The compute namespace is locked down with NetworkPolicies: default-deny egress
and ingress, with narrow allows. The agent, the Polaris bootstrap Job, Spark
Connect drivers, the auth gateway and the data-plane issuer (in
`issuer_namespace`) may reach the Kubernetes API, and only at
`api_server_cidrs`: the agent to run your workloads and report usage, the
bootstrap Job to store the catalog's credentials in a Secret, a driver to start
its executors, which it may do only within the Spark admission policy, the
gateway to check the identity token each warehouse presents when it fetches its
access rules, which is all its cluster role allows, and the data-plane issuer to
record break-glass Warning Events in `issuer_namespace`, which is all its
namespaced role allows. NetworkPolicy sees the API server's endpoint address,
not the `kubernetes` Service ClusterIP, so a CIDR that misses the endpoints
blocks the agent.

A driver runs your users' code, so whatever `api_server_cidrs` covers on
6443 and 443 is reachable from that code. List the API server endpoint's own
addresses (`/32`, `/128`), not a node or VPC subnet, where an ingress
controller's host port, another cluster's API server or a load balancer could
be listening on the same ports.

On Cilium, if your API server runs on the cluster's own nodes (a self-managed
control plane, kubeadm or kind), Cilium's `policy-cidr-match-mode` must include
`nodes`. By default Cilium treats a node's address as the node (the `host` and
`kube-apiserver` identities), not as a CIDR, so the ipBlock on
`api_server_cidrs` never matches it, and no standard NetworkPolicy rule can
select it. Without the setting, the Polaris bootstrap Job cannot store the
catalog's credentials, the install fails and `terraform apply` gives the reason.
The agent then waits for those credentials and never starts. Spark Connect
drivers reach the API server through the same kind of rule, so they would be
denied too. Set it in Cilium's Helm values:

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
Polaris. So the data plane runs a small canary pod, which Polaris's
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

A NetworkPolicy can't tell one warehouse from another, so any
warehouse's pods can reach any coordinator in the namespace.

The gateway and Valkey talk TLS only, and the gateway verifies Valkey's
certificate against a CA that a Job generates in-cluster, in the Secret
`gateway-valkey-tls-cert` in the compute namespace. The CA's private key is
never kept. Both certificates last ten years and rotate by themselves: the Job
runs each time the updater installs a release or changed settings, and within a
year of their expiry it replaces both. To rotate on demand, delete
`gateway-valkey-tls-cert` and make the updater run its Jobs, as in "Making the
updater run its Jobs" below. Until the Job has run, neither a Valkey pod nor a
gateway pod that has to start again can, for want of the Secret.

A rotation costs a short outage, never a replay. The Job annotates the
Valkey Deployment so Valkey restarts with the new certificate at once, but the
new CA takes a minute or so to reach the running gateway pods. Until it does,
the gateway can't verify Valkey, takes itself out of service, and every request
through it gets a 503, not only those with a DPoP proof. After that, Valkey's
cache is empty, so requests with a DPoP proof get a 503 for one more replay
window.

The certificates are valid from the moment the Job generates them, by the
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
records. The Collector itself may reach DNS, the compute namespace and the
destinations you open with `query_log_egress`, nothing else.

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
  dropping them when full, like the data plane's own exporters. Leave it out and
  records waiting for the destination are held in memory and lost when the
  Collector restarts. Keep `sizer = "bytes"`: without it the queue counts
  requests, and its disk use has no bound. Every queue shares the one PVC,
  and the data plane's own two exporters may fill three quarters of it, so your
  exporters' `queue_size` together must fit in the remaining quarter.

### The disk queue

Records an exporter hasn't delivered yet wait in a queue on a
PersistentVolumeClaim, `query-log-collector-queue` (`query_log_queue_size_gib`,
2 GiB by default, on `query_log_storage_class` or else `storage_class`), so a
Collector restart or a destination outage doesn't lose them. The data plane's
own exporters each queue up to three eighths of it, measured in bytes, so long
queries fill it only as fast as their size. A full queue doesn't drop a record:
the Collector stops answering Trino until there is room, and Trino retries, for
about five minutes, then drops the event (see below). Size the PVC for the
outage you want to ride out before the first install: its StorageClass and size
are fixed once it exists, and changing the inputs later doesn't change it (see
"Changing settings" above). Destroying the module deletes it, and any record
still in it.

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

**Roles.** The Postgres setup Job, the only thing that connects as the admin
`pgadmin`, creates these roles, none of them a superuser, and sets the
passwords of those that log in from the generated Secrets:

| Role | May |
|---|---|
| `query_log_writer` | Connect to `query_history` and insert into `query_log.records`; nothing else, not even read it. The query-log service connects as it. |
| `query_log_reader` | Connect to `query_history` and read `query_log.records`. The query-log reader, in the storage namespace, connects as it. |
| `query_log_maintainer` | Owns `query_history`, its `query_log` schema, the table and its partitions; creates and drops partitions. The retention CronJob connects as it. |
| `polaris` | Owns `polaris_db` and everything in it. Polaris connects as it. |
| `access_rules_owner` | Owns `access_rules`, the database of the catalogs' row filters and column masks, its tables and the trigger that records every change. Cannot log in. |
| `access_rules_verifier` | Connect to `access_rules`, read and change rules, and read their history; never write, change or delete a history row, which the trigger writes with who made the change and when. The gateway's verifier, in the compute namespace, connects as it to serve the rules API. |

**Every database loses `PUBLIC`'s CONNECT.** The setup Job revokes it on
every database that allows connections, so each role reaches only its own
database. A role of your own that relied on `PUBLIC` to connect, rather
than a grant of its own, can't connect: grant it `CONNECT` on its
database explicitly.

**Retention.** Rows go into one partition per calendar month (UTC) of when they
were stored, and a daily CronJob drops a month's partition whole once all of it
is older than `query_history_retention_months` (12 by default, at most 120). So
a row is kept at least that many months and at most about one more, counted from
when it was stored, not from when its query ran: a record the Collector delivers
late still lands in a partition that is kept. Nothing else deletes rows.
Lowering the input deletes data soon after the apply: the Postgres setup Job
runs retention when the updater installs the new setting, so going from 12 to 3
drops the nine oldest months' partitions within minutes. Raise it before history
you want to keep falls out of the new period, never after.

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
`access-rules-verifier-password`), make the updater run its Jobs, and restart
the workload that reads it at start:

```bash
kubectl -n <storage-namespace> delete secret query-log-writer-password
# make the updater run its Jobs, see below, and wait until it is Idle
kubectl -n <compute-namespace> rollout restart deployment/query-log
```

One Job creates a fresh password in the storage Secret and syncs the matching
Secret in the compute namespace (for `polaris`, `query_log_writer` and
`access_rules_verifier`), and the setup Job sets the new password on the
Postgres role. Restart `deployment/polaris` for `polaris-db-password`,
`deployment/query-log` for `query-log-writer-password`, or
`deployment/query-log-reader` in the storage namespace for
`query-log-reader-password`. The retention CronJob picks up
`query-log-maintainer-password` on its next run, and the gateway reads
`access-rules-verifier-password` on every new connection without a restart.

**Making the updater run its Jobs.** The updater runs the platform's Jobs when
it installs a release, and when it installs changed settings. Deleting a Secret
doesn't start it. So change an input that the platform is installed with and
apply: raising `query_history_retention_months` by one, for example, changes
nothing else at once. Keep the new value, or set it back in a later apply, which
runs the Jobs once more. Then follow it as in "Following an upgrade" above.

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

To pull Allodium's images from a registry of your own, copy them there and name
it in two inputs:

```hcl
module "data_plane" {
  # ...

  # Allodium's images of the release: allodium-agent, issuer, marimo, query-log
  # and spark-connect.
  updater_image_registry = "registry.example.com/allodium"
  # The updater's own image.
  updater_image = "registry.example.com/allodium/release-verifier@sha256:<digest>"

  # Only when the registry requires authentication.
  image_registry_credentials = {
    "registry.example.com" = { username = "allodium-pull", password = var.registry_token }
  }
}
```

A signed release names each image by digest, so the copies must keep their
published names and digests: the updater runs
`registry.example.com/allodium/allodium-agent@sha256:<digest>`. Copy the whole
image, every platform and the index over them included, for example with
`skopeo copy --all --preserve-digests`. The issuer in particular must be at
exactly `<updater_image_registry>/issuer`, here
`registry.example.com/allodium/issuer`: the admission policy lets only images
from that repository reach the issuer's signing key, so an issuer pulled under
any other name is refused. You find the digests here:

- the release's images: in its manifest in the feed,
  `<updater_feed_url>/targets/releases/<channel>/<version>.json`, under
  `components[].images[]`, where `origin` is `first-party`;
- the updater's image: in `files/release.json` in the module archive.

**Switching an installed platform to a mirror**, or from one mirror to
another, takes one extra step. The policy names the new issuer repository as
soon as Terraform applies it, but the updater moves the running platform to the
new registry only when it installs again. Until then the issuer's Deployment and
its key rotation CronJob still name the old registry, and their new pods are
refused. So in the same apply that changes `updater_image_registry`, also make
the updater run its Jobs, as in "Making the updater run its Jobs" above: that
installs the platform again from the new registry.

Copy the images of a release before the updater installs it. Under `patch-auto`
and `auto` that can be as soon as its soak ends. When an image isn't in the
mirror, the upgrade is `Blocked` with the reason `image_pull_failed` until it
is.

`image_registry_credentials` is keyed by the registry exactly as it starts the
image references. The module creates a `kubernetes.io/dockerconfigjson` Secret
named `image-pull` from it in each of the four namespaces and gives it to every
pod that runs one of these images; the agent hands it on to the Trino, Spark and
tool pods it starts. The credentials are stored in Terraform state and in those
Secrets, so use a token that can only pull. They stay in your cluster: the
control plane never receives them.

The other images the data plane runs, such as Polaris, Postgres, Trino,
Envoy, Valkey and the OpenTelemetry Collector, come from their public
registries, and these inputs don't repoint them. The charts are no images: they
come from the release feed, and no chart registry is involved. To serve them
yourself, copy the whole feed and name your copy in `updater_feed_url`.

## Catalog administrator

What each user can see and do in the catalog is decided by Polaris RBAC.
Polaris starts with no role for your users, so the platform role
`catalog:admin` makes its holders administer the catalog from the first
install, like a Databricks metastore admin. Grant it to a user in the
accounts app. It reaches the data plane in the user's access token, in the
`allodium_roles` claim the gateway and Polaris already verify, and nothing
about the catalog is sent back to the control plane.

Each time the updater installs a release or changed settings, the Polaris
bootstrap Job makes sure that:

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

When the `PlatformState` is `Failed` with the reason `job_failed` and its
message names a Job `polaris-bootstrap-<version>`, this Job failed.
`kubectl logs -n <compute namespace> -l app.kubernetes.io/component=bootstrap --prefix --tail=-1`
shows why, one pod per attempt; a failed Job and its pods are kept for a day, so
the output can include earlier attempts.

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
namespace and RBAC. Neither Terraform nor the updater reads the private key:

- **Default (in-cluster custody):** when `issuer_signing_key_secret_name` is
  empty, the Job `issuer-signing-key-init` runs `issuer init-signing-key` inside
  the cluster to ensure `Secret/issuer-signing-keys` exists. On a fresh install
  it generates a P-256 key in-cluster; on every later install it leaves the
  active key and any in-progress rotation untouched.
- **Customer-managed (`issuer_signing_key_secret_name`):** when set, the
  issuer mounts that Secret read-only, and there is no init Job, rotator RBAC or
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

## Versioning

The module and the platform have a version each:

- The module's is in the URL of its `source`. It decides which updater runs,
  with which rights and policies.
- The platform's is the release the updater installs, which `release_version`
  names for the first install. `installed_release` says which one runs.

Each release `vX.Y.Z` publishes both under the same number. Start with a module
at least as new as `release_version`. The updater then upgrades the platform by
itself, so the platform's version can become higher than the module's. That is
fine until a release needs a newer module (see "Upgrading the module" above).
Keep `modules/crds` on the same version as the module.

The released module is the archive `allodium-data-plane-module-X.Y.Z.tar.gz` on
the GitHub Release `vX.Y.Z`. It states its own version and the updater image
built with it, by digest, in `files/release.json`. The copy in git, at a tag
too, is not a release: it states neither, and a plan of it is refused unless you
set `updater_image`.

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
(`allodium-agent`, `issuer`, `marimo`, `query-log`, `spark-connect`) and
third-party images (Trino, Polaris, Postgres, Envoy, Valkey, OPA, OpenTelemetry
Collector, alpine/curl, busybox) — is pinned by `sha256` digest.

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

The data plane runs Polaris 1.9.1, whose catalog tables in Postgres are at
schema version 6. Polaris does not migrate its own tables, so each time the
updater installs a release, a schema-bootstrap Job brings them to the version
the new Polaris needs before the Polaris Deployment is rolled. The migration
runs as Polaris's own Postgres role and in one transaction: if it fails, the
tables stay as they were and the old Polaris keeps running. When the
`PlatformState` is `Failed` with the reason `job_failed` and its message names a
Job `polaris-schema-bootstrap-<version>`, this Job failed;
`kubectl logs -n <compute namespace> -l app.kubernetes.io/component=schema-bootstrap --all-containers --prefix`
shows why, for a day: then the failed Job is deleted. Two states refuse the
upgrade on purpose:

- tables older than schema version 4 (Polaris before 1.4), which the Job
  cannot migrate;
- tables newer than this Polaris uses, written by a newer Polaris: going back to
  an older release is not supported once a newer one has run. Restore Postgres
  from a backup taken before that upgrade instead.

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
