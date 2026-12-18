# If the updater is compromised

What to do when you suspect that someone controlled the updater's pods,
`release-verifier` or `release-applier`, in the updater namespace.
[TRUST-BOUNDARY.md](TRUST-BOUNDARY.md) says what such an attacker can do and what
the admission policies still stop.

Signs to act on:

- The `ImageAllowList` in the updater namespace names a digest that no signed
  release on your feed contains (step 4 shows how to check).
- A workload, Service, ConfigMap or NetworkPolicy in the issuer, storage or
  compute namespace that no release of yours has.
- The updater's pods ran an image other than the one your Terraform pins, or
  something other than the module could create pods, tokens or Secrets in the
  updater namespace.

Stopping the updater ends the attacker's control of it, but not what they left
behind. A workload they planted keeps running, and installing a release again
doesn't remove objects the release doesn't have. A credential they read keeps
working until you rotate it. So go through every step below, in order.

Commands use `<updater-ns>`, `<issuer-ns>`, `<storage-ns>` and `<compute-ns>`
for the module's `updater_namespace`, `issuer_namespace`, `storage_namespace`
and `compute_namespace`. They need a cluster administrator.

## 1. Stop the updater

```bash
kubectl -n <updater-ns> scale deployment/release-verifier deployment/release-applier --replicas=0
kubectl -n <updater-ns> get pods
```

Wait until no pod is left. A ServiceAccount token taken from one of these pods
stops working once its pod is deleted, because Kubernetes binds the token to the
pod. Nothing else in the module can create a token for these accounts.

Don't run `terraform apply` until step 4: it scales the updater up again.
Releases don't install while it is stopped, and pods that are already running
keep running.

## 2. Keep a record

Save what the updater left, before you change anything:

```bash
kubectl -n <updater-ns> get imageallowlist image-digest-allowlist -o yaml > allowlist.yaml
kubectl -n <updater-ns> get releases,releaseapprovals,platformstates -o yaml > updater-state.yaml
kubectl -n <updater-ns> get events --sort-by=.lastTimestamp > updater-events.txt
for ns in <issuer-ns> <storage-ns> <compute-ns>; do
  kubectl -n "$ns" get deployments,statefulsets,jobs,cronjobs,pods,services,configmaps,networkpolicies,poddisruptionbudgets,persistentvolumeclaims -o yaml > "platform-$ns.yaml"
done
```

Also keep your cluster's audit log for the updater's ServiceAccounts
(`system:serviceaccount:<updater-ns>:release-verifier` and `…:release-applier`),
if your cluster keeps one.

## 3. Remove what doesn't belong

Everything the applier writes carries the label `allodium.io/owner=updater`, an
attacker's objects included, so the label doesn't tell them apart. List the
objects in each platform namespace, newest first, and account for each one:

```bash
for ns in <issuer-ns> <storage-ns> <compute-ns>; do
  kubectl -n "$ns" get deployments,statefulsets,daemonsets,jobs,cronjobs,services,configmaps,networkpolicies,poddisruptionbudgets \
    --sort-by=.metadata.creationTimestamp -L allodium.io/owner,app.kubernetes.io/component
done
```

- Delete any object you can't account for, and any pod that runs an image digest
  that no signed release lists (step 4 shows how to get the list).
- In the compute namespace, warehouses and Spark clusters are created by the
  agent from the workspace, not by the updater. Compare them with the workspace's
  list.
- A NetworkPolicy the applier wrote can only open traffic between the platform's
  own pods. Delete any you don't account for. The module's own default-deny
  policies are Terraform's and don't carry the owner label.

Objects the release does have but that the attacker changed are reset in step 4.

## 4. Restore the updater

1. Check that `updater_image` (or the module release you use) names the updater
   image you expect. If the compromise came through the updater image itself,
   stay at step 1 until a fixed release is out.
2. Change an input the platform is installed with, as in "Making the updater run
   its Jobs" in the module's README, and run `terraform apply`. That scales the
   updater up again, sets its policies back, and makes the applier install the
   release again with all its Jobs, which resets every object of the release
   that was changed.
3. The verifier makes the `ImageAllowList` again from the signed feed at its
   first check, so a digest that the attacker added drops out. Check it against
   the feed yourself. The verifier writes this list, and the `Release` objects
   too, so take the releases from the feed's signed index, not from either.
   `<feed>` is `updater_feed_url` and `<channel>` is `updater_channel`:

   ```bash
   kubectl -n <updater-ns> get imageallowlist image-digest-allowlist \
     -o jsonpath='{range .spec.verified.*}{range @[*]}{@}{"\n"}{end}{end}' | sort -u > listed.txt
   curl -fsS <feed>/metadata/targets.json \
     | jq -r '.signed.targets | keys[]' | grep '^releases/<channel>/[^/]*\.json$' > releases.txt
   while read -r path; do
     curl -fsS "<feed>/targets/$path" | jq -r '.components[].images[].digest'
   done < releases.txt | sort -u > signed.txt
   comm -23 listed.txt signed.txt   # must print nothing
   ```

   This reads the feed as it is served. To check its signatures too, verify a
   copy of it with `allodium-release verify` against your pinned root, as
   [RELEASE-SIGNING.md](RELEASE-SIGNING.md) describes. A digest that only
   `spec.extra` holds is one you set in `updater_extra_allowed_digests`.

## 5. Rotate the token-signing key

The admission policies give the key only to images from the issuer's
repository that signed releases list. Rotate it anyway: you can't tell from
inside the cluster whether that held.

First see whether a rotation was under way, because a key published during the
compromise counts as taken too:

```bash
kubectl -n <issuer-ns> exec deploy/issuer -- issuer rotate-key status
```

If it shows a rotation in progress, finish it, then rotate once more. To
rotate:

```bash
kubectl -n <issuer-ns> exec deploy/issuer -- issuer rotate-key run --force
```

`--force` skips the waits that "Rotation procedure and timings" in the module's
README describes. That has a cost:

- Services that haven't fetched the new public key yet refuse tokens signed with
  it, for up to 15 minutes (Trino polls the key set that often). Users and
  machine clients see failed requests meanwhile.
- Tokens signed with the old key stop working at once, so clients sign in again.
- Services that cached the old public key keep accepting it until their next
  refresh, up to about 16 minutes after the retire step. Count the key as usable
  by the attacker until then.

Without `--force` there is no outage, but the old key stays trusted for at least
95 minutes.

With `issuer_signing_key_secret_name`, rotate it in your own Secret as described
under "Rotating an externally managed signing key" in the README.

## 6. Rotate the platform's other credentials

Treat every Secret in the three platform namespaces as read. For a Secret that a
Job generates, the Job creates it only when it is missing: delete it, make the
updater run its Jobs (README, "Making the updater run its Jobs"), then restart
the workloads that read it at start. If a Secret with the old name listed in the
last column exists, delete it too, or the Job copies its value back.

| Secret | Namespace | How to replace it | Restart afterwards | Old name |
|---|---|---|---|---|
| `issuer-valkey-password` | issuer | Delete, run Jobs | `deployment/issuer-valkey`, `deployment/issuer` | `issuer-valkey` |
| `issuer-valkey-tls-cert` | issuer | Delete, run Jobs | `deployment/issuer-valkey` | `issuer-valkey-tls` |
| `issuer-jwks-tls-cert` | issuer | Delete, run Jobs. The Job makes a new CA and copies it to `issuer-jwks-ca-cert` | Every service that checks tokens: gateway, Polaris, query-log reader, warehouses, Spark clusters | `issuer-jwks-tls` |
| `issuer-service-accounts` | issuer | Delete, run Jobs. Every machine client gets a new secret, written once to `issuer-sa-secret-<id>`; hand them out and delete those Secrets | None | |
| IdP client secret (`idp.client_secret_ref`) | issuer | Rotate at your IdP, update the Secret | `deployment/issuer` | |
| `polaris-db-password`, `query-log-*-password`, `access-rules-verifier-password` | storage | README, "Rotating a password" | As listed there | |
| `postgres-admin-password` | storage | `ALTER ROLE` in Postgres first, then change `postgres_password` and apply | None | |
| `gateway-valkey-password` | compute | Delete, run Jobs | `deployment/gateway-valkey`, `deployment/gateway` | `gateway-valkey` |
| `gateway-valkey-tls-cert` | compute | README, "Network policies", on the gateway's Valkey certificates | Done by the Job | |
| `gateway-mask-salt-key` | compute | Delete, run Jobs. Masked values change from then on | `deployment/gateway` | `gateway-mask-salt` |
| `agent-trino-internal-secret` | compute | Delete, run Jobs | Stop and start every warehouse | `agent-trino-internal` |
| `object-store-credentials` | compute | New key at your object store, change `s3_access_key`/`s3_secret_key`, apply, delete the old key | Polaris restarts by itself; with `catalog_only`, every warehouse too | |
| `spark-object-store-credentials` | compute | The same, with the `spark_s3_*` inputs | Every Spark cluster | |
| `agent-token` | compute | Ask Allodium to revoke the old enrollment token and issue a new one; change `enrollment_token`, apply | `deployment/agent` | |
| `image-pull` | all | Rotate at your registry, change `image_registry_credentials`, apply | None | |
| `dataplane-tls` | issuer, compute | Your certificate: replace it, and have the CA revoke the old one | None | |

Rotating a Secret is not always enough to cut off whoever holds the old value:

- **Postgres keeps open sessions** after `ALTER ROLE`. Restart Postgres, or end
  the old sessions with `pg_terminate_backend`, after the new passwords are set.
  With the admin password, the attacker could have changed roles, grants and the
  access rules' tables: check those.
- **The issuer's Valkey keeps its data on a volume**: refresh tokens, sign-in
  codes and break-glass links. Whoever had its password could have written
  entries of their own. To be sure, empty it (delete its data volume, the PVC
  `issuer-valkey-data`, and restart it). Everyone has to sign in again.
- **Polaris's credentials have no rotation procedure yet.** Its root credential
  lives in Polaris's own database, and the Secret `polaris-catalog-credentials`
  holds only a copy. Deleting the Secret makes the install fail. Rotate the root
  credential through Polaris's management API and write it into the Secret's
  `root-secret` and `bootstrap-credentials`. For the Trino, Spark and
  identity-sync principals, empty their keys in that Secret and run the Jobs:
  the bootstrap Job then deletes each principal and makes a new one. Restart the
  warehouses and Spark clusters afterwards. The identity-sync principal can
  administer Polaris, so check Polaris's principals, roles and grants too.

## 7. Afterwards

- Check how the attacker got in, and keep the updater namespace closed to
  everyone but cluster administrators (see TRUST-BOUNDARY.md).
- Tell Allodium, so that we can check the release feed and the issuer's image
  repository.
