# Release Signing (`allodium-release`)

`allodium-release` builds, signs, inspects, and verifies Allodium's TUF release
repository and submits every release manifest checksum to Sigsum.

## Trust Model and Key Separation

- **Root role (2-of-3 offline hardware tokens):** `R1`, `R2`, and a sealed
  offline spare `R3` held in escrow. Root keys never sit on a workstation disk
  and are never reused as targets or online keys.
- **Targets role (2-of-3 human hardware tokens):** `T1`, `T2`, and a sealed
  offline spare `T3`. **No CI key counts toward the threshold.** CI provenance
  and SBOM digests are shown to the human signer in `allodium-release diff` as
  evidence to check before touching their YubiKey.
- **Online roles (`snapshot`, `timestamp`, 1-of-1):** re-signed frequently to
  bound metadata freshness. Production online keys live in the dedicated key
  service.
- **Software keys only under a dev or staging root:** the root metadata names
  its environment in `x-allodium-environment` (`production`, `staging`, or
  `dev`). Under a `staging` or `dev` root, software PEM keys may sign every
  role, `targets` included. Under any other root, `allodium-release` refuses
  software keys for every role, holds and revocations included, and writes
  nothing. A root with no marker, or an invalid one, counts as production. A
  rotated root changes what the other roles may sign with only once it carries
  its threshold of root signatures, and the previous root's. No flag or
  environment variable overrides this.
- **Holds (1-of-N):** any single authorized `root` or `targets` key may sign a
  hold on a manifest digest to delay rollout during its soak window. A hold can
  only delay, never approve or ship a release.
- **Sigsum transparency log (required by default):** every release manifest's
  SHA-256 checksum is submitted to Sigsum and the ASCII v2 proof is stored next
  to the target (`releases/<channel>/<version>.json.proof`, referenced by
  `custom.sigsum_proof`). The Sigsum mode (`required` by default, or `warn`),
  policy, and trusted Ed25519 submitter keys are embedded under the root
  metadata (`x-allodium-sigsum`). In `required` mode, verification refuses any
  manifest without a valid Sigsum proof; in `warn` mode (for staging/bootstrap
  before a live log is configured), a missing or invalid proof is reported as a
  warning.

### Two-Token Separation (Signing Token vs GitHub Sign-In Token)

**Your release signing YubiKey MUST NOT be the same hardware token you use for
GitHub sign-in (WebAuthn / FIDO2 / SSH).**

- A compromised laptop or browser session that triggers a GitHub sign-in touch
  must never be able to elicit a TUF signing operation on the same token, and
  losing or carrying your everyday GitHub MFA key must not expose your release
  signing key.
- Keep dedicated YubiKey 5 tokens for release signing (separate tokens for root
  vs targets, and separate from GitHub sign-in tokens).
- Every signing PR in the `releases` repository also requires branch protection
  with approval from the second human signer.

## Building

`allodium-release` uses PC/SC via `piv-go` for YubiKey PIV access:

- **macOS:** built-in `PCSC.framework` — `go build ./cmd/allodium-release` works
  with no extra packages.
- **Linux:** install `libpcsclite-dev` (Debian/Ubuntu) or `pcsc-lite-devel`
  (Fedora/RHEL) and run `pcscd`, then `go build ./cmd/allodium-release`.

## Manual YubiKey PIV Exercise

1. Verify the YubiKey is visible over PC/SC:

   ```bash
   allodium-release key list-piv
   ```

2. Generate an ECDSA P-256 signing key on slot `9c` (Signature) with
   `PINPolicyAlways` and `TouchPolicyAlways` (change PIN, PUK, and management
   key from defaults before production use):

   ```bash
   allodium-release key generate-piv \
     --slot 9c \
     --serial <SERIAL> \
     --out-pub t1.pub.pem \
     --out-attestation t1.attest.pem
   ```

3. Export an existing slot's public key and TUF key ID at any time:

   ```bash
   allodium-release key export --key "piv:serial=<SERIAL>,slot=9c" --out t1.pub.pem
   ```

4. Initialize a staging repository with 3 root keys (2-of-3), 3 targets keys
   (2-of-3), online snapshot/timestamp keys, and the Sigsum policy + submitter
   public keys:

   ```bash
   allodium-release root init \
     --repo ./staging-repo \
     --environment staging \
     --root-key pub:r1.pub.pem --root-key pub:r2.pub.pem --root-key pub:r3.pub.pem \
     --targets-key pub:t1.pub.pem --targets-key pub:t2.pub.pem --targets-key pub:t3.pub.pem \
     --snapshot-key pub:snap.pub.pem \
     --timestamp-key pub:ts.pub.pem \
     --sigsum-mode required \
     --sigsum-policy ./sigsum.policy \
     --sigsum-submit-key ./sigsum-submit.pub
   ```

   `--environment` defaults to `production`, under which the software online
   keys of step 8 are refused.

   `root init` writes `metadata/1.root.json` and an initial empty
   `revocations.json` (version 1). It refuses, and writes nothing, when the
   repository already holds any root metadata or a `revocations.json`; change an
   existing root with `root rotate`. Both root holders confirm the printed
   SHA-256 of `1.root.json` on two different machines, then each signs root and
   the initial revocation list with their PIV token:

   ```bash
   allodium-release sign root        --repo ./staging-repo --key "piv:serial=<R1_SERIAL>,slot=9c"
   allodium-release sign root        --repo ./staging-repo --key "piv:serial=<R2_SERIAL>,slot=9c"
   allodium-release sign revocations --repo ./staging-repo --key "piv:serial=<R1_SERIAL>,slot=9c"
   allodium-release sign revocations --repo ./staging-repo --key "piv:serial=<R2_SERIAL>,slot=9c"
   ```

5. Review a candidate release manifest and its CI provenance before signing.
   Every `v*.*.*` tag's `publish-charts.yml` run uploads it, unsigned, as the
   `release-<version>` workflow artifact: `release-manifest.json` plus
   `charts/<chart>-<version>.tgz`, the exact chart archives it digests and
   that the tag pushed to GHCR. Copy the archives under the feed's `charts/`
   prefix, where the release verifier fetches them by name and checks their
   digest. The run has already refused a manifest that misses an image the
   charts render. It has also refused a Polaris schema change that ships with
   other changes to what the platform charts ship, or in a release that is not
   `x.y.0` (or a prerelease of one). To write a manifest without a tag, see
   `scripts/release-manifest.sh`.

   The version number decides what installs by itself under the `patch-auto`
   policy. A patch (`1.2.5` to `1.2.6`) installs itself after the soak, and a
   minor (`1.2.5` to `1.3.0`) waits for the customer's approval. A release
   with an irreversible or contract migration the install does not have yet
   always waits for approval, under every policy. So put only fixes in a
   patch: no new features.

   Every manifest lists every migration, whether or not an install has already
   run it. A migration's ID changes when its content changes:

   - Polaris: `polaris-schema-v<N>`, where `N` is the Polaris schema version.
   - Postgres: `postgres-setup-` and the first 12 hex characters of a SHA-256
     over the files that define the setup. From the repository root:

     ```bash
     (export LC_ALL=C; shasum -a 256 \
       cmd/query-log/setup.go \
       internal/authz/rulestore/schema.sql \
       internal/authz/rulestore/setup.go \
       internal/querylog/maintain.go \
       internal/querylog/schema.sql \
       internal/querylog/setup.go | shasum -a 256 | cut -c1-12)
     ```

     After an intended setup change, put the new ID in
     `deployments/common/allodium-dataplane-storage/release-steps.json`. The
     unit test in `internal/releasesteps` fails until then and prints it.
     The ID does not cover the setup Job's template or the chart values it
     passes, such as the retention and the Polaris role and database names.

   ```bash
   allodium-release diff \
     --repo ./staging-repo \
     --manifest ./release-1.4.2.json \
     --chart-values /path/to/dataplane
   ```

6. Add the release (submits checksum to Sigsum, stores `.proof` beside the
   target, and collects the first hardware targets signature):

   ```bash
   allodium-release add-release \
     --repo ./staging-repo \
     --manifest ./release-1.4.2.json \
     --sigsum-submit-key ./sigsum-submit.key \
     --sign-key "piv:serial=<T1_SERIAL>,slot=9c"
   ```

   A release can need an earlier one, through `requires.upgrade_from_sequence`
   or a migration's `requires_from_version`. `add-release` refuses such a
   release, before it submits anything to Sigsum, when no listed release on the
   same channel leads to it. Add the earlier release first. A revoked release
   does not count, also when `revocations.json` is not signed yet.

7. Second human signer reviews with `allodium-release diff --repo ./staging-repo`
   and adds the second hardware signature:

   ```bash
   allodium-release sign targets \
     --repo ./staging-repo \
     --key "piv:serial=<T2_SERIAL>,slot=9c"
   ```

8. Sign the staging online roles (`snapshot`, then `timestamp`). The snapshot
   lists `revocations.json`, so the list must be valid by now: not expired, and
   signed by the root threshold (step 4).

   ```bash
   allodium-release sign snapshot  --repo ./staging-repo --key file:./snap.key.pem
   allodium-release sign timestamp --repo ./staging-repo --key file:./ts.key.pem
   ```

9. Verify the entire repository offline from the pinned `1.root.json`:

   ```bash
   allodium-release verify --repo ./staging-repo --pinned-root ./staging-repo/metadata/1.root.json
   ```

## Rotation, Revocation, and Holds

- **Root / key rotation:**

  ```bash
  allodium-release root rotate \
    --repo ./staging-repo \
    --remove-key targets:<OLD_KEY_ID> \
    --add-key targets:pub:t4.pub.pem
  allodium-release sign root --repo ./staging-repo --key "piv:serial=<R1_SERIAL>,slot=9c"
  allodium-release sign root --repo ./staging-repo --key "piv:serial=<R2_SERIAL>,slot=9c"
  ```

  A timestamp or snapshot key that a root dropped can never return to that
  role, so use a new key: `root rotate` and `sign root` refuse the old one, and
  a repository whose signed roots brought one back fails `verify` for good.
  If `sign root` refuses a root that is not published yet, delete its
  `<n>.root.json` and rotate again from the root before it.

  Installs remember the highest timestamp and snapshot versions they accepted,
  and which keys the root trusted for the role at that time. What a rotation of
  an online key does to that memory depends on the kind of change:

  - **Adding a key** next to the old one keeps it. Older metadata stays refused.
  - **Replacing every key** of the role at once starts its versions over. The
    old keys' metadata is no longer accepted. Do this when a key may have leaked.
  - **Dropping one key and keeping another** makes installs forget the versions
    they accepted while the dropped key was trusted. Older metadata signed with
    a kept key is then accepted again until it expires. `root rotate` and
    `root revoke --role --key-id` warn about this and still write the root. If
    the dropped key may have leaked, do not publish that root. Delete its
    `<n>.root.json` and rotate again from the root before it, replacing every
    key of the role at once.

- **Root environment:** mark a root that has no environment yet, or tighten a
  marked one (`dev` to `staging` to `production`), then sign the new root as
  above. A marked root is never loosened; start a new repository instead.

  ```bash
  allodium-release root rotate --repo ./staging-repo --environment staging
  ```

  The new root's own environment decides which keys may sign it. To tighten a
  repository with software keys to `production`, first rotate in hardware keys
  for every role under the current environment, then rotate the environment and
  sign the new root with the hardware root keys.

- **Release revocation (root-signed `revocations.json` using `contract/release.RevocationList`):**

  ```bash
  allodium-release root revoke \
    --repo ./staging-repo \
    --digest sha256:<MANIFEST_SHA256> \
    --version 1.4.2 \
    --sequence 37 \
    --min-replacement-sequence 38 \
    --reason "compromised build"
  allodium-release sign revocations --repo ./staging-repo --key "piv:serial=<R1_SERIAL>,slot=9c"
  allodium-release sign revocations --repo ./staging-repo --key "piv:serial=<R2_SERIAL>,slot=9c"
  allodium-release sign snapshot    --repo ./staging-repo --key file:./snap.key.pem
  allodium-release sign timestamp   --repo ./staging-repo --key file:./ts.key.pem
  ```

  The root signatures are not the last step. Sign a new snapshot, then a new
  timestamp, and publish the list together with them. In production these are
  the two online signatures, made with the production online keys. Do the same
  after `root revoke --refresh`, which renews the list before it expires.

  - `sign snapshot` refuses a list that is missing, malformed or expired, that
    lacks the root signature threshold, or that is older than the list in the
    latest snapshot.
  - `sign timestamp` refuses when the latest snapshot does not list exactly the
    current `revocations.json`. Sign a new snapshot first.
  - `verify` refuses a repository whose snapshot does not cover its list.

  `root revoke` refuses, and writes nothing, when the release is the only one
  that leads to a newer release: installs could then never get past it. The
  error names each release that would lose its path. Hold the bad release,
  publish a newer release that does not need it, and revoke then.

  When the bad release must be stopped at once, add `--allow-stranded`. The
  command then revokes it and prints the releases that lost their path, so
  publish a replacement soon. With the flag, manifests that cannot be read
  give a warning instead of a refusal.

- **Soak hold (single root or targets key, writes `holds/<sha256>.json`):**

  ```bash
  allodium-release hold \
    --repo ./staging-repo \
    --digest sha256:<MANIFEST_SHA256> \
    --reason "investigating regression in early ring" \
    --key "piv:serial=<T1_SERIAL>,slot=9c"
  ```

  Hold or revoke every affected version. Holding a newer patch (such as 1.2.7)
  does not stop the patch below it (1.2.6): the verifier moves past a listed,
  valid hold to the next patch down, which may install at once if its waiting
  time has already passed.

## How a release reaches an install

Two Deployments in the install's updater namespace do this. The Terraform module
creates them, with the feed's address, the pinned root and the update policy.

1. The signers publish the release in the feed: the signed manifest, and under
   `charts/` the chart archives it names by digest.
2. `release-verifier` reads the feed every few minutes. It checks the signatures
   up to the pinned root, the log proof, holds and revocations, and the
   release's requirements, and renders the charts with the install's settings.
   It records the result as a `Release`, and promotes the release when the
   update policy, its soak and any approval allow it.
3. `release-applier` checks a promoted release again by itself and installs it
   step by step. It writes what it did to the `PlatformState`.

The nodes pull the images by the digests in the manifest. Neither Helm, a chart
registry nor Terraform takes part in installing a release: Terraform passes on
the settings, in the ConfigMap `install-config`, and on a first install it waits
until the `PlatformState` names an installed release. A first install takes only
the version that `release_version` names, without a soak. The module's README
describes the policies and an install from the customer's side.

## Changing the root an install pins

The release applier remembers the highest feed metadata versions it accepted
under each root it was pinned to. It reads the feed on every reconcile, also
when there is nothing to install. The records are in `feedRecords` in the
`PlatformState` status, so they survive a restart.

A recorded timestamp or snapshot version counts as long as every key that was
trusted for the role when it was recorded is still trusted for it. Once the root
drops one of those keys, the version no longer counts, so an install recovers
from a leaked key that signed a very high version.

Until a release has been applied under the pinned root, the feed must be at
least as new as **every** record, and a release may not be below the highest
sequence applied under any root. This also holds before the first install: once
the applier has read a revocation or a hold, the release stays refused after
the pin moves.

- **Rotating to a newer root of the same repository** needs nothing extra. A
  refusal means the feed is serving older data, or that an unrelated root was
  pinned in between (see below).
- **Moving to an unrelated root**, with its own releases and version numbers, is
  refused with `rollback` or `invalid_revocation_list` when its versions are
  lower. Unless the release is also older than the applied one, the status
  message then ends with the setting that allows it,
  `APPLIER_RESET_FLOOR_FOR_ROOT=<fingerprint of the pinned root>`. In Terraform
  that is the module's input `updater_reset_floor_for_root`, with the
  fingerprint as its value.

What the setting does:

- **It lifts** the feed versions and the sequence floor recorded for every other
  root, except those in the next point. The applier records a `FloorReset`
  warning event.
- **It does not lift** what was recorded for the pinned root itself, or for an
  earlier root whose record names the pinned root as its active root.
- **It never allows a downgrade.** A release with a lower version than the applied
  one stays refused under every root. The same version with another digest needs an
  approval under `manual` (see "What the mark decides" below).
- **It ends** when the first release is applied under the pinned root. From then
  on the status says the setting is not needed and should be removed. It names
  one root, so it never carries over to the next one.

**A rotation after an unrelated root was pinned** can be refused because of the
unrelated root's versions. Do not set the reset right away, since that could
also lift the records of the repository itself. First pin the root of the
repository that was pinned **last** before the unrelated one, not an older one,
and wait until its entry in `feedRecords` names the new root as
`activeRootFingerprint`. Then pin the new root with the setting. The setting
keeps only records that name the new root, and an older root's record may lack a
revocation or a hold that was seen later.

**Known limit:** moving the pin back to a root that a release was already
applied under needs no setting, so that an install can move between two
unrelated roots and back. Such a root is checked mainly against its own record.
What the applier saw only while another root was pinned, such as a later root,
a hold or a revocation, may then not stop a feed that serves older data. Do not
move a pin back to an older root of the same repository; pin its newest root.

## When an update does not go well

The release applier checks the health of what it installs. It reads that from
the Kubernetes API only: the status of the workloads and their pods, Events, and
the status of the `ClusterSpec`. It opens no connection to the workloads and
reads no logs. The result is in the status of the `PlatformState`:

```bash
kubectl -n <updater namespace> get platformstate platform -o yaml
```

**Failed** means the release is bad. `status.failure` says which step failed and
why, and `status.applied` still names the release before it. The applier does not
try this release again. When a release was installed before, it puts that one
back (see "Automatic rollback" below).

| Reason | Meaning |
|---|---|
| `step_timeout` | A step took too long. The message names a container that keeps crashing, if there is one. |
| `rollout_failed` | A Deployment did not make progress in time. |
| `job_failed` | A Job of the release failed. |
| `unhealthy` | Every step was done, but the platform did not stay healthy during the watch period. |

**Blocked** can mean that your cluster does not let the release run. Nothing is
recorded as failed. The applier tries again by itself on every reconcile, and
time spent blocked does not count toward the time a step may take. A Job that
passes its own deadline because it was blocked is created again.

| Reason | Meaning | What to do |
|---|---|---|
| `unschedulable` | No node can take a pod. | Add capacity, or fix what the scheduler's message names. |
| `image_pull_failed` | A node cannot pull an image. | Check the registry, the pull secret and the network. If the image itself is wrong, a newer release replaces this one. |
| `pods_refused` | The API server refuses to create the pods. | Change the quota or the admission policy that the message names. |

If the message names `an earlier Job`, a Job of a release that was replaced still
waits. Delete that Job, and the update goes on.

Blocked has other reasons too, such as a missing approval. The message always
says what is needed. One of them is about the record itself:

| Reason | Meaning | What to do |
|---|---|---|
| `not_promoted` | The `PlatformState` names a release that the release verifier has not promoted under the pinned root, for example because it still soaks. A `ReleaseApproval` alone does not replace the promotion. | Wait. The release is installed by itself once the verifier promotes it. If the pinned root changed during an update and a newer release is out, set the policy to `manual` and `release_version` to the release the message names. |

**The watch period.** After the last step the applier watches the platform for 5
minutes before it records the release as applied. The module's input
`updater_watch_period` changes that. In this time:

- a container that keeps crashing fails the release at once;
- a pod that the cluster does not let run blocks the release, and the watch
  starts over when that is solved;
- the agent must report at least once, and every warehouse and Spark cluster
  that ran before the update must not be in error. One that was already broken
  before the update does not count.

When the platform is still not healthy 10 minutes after the watch period, the
release fails. An install taken over from Helm is not watched, since nothing is
changed.

**Trying a failed release again.** Fix the cause, then give the retry annotation
a new value:

```bash
kubectl -n <updater namespace> annotate platformstate platform \
  lakehouse.allodium.dev/retry="$(date +%s)" --overwrite
```

A newer release, or a changed setting of the install, needs no annotation.
Applying Terraform again without a change doesn't make the applier try again. A
release that was rolled back is not tried again, with or without the annotation.

**Events and metrics.** Each new outcome creates one Event on the
`PlatformState`. The metrics port serves `/metrics` with
`allodium_release_applier_outcomes_total{outcome,reason}` and
`allodium_release_applier_phase{phase}`.

| Event | `outcome` | Meaning |
|---|---|---|
| `ReleaseApplied` | `applied` | A release, or a settings change of it, was applied. |
| `ReleaseFailed` | `failed` | A release failed. |
| `ReleaseBlocked` | `blocked` | Something has to change before the applier can go on. |
| `ReleaseRolledBack` | `rolled_back` | The release before the update is back. |
| `RollbackFailed` | `rollback_failed` | The rollback itself failed. |
| `RollbackHalted` | `rollback_halted` | The failed update is not rolled back. `reason` says why. |

### Automatic rollback

When an update fails, the applier puts back the release that `status.applied`
names, once, and then waits for a newer release. It does this on the next
reconcile, under every update policy and without a `ReleaseApproval`.

A rollback goes to an older release, so the applier first needs proof from the
cluster that the update started from that release. The `PlatformState` alone is
not enough. One of these must hold:

- **The update changed a workload.** Then the workloads carry the annotation
  `allodium.io/updated-from`, and every one that carries it names the release to
  go back to.
- **The update changed no workload**, for example because its first Job failed.
  Then no workload carries the annotation, every workload that shows a version
  shows the version to go back to, at least one does, and that version is older
  than the failed one.

The release must also still be in the feed, not revoked and not held, and pass
the same checks as any release. With cosign keys configured, its cosigned
`ReleaseApproval` must still exist.

The rollback first stops the Jobs of the failed update that still run, and waits
until their pods are gone (step `stop-jobs`). Then it runs the steps of the old
release, removes what only the failed release had, and watches the platform like
after an update.

**Turning it off.** Set the module's input `updater_automatic_rollback` to
`false`. A failed release then stays as it is until you act.

**Going back by hand.** Under the `manual` policy, set `release_version` back to
the version in `status.applied` while the update is unfinished or failed. This
also works when automatic rollback is off. It needs the same proof, and no
approval. Once the update has completed, this way back is closed.

**After a rollback** the status is `Failed` with the reason `rolled_back`, and
`status.rollback` names the failed release and why it failed. Under `manual`
with `release_version` set to the old release it is `Idle`. From then on:

- The failed release, and every release older than it, stays out. Only the old
  release itself may be applied. An approval or the retry annotation does not
  change that.
- A change of settings still reaches the old release.
- A newer release is installed as usual, and then clears `status.rollback`.

**When it is not rolled back.** The status is `Failed`, or `Blocked` when you
asked for the rollback before the update had failed. Nothing is changed, and the
applier checks again on every reconcile. A newer release, or a new value of the
retry annotation, still works, except while `release_version` asks for the old
release.

| Reason | Meaning | What to do |
|---|---|---|
| `point_of_no_return` | The update started a migration that cannot be undone, or a mark shows that another release than the recorded one was installed here. | Install a newer release, or fix the cause and try the failed one again. |
| `origin_not_shown` | The cluster does not prove which release the update started from. | The same. Once a rollback has started and is `Blocked` with this reason, only a newer release helps. |
| `revoked`, `held` | The old release may not be installed. | Wait for a newer release, or until the hold ends. |
| `cosignature_missing` | No `ReleaseApproval` with a valid cosignature exists for the old release. | Create it again. The rollback then goes on by itself. |
| `rollback` | The signed feed does not have the recorded release under that version and digest, or serves older data. | Check the feed and the `PlatformState`. |
| `repository_unavailable` | The feed cannot be read. | Fix the connection. The rollback then goes on by itself. |
| `trust_record_unreadable` | The `PlatformState` CRD is too old to record a rollback. | Upgrade the CRD. |
| Any other | The old release does not pass the checks for any release, such as `requirements_unmet` or `image_not_allowed`. | Do what the message says. |

**When the rollback fails.** The status is `Failed` with the reason
`rollback_failed`, and the message names both releases and the cause. The applier
does not try it again by itself. Fix the cause and change the retry annotation,
change the settings, or install a release newer than the failed one. When your
cluster does not let the rollback run, it is `Blocked` and goes on by itself,
like an update.

**The point of no return.** Some migrations cannot be undone: those of class
`contract` or `irreversible`. Right before the applier creates the Job of such a
migration, it marks every Deployment and StatefulSet of the platform with the
release, records the migration in `status.operation.pointOfNoReturn`, and then
creates the Job with the same mark. If a mark cannot be written, there is no Job.
From then on the update is not rolled back, also when the Job did not start or
failed.

A migration that the old release already had does not count. The applier relies
on that only when the platform carries marks, every mark names exactly the
release in `status.applied`, and the signed feed has that release. Otherwise,
and on a first install, every migration of these classes counts.

**No way back after a completed update.** Each time a release completes, also
after a change of settings or a rollback, the applier marks every Deployment and
StatefulSet with that release, whether it had a migration or not. An install
taken over from Helm is marked while it is taken over. So once an update has
completed, the cluster itself shows that older releases are no longer allowed,
and an edited `PlatformState` does not change that.

**The annotations.**

- `allodium.io/updated-from` on a Deployment or StatefulSet, only while an update
  or a rollback is unfinished: the manifest digest of the release the update
  started from, `sha256:` and 64 lowercase hex digits. It is never on the pods,
  so adding or removing it restarts nothing. The applier removes it after it
  has marked the release and before it records the release as applied.
- `allodium.io/no-return-from` on the Deployments and StatefulSets of the
  platform, and on Jobs with a migration that cannot be undone: the release that
  was installed here last, or that started such a migration, as
  `<version>@<manifest digest>`. Before the applier removes what a release no
  longer has, it copies the marks to every Deployment and StatefulSet. If they
  name different releases, each gets all the names, with commas between them.
  It removes nothing while a Deployment or StatefulSet of the new release is
  missing or lacks the marks. The status is then `Blocked` with the reason
  `operation_incomplete`, and the next reconcile runs the steps of the release
  again.
  Like the other annotation, it is never on the pods and restarts nothing.

**What the mark decides.** The applier reads it from the cluster, so editing the
`PlatformState` does not remove a mark that exists:

- A rollback needs every mark to name exactly the release to go back to.
- Anything else the applier installs, also a change of settings, must for every
  mark be the release it names or have a higher version. The reason is
  `point_of_no_return`.
- The same version with another digest is refused too, also when it was signed
  again under a new root. To install it, set the policy to `manual` and
  `release_version` to that version, and create a `ReleaseApproval` for exactly
  that release. A higher version needs none of this.
- A mark that does not name a release stops every install and every rollback. An
  administrator has to remove the annotation.

When only the completed version runs, its mark replaces those of earlier
releases, also on Jobs that have one. When a workload shows another version, or
none shows a version, the applier keeps every existing mark and adds the new one
to each Deployment and StatefulSet. If a mark cannot be written, the release is
not recorded as applied.

**A record that the workloads do not confirm.** When the `PlatformState` names an
installed release and no unfinished update, the applier checks the Deployments
and StatefulSets:

- A workload still carries `allodium.io/updated-from`, or none carries the mark
  of exactly the recorded version and digest: the applier installs the recorded
  release again, with all its steps and the watch period, and marks it. When the
  workloads show another version, different versions or none, this needs a `ReleaseApproval`.
  When the recorded release can no longer be installed, a newer one takes its
  place.
  When the record names an older release than the one that was completed here, for
  example after an old backup was restored, the mark refuses that install: the
  status is `Blocked` with the reason `point_of_no_return`.
- No Deployment or StatefulSet of the platform exists, for example because
  somebody deleted them all: the applier reads the recorded release from the feed.
  When that release has none, this is fine. Otherwise the status is `Blocked`
  with the reason `approval_missing`. Create a `ReleaseApproval` for the recorded
  release, and the applier installs it again. While the feed cannot
  be read, the status is not `Idle` either.
- A workload runs a newer version than the recorded one although a workload
  carries the mark of the recorded release, or workloads are marked but the record
  names no release: when there is nothing newer to install, the applier shows
  `Blocked` with the reason `record_contradicted` and changes nothing.

When the reason is `point_of_no_return` or `record_contradicted`, restore the record (see "Restoring a backup" below), so
that `status.applied` names the release that runs.

So when the applier is `Idle` and records a release, a workload carries the mark
of that release, no update is left open, and no workload shows a newer version.
Only a release without Deployments and StatefulSets carries no mark.

**An older release by hand.** When the `PlatformState` is intact, the applier
never installs a release with a lower version than the applied one, also not
under `manual` with an approval. It is refused with the reason `rollback`. When
the record no longer shows the newer release, the mark still refuses the older
one, unless the policy is `manual`, `release_version` names it, and a
`ReleaseApproval` for exactly that release exists under the pinned root.

**Limits.**

- Whoever may edit the workloads or Jobs in the platform namespaces can forge
  this proof, and remove or forge the marks. Give that right only to people who
  may also choose the release.
- Only workloads with the version label `helm.sh/chart` show a version. A changed
  workload without it goes unnoticed when no workload carries
  `allodium.io/updated-from`. When no workload shows a version and none carries
  that annotation, there is no rollback.
- Under `manual`, an administrator can still name an older release. When that
  release has an approval, also one from before a migration, an edited
  `PlatformState` can make the applier install it over the newer one.
- The applier relies on the rule that only it writes the status of the
  `PlatformState` (see "Repairing the applier's record" below). Whoever gets
  around that rule can keep an update open, by editing the record again and
  again or by claiming that the update is unfinished or failed. While it is
  open, they can force the old release back, but never past a mark: not once a
  migration that cannot be undone has started, and not once the update has
  completed. The exceptions are below: a first install, and a release without
  Deployments and StatefulSets. When the old release comes back this way, the
  status does not stay `Idle` with the newer release recorded.
- A `status.applied.sequence` that is too high hides newer releases. The status
  stays `Idle`, so this does not look like a problem. When an expected update does
  not come, compare the recorded sequence with the one of the recorded release.
- A workload without a version label does not count as newer than the record, so
  `record_contradicted` does not notice it.
- The workloads can carry the marks of two releases, because one of them still
  runs the older version or has no version label. An edited record that skipped
  steps can cause this too. An edited record can then name the older release
  while the status is `Idle`. Nothing is installed, and the older release stays
  refused.
- On a first install, a migration that cannot be undone can run before the first
  Deployment or StatefulSet exists. Then only its Job carries the mark. Once that
  Job is gone, an edited record can lead to the installation of an older release
  over the migration. The Job can expire, and an edited record can also make the
  applier delete it. As soon as a Deployment or StatefulSet exists when the
  migration starts, it carries the mark too, and this is not possible.
- A release without Deployments and StatefulSets leaves no mark. After it, an
  edited record can bring the previous release back.
- When a completion keeps older marks, because another version still runs or no
  workload shows a version, a later failed update is not rolled back by itself.
- Whoever gets around the same rule can also make the applier mark a release
  that does not run. The release that runs is then refused, and a failed update
  is not rolled back, until an administrator recovers (see below).
- A mark can also stop a safe rollback when only some workloads were marked and
  the migration never ran, or when the applier stopped between the mark and the
  Job. It never allows a wrong one. To go on, install a release with a higher
  version, or let an administrator remove the annotation.
- An edited record can show a half-installed release as applied, with the status
  `Idle`. `status.drift` then names the objects that differ. It does not name
  steps that were skipped: **the status can be `Idle` and the drift empty although
  a migration never ran.** See "Checking that a migration ran" below. It also does
  not name objects that an adoption had not taken over yet. The next update or
  change of settings is then `Blocked` with the reason `not_adopted`.
- Run one replica of the applier. The lock that keeps a second one out is part of
  the `PlatformState`. If someone forges it and two appliers run at once, one may
  overwrite a mark of the other. This case is not tested.
- Delete approvals of releases you no longer want to go back to. With cosign keys
  configured, also a rollback needs the approval of the old release.

**Recovering from a wrong mark.** The applier refuses the release you need with
`point_of_no_return`, or a newer release is not promoted and its gate shows
`installed_unknown`. First make the record and the workloads agree:

1. If a workload of another version is left over, remove it.
2. If `status.applied` names a release that does not run, restore the record (see
   "Restoring a backup" below), so that it names the release that runs. Do this
   only when you are sure that no migration that cannot be undone has started.

Then do one of these. Each one replaces the wrong mark once the release
completes:

- **Install a newer release.** This is the simplest way. The policy applies as
  usual: under `approve` the release needs its `ReleaseApproval`, and under
  `manual` `release_version` has to name it.
- **Install the marked release after all.** Skip step 2. Create a
  `ReleaseApproval` for the marked release and change a setting, so that the
  applier installs it again.
- **Return to the release that runs.** Set the policy to `manual` and
  `release_version` to its version, create a `ReleaseApproval` for it, and change
  a setting.

## Which images an install allows

The release verifier keeps the allowed image digests in the `ImageAllowList` in
the updater namespace, and makes the list again at every check of the feed:

| Field | What it holds |
|---|---|
| `spec.baseline` | What the pods ran at the first check that could read the digest of every running image. On a new install no pod runs yet, so it is usually empty. It is captured once. |
| `spec.verified` | The images of the releases in `spec.verifiedReleases`: those promoted, and the one that is installed. |
| `spec.components` | The baseline and the verified images together. Admission reads this field. |

**When images leave.** A release leaves the list when it is revoked or when a
newer release is installed. Its images then leave `spec.verified` and
`spec.components`, except an image that another listed release has. An image that
the baseline has stays in `spec.components`.

**Which release counts as installed.** The release in `status.applied` of the
`PlatformState` counts only when the platform's Deployments and StatefulSets
show it. One of these must hold:

- Every workload that shows a version, in its `helm.sh/chart` label, shows that
  release's version, and at least one does.
- An update started from it and is not finished. Then every workload with the
  annotation `allodium.io/updated-from` names that release, and the signed feed
  has a release with the recorded version and digest together.

Its images are added to the list only when a workload shows its version, or when
the release is already on the list. The annotation can therefore keep a release
on the list, but one that is left behind can't add a release by itself.

Upgrade requirements are checked against the sequence that the feed signs for the
installed release, never the one in the record. A lower one in the record does
not bring an earlier release back either. A release older than the newest version that the workloads
show always needs a `ReleaseApproval`.

Otherwise the installed release is unknown. The verifier logs a warning with the
recorded version and what runs. It lists no images because of the record,
promotes no release, and removes none except a revoked one or one from another
pinned root.

**Limits.**

- Whoever may edit the workloads in the platform namespaces can forge these
  labels and annotations.
- When the record is emptied and the verifier restarts, the install counts as a
  new one: the verifier promotes `release_version`, without a soak. The marks on
  the workloads still hold. Starting over without a backup, described below,
  relies on this.
- An `ImageAllowList` CRD without `spec.baseline` can't store the baseline. The
  verifier then uses the listed images that no signed release on the list has,
  never takes in new pods, and logs a warning. An image that a running pod and a
  release share then leaves with the release. Upgrade the CRD.

**Checking that a migration ran.** Do this when somebody may have edited the
record during an update. List the Jobs in the platform namespaces and look for the
migration Job of the release. It ran when it is `Complete` and was created after
the update began:

```bash
kubectl -n <platform namespace> get jobs
```

A finished Job can also be gone because its time to live has passed, so a missing
Job does not prove that the migration was skipped. The event `ReleaseApplied` does
not prove that it ran, because an edited record can also skip single steps.

To repair it, or when you are not sure, change a setting. The applier then installs
the recorded release again with all its steps, also the migration Jobs. A newer
release that has the same migration runs its Job too. Meanwhile the older release
stays refused.

## Repairing the applier's record

The release applier keeps its record in the status of the `PlatformState`
named `platform`, in the updater namespace. The record holds the rollback
floors, the feed metadata it accepted, and the release that is installed.

The Terraform module installs a ValidatingAdmissionPolicy and binding,
`allodium-updater-state-fence.<updater namespace>`, that protect the record:

- Only the applier's ServiceAccount may create the object or write its status.
- Nobody may delete the object, except together with its namespace. Deleting
  the updater namespace and running `terraform destroy` still work.
- Administrators can still set the `lakehouse.allodium.dev/retry` annotation.

**When a repair is needed.** The applier reports `Blocked` with the reason
`trust_record_unreadable`. It applies nothing until the record is repaired.
`updater_reset_floor_for_root` does not lift this. If the status message asks
you to upgrade the CRD, do that first; the record itself may be fine.

**Who can do it.** Only a cluster administrator of your cluster. The updater
cannot repair its own record, and Allodium cannot do it for you.

### Restoring a backup

This is the preferred way. Keep a copy of the record, and refresh it after
every update:

```bash
kubectl -n <updater namespace> get platformstate platform -o yaml > platform.yaml
```

To restore it:

1. Stop the release applier:

   ```bash
   kubectl -n <updater namespace> scale deployment release-applier --replicas=0
   ```

2. Remove `metadata.resourceVersion` and `metadata.uid` from `platform.yaml`.
3. Write the status as the applier's ServiceAccount. Your account needs the
   right to impersonate it:

   ```bash
   kubectl -n <updater namespace> replace --subresource=status \
     --as=system:serviceaccount:<updater namespace>:release-applier \
     -f platform.yaml
   ```

4. Start the applier again, with `--replicas=1`.

The policy stays on for everyone else during the repair. If audit logging is on,
the API server's audit log names you as well as the ServiceAccount.

Restore the newest backup you have. An older backup is older knowledge: the
applier no longer remembers releases and feed metadata it accepted after the
backup was made.

### Starting over without a backup

Do this only when there is no backup. The policy stays on here too.

1. Stop the release applier, as above.
2. Set `release_version` to the version that runs and run `terraform apply`.
   That starts the applier, so stop it again. When the record names no installed
   release, the apply waits for one and then fails; `release_version` is set all
   the same. When an update stopped halfway and two versions run, use the older
   one. It needs a `ReleaseApproval`.
3. Save an empty record as `platform.yaml`:

   ```yaml
   apiVersion: lakehouse.allodium.dev/v1alpha1
   kind: PlatformState
   metadata:
     name: platform
   status:
     phase: Idle
   ```

4. Write it with the same `kubectl replace` command as for a backup.
5. Restart the release verifier. Until then it treats the installed release as
   unknown and promotes nothing, because it has read the earlier record.
6. Start the applier again. It installs `release_version` and records it.

Without a record, the verifier takes the install for a new one. It promotes only
`release_version`, without a soak, and doesn't check which earlier release that
one needs. Under the `approve` policy it also needs its `ReleaseApproval`.

An install that the applier took over from Helm is taken over again here. That
works only when what runs matches `release_version` and the current settings.
If the applier reports `not_adoptable`, its message names what differs. Set it
back to what runs, let the applier record the release, and then make the change
again.

The applier then forgets every floor and feed record. Until it has read the feed
again, it no longer notices a feed that serves older data or an older release
list. That is why a backup is better.

Without a record, the marks still refuse a release older than the one that runs,
unless the policy is `manual`, `release_version` names it, and it has a
`ReleaseApproval`. A newer one needs an approval when it has a migration that cannot be
undone, and always under the `approve` and `patch-auto` policies.

A release that can only be installed over a later version than the one that runs
is blocked with the reason `requires_version` or `requirements_unmet`, also
without a record. Let the applier record the version that runs first.

### Limits

The policy is as strong as the control over these rights. Give them to cluster
administrators only:

- acting as the applier's ServiceAccount: impersonating it, creating tokens for
  it, or running pods in the updater namespace;
- changing or deleting the policy or its binding;
- changing or deleting the `PlatformState` CRD. Deleting it removes the record of
  every install on the cluster.

## Dev releases

`make up-tenant` packages this checkout's charts, signs them together with the
images it deploys as a release on channel `dev`, version
`0.0.0-dev.<unix seconds>`, and serves it on the tenant's own feed. Then it
applies the tenant's Terraform, and the tenant's updater installs the release,
as at any customer. It succeeds only when that release is installed and the
updater is at rest, within 25 minutes (`DEV_RELEASE_TIMEOUT` changes that). Last
it records what the release was built from in the ConfigMap `dev-release` in the
tenant's updater namespace. A tenant that Helm installed is handed to the
updater first, at the release that runs, which restarts nothing.

`make up-tenant` also approves its release, so one with a migration that cannot
be undone doesn't wait. `make dev-release TENANT=<name>` only publishes. A tenant
that `make up-tenant` installed upgrades to that release by itself, within a
minute, unless it needs an approval.

`scripts/up-tenant.sh` and `scripts/dev-release.sh` do the work.

- **One root per local stack.** The first publish for a kind cluster generates
  its keys and a root that only that stack's tenants pin. Root and targets are
  2-of-2, with one online key. They are software keys on a developer's disk,
  which `allodium-release` accepts only because the root is marked `dev`: under
  any root not marked `dev` or `staging` it refuses them.
- **Never in Sigsum.** The log is public and permanent, so the root is in mode
  `warn` and holds no submitter key. The verifier reports `missing_log_proof`
  as a warning on every dev release, and the harness sets
  `updater_allow_unenforced_sigsum` so that the updater installs it.
- **State** is in `${XDG_STATE_HOME:-~/.local/state}/allodium`:
  `dev-release/<kube context>/` holds the keys and the root, and
  `dev-feed/<kube context>/<tenant>/` each tenant's feed, which the container
  `allodium-dev-feed` serves to the cluster. `make down-tenant` deletes the
  tenant's feed and keeps the root and keys.
- **Starting over:** deleting `dev-release/<kube context>/` makes the next
  publish create a new root. It resets the rollback floor for that stack only,
  since no other stack trusts it. Run `make up-tenant` for each of its tenants
  afterwards, which installs the new root.
- **kind only.** `make up-tenant` refuses a `KUBE_CONTEXT` that is not a kind
  cluster's, and `RELEASE_FEED` takes no other value than `dev`: a local tenant
  trusts only its own stack's root.

## Repository Layout

```text
<repo>/
  metadata/
    1.root.json, 2.root.json, ..., root.json
    1.targets.json, ..., targets.json
    1.snapshot.json, ..., snapshot.json
    1.holds-index.json, ..., <n>.holds-index.json
    1.revocations.json, ..., <v>.revocations.json
    timestamp.json
  targets/
    releases/<channel>/<version>.json
    releases/<channel>/<sha256>.<version>.json
    releases/<channel>/<version>.json.proof
  revocations.json
  holds/<sha256>.json
```

`holds/<sha256>.json`, `revocations.json`, and the root `x-allodium-sigsum`
extension (`{mode, policy, submit_keys}`) match the verification package in
`internal/releasetrust`.

`<n>.holds-index.json` is written each time the snapshot is signed, next to
`<n>.snapshot.json`, and has no unversioned copy. It maps each held manifest
digest to the SHA-256 of its hold file:
`{"schema":1,"holds":{"sha256:<manifest>":"sha256:<hold file>"}}`. Snapshot
`<n>` lists it under `holds-index.json` with its length and SHA-256, so
anything that removes or alters a hold must also forge the snapshot signature.
Keep `<n>.holds-index.json` published for as long as `<n>.snapshot.json` is:
a verifier that reads snapshot `<n>` needs the index of the same version.

The in-cluster verifier enforces this:

- A feed whose snapshot does not list `holds-index.json`, or whose index file
  is missing, oversized, does not match the snapshot's length or hash, or is
  malformed, is refused with reason `invalid_holds_index`.
- A release whose digest the index lists is refused as `held` when its hold
  file is missing, oversized, does not match the hash in the index, or fails
  signature verification. A listed hold that verifies but has expired no
  longer blocks.
- A valid, active, signed hold file for a release the index does not list
  still refuses that release as `held`, and an oversized hold file refuses it
  too.
- When an install has a known running version, the verifier searches patches
  and higher minors separately from newest to oldest. It moves past a release
  to an older one only when signed data says so: a revoked release,
  `updater_too_old`, or an active, valid hold listed in the signed holds index.
  An unlisted, missing, altered or unreadable hold refuses the release and ends
  that search so an untrusted feed server cannot steer an install to an older
  patch.
- The release applier checks the hold again before it installs, and follows the
  same rule: it goes on to the next promoted release only when signed data
  proves the hold. Otherwise it is `Blocked` with the reason `held`, names the
  release, and installs no older one.
- A missing or invalid manifest, log proof or chart, a render error, or an
  unmapped namespace refuses only that release and ends its search, unless it
  is the newest non-revoked patch (or the single newest release when no running
  version is known), which stops the whole poll so a withheld fix stays
  visible. A missing chart reports `missing_chart`, an oversized or altered
  chart reports `invalid_chart`, and transport or feed-level failures stop the
  poll without changing stored release records.
- A feed whose snapshot does not list `revocations.json` is refused with reason
  `invalid_revocation_list`. So is a feed whose copy of the list is missing,
  oversized, malformed or not signed by the root threshold, or does not match
  the version, length or hash in the snapshot. This also protects an install
  that has never polled: a mirror cannot serve it an old list beside a current
  feed. A list that matches the snapshot but has expired is refused as `stale`.
  Once a verifier has accepted a snapshot that lists the file, it refuses a
  later snapshot that does not as `tampered`.

`sign snapshot` copies `revocations.json` to `metadata/<v>.revocations.json`,
byte for byte. `<v>` is the version of the list, not of the snapshot, so several
snapshots can list the same copy. The snapshot lists it under `revocations.json`
with that version, its length, and its SHA-256. The file at the top of the
repository stays. It is the one the root keys sign.

The in-cluster verifier reads the copy that the snapshot lists. Earlier versions
of the verifier read the file at the top instead, and do not compare it with the
snapshot. So publish both. Keep each copy published for as long as a published
snapshot lists it. A feed must list `revocations.json` before an install runs a
verifier that reads the copy: sign a new snapshot and timestamp first.

The content of a listed version never changes: `sign snapshot` refuses a
`revocations.json` that is older than the one the latest snapshot lists, or
that has other content under the same version. To recover, copy
`metadata/<v>.revocations.json` over `revocations.json`, then make any change
with `root revoke`, which gives the list a new version. Adding a signature with
`sign revocations` keeps the version and is allowed, but the next snapshot then
replaces the published copy, and older snapshots no longer match it.
