---
name: release-pipeline
description: How a dataplane release works — one v*.*.* tag publishes the images and the charts to GHCR (and, once ALL-158 lands, the Terraform module to a public mirror), how versions are coupled, what "public" means for a private repo, and which steps are human-only. Use for any change to .github/workflows, scripts/publish-charts.sh, published coordinates, or the ALL-156…159 issues.
---

# Release pipeline

## The decision

**Private repo, public artifacts.** `allodium-co/dataplane` stays private,
including its Go source and history. Customers get:

| Artifact | Where | Produced by |
|---|---|---|
| Agent image | `ghcr.io/allodium-co/dataplane/allodium-agent:<ver>` (also `:latest`); the agent chart and gateway verifier pin it as `allodium-agent@sha256:<digest>` | `.github/workflows/publish-charts.yml`, job `agent-image`, before `publish` |
| Spark Connect image | `ghcr.io/allodium-co/dataplane/spark-connect:<ver>` (also `:latest` and the moving `:spark-<upstream spark ver>`); the agent chart pins `SPARK_IMAGE` as `spark-connect@sha256:<digest>` | `.github/workflows/publish-charts.yml`, job `spark-connect-image`, before `publish` |
| marimo tool image | `ghcr.io/allodium-co/dataplane/marimo:<ver>` (also `:latest`); the agent chart pins it as `marimo@sha256:<digest>` | `.github/workflows/publish-charts.yml`, job `marimo-image`, before `publish` |
| query-log image | `ghcr.io/allodium-co/dataplane/query-log:<ver>` (also `:latest`); `allodium-dataplane-postgres` (`setup.image`: setup Job, retention CronJob, reader) and the compute umbrella (`queryLog.service.image`: the query-log service) pin it as `query-log@sha256:<digest>` | `.github/workflows/publish-charts.yml`, job `query-log-image`, before `publish` |
| Issuer image | `ghcr.io/allodium-co/dataplane/issuer:<ver>` (also `:latest`); the issuer umbrella pins it by digest | `.github/workflows/publish-charts.yml`, job `issuer-image`, before `publish` |
| Updater image | `ghcr.io/allodium-co/dataplane/release-verifier:<ver>` (also `:latest`); the module archive names it by digest in `files/release.json`, and no chart does | `.github/workflows/publish-charts.yml`, job `release-verifier-image`, before `publish` |
| Charts (3 standalone + 3 umbrellas) | `oci://ghcr.io/allodium-co/dataplane/charts/<chart>` | `.github/workflows/publish-charts.yml` → `scripts/publish-charts.sh` |
| Terraform module | `allodium-data-plane-module-<ver>.tar.gz` and its `.sigstore.json` on the tag's GitHub Release (the mirror `allodium-co/terraform-kubernetes-allodium-dataplane` and the Registry address are still to come) | `.github/workflows/publish-charts.yml`, jobs `module` → `module-check` → `module-sign` → `module-publish` → `module-public-pull`, with `scripts/module-release.sh` |

The background is on ALL-140 (decision comment). The chain is ALL-156 (real
coordinates + registry-shaped module) → ALL-157 (first tag, packages public) →
ALL-158 (mirror) → ALL-159 (Registry).

## Making a release (a person does this)

Once, before the first tag that publishes the module: turn on **immutable
releases** in the repository's settings (General → Releases). Check it as an
admin; the workflow can't read it:

```bash
gh api repos/allodium-co/dataplane/immutable-releases   # "enabled": true
```

For each release:

1. Optional: write the notes in a **draft** GitHub Release for the tag. The
   workflow keeps them. **Never publish the release yourself**: GitHub locks it
   as it is, and the module can't be added any more.
2. Push the tag `vX.Y.Z` (or `vX.Y.Z-rc.N`) on a commit of `main`. Nothing has
   to be pinned or stamped first.
3. Wait for the run. It ends by putting the module archive and its signature on
   the draft, publishing it, and installing the module as a customer would.

When a run does not finish:

| State | What to do |
|---|---|
| A job failed before `module-publish`, or `module-publish` left a draft | If the cause is outside the repository, fix it, then "Re-run failed jobs". It replaces the files on the draft and publishes it. If the cause is in the tagged commit, a re-run fails the same way: fix it on `main` and release the next patch version. |
| `module-publish` says immutable releases are off | The release is back to a draft. Turn the setting on, then "Re-run failed jobs". |
| `module-publish` says the release is published, not immutable, and could not be put back | Turn the setting on, then "Re-run failed jobs". The first re-run may only put it back to a draft and fail; the next one publishes it. |
| `module-publish` published the release, and something after that failed | "Re-run failed jobs". It finds the same module there and changes nothing. |
| The preflight or `module-publish` says the release is already published | That version is finished, or a person published it. Release the next patch version. |
| The published version is wrong | Release the next patch version. A published release can't be changed, and its tag name can't be used again, even after deleting it. |

Prefer "Re-run failed jobs" to "Re-run all jobs", which builds new images and
pushes them and the charts again under the same version. The preflight refuses
it once the release is published.

## One tag, one version

A `v*.*.*` tag triggers everything. The version is the tag without its `v`.

- `publish-charts.sh` sets every standalone chart's `version`, the umbrellas'
  `version`, and the umbrellas' dependency pins to that version. It also sets
  `allodium-agent`'s `appVersion`. The agent's image tag and its
  `compute.sparkImage` (the Spark Connect image it spawns clusters from) both
  default to that `.Chart.AppVersion`, so a published chart pulls the images
  built from the same tag.
- The tool catalog (`tools.catalog.<tool>.image`) takes images only by
  digest, so no appVersion default can reach it. `publish-charts.yml` builds
  and pushes the marimo image first, then passes
  `MARIMO_IMAGE=ghcr.io/<repo>/marimo@<digest>` to `publish-charts.sh`, which
  writes it into the agent chart's values copy. The script fails when
  `MARIMO_IMAGE` is unset or not a digest; set but empty keeps the chart's
  empty default (no marimo). `make push-local-charts` passes the local build's
  digest here, from the local registry.
  The smoke test checks the rendered `TOOL_CATALOG` names that digest.
- The query-log image (`images/query-log/Dockerfile`, built from the repo
  root) is pinned the same way: job `query-log-image` pushes it, and
  `publish-charts.sh` writes `QUERY_LOG_IMAGE=ghcr.io/<repo>/query-log@<digest>`
  into `allodium-dataplane-postgres`'s `setup.image` and the compute
  umbrella's `queryLog.service.image`. The storage umbrella vendors the
  Postgres chart from the script's copy, so it ships the pin too. The same
  required / digest-only / set-but-empty rules apply; empty keeps the charts'
  fallback, `query-log:<.Chart.AppVersion>`, for which the script pins the
  Postgres chart's `appVersion` to the release version as well. The smoke
  test renders the pulled storage umbrella (defaults) and checks the setup Job
  and retention CronJob run that digest, and the compute umbrella's
  `query-log` Deployment too.
- The release manifest: the `publish` job packages the charts
  (`publish-charts.sh --package-only`), writes and checks the unsigned
  manifest from those archives (`scripts/release-manifest.sh`, Go in
  `internal/releasemanifest`), only then pushes them (`--push`), and uploads
  manifest + archives as the `release-<version>` artifact for the signers.
  Sequence comes from the tagger date. The version decides what installs by
  itself under `patch-auto`: a patch does after the soak, a minor waits for
  approval, and a pending irreversible or contract migration always waits.
  Ship fixes only in patches. `requires.crd_revision` is the sum of the CRDs'
  schema revisions, which orders only one line of history: a patch for an older
  minor must not change a CRD. On such a branch run the gate with
  `LINT_BASE=<that minor's last tag>`, so that `scripts/check-crds.sh` compares
  with it, and check that `git diff <tag> -- charts/allodium-agent/crds` is
  empty. Third-party images must be in
  `thirdPartyImages` (`internal/releasemanifest/images.go`), named as the
  charts' `images:` keys. The helm job of CI and gate.sh dry-run it on every PR.
- The module names the release-verifier image by digest, which exists only once
  the tag is built. So `files/release.json` in git is null/null, and
  `module-release.sh pack` stamps the version and the digest into an archive of
  the tag's module. `module-release.sh check` compares that with the tag and
  plans it, in a job of its own. Never commit a stamp: the preflight and the
  gate (`module-release.sh --self-test`) refuse it. `module-publish` adds the
  archive to a draft release (its own, or one a person wrote) and publishes it;
  it never changes a published release. GitHub locks a release when it is
  published, so everything is uploaded to the draft first.
- The module and the platform release of one tag share its number, but an install
  has a version of each. The module states its own in `files/release.json`. Its
  `release_version` input names the platform release to install first; after that
  the updater upgrades the platform without a new module. A release that needs a
  newer module or CRDs says so in `requires` and is `Blocked` until they are
  applied.
- Customers get a release from the signed feed, not from the tag: the tag makes
  an unsigned manifest, and nobody installs it before the signers have published
  it there (`docs/RELEASE-SIGNING.md`). The charts in GHCR are for `helm pull`;
  no install reads them.
- **Ordering:** the mirror push has to run after the image and charts are
  published. Otherwise the mirror tag points at charts that don't exist yet.
  In one workflow that means `needs:`; across workflows it means
  `workflow_run`, or folding the jobs together.

The `version:` fields committed in `Chart.yaml` are placeholders that get
overwritten at release. Don't hand-bump them in a feature PR.

## Public packages from a private repo

- A package pushed from a private repo starts out **private**. GHCR creates
  one package per image or chart name: that's 6 images (agent, spark-connect,
  marimo, query-log, issuer, release-verifier) plus 6 charts, and each has to be made public **once**. Later versions
  inherit the setting.
- Changing visibility is **UI-only** (package → Settings → Change visibility).
  There's no REST endpoint, and the org must allow public packages. An agent
  can't do this step, so hand it back as a human step.
- Adding a chart to `STANDALONE_CHARTS` or `UMBRELLAS`, or a new image
  workflow, creates a new package, which needs the same one-time flip.
- Each publish workflow ends in a `public-pull` job: on a fresh runner, after
  `docker logout` / `helm registry logout`, it pulls what the tag published.
  The charts job reads its list from `scripts/publish-charts.sh --list`, so a
  new chart is covered without a second list; a new image needs its own pull
  job (`marimo-public-pull` and `query-log-public-pull` in
  `publish-charts.yml` for the images it builds). A private package fails the release. After the flip,
  "Re-run failed jobs" re-runs only `public-pull`, never `publish`.
- Anything that must wait for the packages to be pullable (the mirror push)
  needs `public-pull`, not `publish`.

## Mirror rules (ALL-158)

- Push a **snapshot**, never history. Use a fresh checkout of the mirror,
  `rsync --delete` from `terraform/modules/data-plane/` plus the examples,
  commit "release vX.Y.Z", then tag `vX.Y.Z`. Syncing history would leak
  private commits and author emails.
- `GITHUB_TOKEN` can't push to another repo. Use a deploy key with write access
  on the mirror, stored as a dataplane secret. It has the smallest blast radius
  of the options. Creating the key and the secret is a human step.

## Working on workflows safely

- An agent never pushes a tag, and never runs `helm push` or `docker push`.
  Publishing can't be undone.
- Workflows can't run locally. Check them by reading them, plus `actionlint`
  (the gate's `lint` section; CI runs it too). The publish workflows only run
  on a tag, so the PR CI's `docker` job, which builds every image without
  pushing, is the only pre-release check that their Dockerfiles build.
- `ci.yml` (PR + push to `main`) is the source of truth for checks;
  `.claude/scripts/gate.sh` mirrors it locally. Change one, change the other.
  CI has `contents: read` only and no secrets, and must never log in or push.
- `publish-charts.sh` can be exercised end to end against a throwaway local
  registry (`PLAIN_HTTP=1`). That needs Docker and a running `registry:2`
  container, so ask before doing it.
- Every `uses:` is pinned to a full 40-char commit SHA with the version in a
  trailing comment (`scripts/check-action-pins.sh` enforces this in CI and
  `gate.sh`). Grant permissions per job and only what's needed (`packages:
  write` only where you push, `id-token: write` only where you sign with
  keyless cosign).
- Every published image is signed keyless with cosign (`scripts/sign-image.sh`)
  and attested with an SPDX JSON SBOM (`syft`, `--type spdxjson`) and SLSA v1.0
  provenance (`--type slsaprovenance1`) under the single workflow identity
  `https://github.com/allodium-co/dataplane/.github/workflows/publish-charts.yml@refs/tags/v<VERSION>`.

## Human-only steps (always hand back as a checklist)

- Turn on immutable releases, push the release tag, and leave publishing its
  GitHub Release to the workflow: see "Making a release".
- Flip each new GHCR package to public, and allow public packages in the org.
- Create the mirror repo, its LICENSE, and its settings (PRs/issues disabled).
- Create the deploy key and add it as a dataplane secret.
- Sign in to registry.terraform.io as an org admin and publish the mirror.
- Verify anonymously, from a machine with no credentials: `docker pull`,
  `helm pull`, `terraform init`.
