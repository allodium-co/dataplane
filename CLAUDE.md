# dataplane — agent guide

The customer-run half of the Allodium lakehouse: Helm charts for Polaris,
Postgres and the reconciler **agent** (Go 1.26, module
`github.com/allodium-co/dataplane`, ~6.6k lines), which spawns the Trino
warehouses and Spark Connect clusters users create, and the Terraform module a
customer applies to install it all. Mostly YAML and HCL by volume.

The repo is **public**, and so is what it publishes: the agent image and the
charts on GHCR, and the Terraform module. The README, `docs/` and the charts
must make sense without the private repositories; agent instructions such as
this file may point into them. The local-stack loop
(`up-tenant`, tenant S3 settings, credentials after the host sleeps) is
documented in the controlplane checkout, in `docs/dataplane/local-development.md`.
Anything under `charts/`, `deployments/common/` or `terraform/modules/` is a
customer-facing surface, not internal code.

## The boundary invariant

Read [docs/TRUST-BOUNDARY.md](docs/TRUST-BOUNDARY.md) before changing anything
the agent sends, any NetworkPolicy, RBAC rule, or secret default. Query data,
results, catalog metadata, grants and storage credentials **never** reach the
control plane. A change that widens what the agent reads or what crosses the
gRPC channel is wrong regardless of what the issue asked for — stop and raise
it. Every chart change is also checked for: no real secret defaulted in
`values.yaml`, least-privilege RBAC, default-deny egress kept intact.

## Quality gate

CI (`.github/workflows/ci.yml`, on every PR to `main` and every push to it) is
the source of truth. `.claude/scripts/gate.sh` is its fast local mirror and the
gate for agent work: nothing is "done" until it is green. **The two must check
the same things.** A check added to one goes into the other, except the docker
builds, which run only in CI.

```bash
.claude/scripts/gate.sh             # all: go, helm, tf, py, rego, lint, secrets (~35s)
.claude/scripts/gate.sh helm tf     # just the sections you touched
make scan                           # all scanners: gitleaks, govulncheck, trivy (4 images)
```

- **go** — build, `make lint`, `go test`, `crap`, `govulncheck`. `make lint` is vet,
  `golangci-lint --new-from-rev=main` and `nocomments`. Lint is diffed
  against `main` because the tree carries ~20 older findings; new code must
  be clean, the backlog is not your task. `go test` includes the
  `test/symptom` suite against a real API server (envtest); gate and CI fetch
  its binaries with `make envtest`. `govulncheck` (`make scan-vuln`, pinned as
  a `go.mod` tool) fails on any vulnerability reachable from our code.
- **helm** — `helm lint` every chart and umbrella, `helm unittest` where a
  chart has `tests/`, and a render of both umbrellas with their defaults, then
  with each `ci/*-values.yaml` an umbrella has (`render-values` is what the
  module sets, `agent-only` is what the release smoke test renders), each
  render passing `scripts/check-pullable-render.sh` (no `localhost/*` image,
  no `Never` pull policy, env-passed ones included), which must still refuse
  a few known-unpullable overrides. On the packaged release charts,
  `scripts/check-install-render.sh` proves that the updater can install the
  signed release with the `install-config` the Terraform module plans: it
  parses, every packaged chart renders with it, each object is in its
  component's namespace, and each container, and each image the agent is told to
  start, is one the release manifest lists, by digest.
- **tf** — `scripts/check-crds.sh` (the chart's CRDs and the module's
  `modules/crds` copy are byte-identical, and a changed CRD bumps its
  `schema-revision`), `terraform fmt -check`, then `init -backend=false` + `validate` on
  every root, in a temp copy so no lock files land in the repo.
  `scripts/check-install-refusals.sh` proves the module refuses at plan time,
  with a message that says what to do, an install the updater could never
  complete (missing or malformed updater inputs, absent or stale CRDs,
  contradicting storage, Spark or tool inputs), each beside a plan that passes,
  and that an apply after a failed first install waits for the updater again.
  `scripts/check-updater-digest-order.sh --self-test` reads `terraform graph`
  and fails when the policy that names the updater's one allowed digest isn't
  the last thing to change before the updater's Deployments, since an apply that
  stops between them would leave pods that can't restart.
  `examples/customer-root-module` is skipped until ALL-156/ALL-159 give it a
  resolvable module source — remove it from `TF_SKIP` (and the `skip` in
  `ci.yml`) when they do.
- **py** — `pytest` on `images/marimo/tests` (the tool image's identity
  sidecar and kernel helper), run by `uv` against
  `images/marimo/requirements-test.txt`, so nothing is installed globally.
- **rego** — `opa fmt`, `opa check --strict` and `opa test` at 100% coverage
  on `internal/executor/opa`, the policy every Trino warehouse coordinator
  consults through its OPA sidecar. The gate uses the `opa` on `PATH`; CI pins
  the version of the sidecar image, and the two pins move together.
- **lint** — `actionlint` on the workflows, `scripts/check-action-pins.sh`
  (every Action pinned by full commit SHA), `shellcheck --severity=warning` on
  `scripts/*.sh` and `images/*/*.sh`.
- **secrets** — `scripts/scan-secrets.sh` (`make scan-secrets`): `gitleaks`
  over full git history, staged/unstaged changes, and untracked non-ignored
  files using `.gitleaks.toml`.
- **images** (in `make scan`, `make scan-images`, `make prepush`, PR CI, and
  `publish-charts.yml`) — `scripts/scan-images.sh`: builds all four published
  images (`agent`, `spark-connect`, `marimo`, `query-log`) and scans each with
  Trivy, failing on any fixable HIGH or CRITICAL OS or language-package
  vulnerability (`.trivyignore.yaml` is passed only to `spark-connect`).
- **nocomments** (inside **go**, via `make lint`) — the `crap` repo's
  second tool, pinned the same way: `go tool nocomments -since origin/main`
  fails any comment on a Go line added since the merge base with
  `origin/main`, uncommitted and untracked files included. Directives
  (`//go:…`) pass, and so does a nolint in exactly this one-line form,
  reason at most 80 characters with no `.` or `;`:
  `//nolint:gosec // G304: reason` or `//nolint:<linter> // reason`.
  `nolintlint` refuses a nolint that suppresses nothing, names no linter or
  gives no reason. gosec's G101/G124 are excluded in `_test.go` files as a
  class, so a test fixture needs no nolint. See **Comments** below.
- **crap** (inside **go**) — [allodium-co/crap](https://github.com/allodium-co/crap),
  pinned as a `go.mod` tool, scores the `go test` coverage profile with
  `scripts/crap.json`: any function above CRAP 8 fails. CRAP ≥ CC, so above
  CC 8 tests alone cannot rescue a function; it must be split. The `crap`
  skill covers reading the output and tests-vs-refactor. Locally:
  `go tool crap -config scripts/crap.json -changed HEAD` (or `make crap`).
  Never add an exclude, `//crap:ignore` or a baseline to get green.

**The Makefile's test targets are stale — do not use them as a gate.**
`dp-unit-test` still `cd`s into `platform/agent`, which no longer exists, and
`make arch-test` fails on those paths, not on the code. This is known and
parked. What does work: `make lint`, `make precommit` (build + lint), `make scan` (`scan-secrets`,
`scan-vuln`, `scan-images`) and `make prepush` (`gate.sh` + `scan-images`),
which `make install-hooks` wires into the pre-commit and pre-push hooks. The cluster targets (`up-tenant`, `verify-*`,
`arch-test-integration`) need the shared kind cluster from the
controlplane repo — **never run them from a subagent**.

Two Claude Code hooks in `.claude/settings.json` hold an agent session to the
gate. On **SessionStart** it runs `~/.claude/allodium/worktree-setup`, which
copies the vendored subcharts a fresh worktree lacks; it is a no-op in the main
checkout and on a machine without the script. On **Stop**,
`.claude/hooks/stop-gate.sh` runs the `gate.sh` sections whose files are
uncommitted (Go build and `make lint` without the tests, Helm, Terraform,
Python, lint) and refuses the stop
while one is red. A second stop in the same turn goes through, so stopping on
purpose to ask a question still works — say that you are.

**CI runs on pull requests** (`ci.yml`: go, helm, terraform, docker build
without push, actionlint, shellcheck). The `publish-*.yml` workflows run only on
a `v*.*.*` tag. `/land` runs the gate before pushing, then waits for CI on the
pushed commit and records both in the PR body.

## Never without being told to, in so many words

- **Push a tag.** A `v*.*.*` tag publishes the image and every chart to GHCR,
  and after ALL-158 pushes the module to the public mirror. That cannot be
  unpublished.
- `terraform apply`, `helm install/upgrade`, `kubectl apply` — against anything
  other than the shared local `kind-allodium` stack, through
  the `/land` step 3 targets (`make up-tenant`, `make verify-*`, and
  controlplane's `e2e-*` journeys other than `e2e-test`), under the stack lock.
- Change GitHub settings, secrets, deploy keys, package visibility, or the
  Terraform Registry. Most of these are UI-only anyway.

Several platform issues are partly **human steps** (flip a GHCR package public,
publish on the Registry, create the mirror repo, add a deploy key). Do the code
part, then hand the human part back as an explicit checklist in the Linear
comment — never mark such an issue done on the code alone.

## Comments

**No comments in Go.** Encode the reason instead: as a name, a type, a
single code path, or a test that fails when the reason stops holding. The
gate enforces it: `nocomments` fails any comment on a Go line you add,
except a directive or a nolint in its one-line form (see **Quality gate**).
Comments already in the tree are not checked until a change touches their
line; don't copy their style, and don't add to them when you edit nearby.

Outside Go (charts, Terraform, shell, workflows), nothing gates comments
yet. There a comment says **why**, in terms that stay true for as long as
the code does. Never put Linear IDs (`ALL-123`), old tracker IDs, PR numbers
or change history ("added for", "fixed in", "previously", "was") in code,
tests, YAML, HCL or scripts. That is what commit messages, PR titles and
branch names are for, and `git blame` / `git log -L` find it from the line.

## Skills

Load on demand; don't duplicate them here.

- `helm-charts` — chart layout, umbrella/subchart/values layering, unittest.
- `terraform-module` — the customer module, roots, registry shape, validation.
- `release-pipeline` — tag → image + charts (+ mirror), version coupling,
  public packages. The ALL-156…159 chain lives here.
- `golang-*` — 14 Go skills; `golang-testing`, `golang-error-handling` and
  `golang-grpc` (the agent is a gRPC client) are the common ones.
- `linear`, `triage`, `deps`, `link-deps`, `prd`, `cycle-plan`, `retro`.

## Linear and the other repos

The rules every Allodium repo shares — the `repo` label, the Linear states,
claiming, the question protocol, the stack lock and who owns a proof — live in
`.claude/allodium-agents.md`, a byte-identical copy in every repo. Never edit
it here; its header says where the canonical copy is:

@.claude/allodium-agents.md

What is specific to this repo:

- Its `repo` label is `dataplane`: filter with `--labels dataplane` and set it
  on every issue you create here.
- Its default proof is a symptom test in `test/symptom`: the agent's real
  wiring against a real API server (envtest, via `internal/k8stest`, with the
  chart's CRDs) and the contract's fake control plane, red on `main` and green
  on the branch, kept as the regression test. No stack, no lock.
- The shared stack is for deploy-class and cross-plane changes: charts and
  Terraform, a tenant's install and upgrade (`make up-tenant`), and what needs
  a real CNI and kubelet — agent RBAC, egress lockdown and catalog
  credentials, via the `verify-*` targets. Anything a user or the control
  plane observes across the planes is proven by the e2e journeys, which live
  in the `e2e` repo; run them from here against your deploy through
  controlplane's `e2e-*` make targets. Step 3 of `/land` is the procedure and
  lists what counts as deploy-class.

A correctly claimed issue reads "Unassigned", because agent-mode OAuth puts the
claim in `delegate`. The bundled `linear` skill's examples use placeholder keys
(`CEN`, `ENG`) — use `ALL`.

```bash
linear i list --team ALL --labels dataplane
linear i create "Title" --team ALL --labels dataplane --project "<outcome>" -d -
linear i get ALL-156 --output json | jq '{state:.state.name, delegate}'
```

## Orchestration

Same roles as controlplane; unlike controlplane, `/work` here ends by running
`/land`. The **top-level session is the orchestrator** (Opus);
subagents cannot spawn subagents.

| Role | Model | Job |
|---|---|---|
| Orchestrator (this session) | Opus | Plan, read/write Linear, brief, verify, commit, integrate |
| `implementer` | Sonnet | One issue or slice: change + tests, gate green |
| `reviewer` | Sonnet | One read-only pass over the integrated PR |

`.claude/commands/work.md` (`/work ALL-156`, once per issue) ends by running
all of `.claude/commands/land.md` (`/land`, once per PR): the outcome of
`/work` is a PR that passed the gate, PR CI, this repo's own proof (an
envtest symptom test by default, the stack for a deploy-class change, or
render/validate where nothing runs) and one review — ready to merge. Proof
only the `e2e` repo's journeys can give
is recorded on the PR and the issue as an open action, never assumed.

- **Briefs are specs.** Subagents start cold. Give the issue intent, an explicit
  file list (a boundary — the implementer stops rather than explores), the
  conventions to copy, the definition of done, what is out of scope.
- **~5 changed files per slice.** Bigger, split it.
- **Parallel implementers need `isolation: "worktree"`.** One alone does not.
- **The implementer tests its own code** and runs the gate; the orchestrator
  re-runs it before committing. The reviewer does not re-run it.
- **The orchestrator owns Linear, git and GitHub.** Subagents don't move
  tickets, commit, push, or open PRs.
- **Claim before you delegate** — In Progress + `--assignee me` + a claim
  comment naming host and branch. The state is the lock; release to Todo if
  abandoned. Full check-then-set in step 2 of `/work`.
- Commit or push only when the user asks. Asking for `/work` or `/land` is
  asking to push that branch, open its PR, and, when its proof needs the
  stack, deploy and test it on the shared local kind stack through
  the `/land` step 3 targets (`make up-tenant`, `make verify-*`, and
  controlplane's `e2e-*` journeys other than `e2e-test`), under the stack lock — never to push a tag, merge, or touch any other cluster.
