# dataplane — agent guide

The customer-run half of the Allodium lakehouse: Helm charts for Polaris,
Postgres and the reconciler **agent** (Go 1.26, module
`github.com/allodium-co/dataplane`, ~6.6k lines), which spawns the Trino
warehouses and Spark Connect clusters users create, and the Terraform module a
customer applies to install it all. Mostly YAML and HCL by volume; read
[README.md](README.md) for the layout.

The repo is **private**; what it publishes is **public** — the agent image and
the charts on GHCR, and the Terraform module through a public mirror repo.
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
.claude/scripts/gate.sh             # all: go, helm, tf, lint (~25s)
.claude/scripts/gate.sh helm tf     # just the sections you touched
```

- **go** — build, vet, `golangci-lint --new-from-rev=main`, `go test`. Lint is
  diffed against `main` because the tree carries ~20 older findings; new code
  must be clean, the backlog is not your task.
- **helm** — `helm lint` every chart and umbrella, `helm unittest` where a
  chart has `tests/`, and a render of both umbrellas with their defaults, then
  with `ci/render-values.yaml` where an umbrella has one.
- **tf** — `terraform fmt -check`, then `init -backend=false` + `validate` on
  every root, in a temp copy so no lock files land in the repo.
  `examples/customer-root-module` is skipped until ALL-156/ALL-159 give it a
  resolvable module source — remove it from `TF_SKIP` (and the `skip` in
  `ci.yml`) when they do.
- **lint** — `actionlint` on the workflows, `shellcheck --severity=warning` on
  `scripts/*.sh`.
- **crap** (inside **go**) — [allodium-co/crap](https://github.com/allodium-co/crap),
  pinned as a `go.mod` tool, scores the `go test` coverage profile with
  `scripts/crap.json`: any function above CRAP 8 fails. CRAP ≥ CC, so above
  CC 8 tests alone cannot rescue a function; it must be split. The `crap`
  skill covers reading the output and tests-vs-refactor. Locally:
  `go tool crap -config scripts/crap.json -changed HEAD` (or `make crap`).
  Never add an exclude, `//crap:ignore` or a baseline to get green.

**The Makefile is stale for testing — do not use it as a gate.** `dp-unit-test`
still `cd`s into `platform/agent`, which no longer exists; `make arch-test` fails on those paths, not on the code; and
`scripts/install-hooks.sh` calls a `make unit-test` that does not exist. This is
known and parked. The cluster targets (`up-tenant`, `verify-*`,
`arch-test-integration`) need the shared kind cluster from the
controlplane repo — **never run them from a subagent**.

**CI runs on pull requests** (`ci.yml`: go, helm, terraform, docker build
without push, actionlint, shellcheck). The `publish-*.yml` workflows run only on
a `v*.*.*` tag. `/land` runs the gate before pushing, then waits for CI on the
pushed commit and records both in the PR body.

## Never without being told to, in so many words

- **Push a tag.** A `v*.*.*` tag publishes the image and every chart to GHCR,
  and after ALL-158 pushes the module to the public mirror. That cannot be
  unpublished.
- `terraform apply`, `helm install/upgrade`, `kubectl apply` — against anything.
- Change GitHub settings, secrets, deploy keys, package visibility, or the
  Terraform Registry. Most of these are UI-only anyway.

Several platform issues are partly **human steps** (flip a GHCR package public,
publish on the Registry, create the mirror repo, add a deploy key). Do the code
part, then hand the human part back as an explicit checklist in the Linear
comment — never mark such an issue done on the code alone.

## Comments

A comment explains **why** the code is the way it is, in terms that stay true
for as long as the code does. Never put Linear IDs (`ALL-123`), old tracker
IDs, PR numbers or change history ("added for", "fixed in", "previously",
"was") in code, tests, YAML, HCL or scripts. That is what commit messages, PR
titles and branch names are for, and `git blame` / `git log -L` find it from
the line. A comment that only makes sense next to an issue is noise that goes
stale the next time someone edits the code: state the constraint itself.

## Skills

Load on demand; don't duplicate them here.

- `helm-charts` — chart layout, umbrella/subchart/values layering, unittest.
- `terraform-module` — the customer module, roots, registry shape, validation.
- `release-pipeline` — tag → image + charts (+ mirror), version coupling,
  public packages. The ALL-156…159 chain lives here.
- `golang-*` — 14 Go skills; `golang-testing`, `golang-error-handling` and
  `golang-grpc` (the agent is a gRPC client) are the common ones.
- `linear`, `triage`, `deps`, `link-deps`, `prd`, `cycle-plan`, `retro`.

## Linear

Team **Allodium**, key `ALL` (default in `.linear.yaml`). One team holds the
work for every platform repo: controlplane, dataplane, contract, docs.allodium
and dbt-e2e.

**Projects are outcomes, not repos.** A project is a deliverable with an end —
"First dataplane release", "Warehouse and Spark lifecycle" — and its issues
span whichever repos the outcome needs. Which repo an issue's code lands in is
the **`repo` label group**, which allows one label per issue. This repo's label
is `dataplane`, so **filter with `--labels dataplane`** and set it on every
issue you create here.

- One leaf issue = one repo = one branch = one PR. Work that touches two repos
  is a parent issue with one sub-issue per repo, ordered by `blocks` relations
  — contract changes first, since both planes consume the released module.
- No `repo` label means a `[Design]` decision, a parent, or an issue still
  waiting to be split. None of those is ready to hand to an agent.

```bash
linear i list --team ALL --labels dataplane
linear i create "Title" --team ALL --labels dataplane --project "<outcome>" -d -
linear i get ALL-156 --format full
```

Auth is **OAuth in agent mode** (`linear auth login`, token at
`~/.config/linear/token`, shared by every shell and subagent). `--assignee me`
therefore sets the issue's `delegate` to the OAuth app and leaves `assignee`
null — a claimed issue still reads "Unassigned". That is not a failed claim:

```bash
linear auth status   # → Mode: Agent
linear i get ALL-156 --output json | jq '{state:.state.name, assignee, delegate}'
```

The bundled `linear` skill's examples use placeholder keys (`CEN`, `ENG`) —
use `ALL`. States: Backlog, Todo, In Progress, In Review, Done.

## Orchestration

Same loop as controlplane. The **top-level session is the orchestrator** (Opus);
subagents cannot spawn subagents.

| Role | Model | Job |
|---|---|---|
| Orchestrator (this session) | Opus | Plan, read/write Linear, brief, verify, commit, integrate |
| `implementer` | Sonnet | One issue or slice: change + tests, gate green |
| `reviewer` | Sonnet | One read-only pass over the integrated PR |

`.claude/commands/work.md` (`/work ALL-156`, once per issue, ends in a local
commit) and `.claude/commands/land.md` (`/land`, once per PR, where review
happens).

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
- Commit or push only when the user asks; nothing in this loop pushes on its own
  before `/land`.
