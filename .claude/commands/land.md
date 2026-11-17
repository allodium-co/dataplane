---
description: Open a PR for the work on this branch, run the gate, wait for PR CI on the pushed commit, prove it on the shared stack, run one reviewer pass over the integrated diff, and close out Linear — recording any proof only another repo can give.
argument-hint: "[issue ids, e.g. ALL-156 ALL-157] — defaults to whatever this branch's commits reference"
---

Take the work accumulated on this branch by one or more `/work` runs, put it up
as a pull request, prove it, and get it reviewed **once, as an integrated
whole**. `/work` ends by running all of this; otherwise run it when I have
asked you to push.

The outcome is a PR that is tested, reviewed and ready for me to merge. Where
only another repo can prove the whole change, it is still landed here on this
repo's proof, with what the other repo owes listed as an open action (step
3f) — never left implicit, never claimed as proven.

## 1. Check the branch

```bash
git status                       # clean tree
git log --oneline main..HEAD     # what is actually on this branch
.claude/scripts/gate.sh
```

If the gate is red, stop.

Record the result against the exact commit:

```bash
git rev-parse --short HEAD
```

The gate is the fast local mirror of CI (`.github/workflows/ci.yml`), which is
the source of truth and runs on the PR once pushed. They must check the same
things; if you notice they have drifted, say so in the PR body.

Never push a tag as part of landing. A `v*.*.*` tag publishes to GHCR.

## 2. Push and open the PR

```bash
git push -u origin HEAD
gh pr create --title "..." --body-file -
gh pr checks --watch             # CI on the pushed commit
```

If a CI job is red, stop and fix it (or report it). Do not hand a red PR to the
reviewer.

Write the body yourself: every Linear issue it closes; what changed at the level
of intent; a **Gate** line (`gate.sh green at <sha>`, CI result,
and anything in `TF_SKIP`); **Human steps** still owed, as a checklist; what to look at hardest
(start from the implementers' Flags). End with the attribution line this
session was given. Step 3 adds its evidence to the same body.

## 3. Prove it on the shared stack

**You** do this, not a subagent. The gate and CI prove the change renders,
compiles and validates; this proves it does what the issue says on a running
cluster, alongside the real control plane.

**a. Choose the proof by the symptom, not by the diff.** Take it from the
issue text: who observes the problem, and where.

| The symptom is seen… | Proof |
|---|---|
| inside the tenant's namespaces — install, upgrade, RBAC, NetworkPolicy, a credential rendered where it shouldn't be | `make up-tenant` from this branch, then the matching `verify-*` target |
| by a user or the control plane — agent reports, warehouse or Spark state, the gateway, SQL, usage samples | `make up-tenant` from this branch, then the e2e journey that exercises it, through controlplane's wrapper `make -C "$ALLODIUM_ROOT/controlplane" <target>` (it reads `$ALLODIUM_ROOT/e2e/.env.local-kind`, made from that checkout's `.env.local-kind.example`): `e2e-dataplane` (agent, warehouses, Spark, SQL), `e2e-metering` (usage samples), `e2e-browser` (UI paths), `e2e-provisioning` (tenant creation). Never `e2e-test`: it runs `down up` and destroys the shared stack |
| nowhere at runtime — a module input's validation, CI config, docs | no live proof applies: show the issue's "Done when" with `helm template` / `terraform validate` output, and say why |

This repo's own proof — the tenant install and its `verify-*` target, or the
render and validate evidence — must pass here; it is what makes the PR
landable. For a control-plane symptom with no `verify-*` target, it is the
broken/fixed/control check below, run in the tenant's namespaces (agent and
gateway logs, `kubectl` state). An `up-tenant` that succeeds is not a proof on
its own. The control plane's journey is a second proof, of what a user or the
control plane sees. Run it when it exists and covers the symptom; when it
can't prove this change from this branch, see **f**.

Write the check down before deploying: what "broken" and "fixed" each look
like, plus one **control** that must keep working (the agent still connects,
an existing warehouse still answers).

**b. Take the stack lock**, and hold it until **e** is done — release it even
if the check fails:

```bash
~/.claude/allodium/stack-lock acquire "dataplane $(git branch --show-current) <ids>" 600
kubectl --context kind-allodium get ns allodium-controlplane   # the stack is up
kubectl config current-context    # must print kind-allodium
```

Some `verify-*` scripts act on the current kube context rather than naming
one, so switch to `kind-allodium` (`kubectl config use-context kind-allodium`)
before running anything in **c** and **d**, or don't run them.

If the namespace is missing, the stack is down. Release the lock and tell me;
the cluster is controlplane's to create (`scripts/cluster.sh`), not yours.

**c. Deploy this branch** from its worktree, never by switching the main
checkout: `make build-dataplane-images TENANT=<t>` if the agent or Spark image
changed, then `make up-tenant TENANT=<t> TFVARS=<path>`. When it's practical,
run the check against `main` first and watch it fail the way the issue says —
a check that never saw the bug proves nothing about the fix.

**d. Record the evidence**: a **Verified on the local stack** section in the PR
body and on the Linear issue — the commands, before and after results, and the
control. Check the agent's and gateway's logs from the run for new errors.

**e. Restore and release.** Re-run `make up-tenant` from `main`'s checkout so
the next agent starts from a known stack, delete any fixtures you created, then:

```bash
~/.claude/allodium/stack-lock release "dataplane $(git branch --show-current) <ids>"
```

If the issue cannot be reproduced locally, say so in the PR body and on the
issue, and name what a human must verify. Never imply a live verification that
didn't happen. If the check fails, the PR is not ready: treat it as a **BLOCK**
in step 5.

**f. Proof another repo owes.** When the symptom is seen by a user or the
control plane and controlplane's journey can't prove this change yet — no
journey covers the symptom, the journey needs controlplane code, or it can
only run against a released data plane — land the PR on this repo's proof
anyway, and record what is owed:

- a **Cross-repo proof owed** checklist in the PR body: the repo, the journey
  or check, and what it must show for the change to count as proven;
- the same checklist on the Linear issue;
- when the proof needs code in that repo (a journey to write or extend), a
  follow-up issue there, with that repo's label, blocked by this one:

  ```bash
  linear i create "Prove <symptom> from the control plane" --team ALL \
    --labels controlplane --project "<this issue's project>" --blocked-by <id> -d -
  ```

  Add `--parent <id>` with this issue's parent when it has one.

  The follow-up is workable once this PR merges; its blocker sitting in In
  Review, waiting on that proof, does not hold it.

Before recording proof as owed, list in the PR body each e2e journey
you checked — every `Test*Journey` and `TestBrowser*` in the e2e checkout
(`cd "$ALLODIUM_ROOT/e2e" && grep -nE '^func Test([A-Za-z0-9]*Journey|Browser)' *_test.go`;
its other tests are unit tests) — with one line
on why it does not exercise the symptom. If one does, run it. A journey that
covers the symptom only in part is run, and the uncovered part recorded as
owed — not skipped.

A journey that runs and **fails** is not owed proof; it is a failed check, and
a **BLOCK** in step 5.

## 4. Review

Spawn **one** `reviewer`. Give it:

- the PR number and the SHA the gate passed on;
- the issues it closes and, a sentence each, what they were meant to do;
- the briefs the implementers worked from;
- the seams you know are shared — values that cross chart/umbrella/Terraform
  layers, versions that must move together;
- the step 3 result, so it can judge whether the check covered the issue.

## 5. Act on the verdict

- **PASS** / **PASS WITH NOTES**, this repo's step 3 proof green, and every
  controlplane journey that ran green → go to step 6. I merge.
- **A step 3 check failed** — any proof that ran, a controlplane journey
  included — → a BLOCK whatever the reviewer said: local fix or rework, as
  the cause dictates. Never step 6.
- **BLOCK, local fix** → apply it yourself, re-run the gate, push, update the
  PR's Gate line. A fix that changes behaviour re-runs step 3 on the new build.
- **BLOCK, rework** → re-brief an `implementer` on that finding alone, then
  re-run the reviewer on the delta only.

No more than two rounds. A third means it was mis-scoped; bring it to me.

## 6. Close out Linear

For each issue:

```bash
linear i comment <id> -b -
```

Link the PR and the step 3 evidence, say what a human should verify, and
repeat what is still owed: human steps, and any cross-repo proof with its
follow-up issue. Move it to **In Review** if it is not there yet, and leave it
there — Done is set when it merges, the human steps are done and the owed
proof has passed, which is my call.

Then tell me it is ready to merge: the PR link, the gate SHA, the CI result,
the step 3 evidence, the review verdict and its notes, and what is still owed.
