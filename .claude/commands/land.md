---
description: Open a PR for the work on this branch, run the gate, wait for PR CI on the pushed commit, prove it on the shared stack, and close out Linear. A reviewer pass runs only when asked.
argument-hint: "[issue ids, e.g. ALL-156 ALL-157] [review] — defaults to whatever this branch's commits reference"
---

Take the work accumulated on this branch by one or more `/work` runs and put it
up as a pull request that is **tested and ready to merge**. `/work` ends by
running this; otherwise run it when I have asked you to push.

Steps 4–5 (review) run only when I ask for one — `review` among the arguments,
or in words. Without that, go from step 3 to step 6; I review the PR myself or
ask for a review later, and then steps 4–5 run on their own against the open
PR.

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
| by a user or the control plane — agent reports, warehouse or Spark state, the gateway, SQL, usage samples | `make up-tenant` from this branch, then controlplane's journey: `make -C "$ALLODIUM_ROOT/controlplane" e2e-dataplane` (it reads that checkout's `test/e2e/.env.local-kind`) |
| nowhere at runtime — a module input's validation, CI config, docs | no live proof applies: show the issue's "Done when" with `helm template` / `terraform validate` output, and say why |

Write the check down before deploying: what "broken" and "fixed" each look
like, plus one **control** that must keep working (the agent still connects,
an existing warehouse still answers).

**b. Take the stack lock**, and hold it until **e** is done — release it even
if the check fails:

```bash
~/.claude/allodium/stack-lock acquire "dataplane $(git branch --show-current) <ids>" 600
kubectl --context kind-allodium get ns allodium-controlplane   # the stack is up
```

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

## 4. Review (only when asked)

Spawn **one** `reviewer`. Give it:

- the PR number and the SHA the gate passed on;
- the issues it closes and, a sentence each, what they were meant to do;
- the briefs the implementers worked from;
- the seams you know are shared — values that cross chart/umbrella/Terraform
  layers, versions that must move together;
- the step 3 result, so it can judge whether the check covered the issue.

## 5. Act on the verdict (only when asked)

- **PASS** / **PASS WITH NOTES**, and step 3 green → tell me it is ready to
  merge, with the notes and the step 3 evidence. I merge.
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

Link the PR and the step 3 evidence, say what a human should verify, and repeat any human steps still
owed. Move it to **In Review** if it is not there yet, and leave it there —
Done is set when it merges and the human steps are done, which is my call.

Then tell me it is ready to merge: the PR link, the gate SHA, the CI result,
the step 3 evidence, and the review verdict if one ran.
