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
gh pr checks --watch             # CI on the pushed commit, in the background
```

If a CI job is red, stop and fix it (or report it). Do not hand a red PR to the
reviewer.

Step 3 does not depend on CI, so start it while CI runs — but never watch CI
while holding the stack lock. Run `gh pr checks --watch` in the background, or
come back to it once step 3 has released the lock.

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

A check that fails with `ExpiredToken` or `InvalidAccessKeyId` from the
object store, after the host slept for more than half an hour, is Polaris
serving vended credentials the store has already expired, not your change. The
README's *Vended credentials after the host sleeps* says how to clear them
before you run it again.

**The lock covers the stack, not the proof.** Every agent on this machine
waits while you hold it. Deploying, checking and restoring a stack takes a few
minutes; locks held for an hour or a night were held across CI waits, reviews,
PR edits and debugging, none of which touch the cluster. So **b** happens
before you take the lock, only **c** happens under it, and **d** and **e**
after you release it.

**b. Prepare, without the lock.** Do everything that doesn't touch the
cluster first, so the lock is held only for commands you've already written:

- the branch worktree, never the main checkout, which other sessions and the
  user share: this session's worktree, or `git worktree add <scratch>/wt <branch>`;
- the check from **a** as a script that saves its raw output (the `verify-*`
  or journey output, `kubectl` state, the control) to a file in your
  scratchpad — including which journeys **f** has you run;
- the fixtures it needs, as commands to create them and commands to delete
  them;
- the branch's images, built from its worktree with `make
  build-dataplane-images`, which prints the tag it built (the worktree's short
  SHA, `-dirty` with uncommitted changes). Images are tagged with their commit
  and change nothing until `make up-tenant` points a tenant at them, so the
  build and `kind load` belong here, not under the lock. Build even when the
  agent and Spark code didn't change: `up-tenant` deploys the checkout's tag
  and refuses one the kind node doesn't have;
- the images of every checkout a journey deploys from: a journey that installs
  a tenant (`e2e-provisioning`) runs `make up-tenant` in the dataplane
  checkout its `DATAPLANE_REF` names, which deploys that checkout's tag and
  stops if the node doesn't have it, so run `make build-dataplane-images`
  there too;
- `main`'s images too, from `main`'s checkout or a worktree on `origin/main`,
  only when `main` has changed the code under test since the stack's build and
  you want "before" to run on it;
- what you'll restore: `make up-tenant` from `main`'s checkout with the same
  `TENANT` and `TFVARS`, pinned to the image refs you record after taking the
  lock (see **c**).

**c. Under the lock: deploy, check, save, restore, release.** Agents in every
repo share this cluster, and the lock is what keeps one from testing another's
build. Take it:

```bash
~/.claude/allodium/stack-lock acquire "dataplane <branch> <ids>" 600
kubectl --context kind-allodium get ns allodium-controlplane   # the stack is up
kubectl config current-context    # must print kind-allodium
kubectl --context kind-allodium -n tenant-<t>-compute get deploy/agent -o jsonpath=\
'{.spec.template.spec.containers[?(@.name=="agent")].image}{"\n"}{.spec.template.spec.containers[?(@.name=="agent")].env[?(@.name=="SPARK_IMAGE")].value}{"\n"}'
```

The last command prints the restore target: the agent image the tenant runs,
then the Spark Connect image it spawns clusters from. Record both **now**, not
in **b**: another holder may have switched them since, and a ref a workload
uses is one `make prune-dataplane-images` never removes.

`acquire` polls with `sleep`, which an agent harness may block in the
foreground. When the lock may be held, run it as a background command and
start once its output says `acquired:`. If it stays held, wait; never `steal`
a live lock.

Write the holder with the branch name spelled out, never as
`$(git branch --show-current)`: the restore runs from `main`'s checkout, where
that prints `main`. `renew`, `hold` and `release` accept only the exact string
`acquire` was given, and refuse with any other.

The lock is a lease: it expires 20 minutes after your last `acquire` or
`renew`, and the next `acquire` takes an expired lock by itself. So a lease
that lapsed means someone else may be on the stack. Before deploying the
branch, and before each later step below, check you still hold it:

```bash
~/.claude/allodium/stack-lock renew "dataplane <branch> <ids>"
```

If `renew` fails, you lost the lock: stop, and do not touch the cluster.
Wrap a step that can outlast the lease in `hold`, which renews while the
command runs and exits with its status. Here those steps are `make up-tenant`
(the branch's and the restore's), every `verify-*` target and every e2e
journey. `hold` exits non-zero if the lock
changed hands while the command ran: another agent may have deployed
mid-step, so that step's result does not count. These steps also outlast the
harness's foreground limit, so run `hold` as a background command:

```bash
~/.claude/allodium/stack-lock hold "dataplane <branch> <ids>" -- make up-tenant TENANT=<t> TFVARS=<path>
```

The script's source is `scripts/stack-lock` in the controlplane checkout.

Some `verify-*` scripts act on the current kube context rather than naming
one, so switch to `kind-allodium` (`kubectl config use-context kind-allodium`)
before running any check, or don't run them.

If the namespace is missing, the stack is down. Release the lock and tell me;
the cluster is controlplane's to create (`scripts/cluster.sh`), not yours.

Then, in this order and nothing else:

1. **Before.** A free stack runs `main`'s build, because every holder restores
   it before releasing. Run the check against it first and watch it fail the
   way the issue says. A check that never saw the bug proves nothing about the
   fix. If you built a newer `main` in **b**, switch to it first with
   `make up-tenant` from that checkout. It is only for this check; restore
   still goes back to the refs you recorded.
2. **Deploy the branch** from its worktree: `make up-tenant TENANT=<t>
   TFVARS=<path>`. It deploys the worktree's charts with the tag
   `make build-dataplane-images` built there in **b**; pass `IMAGE_TAG=<tag>`
   to deploy a build from another checkout. No build here.
3. **After.** Run the check. Save its output, and the agent's and gateway's
   logs from the run, to files.
4. **Restore.** Delete every fixture you created, then put back exactly the
   refs you recorded after taking the lock, from `main`'s checkout:

   ```bash
   make up-tenant TENANT=<t> TFVARS=<path> \
     AGENT_IMAGE=<recorded agent image> SPARK_IMAGE=<recorded Spark image>
   ```

   No rebuild: the recorded refs are still in the kind node, since nothing
   prunes a ref a workload uses. Restore what you found even when you
   switched to a newer `main` for **1**: moving the stack's images is a
   decision for whoever runs `make up-tenant` on purpose, not a side effect of
   a proof.
5. **Prune, reclaim, release.**

```bash
make prune-dataplane-images
make -C "$ALLODIUM_ROOT/controlplane" podman-reclaim
~/.claude/allodium/stack-lock release "dataplane <branch> <ids>"
```

`make prune-dataplane-images` removes old `localhost/allodium-agent`,
`localhost/spark-connect` and `localhost/allodium-marimo` images, tags and
digest names, in the kind node and on the host. It keeps every image a
workload uses, including the Spark image an agent's `SPARK_IMAGE` and the tool
images its `TOOL_CATALOG` name before anything runs them, `latest`, and the HEAD of
every worktree of this repo, so another agent's build that is waiting to be
deployed survives; that is also why you remove your worktree in **e**, after
releasing. `podman-reclaim` lives in controlplane, since the podman store is
shared by every repo's builds and the kind node. It frees the layers the prune
left dangling and anonymous volumes no container references, and removes
nothing else: created volumes, the kind node and every tagged image survive.
Run both under the lock, so they cannot race another agent's image load or
rollout. The lease is a backstop for a holder that never comes back, not a
substitute for releasing.

**Never while you hold the lock:** wait on CI, run or wait on the reviewer,
edit the PR body or the Linear issue, fix code, debug, wait on a background
task that doesn't touch the cluster, ask a question, or end your turn. A turn
that ends, or a response that is cut off, leaves the lock held with nobody
driving the stack until its lease runs out, and every agent waits that long.

**d. When the check fails or surprises you, release first.** Save what you
have — the output, the logs, `kubectl describe` of anything unhealthy — then
restore and release as in **c** 4–5, and debug from the saved files. When a
question can only be answered by the live branch, write the commands that
answer it and take the lock again for that one run. A failed check means the
PR is not ready: treat it like a **BLOCK** in step 5.

**e. Record the evidence, after releasing.** From the saved files, add a
**Verified on the local stack** section to the PR body and the Linear issue:
the commands, before and after results, and the control. Check the saved
agent and gateway logs for new errors. Remove any worktree you added: one left
behind keeps its images safe from `make prune-dataplane-images` for good.

If the issue cannot be reproduced locally, say so in the PR body and on the
issue, and name what a human must verify. Never imply a live verification that
didn't happen.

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
on why it does not exercise the symptom. Do this survey in **b**: a journey
that covers the symptom is part of the check, and runs under the lock in **c**,
never after it. A journey that
covers the symptom only in part is run, and the uncovered part recorded as
owed — not skipped.

A journey that runs and **fails** is not owed proof; it is a failed check, and
a **BLOCK** in step 5.

## 4. Review

Spawn **one** `reviewer`, after step 3 has released the stack lock. Give it:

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
  PR's Gate line.
- **BLOCK, rework** → re-brief an `implementer` on that finding alone, then
  re-run the reviewer on the delta only.

After any fix that changes behaviour, re-run step 3 on the new build before
calling the PR ready, taking the lock afresh: prepare off the lock, hold it
only for the run.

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
