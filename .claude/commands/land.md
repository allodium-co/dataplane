---
description: Open a PR for the work on this branch, run the gate, wait for PR CI on the pushed commit, prove the fix with an envtest symptom test (or, for a deploy-class change, on the shared stack), run one reviewer pass over the integrated diff, and close out Linear — recording any proof only another repo can give.
argument-hint: "[issue ids, e.g. ALL-156 ALL-157] — defaults to whatever this branch's commits reference"
---

Take the work accumulated on this branch by one or more `/work` runs, put it up
as a pull request, **prove that it fixes what the issue describes** — by a
symptom test, or on the shared stack when the change is deploy-class — and get
it reviewed **once, as an integrated whole**. `/work` ends by running all of
this; otherwise run it when I have asked you to push.

The outcome is a PR that is tested, proven, reviewed and ready for me to
merge. Where only another repo can prove the whole change, it is still landed
here on this repo's proof, with what the other repo owes listed as an open
action (step 3g) — never left implicit, never claimed as proven.

Green tests and a PASS review are not proof the issue is solved. Both check
the code against the author's own understanding of the bug. Step 3 is where
the symptom from the issue gets reproduced and shown gone: by default in a
symptom test, written from the issue and run through the agent's real wiring
against a real API server and a fake control plane, and on the shared stack
only for what that cannot see — what a deploy produces, and what needs real
nodes, a real CNI or the other plane. A PR is not ready to merge without it.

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

Step 3 does not depend on CI, so start it while CI runs — but for a stack
proof, never watch CI while holding the stack lock. Run `gh pr checks --watch`
in the background, or come back to it once step 3 has released the lock.

Write the body yourself: every Linear issue it closes; what changed at the level
of intent; a **Gate** line (`gate.sh green at <sha>`, CI result,
and anything in `TF_SKIP`); **Human steps** still owed, as a checklist; what to look at hardest
(start from the implementers' Flags). End with the attribution line this
session was given. Step 3 adds a **Proof** section to the same body.

## 3. Prove the fix

The symptom test is written with the fix, by whoever writes the fix: `/work`
puts it in the implementer's brief. **You** run it red and green here, because
the author's own green run is not a proof. A stack proof is yours alone, never
a subagent's: it drives the shared local cluster, alongside the real control
plane, and two agents redeploying it at once would each test the other's
build. The gate and CI prove the change renders, compiles and validates; this
proves it does what the issue says.

**a. Choose the proof, and write it down before you prove anything.** The
symptom decides what the proof checks; the diff decides only where it runs —
on the stack when it is deploy-class (below), in a symptom test otherwise.
When `/work` writes the brief, before any diff exists, decide from the files
the plan will touch. Take the check from the issue text: who observes the
problem, and where. Write down what "broken" and "fixed" each look like, plus
one **control** that must keep working (the agent still connects, an existing
warehouse still answers). If you can only phrase the check in terms of the
code you changed, you haven't understood the issue yet.

| The symptom is seen… | Proof |
|---|---|
| by the control plane over the agent stream — desired state applied, observed status and phases, what the agent reports after a reconnect | a symptom test in `test/symptom` that runs the agent's real connector against the contract's fake control plane (**b**) |
| in what the agent writes to or reads from the API server — the ClusterSpec CR, what its schema accepts, prunes or rejects, the objects the agent creates | a symptom test in `test/symptom` against the envtest API server with the chart's CRDs installed (**b**) |
| inside the tenant's namespaces, and the diff is deploy-class — install, upgrade, RBAC, NetworkPolicy, a credential rendered where it shouldn't be | `make up-tenant` from this branch, then the matching `verify-*` target (**c**–**f**) |
| by a user or the control plane, and the diff is deploy-class or crosses planes — warehouse or Spark pods running, SQL, the gateway, usage measured from running workloads | `make up-tenant` from this branch, then the e2e journey that exercises it, through controlplane's wrapper `make -C "$ALLODIUM_ROOT/controlplane" <target>` (it reads `$ALLODIUM_ROOT/e2e/.env.local-kind`, made from that checkout's `.env.local-kind.example`): `e2e-dataplane` (agent, warehouses, Spark, SQL), `e2e-metering` (usage samples), `e2e-browser` (UI paths), `e2e-provisioning` (tenant creation). Never `e2e-test`: it runs `down up` and destroys the shared stack (**c**–**f**) |
| nowhere at runtime — a module input's validation, CI config, docs, a test helper | no live proof applies: show the issue's "Done when" with `helm template` / `terraform validate` output, or the before/after text, say why, then go to **f** |

**Deploy-class: when the stack is required.** envtest is a kube-apiserver and
etcd with no nodes, no kubelet, no CNI and no controller manager. A diff needs
a stack proof only when it touches one of these, because each lives in what a
deploy produces or needs a running node to show:

- charts and the umbrellas — `charts/`, `deployments/common/`: values,
  templates, image refs, env from the chart, Helm hooks. The CRDs under
  `charts/allodium-agent/crds` are the exception: envtest installs exactly
  those files, so a schema change alone takes a symptom test. The mirrored
  copy under `terraform/modules/data-plane/modules/crds/crds` and the
  `schema-revision` bump that `scripts/check-crds.sh` requires with it don't
  make it deploy-class; a change to how `modules/crds` applies them on
  install and upgrade, its `.tf`, does;
- Terraform — the module and roots under `terraform/`, including the
  `harness/e2e-local` root `make up-tenant` applies;
- a tenant's install and upgrade — `make up-tenant`, and an upgrade over a
  tenant already running;
- Kubernetes RBAC — the agent's Role, bindings and ServiceAccount, proven by
  `verify-agent-rbac`;
- NetworkPolicy and default-deny egress — `verify-egress-lockdown`,
  `verify-catalog-credentials-lockdown`. The shared stack's CNI, kindnet,
  fails open: a pod missing from its nft set or not yet seen by its watch is
  not policed, and a pod's traffic to its own node (the API server, the
  kubelet) never is. So on the shared stack these targets prove only that
  required egress still works (the ALLOWED checks), never that anything is
  blocked. kindnet also polices some pods some of the time, so rerun a lone
  ALLOWED failure there before treating it as a regression. A NetworkPolicy
  change's enforcement proof is controlplane's
  `make verify-lockdown` on a throwaway cluster whose CNI enforces it, with
  `DATAPLANE_REF` set to the pushed branch:
  `DATAPLANE_REF=origin/<branch> make -C "$ALLODIUM_ROOT/controlplane" verify-lockdown`.
  It never touches the shared stack and needs no stack lock;
- the catalog credentials as installed and their grants —
  `verify-catalog-credentials`;
- the Spark Connect auth-proxy as it runs — the Envoy `jwt_authn` bootstrap
  and the driver pod the executor renders for it, proven by
  `verify-spark-connect-auth`, which starts a cluster through the executor
  on kind in a namespace of its own;
- the images — `images/` and the agent's Dockerfile: what a pod actually runs;
- the cluster scripts and the Makefile's cluster targets — `up-tenant`,
  `verify-*`, `build-dataplane-images`, `prune-dataplane-images`, and the
  scripts they run (`scripts/tenant-tf.sh`, `scripts/verify-*.sh`,
  `scripts/prune-dataplane-images.sh`, `scripts/up-tenant.sh`,
  `scripts/dev-release.sh`, `scripts/local-images.sh`,
  `scripts/local-chart-registry.sh`, `scripts/local-dataplane-cert.sh`): they
  can only be shown working by running them on the stack;
- anything that crosses planes — behaviour only the real control plane, its
  TLS agent gateway, or a running warehouse or Spark pod can show.

`verify-controlplane-egress` is a render guard (`helm template`, no cluster):
run it for a change to the agent's control-plane egress policy, alongside the
stack proof that chart change needs.

Anything else — the connector, the reconciler and its ClusterSpec adapter,
the API calls the agent makes — is proven by a symptom test, and the nightly
e2e run is its backstop. A deploy-class diff that also changes what the agent
does gets both: the symptom test for the agent's behaviour, the stack for the
deployed part.

**b. The symptom test — the default.** It lives in `test/symptom`, beside the
tests for the same area or in a new file named for what the control plane or
user sees, with a test name that states the symptom (no comment: the gate
refuses Go comments). `internal/k8stest` boots a real kube-apiserver and
etcd from envtest, one per test binary, with the chart's CRDs installed;
`k8stest.Client(t)` is the production `*k8sclient.Client` pointed at it, and `k8stest.Namespace(t)` a fresh
namespace. The contract's `agentpbtest.NewFakeControlPlane(t)` is the other
end of the agent's gRPC stream: it accepts the real connector's stream, sends
desired frames and waits for the frames the agent sends back. Imitate
`test/symptom/agent_test.go` for the agent stream and
`test/symptom/clusterspec_test.go` for what the API server accepts, prunes and
rejects. It needs the binaries `make envtest` fetches, not a container runtime
and not the stack: no lock, no deploy, no images.

Assert what the issue's observer sees — the frame, the CR's spec or status,
the API server's rejection — and the control, never an internal of the
change. Then show it red and green, both with `-count=1`:

```bash
assets="$(make -s envtest | tail -n 1)"   # the pinned kube-apiserver and etcd
git worktree add <scratch>/main origin/main
cp test/symptom/<file>_test.go <scratch>/main/test/symptom/
KUBEBUILDER_ASSETS="$assets" ENVTEST_REQUIRED=1 \
  go test -C <scratch>/main ./test/symptom -run '^<Test>$' -count=1 -v   # red on main
KUBEBUILDER_ASSETS="$assets" ENVTEST_REQUIRED=1 \
  go test ./test/symptom -run '^<Test>$' -count=1 -v                     # green on the branch
git worktree remove --force <scratch>/main   # it holds only the copied test
```

The red run must fail the way the issue says: a `--- FAIL` on the assertion
that names the symptom, and the green run a `--- PASS`. A compile error or a
setup failure has not seen the bug. Without the binaries the harness skips
rather than fails, unless `ENVTEST_REQUIRED=1`, so a `--- SKIP` on either run,
or an `ok` with no PASS line, means fix the binaries lookup, never the test.
When the test uses something the branch adds and cannot build on `main`,
revert only the fix's production lines on the branch instead, run it red, and
restore. Either way, the mutation that turns it red — the fix reversed, or the
lines you reverted — goes in the evidence. A test that stays green without the
fix proves nothing about it. Then go to **f**.

If envtest and the fake control plane cannot reach the symptom, extending the
harness is part of the issue. Fall back to a stack proof (**c**–**f**) for a
change that is not deploy-class only when you say in the PR why the harness
could not reach it, and file the harness gap as a follow-up issue.

**The stack proof: c to f.** Only a deploy-class diff gets here, or a
symptom the harness could not reach (**b**).

This repo's own stack proof — the tenant install and its `verify-*` target —
must pass here; it is what makes the PR landable. For a control-plane symptom
with no `verify-*` target, it is the broken/fixed/control check from **a**,
run in the tenant's namespaces (agent and gateway logs, `kubectl` state). An
`up-tenant` that succeeds is not a proof on its own. The e2e journey is a
second proof, of what a user or the control plane sees. Run it
when it exists and covers the symptom; when it can't prove this change from
this branch, see **g**.

A check that fails with `ExpiredToken` or `InvalidAccessKeyId` from the
object store, after the host slept for more than half an hour, is Polaris
serving vended credentials the store has already expired, not your change. The
README's *Vended credentials after the host sleeps* says how to clear them
before you run it again.

**The lock covers the stack, not the proof.** Every agent on this machine
waits while you hold it. Deploying, checking and restoring a stack takes a few
minutes; locks held for an hour or a night were held across CI waits, reviews,
PR edits and debugging, none of which touch the cluster. So **c** happens
before you take the lock, only **d** happens under it, and **e** and **f**
after you release it.

**c. Prepare, without the lock.** Do everything that doesn't touch the
cluster first, so the lock is held only for commands you've already written:

- the branch worktree, never the main checkout, which other sessions and the
  user share: this session's worktree, or `git worktree add <scratch>/wt <branch>`;
- the check from **a** as a script that saves its raw output (the `verify-*`
  or journey output, `kubectl` state, the control) to a file in your
  scratchpad — including which journeys **g** has you run;
- the fixtures it needs, as commands to create them and commands to delete
  them;
- the branch's images, built from its worktree with `make
  build-dataplane-images`, which prints the tag it built (the worktree's short
  SHA, `-dirty` with uncommitted changes). Images are tagged with their commit
  and change nothing until `make up-tenant` points a tenant at them, so the
  build, its push to the local registry and its pull onto the kind nodes
  belong here, not under the lock. Build even when the agent and Spark code
  didn't change: `up-tenant` deploys the checkout's tag, by digest, and
  refuses one the local registry doesn't have;
- the images of every checkout a journey deploys from: a journey that installs
  a tenant (`e2e-provisioning`) runs `make up-tenant` in the dataplane
  checkout its `DATAPLANE_REF` names, which deploys that checkout's tag and
  stops if the registry doesn't have it, so run `make build-dataplane-images`
  there too;
- `main`'s images too, from `main`'s checkout or a worktree on `origin/main`,
  only when `main` has changed the code under test since the stack's build and
  you want "before" to run on it;
- what you'll restore: `make up-tenant` from `main`'s checkout with the same
  `TENANT` and `TFVARS`, pinned to the image refs you record after taking the
  lock (see **d**).

**d. Under the lock: deploy, check, save, restore, release.** Agents in every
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
then the Spark Connect image it spawns clusters from, both as
`charts.localhost:5001/allodium/images/<name>@sha256:<digest>` refs. Record
both **now**, not in **c**: another holder may have switched them since, and a
ref a workload uses is one `make prune-dataplane-images` never removes. A
digest names no commit: ConfigMap `dev-release` in `tenant-<t>-updater` holds
the digest ref of every image, and the tag (`sourceTag`) and commit
(`sourceCommit`) the agent was built from. Either is empty when that is not
known, for example after `AGENT_IMAGE=<ref>`; it says nothing about an agent
whose ref is not the one in its `images`.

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
   fix. If you built a newer `main` in **c**, switch to it first with
   `make up-tenant` from that checkout. It is only for this check; restore
   still goes back to the refs you recorded.
2. **Deploy the branch** from its worktree: `make up-tenant TENANT=<t>
   TFVARS=<path>`. It deploys the worktree's charts with the tag
   `make build-dataplane-images` built there in **c**; pass `IMAGE_TAG=<tag>`
   to deploy a build from another checkout. No build here. It also publishes
   both as a signed dev release and fails unless the tenant's release verifier
   reports it verified and available (`docs/RELEASE-SIGNING.md`, *Dev
   releases*).
3. **After.** Run the check. Save its output, and the agent's and gateway's
   logs from the run, to files.
4. **Restore.** Delete every fixture you created, then put back exactly the
   refs you recorded after taking the lock, from `main`'s checkout:

   ```bash
   make up-tenant TENANT=<t> TFVARS=<path> \
     AGENT_IMAGE=<recorded agent image> SPARK_IMAGE=<recorded Spark image>
   ```

   No rebuild: the recorded refs are still in the registry and on the kind
   node, since nothing prunes a ref a workload uses. `MARIMO_IMAGE=` (empty)
   and a `localhost/<name>:<tag>` that is still in the host podman store work
   too. Restore what you found even when you
   switched to a newer `main` for **1**: moving the stack's images is a
   decision for whoever runs `make up-tenant` on purpose, not a side effect of
   a proof.
5. **Prune, reclaim, release.**

```bash
make prune-dataplane-images
make -C "$ALLODIUM_ROOT/controlplane" podman-reclaim
~/.claude/allodium/stack-lock release "dataplane <branch> <ids>"
```

`make prune-dataplane-images` removes old data-plane images, tags and digest
names, in the kind node, on the host and in the local registry. Never run it
while a build or push runs, in any checkout: its registry garbage collect can
delete the layers of an unfinished push. It keeps every image a
workload uses, including the Spark image an agent's `SPARK_IMAGE` and the tool
images its `TOOL_CATALOG` name before anything runs them, `latest`, and the HEAD of
every worktree of this repo, so another agent's build that is waiting to be
deployed survives; that is also why you remove your worktree in **f**, after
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

**e. When the check fails or surprises you, release first.** Save what you
have — the output, the logs, `kubectl describe` of anything unhealthy — then
restore and release as in **d** 4–5, and debug from the saved files. When a
question can only be answered by the live branch, write the commands that
answer it and take the lock again for that one run. A failed check means the
PR is not ready: treat it like a **BLOCK** in step 5.

**f. Record the evidence** — after releasing, when it was a stack proof. Add a
**Proof** section to the PR body and the Linear issue. It opens with which
proof this is and why: the symptom from **a**, and for a stack proof the
deploy-class path that required it. Then, by kind:

- **Symptom test:** the test's file and name; the mutation that turns it red
  (the fix reversed on `main`, or the production lines you reverted); the red
  run's `--- FAIL` and failing assertion, verbatim; the green run's
  `--- PASS`; and the control it asserts. The test itself stays in the PR as
  the regression test.
- **Stack proof:** the commands, before and after results, and the control,
  from the saved files, with the agent and Spark images each ran on. Check the
  saved agent and gateway logs for new errors.
- **Nowhere at runtime:** the "Done when" shown directly — the `helm
  template` / `terraform validate` output, the before/after text — and why no
  live proof applies.

Remove every worktree you added in **b** or **c**: one left behind keeps its
images safe from `make prune-dataplane-images` for good.

If the issue cannot be reproduced locally, by a symptom test or on the stack,
say so in the PR body and on the issue, and name what a human must verify. Never imply a live verification that
didn't happen.

**g. Proof another repo owes.** When the symptom is seen by a user or the
control plane and no e2e journey can prove this change yet — no journey
covers the symptom, the journey needs new code in the `e2e` repo, or it can
only run against a released data plane — land the PR on this repo's proof
anyway, and record what is owed:

- a **Cross-repo proof owed** checklist in the PR body: the repo, the journey
  or check, and what it must show for the change to count as proven;
- the same checklist on the Linear issue;
- when the proof needs code in that repo (a journey to write or extend), a
  follow-up issue there, with that repo's label, blocked by this one:

  ```bash
  linear i create "Prove <symptom> in an e2e journey" --team ALL \
    --labels e2e --project "<this issue's project>" --blocked-by <id> -d -
  ```

  Add `--parent <id>` with this issue's parent when it has one.

  The follow-up is workable once this PR merges; its blocker sitting in In
  Review, waiting on that proof, does not hold it.

Before recording proof as owed, list in the PR body each e2e journey
you checked — every `Test*Journey` and `TestBrowser*` in the e2e checkout
(`cd "$ALLODIUM_ROOT/e2e" && grep -nE '^func Test([A-Za-z0-9]*Journey|Browser)' *_test.go`;
its other tests are unit tests) — with one line
on why it does not exercise the symptom. Do this survey in **c**: a journey
that covers the symptom is part of the check, and runs under the lock in **d**,
never after it. A journey that
covers the symptom only in part is run, and the uncovered part recorded as
owed — not skipped.

A journey that runs and **fails** is not owed proof; it is a failed check, and
a **BLOCK** in step 5.

## 4. Review

Spawn **one** `reviewer`, after step 3, and after it has released the stack
lock if it took it. Give it:

- the PR number and the SHA the gate passed on;
- the issues it closes and, a sentence each, what they were meant to do;
- the briefs the implementers worked from;
- the seams you know are shared — values that cross chart/umbrella/Terraform
  layers, versions that must move together;
- the step 3 result — which kind of proof and why, and the evidence — so it
  can judge whether the check covered the issue.

## 5. Act on the verdict

- **PASS** / **PASS WITH NOTES**, this repo's step 3 proof green, and every
  e2e journey that ran green → go to step 6. I merge.
- **A step 3 check failed** — any proof that ran, an e2e journey
  included — → a BLOCK whatever the reviewer said: local fix or rework, as
  the cause dictates. Never step 6.
- **BLOCK, local fix** → apply it yourself, re-run the gate, push, update the
  PR's Gate line.
- **BLOCK, rework** → re-brief an `implementer` on that finding alone, then
  re-run the reviewer on the delta only.

After any fix that changes behaviour, re-run step 3 on the new commit before
calling the PR ready: the symptom test red and green again, or for a stack
proof, the lock taken afresh — prepare off the lock, hold it only for the run.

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
