# Allodium — rules shared by every repo's agents

These are the agreements that make a hand-off between agents work. Each repo's
own `CLAUDE.md`, `/work` and `/land` decide *how* the work is done there; this
file decides how agents claim, ask, record and share.

It is byte-identical in every repo, as `.claude/allodium-agents.md`, so never
edit a repo's copy: edit `~/.claude/allodium/agents.md`, run
`~/.claude/allodium/sync-rules`, and land the copies as one PR per repo.

## Repos

controlplane, dataplane, contract, docs.allodium, dbt-e2e and e2e are sibling
checkouts. From any checkout or worktree, a sibling's main checkout is:

```bash
ALLODIUM_ROOT="$(dirname "$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")")"
"$ALLODIUM_ROOT/controlplane"   # read-only unless your issue says otherwise
```

## Linear

Team `ALL`. Projects are outcomes that span repos; the repo an issue's code
lands in is its **`repo` label** — exactly one per leaf issue. Filter with
`--labels <repo>`, never `--project <repo>`.

- One leaf issue = one repo = one branch = one PR. Work touching two repos is a
  parent issue with one sub-issue per repo, ordered by `blocks` — contract
  first, since both planes consume its released module.
- No `repo` label = a `[Design]` decision, a parent, or not yet split. Never
  implement one; say what it needs.
- Auth is OAuth in agent mode: `--assignee me` sets `delegate` to the shared
  app, and every agent looks the same. **The state is the lock; the claim
  comment says who holds it.**

| State | Means | Who moves it there |
|---|---|---|
| Backlog | Not ready | planning |
| Todo | Ready for an agent | planning |
| In Progress | Claimed and being worked | the agent, before spending anything |
| Needs input | Blocked on a posted question | the agent |
| In Review | PR open, or committed and waiting for `/land` | the agent |
| Done | Merged and any human steps done | a human |

**Claim** (check, then set — so do it first, before reading the codebase):
Backlog/Todo is free; In Progress or Needs input is held — stop unless the
claim comment is your own host and branch; In Review/Done already exists.

```bash
linear i update <id> --state "In Progress" --assignee me
linear i comment <id> -b "Claimed on $(hostname -s): <repo> branch $(git branch --show-current)."
```

**Release** what you will not finish: back to Todo with a comment saying why
and what the next agent needs. There is no unassign; the stale delegate stays.

Decisions live in Linear — a comment on the issue, plus follow-up issues — never
a markdown decision record in a repo. Never put issue IDs or change history in
code, tests or config; commit messages, PR titles and branch names
(`<type>/all-<n>-<slug>`) carry them.

## Asking

Work it out yourself first: the code, the issue's parent and links, and earlier
decisions in Linear answer most questions. Ask only at a fork where a wrong
guess costs a rewrite or is hard to undo — an architectural seam, the wire
contract, the security model, a data shape that persists, anything that crosses
into another repo. Collect every open question before asking; one round, not a
drip.

1. **Post it on the issue**, so it outlives your thread:

   ```bash
   linear i comment <id> --body "$(cat question.md)"
   ```

   Headed `Question:`. For each: the context in two or three lines, the options
   with their trade-offs, **your recommendation**, and what you will do on each
   answer.
2. `linear i update <id> --state "Needs input"`
3. Ask the same thing in your thread (the question tool when you have one) and
   stop. You may be answered by a human or by another agent.
4. When answered: post the answer on the issue headed `Decision:` if it is not
   already there, move back to In Progress, and carry on.

Questions about *how to do the work in this repo* — which helper, which test
pattern — are not this protocol. Read the neighbouring code.

## Proof

The gate shows the code does what its author meant. A proof shows the issue's
symptom is gone, and every PR carries one. **Proof is owned by scope, not by
where the code lives:** a change is proven by the narrowest check that sees
its symptom.

- **By default, a symptom test.** Write it from the issue's symptom — who does
  what, through which entry point, and what they see — not from the diff. It
  runs through the repo's real wiring in that repo's own harness, needs no
  shared stack, and is red on `main` and green on the branch: show the red
  run, or the mutation of the fix that turns it red. It then stays in the
  suite as the regression test. Each repo's `/land` names its harness.
- **On the shared stack, only for deploy-class and cross-plane changes:**
  what lives in the deployed configuration, which no in-process test sees, or
  two planes talking over the real wire. Each repo's `/land` lists what counts
  as deploy-class there. A tenant's install, upgrade or isolation is proven by
  dataplane's `verify-*` targets; a journey a user or the control plane
  observes by the e2e journeys, run against the stack with your branch
  deployed into it. The journeys live in the e2e repo; controlplane's `e2e-*`
  targets run them. Running a sibling's make target from your worktree is
  expected — deploy yours, then `make -C "$ALLODIUM_ROOT/controlplane" <target>`.
- **Nowhere at runtime** — docs, CI config, a test helper: show the issue's
  "Done when" directly and say why no proof applies.

**The nightly e2e run is the backstop.** The e2e repo runs its journeys
against `origin/main` on the shared stack every night and files one Linear
issue per new red, with the commit range. It catches what symptom tests
cannot see, a day late instead of per PR: a red there is a regression to fix,
never a reason to stack-prove a change that is not deploy-class.

## The shared kind stack

Every repo deploys into one local kind cluster, `allodium`, owned by
controlplane's `scripts/cluster.sh`. It serves the stack proofs above and the
nightly run. Only a top-level agent touches it — never a subagent. Hold the
lock from your first deploy to your last cleanup, and release it even when the
proof fails:

```bash
~/.claude/allodium/stack-lock status
~/.claude/allodium/stack-lock acquire "<repo> <branch> <issue>" 600   # waits up to 600s
~/.claude/allodium/stack-lock renew   "<repo> <branch> <issue>"       # before each step under it
~/.claude/allodium/stack-lock hold    "<repo> <branch> <issue>" -- <cmd>   # around a long step
~/.claude/allodium/stack-lock release "<repo> <branch> <issue>"
```

The lock is a lease: it expires 20 minutes after your last `acquire` or
`renew`, and the next `acquire` takes an expired lock by itself. So a `renew`
that fails means you lost it and someone else may be on the stack: stop and
touch nothing. `hold` renews while a step such as an e2e journey runs, and
exits non-zero if the lock changed hands meanwhile, which voids that step's
result. The lease is a backstop for a holder that never comes back, not a
substitute for releasing. If the lock stays held, tell the human who holds it
and when its lease expires (`status` says); never `steal` a live lease. The
script itself lives in controlplane, as scripts/stack-lock; this path forwards
to it.

**Between holders, the stack runs `origin/main`** of controlplane and
dataplane. A proof against a stack behind main tests code that has already
been replaced, and fails or passes for the wrong reason. One command, run
while you hold the lock and named as the same holder, puts it there:

```bash
~/.claude/allodium/stack-to-main "<repo> <branch> <issue>"   # --dry-run: plan only
```

It builds and deploys each plane that is behind from a detached `origin/main`
worktree, never switching a shared checkout, applies the tenant's Terraform
against the one shared state, skips a plane already at main, and prints the
controlplane and agent images it leaves running. So:

- Before a stack proof, run it. That is the baseline, not someone else's
  work, even when another holder left the stack otherwise.
- When you are done, run it again before you release, not whatever you found.
  On a stack already at main it takes seconds.
- Never deploy main by hand from the shared checkouts: they sit on branches.
  The script lives in controlplane, as scripts/stack-to-main; this path runs
  controlplane `origin/main`'s copy.
