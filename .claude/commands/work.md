---
description: Run the orchestration loop for one Linear issue in the platform project — check it belongs in this repo, claim, delegate to an implementer, verify, commit, then /land it into a tested, reviewed pull request.
argument-hint: <issue-id, e.g. ALL-156>
---

Orchestrate Linear issue **$1** end to end. You are the orchestrator: you plan,
delegate and decide. You do not write the change yourself unless it is a few
lines.

This ends with **a pull request that has been through all of `/land`**: gate
green, PR CI green on the pushed commit, the issue's symptom shown red on
`main` and green on the branch — by an envtest symptom test in `test/symptom`,
or on the shared kind stack as far as this repo can prove it when the change
is deploy-class — reviewed once, Linear at In Review. Proof that only another
repo can give is listed on the PR and the issue as an open action. Asking for
`/work` is asking for that PR, so it pushes the branch, opens the PR and, when
the proof needs the stack, deploys to it without asking again. It never pushes
a tag and never merges.

Stop at the local commit (step 6) only when I say so — "local only", "don't
push", or that this branch is collecting several issues into one PR.

## 1. Understand

```bash
linear i get $1 --format full
linear deps $1
```

Read the issue, its parent, its blockers, and any issue it links to for a
decision (the platform issues often point at a decision comment on another
issue — read that comment).

**Does it belong in this repo?** Check its `repo` label. Anything other than
`dataplane` means stop and tell me: another repo's label means the work belongs
in that checkout, and no label means a design decision or an issue that still
needs splitting into one sub-issue per repo.

**Separate the code from the human steps.** Some platform issues are partly
GitHub/GHCR UI, Registry publishing, secrets or tagging a release. List those
now; they come back to me at the end as a checklist, never as "done".

Then read enough of the repo **yourself** to write a real brief: the files, the
layer a value flows through (subchart → umbrella → the Terraform
module's `install-config`),
and the neighbour to copy. Load the matching skill —
`helm-charts`, `terraform-module`, `release-pipeline`. You keep this context
across issues; an implementer pays for it cold on every spawn.

If the issue is ambiguous in a way that changes the implementation, ask, using
the **Asking** protocol in the shared rules — question posted on the issue,
state **Needs input**, then ask in this thread and stop. Ask before delegating,
never after an implementer has built on the guess.

## 2. Claim

Before spending anything on it:

```bash
linear i get $1 --output json | jq -r '"\(.state.name)\t\(.delegate.name // "unclaimed")"'
```

- **Backlog** / **Todo** → free, claim it.
- **In Progress** / **Needs input** → someone holds it. Stop and tell me,
  unless the claim comment is this machine and this branch (you are resuming;
  after Needs input, read the `Decision:` comment first).
- **In Review** / **Done** → already exists. Stop and tell me.

```bash
linear i update $1 --state "In Progress" --assignee me
linear i comment $1 -b "Claimed by orchestrator on $(hostname -s), dataplane branch $(git branch --show-current)."
```

Agent-mode OAuth means `--assignee me` sets the shared app as `delegate` and
leaves `assignee` null, so every agent looks the same. The **state** is the
lock; the comment says who holds it. This is check-then-set, so claim early.

**Release what you do not finish:**

```bash
linear i update $1 --state Todo
linear i comment $1 -b -   # why, and what the next agent needs to know
```

(There is no unassign; the stale delegate stays. Read the state.)

## 3. Split

One `implementer` = one coherent slice, about five files or fewer. Split only
genuinely independent parts. Do not split work that shares a decision — a
registry path, a version, a value name — or it gets made twice, differently.

## 4. Delegate

Spawn `implementer` with a self-contained brief:

- the intent in your own words;
- **an explicit file list** — to change, and to read as examples. It is a
  boundary; the implementer stops rather than explores;
- every layer the change must stay consistent across;
- the symptom test, when step 3 of `/land` says the proof is one: the
  symptom in the issue's terms — who observes what, through which entry point
  (the agent stream, the ClusterSpec CR), and what they see — the control
  that must keep working, and the `test/symptom` file to imitate. The
  implementer writes it with the fix; you run it red on `main` and green on
  the branch in `/land`;
- the definition of done — usually the issue's own "Done when", plus the gate;
- what is out of scope, including the human steps.

Parallel implementers need `isolation: "worktree"`.

If one returns red or stops on a stop condition: send it back with
`SendMessage` (it keeps its context), fix it yourself if small, or re-scope.

## 5. Verify

No reviewer here. Do it yourself:

```bash
.claude/scripts/gate.sh   # green in this tree, not just the worktree
git status                # no binaries, no .terraform/, no lock files
git diff                  # read what you are about to commit
```

Then check the issue's "Done when" directly where it is a command — e.g. a
`grep` that must come back empty, a `helm template` that must render a path.

## 6. Commit

Branch off `main` if you are on it (`<type>/all-<n>-<slug>`), then commit.

```bash
git switch -c <topic-branch>   # only if on main
git add -A && git commit
```

If I asked you to stop here, comment on the issue (what changed, what a human
should check, the human steps as a checklist), move it to **In Review**, report
and stop.

## 7. Land

Run `/land` for this branch, all of it: gate, push and PR, CI, proof (an
envtest symptom test, or the shared stack for a deploy-class change), one
reviewer pass, Linear. `/land` owns the rules for each step;
follow them there, including stopping on a red gate, a red CI job, a failed
proof or a review BLOCK it can't resolve — a red PR is not a finished
`/work`.

The issue state follows `/land` step 6: In Review once the PR is open, with
any human steps and owed proof as a checklist on it, even when those are most
of the issue.

Send one report, not two: fold `/land`'s ready-to-merge report into this one
and add what the implementer flagged and the assumptions you made. Then stop — do not start the
next issue unless I ask.
