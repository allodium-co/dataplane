---
description: Open a PR for the work on this branch, run the gate, wait for PR CI on the pushed commit, run one reviewer pass over the integrated diff, and close out Linear.
argument-hint: "[issue ids, e.g. ALL-156 ALL-157] — defaults to whatever this branch's commits reference"
---

Take the work accumulated on this branch by one or more `/work` runs, put it up
as a pull request, and get it reviewed **once, as an integrated whole**. Only
run this when I have asked you to push.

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
session was given.

## 3. Review

Spawn **one** `reviewer`. Give it:

- the PR number and the SHA the gate passed on;
- the issues it closes and, a sentence each, what they were meant to do;
- the briefs the implementers worked from;
- the seams you know are shared — values that cross chart/umbrella/Terraform
  layers, versions that must move together.

## 4. Act on the verdict

- **PASS** / **PASS WITH NOTES** → tell me it is ready to merge, with the notes.
  I merge.
- **BLOCK, local fix** → apply it yourself, re-run the gate, push, update the
  PR's Gate line.
- **BLOCK, rework** → re-brief an `implementer` on that finding alone, then
  re-run the reviewer on the delta only.

No more than two rounds. A third means it was mis-scoped; bring it to me.

## 5. Close out Linear

For each issue:

```bash
linear i comment <id> -b -
```

Link the PR, say what a human should verify, and repeat any human steps still
owed. Leave the state at **In Review** — Done is set when it merges and the
human steps are done, which is my call.
