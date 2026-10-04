---
name: crap
description: Run the CRAP gate (complexity weighed against test coverage) on a Go module, and interpret and act on its findings. Use when asked for a CRAP report or score, when `crap` fails in CI or a pre-commit hook, or before committing Go changes that add or grow functions.
---

# crap: the CRAP gate for Go

`crap` scores every function in a Go module by **CRAP** (Change Risk
Anti-Patterns):

```
CRAP = CC² × (1 − coverage)³ + CC
```

- **CC**: cyclomatic complexity. It starts at 1 and adds 1 for each `if`,
  `for`, `range`, non-default `case`, non-default `select` case, `&&` and
  `||`. Closures count toward the function that contains them.
- **coverage**: the share of the function's statements that the package's
  own unit tests execute.

A high score means the code is complex and lacks tests, so it is risky to
change. The tool runs the tests itself and exits non-zero when any function
scores above the threshold (default 8).

## Running it

Run it from anywhere inside the module:

```bash
go run github.com/allodium-co/crap/cmd/crap@latest    # or: go tool crap, if the repo pins it with `go get -tool`
```

| Command | Use |
|---|---|
| `crap` | Full check: runs `go test ./...` with coverage and gates at 8. |
| `crap -changed HEAD` | Before committing. It tests and gates only the files you changed, so it is fast. |
| `crap -changed origin/main` | Everything on the current branch. |
| `crap -baseline crap-baseline.json` | Use this when the repo has a baseline file. It passes known offenders unless they get worse. |
| `crap -format json` | Machine-readable output. Use this when you need to parse the result. |
| `crap -all` | Every function, not only the failing ones. |
| `crap -exclude 'cmd/devtool' -exclude '**/*test'` | Skip paths: dev-only binaries, test-helper packages. |
| `crap -coverprofile c.out` | Reuse an existing profile instead of running the tests. |
| `crap -test-flags '-tags=unit'` | Pass extra flags to `go test`. |
| `crap -config ci/crap.json` | Read `max`, `exclude`, `baseline` and `testFlags` from a JSON file, as CI does. Flags given alongside still win. |

Look in the repo's Makefile or CI workflow for the flags or `-config` file
it uses, and use the same ones. Otherwise your results
won't match what CI reports.

Test output goes to stderr. The report goes to stdout.

**Exit status:** `0` pass · `1` gate failed · `2` error. A `2` usually
means the tests themselves failed. CRAP needs a passing test run, so fix
the tests first.

## Reading the output

```
  CRAP  CC   Cov%  Status          Function           Location                                 Fix
 156.0  12   0.0%  new             run                cmd/devtenant/main.go:59                 split it: CC 12 is above 8, so tests alone cannot pass
  56.0   7   0.0%  worse (was 40)  Handler.handleSQL  internal/handler/workspace/sql.go:81     add tests: needs 73% coverage at CC 7

FAIL: 2 of 977 functions score above 8 (1 new, 1 worse than baseline); 25 baselined; 75 without coverage data.
```

| Status | Meaning | What you do |
|---|---|---|
| `new` | Above the threshold and not in the baseline. | Fix it (see below). It fails the gate. |
| `worse` | In the baseline, but the score rose since it was recorded. | You made known-bad code worse. Bring it back to the recorded score or lower. It fails the gate. |
| `baselined` | A known offender that hasn't got worse. | Leave it alone unless your task is about it. It passes. |
| `ok` | At or below the threshold. | Nothing. |
| `no-coverage` | The test run compiled nothing from this file, e.g. a build-tagged e2e file. | Not scored and not a failure. Don't add tests just to make it go away. |

In JSON (`-format json`), each entry in `functions` has `function`,
`package` (the import path), `file`, `line`, `complexity`, `coverage` and
`crap`, plus `status` and, where relevant, `baseline` and `advice`. `coverage` and
`crap` are null when there is no coverage data. Top-level `failed` and
`summary` give the verdict.

### Score bands

| CRAP | Meaning |
|---|---|
| ≤ 5 | Clean: simple and tested. |
| 5–8 | Acceptable. This is our gate. |
| 8–30 | Needs work: refactor, add tests, or both. |
| 30+ | Crappy: complex and largely untested. It is a liability to change. |

## Fixing a failing function: tests or refactor?

The `Fix` column gives the mechanical answer. Use it as a starting point,
then read the code before you recommend or do anything.

**CRAP can never drop below CC.** At 100% coverage, CRAP equals CC. So once
CC is above the threshold, tests cannot save the function. Use CC to
decide:

| CC | Coverage needed to reach ≤ 8 |
|---|---|
| 1–2 | Any |
| 3 | 18% |
| 4 | 38% |
| 5 | 51% |
| 6 | 62% |
| 7 | 73% |
| 8 | 100% |
| ≥ 9 | **Impossible. You must reduce complexity.** |

1. **CC ≤ 7 and the code is correct:** add tests. Write table-driven tests
   that exercise the untested branches: the error paths, edge cases and
   each `case`. To find the untested lines, run
   `go test -coverprofile=c.out ./pkg && go tool cover -func=c.out`, or use
   `-html`. This is usually the right move, because untested branches are
   the actual risk.
2. **CC ≥ 9, or tests would need contortions:** reduce complexity. Behavior
   must not change, and the existing tests must still pass:
   - Extract cohesive steps into named helpers, each testable on its own.
   - Use guard clauses and early returns instead of nested `if`/`else`.
   - Replace long `switch`/`if` chains on a value with a lookup map or a
     table.
   - Move validation or parsing into a separate function from the code that
     acts on the result.
   - In HTTP handlers, keep the handler thin (decode, call, encode) and put
     the logic in a plain function.

   Then test the extracted pieces. Splitting alone lowers CC per function,
   but the new functions still need coverage.
3. Re-run `crap -changed HEAD` (or the full command) to confirm.

## Rules

- **Don't game the metric.** Never add `//crap:ignore`, an `-exclude`, or a
  baseline entry just to make the gate pass. Don't write tests that run code
  without asserting anything. These hide the risk the gate exists to flag.
- **Ask before you grow the baseline.** `-write-baseline FILE` records every
  function currently above the threshold. That is fine when the user asks
  for it or when it only removes entries. Don't run it to accept a new
  offender without the user's approval.
- **Shrink the baseline when it's stale.** If the output says baseline
  entries are no longer above the threshold, regenerate the file with the
  same flags plus `-write-baseline <file>`, and check the diff only removes
  entries.
- **Stay in scope.** Fix functions that your change made `new` or `worse`.
  Don't refactor unrelated `baselined` code unless that is the task.
- **`//crap:ignore` is for code that is legitimately untestable by unit
  tests.** Put it on its own line in a function's doc comment, or above the
  `package` clause to cover a whole file. Use it only with the user's
  agreement and a comment saying why.

## Skipped automatically

- `_test.go` files.
- `vendor/` and `testdata/`.
- Directories starting with `.` or `_`.
- Nested modules.
- Generated files (`// Code generated ... DO NOT EDIT.`).
