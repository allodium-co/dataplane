#!/usr/bin/env bash
# crap.sh — run crap4go (github.com/unclebob/crap4go) and fail if any function's
# CRAP score is above CRAP_MAX.
#
# CRAP = CC^2 * (1 - coverage)^3 + CC. crap4go only prints a report and always
# exits 0, so the threshold lives here. Ported from controlplane's
# scripts/crap.sh; same pinned version, same default threshold.
#
# ADVISORY, not part of .claude/scripts/gate.sh or CI: the agent carries a
# backlog above the threshold (mostly k8sclient/executor/reconciler code with
# no unit coverage), so gating on it now would only block unrelated work.
#
# Rows with N/A coverage are dropped, and so are packages whose name ends in
# "test" — the convention for importable test helpers, which go test does not
# attribute coverage to.
#
# HELPER_DIRS below are test-only binaries driven by
# scripts/verify-spark-connect-auth.sh, not shipped code. crap4go's report has
# no file or import-path column, and every binary reports as package "main",
# so they are exempted by function name: the names are parsed out of their
# source on every run (self-maintaining, no hardcoded list), minus any name
# that a shipped binary under cmd/ also declares — otherwise a helper's
# main() would exempt cmd/agent's main() too. The trade-off: a helper
# function sharing a name with one in cmd/ stays counted.
#
# In GitHub Actions the report is also written to the job summary.
#
# By default only the functions above the threshold are printed; CRAP_FULL=1
# prints the whole table.
#
# Usage: scripts/crap.sh  OR  make crap
#   CRAP_MAX=30 make crap   raise the threshold
#   CRAP_FULL=1  make crap  print every function, not just the failures
set -euo pipefail

# crap4go has no tagged releases, so pin a pseudo-version.
CRAP4GO_VERSION="v0.0.0-20260521190544-bee16dbdadb4"
CRAP_MAX="${CRAP_MAX:-8}"

HELPER_DIRS=(
	test/integration/spark-connect-auth/gentoken
	test/integration/spark-connect-auth/probe
)

cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"

raw="$(mktemp)"
report="$(mktemp)"
trap 'rm -f "$raw" "$report"' EXIT

if ! go run "github.com/unclebob/crap4go/cmd/crap4go@${CRAP4GO_VERSION}" >"$raw"; then
	cat "$raw" >&2
	exit 1
fi

# Top-level function names declared in the given .go files: plain funcs, and
# "Type.Method" for receiver methods to match how crap4go names those rows.
# Only has to hold for gofmt-shaped files (receiver and name on the `func`
# line), which every file in the repo is.
func_names() {
	sed -nE \
		-e 's/^func \(([A-Za-z_][A-Za-z0-9_]*[[:space:]]+)?\*?([A-Za-z_][A-Za-z0-9_]*)\)[[:space:]]+([A-Za-z_][A-Za-z0-9_]*)\(.*/\2.\3/p' \
		-e 's/^func ([A-Za-z_][A-Za-z0-9_]*)\(.*/\1/p' \
		"$@" | sort -u
}

non_test_go() {
	local dir f
	for dir in "$@"; do
		for f in "$dir"/*.go; do
			case "$f" in *_test.go) continue ;; esac
			echo "$f"
		done
	done
}

helper_files=()
while IFS= read -r f; do helper_files+=("$f"); done < <(non_test_go "${HELPER_DIRS[@]}")
shipped_files=()
while IFS= read -r f; do shipped_files+=("$f"); done < <(non_test_go cmd/*)

helper_funcs="$(comm -23 <(func_names "${helper_files[@]}") <(func_names "${shipped_files[@]}") | tr '\n' ' ')"

# Keep the table only (crap4go prints the go test output above it), and drop
# rows for *test packages, N/A coverage, and package-"main" rows whose
# function name is in the exempt set above. Columns are whitespace-separated
# and neither function nor package names contain spaces, so count fields from
# the right; $1 is the function name.
sed -n '/^CRAP Report$/,$p' "$raw" |
	awk -v exempt="$helper_funcs" 'BEGIN {
		n = split(exempt, e, " ")
		for (i = 1; i <= n; i++) if (e[i] != "") exempt_set[e[i]] = 1
	}
	NR <= 4 || (NF >= 5 && $(NF-3) !~ /test$/ && $NF != "N/A" &&
		!($(NF-3) == "main" && ($1 in exempt_set)))' >"$report"

if ! grep -q '^CRAP Report$' "$report"; then
	echo "crap4go produced no report:" >&2
	cat "$raw" >&2
	exit 1
fi

offenders="$(awk -v max="$CRAP_MAX" 'NR > 4 && NF >= 5 && $NF + 0 > max' "$report")"
total="$(awk 'NR > 4 && NF >= 5' "$report" | wc -l | tr -d ' ')"
failing=0
[ -n "$offenders" ] && failing="$(echo "$offenders" | wc -l | tr -d ' ')"

if [ -n "${CRAP_FULL:-}" ]; then
	cat "$report"
else
	head -4 "$report"
	[ -n "$offenders" ] && echo "$offenders"
fi

echo
echo "${failing}/${total} functions score above ${CRAP_MAX}. (CRAP_FULL=1 for the whole table.)"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
	{
		echo "## CRAP report"
		echo
		if [ -n "$offenders" ]; then
			echo "**Failed:** functions scoring above ${CRAP_MAX}."
		else
			echo "Every function scores ${CRAP_MAX} or lower."
		fi
		echo
		echo '```'
		sed -n '3,$p' "$report"
		echo '```'
	} >>"$GITHUB_STEP_SUMMARY"
fi

if [ -n "$offenders" ]; then
	echo "CRAP score above ${CRAP_MAX}: ${failing} function(s)." >&2
	exit 1
fi
