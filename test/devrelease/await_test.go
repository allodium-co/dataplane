package devrelease

import (
	"encoding/json"
	"maps"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const changingKubectlStub = `#!/usr/bin/env bash
case " $* " in
  *" get platformstates.lakehouse.allodium.dev/platform "*)
    reads=$(($(cat "$FAKE/reads" 2>/dev/null || echo 0) + 1))
    echo "$reads" >"$FAKE/reads"
    while [ ! -f "$FAKE/states/$reads" ] && [ "$reads" -gt 1 ]; do reads=$((reads - 1)); done
    cat "$FAKE/states/$reads" ;;
  *" get releases.lakehouse.allodium.dev/release-"*) cat "$FAKE/release" 2>/dev/null || true ;;
  *" apply "*)
    echo "$*" >>"$FAKE/applies"
    cat >"$FAKE/applied"
    if [ "$(wc -l <"$FAKE/applies")" -le "$(cat "$FAKE/refused-applies" 2>/dev/null || echo 0)" ]; then
      echo "the API server is away" >&2
      exit 1
    fi
    if [ -f "$FAKE/existing" ] && ! cmp -s <(jq -S .spec "$FAKE/existing") <(jq -S .spec "$FAKE/applied"); then
      echo "ReleaseApproval spec is immutable once created" >&2
      exit 1
    fi ;;
esac
`

func awaiting(t *testing.T, statuses ...object) *checkout {
	t.Helper()
	c, _ := newPublishedCheckout(t, headTag, digest("a"))
	c.stub("kubectl", changingKubectlStub)
	c.stub("sleep", succeedingStub)
	for i, status := range statuses {
		raw, err := json.Marshal(object{"status": status})
		if err != nil {
			t.Fatalf("encode a state: %v", err)
		}
		c.write(filepath.Join("states", string(rune('1'+i))), string(raw))
	}
	return c
}

func (c *checkout) offersRelease(status object) {
	c.t.Helper()
	raw, err := json.Marshal(object{"metadata": object{"name": "release-" + installed}, "status": status})
	if err != nil {
		c.t.Fatalf("encode the Release: %v", err)
	}
	c.write("release", string(raw))
}

func with(status object, changes object) object {
	out := maps.Clone(status)
	maps.Copy(out, changes)
	return out
}

func TestAwaitSucceedsOnceTheReleaseIsInstalledAndTheUpdaterIsAtRest(t *testing.T) {
	before := object{"phase": "Idle", "lastCheckedAt": "1", "applied": applied("0.0.0-dev.6", 6, "")}
	atRest := object{
		"phase": "Idle", "lastCheckedAt": "9", "applied": applied(installed, 7, ""),
		"previousApplied": applied("0.0.0-dev.6", 6, ""),
	}
	tests := []struct {
		name      string
		states    []object
		wantReads string
	}{
		{"after an upgrade", []object{before, with(before, object{"phase": "Applying"}), atRest}, "3"},
		{"on a first install", []object{{}, with(atRest, object{"previousApplied": nil})}, "2"},
		{"not while changed settings are rolled out", []object{
			before, with(atRest, object{"phase": "Applying", "lastCheckedAt": "8", "operation": object{"trigger": "facts"}}), atRest,
		}, "3"},
		{"not on a state from before the settings changed", []object{with(atRest, object{"lastCheckedAt": "1"}), with(atRest, object{"lastCheckedAt": "1"}), atRest}, "3"},
		{"not on another sequence", []object{before, with(atRest, object{"applied": applied(installed, 6, "")}), atRest}, "3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := awaiting(t, tt.states...)
			c.env = append(c.env, "DEV_RELEASE_TIMEOUT=20")
			out, err := c.run("dev-release.sh", "await")
			if err != nil {
				t.Fatalf("dev-release.sh await: %v\n%s", err, out)
			}
			wantMentions(t, out, "Dev release "+installed+" is installed: sequence=7 phase=Idle previous=")
			if got := c.read("reads"); got != tt.wantReads+"\n" {
				t.Errorf("it succeeded at read %s, want %s", got, tt.wantReads)
			}
			if c.read("applied") != "" {
				t.Error("await itself wrote the record")
			}
		})
	}
}

func TestAwaitSaysWhyTheReleaseIsNotInstalled(t *testing.T) {
	refused := object{
		"phase": "Blocked", "reason": "not_adoptable", "message": "one object stands in the way",
		"target": object{"version": installed}, "applied": applied("0.0.0-dev.6", 6, ""),
	}
	tests := []struct {
		name    string
		state   object
		release object
		env     []string
		want    []string
	}{
		{
			"the updater refuses it", refused, object{"reason": "some_check", "phase": "Available"},
			[]string{"DEV_RELEASE_TIMEOUT=30", "DEV_RELEASE_SETTLE=1"},
			[]string{
				"has stood still for 1s", "phase=Blocked reason=not_adoptable", "message: one object stands in the way",
				"target: " + installed, "applied: 0.0.0-dev.6", "release-" + installed + ": phase=Available", "reason: some_check",
			},
		},
		{
			"the updater is still at it", object{"phase": "Applying", "operation": object{"trigger": "release", "version": installed, "stepName": "storage"}},
			nil, []string{"DEV_RELEASE_TIMEOUT=1", "DEV_RELEASE_SETTLE=0"},
			[]string{"within 1s", "phase=Applying", "operation: release of " + installed + ", at step storage", "no such Release"},
		},
		{
			"another release is what failed", with(refused, object{"target": object{"version": "0.0.0-dev.6"}}),
			nil, []string{"DEV_RELEASE_TIMEOUT=1", "DEV_RELEASE_SETTLE=0"},
			[]string{"within 1s", "target: 0.0.0-dev.6"},
		},
		{
			"it waits for its soak", object{"phase": "Idle", "applied": applied("0.0.0-dev.6", 6, "")},
			object{"phase": "Available", "gate": object{"waitingFor": []string{"soak"}}},
			[]string{"DEV_RELEASE_TIMEOUT=1"},
			[]string{"release-" + installed + " waits for soak", "waiting for: soak"},
		},
		{
			"the updater never reported", nil, nil, []string{"DEV_RELEASE_TIMEOUT=1"},
			[]string{"has not reported a state yet", "phase=none"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := awaiting(t, tt.state)
			if tt.release != nil {
				c.offersRelease(tt.release)
			}
			c.env = append(c.env, tt.env...)
			out, err := c.run("dev-release.sh", "await")
			if err == nil {
				t.Fatalf("dev-release.sh await succeeded:\n%s", out)
			}
			wantMentions(t, out, tt.want...)
		})
	}
}

func waitingFor(reasons ...string) object {
	return object{
		"phase": "Available", "verified": true, "version": installed, "sequence": 7,
		"digest": digest("d"), "pinnedRootFingerprint": digest("f"), "gate": object{"waitingFor": reasons},
	}
}

func awaitingApprovalOf(t *testing.T, release object) *checkout {
	t.Helper()
	before := object{"phase": "Idle", "lastCheckedAt": "1", "applied": applied("0.0.0-dev.6", 6, "")}
	c := awaiting(t, before, before, before, object{"phase": "Idle", "lastCheckedAt": "9", "applied": applied(installed, 7, "")})
	c.offersRelease(release)
	c.env = append(c.env, "DEV_RELEASE_TIMEOUT=20")
	return c
}

func TestAwaitApprovesTheReleaseItWaitsForWhenThatNeedsAnApproval(t *testing.T) {
	approval := object{
		"apiVersion": "lakehouse.allodium.dev/v1alpha1", "kind": "ReleaseApproval",
		"metadata": object{"name": "up-tenant-" + installed},
		"spec": object{
			"version": installed, "digest": digest("d"), "pinnedRootFingerprint": digest("f"), "reason": "make up-tenant",
		},
	}
	tests := []struct {
		name           string
		refusedApplies string
		wantApplies    int
		want           string
	}{
		{"at once, and only once while the updater has not seen it yet", "0", 1, "approved " + installed},
		{"again after the API server refused it", "1", 2, "cannot approve " + installed + " yet: the API server is away"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := awaitingApprovalOf(t, waitingFor("soak", "approval"))
			c.write("refused-applies", tt.refusedApplies)
			out, err := c.run("dev-release.sh", "await")
			if err != nil {
				t.Fatalf("dev-release.sh await: %v\n%s", err, out)
			}
			wantMentions(t, out, tt.want, "approved "+installed+" ("+digest("d")+")", "is installed")
			var got object
			if err := json.Unmarshal([]byte(c.read("applied")), &got); err != nil {
				t.Fatalf("decode the approval: %v", err)
			}
			if !reflect.DeepEqual(got, approval) {
				t.Errorf("it created %v, want %v", got, approval)
			}
			applies := strings.Split(strings.TrimSpace(c.read("applies")), "\n")
			if len(applies) != tt.wantApplies {
				t.Errorf("it applied %d times, want %d", len(applies), tt.wantApplies)
			}
			if want := "--context " + kubeContext + " -n " + updaterNS + " apply"; !strings.HasPrefix(applies[0], want) {
				t.Errorf("it ran kubectl %s, want %s", applies[0], want)
			}
		})
	}
}

func TestAwaitApprovesNothingThatNeedsNoApprovalOrIsNotItsRelease(t *testing.T) {
	needed := waitingFor("approval")
	tests := map[string]object{
		"nothing is waited for":       waitingFor(),
		"it waits for something else": waitingFor("soak", "requirements"),
		"it is not verified":          with(needed, object{"verified": false}),
		"another version":             with(needed, object{"version": "0.0.0-dev.8"}),
		"another sequence":            with(needed, object{"sequence": 8}),
	}
	for name, release := range tests {
		t.Run(name, func(t *testing.T) {
			c := awaitingApprovalOf(t, release)
			if out, err := c.run("dev-release.sh", "await"); err != nil {
				t.Fatalf("dev-release.sh await: %v\n%s", err, out)
			}
			if got := c.read("applied"); got != "" {
				t.Errorf("it created %s", got)
			}
		})
	}
}

func TestAwaitKeepsAnApprovalThatIsAlreadyThere(t *testing.T) {
	identical := object{"version": installed, "digest": digest("d"), "pinnedRootFingerprint": digest("f"), "reason": "make up-tenant"}
	tests := []struct {
		name     string
		existing object
		want     string
	}{
		{"an identical one counts", identical, "approved " + installed},
		{"another one is never replaced", with(identical, object{"digest": digest("e")}), "cannot approve " + installed + " yet: ReleaseApproval spec is immutable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := awaitingApprovalOf(t, waitingFor("approval"))
			raw, err := json.Marshal(object{"spec": tt.existing})
			if err != nil {
				t.Fatalf("encode the approval: %v", err)
			}
			c.write("existing", string(raw))
			out, err := c.run("dev-release.sh", "await")
			if err != nil {
				t.Fatalf("dev-release.sh await: %v\n%s", err, out)
			}
			if got := strings.Count(out, tt.want); got != 1 {
				t.Errorf("it said %q %d times, want once:\n%s", tt.want, got, out)
			}
		})
	}
}

func TestAwaitRefusesToApproveAManifestThisStackDidNotSign(t *testing.T) {
	c := awaitingApprovalOf(t, with(waitingFor("approval"), object{"digest": digest("e")}))
	out, err := c.run("dev-release.sh", "await")
	if err == nil {
		t.Fatalf("dev-release.sh await succeeded:\n%s", out)
	}
	wantMentions(t, out, "not approving "+installed, digest("e"), digest("d"))
	if got := c.read("applied"); got != "" {
		t.Errorf("it created %s", got)
	}
}
