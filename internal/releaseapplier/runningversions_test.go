package releaseapplier

import (
	"net/http"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	deploymentsPath  = "/apis/apps/v1/namespaces/tenant-compute/deployments"
	statefulSetsPath = "/apis/apps/v1/namespaces/tenant-storage/statefulsets"
)

func TestChartVersion(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"app-1.2.3":                                "1.2.3",
		"allodium-agent-0.12.0":                    "0.12.0",
		"allodium-agent-2-1.2.3":                   "1.2.3",
		"allodium-dataplane-postgres-1.2.3-rc.1":   "1.2.3-rc.1",
		"allodium-dataplane-postgres-1.2.3-rc-2.4": "1.2.3-rc-2.4",
		"":              "",
		"app":           "",
		"app-1.2":       "",
		"app-01.2.3":    "",
		"app-1.2.3_abc": "",
		"1.2.3":         "",
	}
	for label, want := range cases {
		t.Run(label, func(t *testing.T) {
			t.Parallel()
			got, shown := chartVersion(label)
			if shown != (want != "") || (shown && got != want) {
				t.Errorf("chartVersion = %q, %t, want %q", got, shown, want)
			}
		})
	}
}

func releaseWorkload(version, owner string) map[string]any {
	return map[string]any{"metadata": map[string]any{"name": "db", "labels": map[string]any{
		chartLabel: "my-db-" + version, releaseverifier.OwnerLabelKey: owner,
	}}}
}

func installedUnder(t *testing.T, policy releaseverifier.UpdatePolicy) *harness {
	t.Helper()
	h := newHarness(t, func(cfg *Config) { cfg.Policy = policy })
	h.approve(h.publish("1.0.0", 1))
	h.wantApplied("1.0.0")
	h.withdrawApproval()
	h.api.forgetWrites()
	return h
}

func (h *harness) withdrawApproval() {
	h.api.drop(approvalsPath + "/" + releaseverifier.ReleaseApprovalObjectName("1.0.0"))
}

func (h *harness) relabelWeb(label string) {
	h.api.edit(webPath, func(o map[string]any) { child(o, "metadata", "labels")[chartLabel] = label })
}

func TestOnlyTheRunningReleaseIsReappliedWithoutAnApproval(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		change func(h *harness)
		names  string
	}{
		"untouched": {change: func(*harness) {}},
		"a hand-edited image": {change: func(h *harness) {
			h.api.edit(webPath, func(o map[string]any) {
				child(o, "spec", "template", "spec")["containers"] = []any{map[string]any{"name": "web", "image": "example.com/hotfix:1"}}
			})
		}},
		"a workload of someone else with another version": {change: func(h *harness) {
			h.api.put(h.t, statefulSetsPath+"/db", releaseWorkload("9.9.9", "someone"))
		}},
		"a workload without a readable version": {change: func(h *harness) {
			h.api.put(h.t, statefulSetsPath+"/db", releaseWorkload("latest", releaseverifier.OwnerLabelValue))
		}},
		"a StatefulSet of another release": {names: "1.0.0, 1.0.1", change: func(h *harness) {
			h.api.put(h.t, statefulSetsPath+"/db", releaseWorkload("1.0.1", releaseverifier.OwnerLabelValue))
		}},
		"a Deployment of another release": {names: "0.9.0", change: func(h *harness) { h.relabelWeb("app-0.9.0") }},
		"no version shown":                {names: "no running workload shows a release version", change: func(h *harness) { h.relabelWeb("app") }},
		"nothing running":                 {names: "no running workload shows a release version", change: func(h *harness) { h.api.drop(webPath) }},
	}
	policies := []releaseverifier.UpdatePolicy{
		releaseverifier.UpdatePolicyManual, releaseverifier.UpdatePolicyApprove,
		releaseverifier.UpdatePolicyPatchAuto, releaseverifier.UpdatePolicyAuto,
	}
	for name, tc := range cases {
		for _, policy := range policies {
			t.Run(name+" under "+string(policy), func(t *testing.T) {
				t.Parallel()
				h := installedUnder(t, policy)
				tc.change(h)
				h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
				if tc.names == "" {
					h.wantApplied("1.0.0")
					h.wantDomain("two.example.com")
					return
				}
				status := h.wantBlocked(ReasonApprovalMissing)
				if !strings.Contains(status.Message, tc.names) || !strings.Contains(status.Message, "approve it") {
					t.Errorf("message = %q, want it to name %q and the way out", status.Message, tc.names)
				}
				h.wantNoPlatformWrites()
				h.approve(status.Applied.Digest)
				h.wantApplied("1.0.0")
			})
		}
	}
}

func TestWhatRunsDecidesWhetherTheRecordIsTheBase(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		policy  releaseverifier.UpdatePolicy
		running string
		offer   string
		change  func(m *release.Manifest)
		applied bool
	}{
		"a patch of what runs":                          {releaseverifier.UpdatePolicyPatchAuto, "app-1.0.0", "1.0.2", func(*release.Manifest) {}, true},
		"a patch over a newer half-installed one":       {releaseverifier.UpdatePolicyPatchAuto, "app-1.0.1", "1.0.2", func(*release.Manifest) {}, true},
		"a patch of a record newer than what runs":      {releaseverifier.UpdatePolicyPatchAuto, "app-0.9.0", "1.0.2", func(*release.Manifest) {}, false},
		"a patch when nothing shows a version":          {releaseverifier.UpdatePolicyPatchAuto, "app", "1.0.2", func(*release.Manifest) {}, false},
		"a minor when nothing shows a version":          {releaseverifier.UpdatePolicyAuto, "app", "1.1.0", func(*release.Manifest) {}, true},
		"a migration when nothing shows a version":      {releaseverifier.UpdatePolicyAuto, "app", "1.1.0", irreversible, false},
		"an update older than what runs":                {releaseverifier.UpdatePolicyAuto, "app-1.2.0", "1.1.0", func(*release.Manifest) {}, false},
		"a pinned update older than what runs":          {releaseverifier.UpdatePolicyManual, "app-1.2.0", "1.1.0", func(*release.Manifest) {}, false},
		"a pinned update newer than the half-installed": {releaseverifier.UpdatePolicyManual, "app-1.0.1", "1.1.0", func(*release.Manifest) {}, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := installedUnder(t, tc.policy)
			h.relabelWeb(tc.running)
			digest := h.publish(tc.offer, 5, withManifest(tc.change))
			h.reconfigure(tc.policy, tc.offer)
			if tc.applied {
				h.wantApplied(tc.offer)
				return
			}
			h.wantBlocked(ReasonApprovalMissing)
			h.wantNoPlatformWrites()
			h.approve(digest)
			h.wantApplied(tc.offer)
		})
	}
}

func TestWhatCannotBeReadDecidesNothing(t *testing.T) {
	t.Parallel()
	for name, path := range map[string]string{"Deployments": deploymentsPath, "StatefulSets": statefulSetsPath, "approvals": approvalsPath} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := installedUnder(t, releaseverifier.UpdatePolicyApprove)
			h.api.fail(http.MethodGet, path, http.StatusInternalServerError)
			h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
			if err := h.tickError(); !strings.Contains(err.Error(), "500") {
				t.Errorf("Tick = %v, want the API's error", err)
			}
			if status := h.status(); status.Reason == ReasonApprovalMissing {
				t.Errorf("reason = %s, want the read error to decide nothing", status.Reason)
			}
			h.wantNoPlatformWrites()
		})
	}
}

func TestAHalfInstalledReleaseGivesWayWhenManualNamesANewerOne(t *testing.T) {
	t.Parallel()
	h := installedUnder(t, releaseverifier.UpdatePolicyManual)
	h.publish("1.1.0", 2)
	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.1.0")
	h.crashOn(http.MethodPatch, webPath)
	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.2.0")
	if status := h.wantBlocked(ReasonApprovalMissing); !strings.Contains(status.Message, "release_version") || status.Operation == nil || status.Operation.Version != "1.1.0" {
		t.Errorf("message = %q operation = %+v", status.Message, status.Operation)
	}
	h.wantNoPlatformWrites()
	h.publish("1.2.0", 3)
	h.wantApplied("1.2.0")
}

func TestManualReappliesWhatRunsWhileAnotherReleaseIsNamed(t *testing.T) {
	t.Parallel()
	h := installedUnder(t, releaseverifier.UpdatePolicyManual)
	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.1.0")
	h.writeFacts("two.example.com", installconfig.HandoffReadyValue)
	h.wantApplied("1.0.0")
	h.wantDomain("two.example.com")
}
