package releaseapplier

import (
	"net/http"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func TestDrift(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		change func(h *harness)
		want   []string
	}{
		{"nothing changed", nil, nil},
		{"edited object", func(h *harness) {
			h.api.edit(settingsPath, func(o map[string]any) { child(o, "data")["domain"] = "evil" })
		}, []string{"settings"}},
		{"edited network policy", func(h *harness) {
			h.api.edit(networkRulePath, func(o map[string]any) { child(o, "spec", "podSelector", "matchLabels")["app"] = "x" })
		}, []string{"web"}},
		{"missing object", func(h *harness) { h.api.drop(settingsPath) }, []string{"settings"}},
		{"missing network policy", func(h *harness) { h.api.drop(networkRulePath) }, []string{"web"}},
		{"missing Job", func(h *harness) { h.api.drop(migratePath) }, nil},
		{"scaled by an autoscaler", func(h *harness) {
			h.api.edit(webPath, func(o map[string]any) {
				child(o, "spec")["replicas"] = float64(7)
				child(o, "metadata")["managedFields"] = scaledBy("autoscaler", "scale")
			})
		}, nil},
		{"scaled by hand", func(h *harness) {
			h.api.edit(webPath, func(o map[string]any) { child(o, "spec")["replicas"] = float64(7) })
		}, []string{"web"}},
	}
	for _, tc := range cases {
		for _, restarted := range []bool{false, true} {
			name := tc.name
			if restarted {
				name += " before a restart"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				h := newHarness(t)
				h.publish("1.0.0", 1)
				h.wantApplied("1.0.0")
				if tc.change != nil {
					tc.change(h)
				}
				if restarted {
					h.restart()
				}
				h.api.forgetWrites()
				drift := h.wantApplied("1.0.0").Drift
				if drift == nil || drift.Version != "1.0.0" || drift.Drifted != (len(tc.want) > 0) || drift.DriftedCount != len(tc.want) {
					t.Fatalf("drift = %+v, want %v", drift, tc.want)
				}
				for i, object := range drift.Objects {
					if object.Name != tc.want[i] || object.Adoption != releaseverifier.AdoptionDrifted {
						t.Errorf("object = %+v, want %s drifted", object, tc.want[i])
					}
				}
				h.wantNoPlatformWrites()
			})
		}
	}
}

func TestDriftIsCheckedEveryFiveMinutes(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	first := h.wantApplied("1.0.0").Drift
	h.api.drop(settingsPath)
	h.clock.advance(4 * time.Minute)
	if got := h.wantApplied("1.0.0").Drift; got.CheckedAt != first.CheckedAt || got.Drifted {
		t.Errorf("drift = %+v, want the first check kept", got)
	}
	h.clock.advance(time.Minute)
	if got := h.wantApplied("1.0.0").Drift; !got.Drifted {
		t.Errorf("drift = %+v, want a new check", got)
	}
}

func TestDriftIsSkippedQuietly(t *testing.T) {
	t.Parallel()
	cases := map[string]func(h *harness){
		"feed unreachable":  func(h *harness) { h.feed.unreachable = true },
		"chart unavailable": func(h *harness) { clear(h.charts) },
		"object unreadable": func(h *harness) { h.api.fail(http.MethodGet, settingsPath, http.StatusForbidden) },
		"workload unreadable": func(h *harness) {
			h.api.fail(http.MethodGet, webPath, http.StatusForbidden)
		},
		"network policy unreadable": func(h *harness) { h.api.fail(http.MethodGet, networkRulePath, http.StatusForbidden) },
	}
	for name, arrange := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publish("1.0.0", 1)
			h.wantApplied("1.0.0")
			h.restart()
			arrange(h)
			if status := h.wantApplied("1.0.0"); status.Drift != nil {
				t.Errorf("drift = %+v, want none", status.Drift)
			}
		})
	}
}

func TestDriftIsCheckedBehindABlockedRelease(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	h.cfg.Policy = releaseverifier.UpdatePolicyApprove
	h.restart()
	h.publish("1.1.0", 2)
	h.api.drop(settingsPath)
	status := h.wantBlocked(ReasonApprovalMissing)
	if status.Drift == nil || !status.Drift.Drifted || status.Drift.Version != "1.0.0" {
		t.Errorf("drift = %+v, want the missing object of the installed release", status.Drift)
	}
}
