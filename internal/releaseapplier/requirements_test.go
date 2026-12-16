package releaseapplier

import (
	"net/http"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func TestAHalfInstalledFirstReleaseIsNotAFreshInstall(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		change releaseOption
		reason string
	}{
		"from version": {withManifest(func(m *release.Manifest) {
			m.Migrations = []release.Migration{{ID: "0001-a", Component: "app", Job: "migrate", Class: release.MigrationExpand, RequiresFromVersion: "1.5.0"}}
		}), ReasonRequiresVersion},
		"from sequence": {withRequirement(func(r *release.Requirements) { r.UpgradeFromSequence = 2 }), ReasonRequirementsUnmet},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, installing("1.0.0"))
			h.publish("1.0.0", 1)
			h.crashDuring("wait-app", http.MethodGet, webPath)
			h.reconfigure(releaseverifier.UpdatePolicyManual, "2.0.0")
			h.publish("2.0.0", 3, tc.change)
			if status := h.wantBlocked(tc.reason); !strings.Contains(status.Message, "the first release 1.0.0 is only half-installed") {
				t.Errorf("message = %q", status.Message)
			}
			h.wantNoPlatformWrites()
		})
	}
}

func TestTheFirstReleaseResumesWhateverItUpgradesFrom(t *testing.T) {
	t.Parallel()
	h := newHarness(t, installing("2.0.0"))
	h.publish("2.0.0", 3, withRequirement(func(r *release.Requirements) { r.UpgradeFromSequence = 2 }))
	h.crashDuring("wait-app", http.MethodGet, webPath)
	h.wantApplied("2.0.0")
}

func TestTheSequenceOfAnotherRootDoesNotMeetARequirement(t *testing.T) {
	t.Parallel()
	h := unknownRootAfter(t, 50)
	h.resetFloorForPinnedRoot()
	h.reconfigure(releaseverifier.UpdatePolicyManual, "1.2.0")
	h.publish("1.2.0", 4, withRequirement(func(r *release.Requirements) { r.UpgradeFromSequence = 3 }))
	h.api.forgetWrites()
	if status := h.wantBlocked(ReasonRequirementsUnmet); !strings.Contains(status.Message, "upgrade_from_sequence needs 3, the sequence of the applied release is unknown") {
		t.Errorf("message = %q", status.Message)
	}
	h.wantNoPlatformWrites()
}

func TestAFailedVersionReadIsRetriedInsteadOfRefusingTheRelease(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1, withRequirement(func(r *release.Requirements) { r.Kubernetes = "1.30" }))
	h.api.fail(http.MethodGet, versionPath, http.StatusServiceUnavailable)
	if err := h.tickError(); !strings.Contains(err.Error(), "cluster version") {
		t.Errorf("Tick = %v", err)
	}
	h.api.heal()
	h.wantApplied("1.0.0")
}
