package symptom

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func (h *applierHarness) terraformWrites(facts map[string]string) {
	h.t.Helper()
	raw, err := json.Marshal(map[string]any{"data": facts})
	if err != nil {
		h.t.Fatal(err)
	}
	h.patch(h.factsPath(), string(raw))
}

func (h *applierHarness) wantVerifierBlocks(version, requirement string, mentions ...string) {
	h.t.Helper()
	h.verifierPoll()
	status := getReleaseFromEnvtest(h.t, h.updaterNS, releaseverifier.ReleaseObjectName(version)).Status
	if status.Phase != releaseverifier.PhaseBlocked || status.Gate == nil || status.Gate.Promoted {
		h.t.Errorf("the verifier shows %s as %s, gate %+v, want Blocked and not promoted", version, status.Phase, status.Gate)
		return
	}
	if got := strings.Join(status.Requirements.BlockedBy, ","); got != requirement {
		h.t.Errorf("blockedBy = %s, want %s", got, requirement)
	}
	wantMentions(h.t, "verifier", status.Message, mentions)
}

func (h *applierHarness) wantApplierRefusesOnItsOwn(version string, sequence int64, digest release.Digest, reason string, mentions ...string) {
	h.t.Helper()
	before := h.platform()
	h.forgePromotion(version, sequence, digest)
	h.forgeAllowList(appDigest)
	status := h.wantRefused(reason)
	if status.Target == nil || status.Target.Version != version {
		h.t.Errorf("target = %+v, want %s", status.Target, version)
	}
	wantMentions(h.t, "applier", status.Message, mentions)
	h.wantPlatform(before)
}

func wantMentions(t *testing.T, who, message string, mentions []string) {
	t.Helper()
	for _, mention := range mentions {
		if !strings.Contains(message, mention) {
			t.Errorf("%s message = %q, want it to mention %q", who, message, mention)
		}
	}
}

func TestAReleaseTheInstallCannotSupportIsBlocked(t *testing.T) {
	t.Parallel()
	const moduleAgain = "apply the data-plane Terraform module again"
	cases := map[string]struct {
		facts       map[string]string
		require     func(*release.Requirements)
		requirement string
		mentions    []string
	}{
		"CRDs older": {
			map[string]string{"crd_revision": "19"}, func(r *release.Requirements) { r.CRDRevision = 20 },
			"crd_revision", []string{"needs 20", "the install has 19", moduleAgain},
		},
		"CRD revision unknown": {
			nil, func(r *release.Requirements) { r.CRDRevision = 1 },
			"crd_revision", []string{"needs 1", "no valid crd_revision key", moduleAgain},
		},
		"module older": {
			map[string]string{"module_version": "1.4.0"}, func(r *release.Requirements) { r.Module = "1.5.0" },
			"module", []string{"needs 1.5.0", "the install has 1.4.0", moduleAgain},
		},
		"module version unknown": {
			nil, func(r *release.Requirements) { r.Module = "1.0.0" },
			"module", []string{"needs 1.0.0", "no module_version key", moduleAgain},
		},
		"Kubernetes older": {
			nil, func(r *release.Requirements) { r.Kubernetes = "99.0" },
			"kubernetes", []string{"needs 99.0", "the cluster has v1."},
		},
		"config schema older": {
			nil, func(r *release.Requirements) { r.ConfigSchema = 2 },
			"config_schema", []string{"needs 2", "the install has 1", moduleAgain},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			h.offer("1.0.0", 1)
			h.wantApplied("1.0.0")
			if tc.facts != nil {
				h.terraformWrites(tc.facts)
			}

			digest := h.publish("1.0.1", 2, func(r *testRelease) { tc.require(&r.manifest.Requires) })
			h.wantVerifierBlocks("1.0.1", tc.requirement, tc.mentions...)
			h.wantApplierRefusesOnItsOwn("1.0.1", 2, digest, releaseapplier.ReasonRequirementsUnmet, tc.mentions...)
		})
	}
}

func TestAReleaseIsAppliedOnceTerraformBringsWhatItNeeds(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.terraformWrites(map[string]string{"crd_revision": "19", "module_version": "1.4.0"})
	h.offer("1.0.0", 1, func(r *testRelease) {
		r.manifest.Requires.CRDRevision = 19
		r.manifest.Requires.ConfigSchema = 1
		r.manifest.Requires.Module = "1.4.0"
		r.manifest.Requires.Kubernetes = "1.25"
	})
	h.wantApplied("1.0.0")

	h.publish("1.0.1", 2, func(r *testRelease) { r.manifest.Requires.CRDRevision = 20 })
	h.wantVerifierBlocks("1.0.1", "crd_revision", "needs 20", "the install has 19")
	h.terraformWrites(map[string]string{"crd_revision": "20"})
	h.verifierPoll()
	h.wantApplied("1.0.1")
}

func TestTheVerifierDoesNotPromoteAReleaseThatNeedsAnEarlierOne(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		require     func(*testRelease)
		requirement string
		reason      string
		mentions    []string
	}{
		"version": {
			func(r *testRelease) {
				r.addMigration(release.Migration{Class: release.MigrationExpand, RequiresFromVersion: "1.0.1"})
			}, "requires_from_version", releaseapplier.ReasonRequiresVersion, []string{"needs 1.0.1", "the install has 1.0.0", "apply a release with version 1.0.1 or higher first"},
		},
		"sequence": {
			func(r *testRelease) { r.manifest.Requires.UpgradeFromSequence = 2 },
			"upgrade_from_sequence", releaseapplier.ReasonRequirementsUnmet, []string{"needs 2", "the install has 1"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			h.offer("1.0.0", 1)
			h.wantApplied("1.0.0")
			digest := h.publish("1.0.2", 3, tc.require)
			h.wantVerifierBlocks("1.0.2", tc.requirement, tc.mentions...)
			h.wantApplierRefusesOnItsOwn("1.0.2", 3, digest, tc.reason, tc.mentions...)
		})
	}
}
