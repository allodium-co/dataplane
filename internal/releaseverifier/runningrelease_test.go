package releaseverifier

import (
	"context"
	"testing"

	"github.com/allodium-co/contract/release"
)

func TestMissingIsDriftOnlyForRunningRelease(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		candidate, running, installed string
		want                          bool
	}{
		"running version":             {"1.2.0", "1.2.0", "", true},
		"leading v":                   {"1.2.0", "v1.2.0", "", true},
		"newer candidate":             {"1.2.1", "1.2.0", "", false},
		"prerelease is another":       {"1.2.0", "1.2.0-rc.1", "", false},
		"installed manifest wins":     {"1.3.0", "1.2.0", "1.3.0", true},
		"running differs from it":     {"1.2.0", "1.2.0", "1.3.0", false},
		"unversioned manifest yields": {"1.2.0", "1.2.0", "-", true},
		"running version unknown":     {"1.2.0", "", "", false},
		"both unparsable":             {"dev", "dev", "", false},
	} {
		v := &Verifier{cfg: Config{RunningVersion: tc.running, Diff: DiffOptions{ExcludedConfigMaps: []string{"keep"}}}}
		switch tc.installed {
		case "":
		case "-":
			v.cfg.InstalledManifest = &release.Manifest{}
		default:
			v.cfg.InstalledManifest = &release.Manifest{Version: tc.installed}
		}
		got := v.diffOptionsFor(tc.candidate)
		if got.MissingIsDrift != tc.want || len(got.ExcludedConfigMaps) != 1 {
			t.Errorf("%s: options = %+v, want MissingIsDrift=%v and configured exclusions kept", name, got, tc.want)
		}
	}
}

func TestDiffObjectsClassifiesMissingObjects(t *testing.T) {
	t.Parallel()
	object := func(apiVersion, kind string, spec map[string]any) RenderedObject {
		return renderedWorkload(apiVersion, kind, "dp", spec)
	}
	deployment := object("apps/v1", "Deployment", map[string]any{"ttlSecondsAfterFinished": float64(60)})
	permanentJob := object("batch/v1", "Job", map[string]any{})
	expiringJob := object("batch/v1", "Job", map[string]any{"ttlSecondsAfterFinished": float64(0)})

	for name, tc := range map[string]struct {
		obj            RenderedObject
		missingIsDrift bool
		wantCreated    int
		wantDrifted    int
	}{
		"deployment of running release":    {deployment, true, 1, 1},
		"deployment of other release":      {deployment, false, 1, 0},
		"permanent job of running release": {permanentJob, true, 1, 1},
		"expiring job of running release":  {expiringJob, true, 0, 0},
		"expiring job of other release":    {expiringJob, false, 1, 0},
	} {
		diff, err := DiffObjects(context.Background(), &fakeClusterReader{}, []RenderedObject{tc.obj}, DiffOptions{MissingIsDrift: tc.missingIsDrift})
		if err != nil {
			t.Fatal(err)
		}
		drift := BuildDriftStatus("1.0.0", diff)
		if diff.CreatedCount != tc.wantCreated || diff.DriftedCount != tc.wantDrifted || len(drift.Objects) != tc.wantDrifted || len(diff.Objects) != tc.wantCreated {
			t.Errorf("%s: diff=%+v drift=%+v, want created=%d drifted=%d", name, diff, drift, tc.wantCreated, tc.wantDrifted)
		}
	}
}

func TestDiffObjectsKindsReplacesOwnedKinds(t *testing.T) {
	t.Parallel()
	rendered := []RenderedObject{
		renderedWorkload("networking.k8s.io/v1", "NetworkPolicy", "dp", nil),
		renderedWorkload("apps/v1", "Deployment", "dp", nil),
	}
	kindOf := func(opts DiffOptions) string {
		diff, err := DiffObjects(context.Background(), &fakeClusterReader{}, rendered, opts)
		if err != nil || len(diff.Objects) != 1 {
			t.Fatalf("diff = %+v, %v, want one object", diff, err)
		}
		return diff.Objects[0].Kind
	}
	if got := kindOf(DiffOptions{}); got != "Deployment" {
		t.Errorf("default kinds compared %s, want Deployment", got)
	}
	if got := kindOf(DiffOptions{Kinds: func(_, kind string) bool { return kind == "NetworkPolicy" }}); got != "NetworkPolicy" {
		t.Errorf("custom kinds compared %s, want NetworkPolicy", got)
	}
}

func TestUpdaterOwnedObjectsAreNotHelmManaged(t *testing.T) {
	t.Parallel()
	const helm, updater = "app.kubernetes.io/managed-by", OwnerLabelKey
	for name, tc := range map[string]struct {
		labels       map[string]any
		annotations  map[string]any
		wantAdoption AdoptionState
		wantRelease  string
	}{
		"helm label":                  {map[string]any{helm: "Helm"}, nil, AdoptionAdoptable, ""},
		"updater over helm label":     {map[string]any{helm: "Helm", updater: OwnerLabelValue}, nil, AdoptionManaged, ""},
		"updater with release":        {map[string]any{helm: "Helm", updater: OwnerLabelValue}, map[string]any{"meta.helm.sh/release-name": "dp"}, AdoptionAdoptable, "dp"},
		"another owner is still helm": {map[string]any{helm: "Helm", updater: "someone"}, nil, AdoptionAdoptable, ""},
		"unlabelled":                  {nil, nil, AdoptionManaged, ""},
	} {
		live := map[string]any{"metadata": map[string]any{"labels": tc.labels, "annotations": tc.annotations}}
		od := classifyLiveObject(ObjectDiff{}, map[string]any{}, live)
		if od.Adoption != tc.wantAdoption || od.HelmRelease != tc.wantRelease {
			t.Errorf("%s: adoption=%s release=%q, want %s %q", name, od.Adoption, od.HelmRelease, tc.wantAdoption, tc.wantRelease)
		}
	}
}
