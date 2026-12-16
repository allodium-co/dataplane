package releasemanifest

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/allodium-co/contract/release"
)

func TestGenerateRefusesChartsWithoutReadableCRDRevisions(t *testing.T) {
	t.Parallel()
	for name, crds := range map[string][]string{
		"no platform CRD":       {testCRD("scaledobjects", "keda.sh", "")},
		"no revision":           {testCRD("releases", platformCRDGroup, "")},
		"revision not a number": {testCRD("releases", platformCRDGroup, "six")},
		"revision zero":         {testCRD("releases", platformCRDGroup, "0")},
		"unreadable CRD":        {"{"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			specs := defaultSpecs()
			compute := specs["compute"]
			compute.crds = crds
			specs["compute"] = compute
			if _, err := Generate(testOptions(writeCharts(t, specs))); !errors.Is(err, ErrCRDRevision) {
				t.Errorf("Generate = %v, want ErrCRDRevision", err)
			}
		})
	}
}

func TestCheckRefusesRequirementsThatDifferFromTheCharts(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*release.Requirements){
		"crd revision not listed":  func(r *release.Requirements) { r.CRDRevision = 0 },
		"crd revision too high":    func(r *release.Requirements) { r.CRDRevision++ },
		"config schema not listed": func(r *release.Requirements) { r.ConfigSchema = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := writeCharts(t, defaultSpecs())
			m, err := Generate(testOptions(dir))
			if err != nil {
				t.Fatal(err)
			}
			change(&m.Requires)
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if err := Check(raw, CheckOptions{Inputs: testInputs(dir)}); !errors.Is(err, ErrRequirementsDiffer) {
				t.Errorf("Check = %v, want ErrRequirementsDiffer", err)
			}
		})
	}
}
