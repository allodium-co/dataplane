package reconciler

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/contract/clusterspec"
)

// crdPath is the chart CRD the API server validates status writes against.
// ALL-169: its phase enums once drifted from the contract (capitalised, no
// "starting"), so every status PATCH was rejected with 422.
const crdPath = "../../charts/allodium-agent/crds/clusterspec.yaml"

var (
	crdKeyRe  = regexp.MustCompile(`^\s*(warehouses|sparkClusters):\s*$`)
	crdEnumRe = regexp.MustCompile(`^\s*enum:\s*\[(.*)\]\s*$`)
)

// crdPhaseEnums returns the phase enum under each status list key, found by
// scanning for an `enum:` line directly after a `phase:` line. The module has
// no YAML dependency and the CRD layout is flat enough not to need one.
func crdPhaseEnums(lines []string) map[string][]string {
	out := map[string][]string{}
	key := ""
	for i, l := range lines {
		if m := crdKeyRe.FindStringSubmatch(l); m != nil {
			key = m[1]
		}
		if strings.TrimSpace(l) != "phase:" || i+2 >= len(lines) {
			continue
		}
		if m := crdEnumRe.FindStringSubmatch(lines[i+2]); m != nil {
			vals := strings.Split(m[1], ",")
			for j := range vals {
				vals[j] = strings.TrimSpace(vals[j])
			}
			out[key] = vals
		}
	}
	return out
}

func TestCRDPhaseEnumsMatchContract(t *testing.T) {
	raw, err := os.ReadFile(crdPath)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		string(clusterspec.PhaseStarting), string(clusterspec.PhaseRunning),
		string(clusterspec.PhaseStopped), string(clusterspec.PhaseError),
	}
	slices.Sort(want)
	got := crdPhaseEnums(strings.Split(string(raw), "\n"))
	for _, key := range []string{"warehouses", "sparkClusters"} {
		g, ok := got[key]
		if !ok {
			t.Errorf("%s: no phase enum found in CRD", key)
			continue
		}
		slices.Sort(g)
		if !slices.Equal(g, want) {
			t.Errorf("%s phase enum = %v, want contract phases %v", key, g, want)
		}
	}
}
