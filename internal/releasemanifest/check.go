package releasemanifest

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

type CheckOptions struct {
	Inputs
	PreviousPolarisSchema int
	ChangedPaths          []string
}

var (
	ErrImageNotListed      = errors.New("rendered image is not listed in the manifest")
	ErrImageDigestConflict = errors.New("image is listed with different digests")
	ErrPolarisNotAlone     = errors.New("polaris schema change ships with other component changes")
	ErrPolarisInPatch      = errors.New("polaris schema change ships in a patch release")
	ErrRingDelays          = errors.New("rollout ring delays differ from the defaults for the release kind")
	ErrComponentSet        = errors.New("manifest components differ from the platform components")
)

var releaseInputPrefixes = []string{"charts/", "deployments/common/", "images/", "cmd/", "internal/"}

var releaseInputFiles = []string{"Dockerfile", "go.mod", "go.sum", "scripts/publish-charts.sh"}

var notShippedPrefixes = []string{
	"charts/keda/",
	"cmd/allodium-release/",
	"cmd/release-manifest/",
	"cmd/release-verifier/",
	"images/release-verifier/",
	"internal/installconfig/",
	"internal/releaseapplier/",
	"internal/releasecli/",
	"internal/releasemanifest/",
	"internal/releasesteps/",
	"internal/releasetrust/",
	"internal/releaseverifier/",
}

var polarisOwnedPrefixes = []string{
	"charts/polaris/",
	"deployments/common/allodium-dataplane-compute/charts/polaris-",
}

var polarisOwnedFiles = []string{
	"deployments/common/allodium-dataplane-compute/release-steps.json",
	"deployments/common/allodium-dataplane-compute/Chart.yaml",
	"deployments/common/allodium-dataplane-compute/Chart.lock",
}

func Check(raw []byte, opts CheckOptions) error {
	m, err := release.ParseManifest(raw)
	if err != nil {
		return err
	}
	if err := checkComponentSet(m, opts.Version); err != nil {
		return err
	}
	loaded, err := loadComponents(opts.ChartsDir, m.Version)
	if err != nil {
		return err
	}
	return errors.Join(
		checkImagesListed(m, loaded, opts.Inputs),
		checkPolarisChange(loaded, m.Version, opts),
		checkRingDelays(m),
	)
}

func checkComponentSet(m release.Manifest, version string) error {
	if version != "" && m.Version != version {
		return fmt.Errorf("%w: manifest version %s, expected %s", ErrComponentSet, m.Version, version)
	}
	want := make([]string, 0, len(PlatformComponents))
	for _, pc := range PlatformComponents {
		want = append(want, pc.Name+"="+pc.Chart+"-"+m.Version)
	}
	got := make([]string, 0, len(m.Components))
	for _, c := range m.Components {
		got = append(got, componentKey(c))
	}
	if !slices.Equal(want, got) {
		return fmt.Errorf("%w: got %v, want %v", ErrComponentSet, got, want)
	}
	return nil
}

func componentKey(c release.Component) string {
	if c.Chart == nil {
		return c.Name + "=<no chart>"
	}
	return c.Name + "=" + c.Chart.Name + "-" + c.Chart.Version
}

func listedImageRefs(m release.Manifest, firstPartyRegistry string) (map[string]string, error) {
	refs := make(map[string]string)
	digests := make(map[string]release.Digest)
	for _, c := range m.Components {
		for _, img := range c.Images {
			if prev, ok := digests[img.Name]; ok && prev != img.Digest {
				return nil, fmt.Errorf("%w: %s is %s in one component and %s in another", ErrImageDigestConflict, img.Name, prev, img.Digest)
			}
			digests[img.Name] = img.Digest
			refs[listedRepository(img, firstPartyRegistry)+"@"+string(img.Digest)] = img.Name
		}
	}
	return refs, nil
}

func listedRepository(img release.Image, firstPartyRegistry string) string {
	if img.Origin == release.OriginThirdParty && img.Upstream != "" {
		repo, _, _ := strings.Cut(img.Upstream, "@")
		if slash, colon := strings.LastIndex(repo, "/"), strings.LastIndex(repo, ":"); colon > slash {
			repo = repo[:colon]
		}
		return repo
	}
	return firstPartyRegistry + "/" + img.Name
}

func checkImagesListed(m release.Manifest, loaded []loadedComponent, in Inputs) error {
	listed, err := listedImageRefs(m, in.FirstPartyRegistry)
	if err != nil {
		return err
	}
	byName := make(map[string]release.Component, len(m.Components))
	for _, c := range m.Components {
		byName[c.Name] = c
	}
	var errs []error
	for _, lc := range loaded {
		lc.chart = *byName[lc.Name].Chart
		uses, err := renderImageUses(lc, in.Values[lc.Name])
		if err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, unlistedUses(lc.Name, uses, listed)...)
	}
	return errors.Join(errs...)
}

func unlistedUses(component string, uses []ImageUse, listed map[string]string) []error {
	var errs []error
	seen := make(map[string]bool)
	for _, use := range uses {
		key := use.Where + "|" + use.Ref
		if _, ok := listed[use.Ref]; ok || seen[key] {
			continue
		}
		seen[key] = true
		errs = append(errs, fmt.Errorf("%w: component %s: %s: %s", ErrImageNotListed, component, use.Where, use.Ref))
	}
	return errs
}

func checkPolarisChange(loaded []loadedComponent, version string, opts CheckOptions) error {
	previous, current := opts.PreviousPolarisSchema, 0
	for _, lc := range loaded {
		current = max(current, lc.plan.PolarisSchemaVersion)
	}
	if previous == 0 || current == previous {
		return nil
	}
	return errors.Join(
		checkPolarisNotInPatch(version, previous, current),
		checkPolarisAlone(previous, current, opts.ChangedPaths),
	)
}

func checkPolarisNotInPatch(version string, previous, current int) error {
	v, err := releasetrust.ParseSemVer(version)
	if err != nil {
		return err
	}
	if v.Patch == 0 {
		return nil
	}
	return fmt.Errorf("%w: polaris schema %d -> %d in %s, want an x.y.0 version", ErrPolarisInPatch, previous, current, version)
}

func checkPolarisAlone(previous, current int, changed []string) error {
	var offending []string
	for _, p := range changed {
		if isReleaseInput(p) && !isPolarisOwned(p) {
			offending = append(offending, p)
		}
	}
	if len(offending) == 0 {
		return nil
	}
	return fmt.Errorf("%w: polaris schema %d -> %d, also changed: %s", ErrPolarisNotAlone, previous, current, strings.Join(offending, ", "))
}

func isReleaseInput(p string) bool {
	if strings.HasSuffix(p, "_test.go") || strings.Contains(p, "/tests/") || strings.Contains(p, "/ci/") {
		return false
	}
	if hasAnyPrefix(p, notShippedPrefixes) {
		return false
	}
	return slices.Contains(releaseInputFiles, p) || hasAnyPrefix(p, releaseInputPrefixes)
}

func isPolarisOwned(p string) bool {
	return slices.Contains(polarisOwnedFiles, p) || hasAnyPrefix(p, polarisOwnedPrefixes)
}

func hasAnyPrefix(s string, prefixes []string) bool {
	return slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.HasPrefix(s, prefix) })
}

func checkRingDelays(m release.Manifest) error {
	want := DefaultRingDelays(m.Kind)
	var got map[release.Ring]int
	if m.Rollout != nil {
		got = m.Rollout.RingDelayHours
	}
	if maps.Equal(want, got) {
		return nil
	}
	return fmt.Errorf("%w: kind %s wants %v, got %v", ErrRingDelays, m.Kind, want, got)
}
