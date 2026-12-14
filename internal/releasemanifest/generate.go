package releasemanifest

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/releasesteps"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const UpdaterVersion = 1

type PlatformComponent struct {
	Name  string
	Chart string
}

var PlatformComponents = []PlatformComponent{
	{Name: "issuer", Chart: "allodium-dataplane-issuer"},
	{Name: "storage", Chart: "allodium-dataplane-storage"},
	{Name: "compute", Chart: "allodium-dataplane-compute"},
}

type Inputs struct {
	ChartsDir             string
	Version               string
	FirstPartyRegistry    string
	PreviousPolarisSchema int
	Values                map[string][]map[string]any
}

type GenerateOptions struct {
	Inputs
	Sequence int64
	Channel  release.Channel
	Kind     release.Kind
	Source   release.Source
}

type loadedComponent struct {
	PlatformComponent
	chart   release.Chart
	archive []byte
	plan    releasesteps.ChartPlan
}

func DefaultRingDelays(kind release.Kind) map[release.Ring]int {
	late := 168
	if kind == release.KindSecurity {
		late = 0
	}
	return map[release.Ring]int{release.RingEarly: 0, release.RingStandard: 0, release.RingLate: late}
}

func Generate(opts GenerateOptions) (release.Manifest, error) {
	loaded, err := loadComponents(opts.ChartsDir, opts.Version)
	if err != nil {
		return release.Manifest{}, err
	}
	m := release.Manifest{
		Schema:   release.CurrentSchemaVersion,
		Version:  opts.Version,
		Sequence: opts.Sequence,
		Channel:  opts.Channel,
		Kind:     opts.Kind,
		Source:   opts.Source,
		Requires: release.Requirements{Updater: UpdaterVersion},
		Rollout:  &release.Rollout{RingDelayHours: DefaultRingDelays(opts.Kind)},
	}
	plans := make([]releasesteps.ChartPlan, 0, len(loaded))
	for _, lc := range loaded {
		comp, err := describeComponent(lc, opts.Inputs)
		if err != nil {
			return release.Manifest{}, err
		}
		m.Components = append(m.Components, comp)
		plans = append(plans, lc.plan)
	}
	m.Steps, m.Migrations, err = releasesteps.AssemblePlan(plans, opts.PreviousPolarisSchema)
	if err != nil {
		return release.Manifest{}, err
	}
	if err := m.Validate(); err != nil {
		return release.Manifest{}, err
	}
	return m, nil
}

func loadComponents(chartsDir, version string) ([]loadedComponent, error) {
	out := make([]loadedComponent, 0, len(PlatformComponents))
	for _, pc := range PlatformComponents {
		lc, err := loadComponent(chartsDir, version, pc)
		if err != nil {
			return nil, err
		}
		out = append(out, lc)
	}
	return out, nil
}

func loadComponent(chartsDir, version string, pc PlatformComponent) (loadedComponent, error) {
	path := filepath.Join(chartsDir, pc.Chart+"-"+version+".tgz")
	raw, err := os.ReadFile(path)
	if err != nil {
		return loadedComponent{}, fmt.Errorf("component %s: %w", pc.Name, err)
	}
	plan, err := releasesteps.LoadArchivePlan(raw)
	if err != nil {
		return loadedComponent{}, fmt.Errorf("component %s: %w", pc.Name, err)
	}
	return loadedComponent{
		PlatformComponent: pc,
		chart:             release.Chart{Name: pc.Chart, Version: version, Digest: release.DigestBytes(raw)},
		archive:           raw,
		plan:              plan,
	}, nil
}

func describeComponent(lc loadedComponent, in Inputs) (release.Component, error) {
	named, err := componentImages(lc, in)
	if err != nil {
		return release.Component{}, err
	}
	chart := lc.chart
	comp := release.Component{Name: lc.Name, Module: release.ModuleBase, Namespace: lc.Name, Chart: &chart}
	for _, n := range named {
		comp.Images = append(comp.Images, manifestImage(n))
	}
	return comp, nil
}

func manifestImage(n NamedImage) release.Image {
	img := release.Image{Name: n.Name, Digest: n.Digest, Origin: n.Origin}
	if n.Origin == release.OriginThirdParty {
		img.Upstream = n.Ref()
	}
	return img
}

func componentImages(lc loadedComponent, in Inputs) ([]NamedImage, error) {
	uses, err := renderImageUses(lc, in.Values[lc.Name])
	if err != nil {
		return nil, err
	}
	byName := make(map[string]NamedImage)
	for _, use := range uses {
		n, err := ClassifyImage(use.Ref, in.FirstPartyRegistry)
		if err != nil {
			return nil, fmt.Errorf("component %s: %s: %w", lc.Name, use.Where, err)
		}
		if prev, ok := byName[n.Name]; ok && prev.Digest != n.Digest {
			return nil, fmt.Errorf("component %s: image %s rendered with two digests: %s and %s", lc.Name, n.Name, prev.Ref(), n.Ref())
		}
		byName[n.Name] = n
	}
	out := make([]NamedImage, 0, len(byName))
	for _, name := range sortedKeys(byName) {
		out = append(out, byName[name])
	}
	return out, nil
}

func renderImageUses(lc loadedComponent, valueSets []map[string]any) ([]ImageUse, error) {
	sets := slices.Concat([]map[string]any{{}}, valueSets)
	builtIn := executor.BuiltInImageDefaults()
	var uses []ImageUse
	for i, vals := range sets {
		objs, err := releaseverifier.RenderChartArchive(lc.Name, lc.Chart, lc.Name, lc.chart, lc.archive, vals, "")
		if err != nil {
			return nil, fmt.Errorf("component %s: render value set %d: %w", lc.Name, i, err)
		}
		uses = append(uses, CollectImages(objs, builtIn)...)
	}
	return uses, nil
}
