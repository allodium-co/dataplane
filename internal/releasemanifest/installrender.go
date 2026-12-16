package releasemanifest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
	"helm.sh/helm/v3/pkg/chartutil"
)

const (
	planConfigMapType   = "kubernetes_config_map"
	planReleaseType     = "terraform_data"
	planReleaseNamePart = "helm_release_"
	absentValue         = "(absent)"
)

type HelmRelease struct {
	Name      string   `json:"name"`
	Chart     string   `json:"chart"`
	Version   string   `json:"version"`
	Namespace string   `json:"namespace"`
	Values    []string `json:"values"`
}

type InstallPlan struct {
	Config   installconfig.Config
	Releases []HelmRelease
}

type CompareInstallOptions struct {
	ChartsDir          string
	FirstPartyRegistry string
}

type ObjectDifference struct {
	Component string
	Object    string
	Path      string
	Helm      string
	Signed    string
}

func (d ObjectDifference) String() string {
	return fmt.Sprintf("%s %s\n    %s\n      helm install:   %s\n      signed release: %s",
		d.Component, d.Object, d.Path, d.Helm, d.Signed)
}

type ComponentObjects struct {
	Component string
	Count     int
}

type InstallComparison struct {
	Compared    []ComponentObjects
	Differences []ObjectDifference
}

type planResource struct {
	Type   string          `json:"type"`
	Name   string          `json:"name"`
	Values json.RawMessage `json:"values"`
}

type planModule struct {
	Resources    []planResource `json:"resources"`
	ChildModules []planModule   `json:"child_modules"`
}

func (m planModule) allResources() []planResource {
	all := slices.Clone(m.Resources)
	for _, child := range m.ChildModules {
		all = append(all, child.allResources()...)
	}
	return all
}

func ParseInstallPlan(raw []byte) (InstallPlan, error) {
	var doc struct {
		PlannedValues struct {
			RootModule planModule `json:"root_module"`
		} `json:"planned_values"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return InstallPlan{}, fmt.Errorf("decode plan: %w", err)
	}
	resources := doc.PlannedValues.RootModule.allResources()
	cfg, err := planInstallConfig(resources)
	if err != nil {
		return InstallPlan{}, err
	}
	releases, err := planReleases(resources)
	if err != nil {
		return InstallPlan{}, err
	}
	return InstallPlan{Config: cfg, Releases: releases}, nil
}

func planInstallConfig(resources []planResource) (installconfig.Config, error) {
	var found []map[string]string
	for _, r := range resources {
		if r.Type != planConfigMapType {
			continue
		}
		name, data, err := planConfigMap(r)
		if err != nil {
			return installconfig.Config{}, err
		}
		if name == installconfig.ConfigMapName {
			found = append(found, data)
		}
	}
	if len(found) != 1 {
		return installconfig.Config{}, fmt.Errorf("plan holds %d ConfigMaps named %s, want 1", len(found), installconfig.ConfigMapName)
	}
	return installconfig.ParseConfigMap(found[0])
}

func planConfigMap(r planResource) (string, map[string]string, error) {
	var cm struct {
		Metadata []struct {
			Name string `json:"name"`
		} `json:"metadata"`
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(r.Values, &cm); err != nil {
		return "", nil, fmt.Errorf("decode plan ConfigMap %s: %w", r.Name, err)
	}
	if len(cm.Metadata) != 1 {
		return "", nil, fmt.Errorf("plan ConfigMap %s has %d metadata blocks, want 1", r.Name, len(cm.Metadata))
	}
	return cm.Metadata[0].Name, cm.Data, nil
}

func planReleases(resources []planResource) ([]HelmRelease, error) {
	var releases []HelmRelease
	for _, r := range resources {
		if r.Type != planReleaseType || !strings.HasPrefix(r.Name, planReleaseNamePart) {
			continue
		}
		var values struct {
			Input HelmRelease `json:"input"`
		}
		if err := json.Unmarshal(r.Values, &values); err != nil {
			return nil, fmt.Errorf("decode plan release %s: %w", r.Name, err)
		}
		if err := values.Input.requireKnown(); err != nil {
			return nil, fmt.Errorf("plan release %s: %w", r.Name, err)
		}
		releases = append(releases, values.Input)
	}
	return releases, nil
}

func (r HelmRelease) requireKnown() error {
	for _, field := range [][2]string{
		{"name", r.Name}, {"chart", r.Chart}, {"version", r.Version}, {"namespace", r.Namespace},
	} {
		if field[1] == "" {
			return fmt.Errorf("%s is empty or not known at plan time", field[0])
		}
	}
	if len(r.Values) == 0 || slices.Contains(r.Values, "") {
		return errors.New("values are empty or not known at plan time")
	}
	return nil
}

func (r HelmRelease) mergedValues() (map[string]any, error) {
	merged := map[string]any{}
	for i, doc := range r.Values {
		vals, err := chartutil.ReadValues([]byte(doc))
		if err != nil {
			return nil, fmt.Errorf("release %s: values document %d: %w", r.Name, i, err)
		}
		merged = chartutil.MergeTables(vals, merged)
	}
	return merged, nil
}

func CompareInstall(ctx context.Context, m release.Manifest, plan InstallPlan, opts CompareInstallOptions) (InstallComparison, error) {
	releases, err := matchReleases(m.Components, plan.Releases)
	if err != nil {
		return InstallComparison{}, err
	}
	source := releaseverifier.NewDirChartSource(opts.ChartsDir)
	signed, err := renderSigned(ctx, m, source, plan.Config, opts.FirstPartyRegistry)
	if err != nil {
		return InstallComparison{}, fmt.Errorf("render the signed release: %w", err)
	}
	var out InstallComparison
	for _, comp := range m.Components {
		helm, err := renderHelm(ctx, comp, releases[comp.Name], source)
		if err != nil {
			return InstallComparison{}, fmt.Errorf("render the helm install: component %s: %w", comp.Name, err)
		}
		diffs, count, err := compareComponent(comp.Name, helm, signed[comp.Name])
		if err != nil {
			return InstallComparison{}, fmt.Errorf("component %s: %w", comp.Name, err)
		}
		out.Differences = append(out.Differences, diffs...)
		out.Compared = append(out.Compared, ComponentObjects{Component: comp.Name, Count: count})
	}
	return out, nil
}

func matchReleases(components []release.Component, releases []HelmRelease) (map[string]HelmRelease, error) {
	byChart, errs := releasesByChart(releases)
	matched := make(map[string]HelmRelease, len(components))
	for _, comp := range components {
		if comp.Chart == nil {
			errs = append(errs, fmt.Errorf("component %s has no chart, so no helm release can install it", comp.Name))
			continue
		}
		rel, ok := byChart[comp.Chart.Name]
		if !ok {
			errs = append(errs, fmt.Errorf("component %s: no helm release installs chart %s", comp.Name, comp.Chart.Name))
			continue
		}
		delete(byChart, comp.Chart.Name)
		if rel.Version != comp.Chart.Version {
			errs = append(errs, fmt.Errorf("component %s: helm release %s installs version %s, the manifest has %s", comp.Name, rel.Name, rel.Version, comp.Chart.Version))
		}
		matched[comp.Name] = rel
	}
	for _, chart := range sortedKeys(byChart) {
		errs = append(errs, fmt.Errorf("helm release %s installs chart %s, which no manifest component has", byChart[chart].Name, chart))
	}
	return matched, errors.Join(errs...)
}

func releasesByChart(releases []HelmRelease) (map[string]HelmRelease, []error) {
	byChart := make(map[string]HelmRelease, len(releases))
	var errs []error
	for _, rel := range releases {
		if prev, ok := byChart[rel.Chart]; ok {
			errs = append(errs, fmt.Errorf("helm releases %s and %s both install chart %s", prev.Name, rel.Name, rel.Chart))
		}
		byChart[rel.Chart] = rel
	}
	return byChart, errs
}

func renderSigned(ctx context.Context, m release.Manifest, source releaseverifier.ChartSource, cfg installconfig.Config, registry string) (map[string][]releaseverifier.RenderedObject, error) {
	objs, err := releaseverifier.RenderManifest(ctx, m, source, releaseverifier.RenderOptions{
		InstallConfig: &cfg,
		ImageRegistry: registry,
		NamespaceMap: map[string]string{
			releaseverifier.NamespaceRoleIssuer:  cfg.Namespaces.Issuer,
			releaseverifier.NamespaceRoleStorage: cfg.Namespaces.Storage,
			releaseverifier.NamespaceRoleCompute: cfg.Namespaces.Compute,
		},
	})
	if err != nil {
		return nil, err
	}
	byComponent := make(map[string][]releaseverifier.RenderedObject)
	for _, obj := range objs {
		byComponent[obj.Component] = append(byComponent[obj.Component], obj)
	}
	return byComponent, nil
}

func renderHelm(ctx context.Context, comp release.Component, rel HelmRelease, source releaseverifier.ChartSource) ([]releaseverifier.RenderedObject, error) {
	vals, err := rel.mergedValues()
	if err != nil {
		return nil, err
	}
	raw, err := source.FetchChart(ctx, *comp.Chart)
	if err != nil {
		return nil, err
	}
	return releaseverifier.RenderChartArchive(comp.Name, rel.Name, rel.Namespace, *comp.Chart, raw, vals, "")
}

func compareComponent(component string, helm, signed []releaseverifier.RenderedObject) ([]ObjectDifference, int, error) {
	helmObjs, err := indexObjects("helm install", helm)
	if err != nil {
		return nil, 0, err
	}
	signedObjs, err := indexObjects("signed release", signed)
	if err != nil {
		return nil, 0, err
	}
	var diffs []ObjectDifference
	keys := unionKeys(helmObjs, signedObjs)
	for _, key := range keys {
		for _, d := range diffObjects(helmObjs[key], signedObjs[key]) {
			d.Component, d.Object = component, key
			diffs = append(diffs, d)
		}
	}
	return diffs, len(keys), nil
}

func indexObjects(side string, objects []releaseverifier.RenderedObject) (map[string]map[string]any, error) {
	if len(objects) == 0 {
		return nil, fmt.Errorf("the %s renders no objects", side)
	}
	out := make(map[string]map[string]any, len(objects))
	for _, obj := range objects {
		key := fmt.Sprintf("%s/%s/%s (%s)", obj.Kind, obj.Namespace, obj.Name, obj.APIVersion)
		if _, ok := out[key]; ok {
			return nil, fmt.Errorf("the %s renders %s twice", side, key)
		}
		out[key] = obj.Object
	}
	return out, nil
}

func diffObjects(helm, signed map[string]any) []ObjectDifference {
	switch {
	case helm == nil:
		return []ObjectDifference{{Path: "(whole object)", Helm: absentValue, Signed: "rendered"}}
	case signed == nil:
		return []ObjectDifference{{Path: "(whole object)", Helm: "rendered", Signed: absentValue}}
	default:
		return diffMaps("", helm, signed)
	}
}

func diffMaps(path string, helm, signed map[string]any) []ObjectDifference {
	var diffs []ObjectDifference
	for _, key := range unionKeys(helm, signed) {
		helmValue, inHelm := helm[key]
		signedValue, inSigned := signed[key]
		child := joinPath(path, key)
		if inHelm && inSigned {
			diffs = append(diffs, diffValues(child, helmValue, signedValue)...)
			continue
		}
		diffs = append(diffs, ObjectDifference{
			Path: child, Helm: presentValue(helmValue, inHelm), Signed: presentValue(signedValue, inSigned),
		})
	}
	return diffs
}

func diffValues(path string, helm, signed any) []ObjectDifference {
	if reflect.DeepEqual(helm, signed) {
		return nil
	}
	if helmMap, signedMap, ok := bothAre[map[string]any](helm, signed); ok {
		return diffMaps(path, helmMap, signedMap)
	}
	if helmList, signedList, ok := bothAre[[]any](helm, signed); ok {
		return diffLists(path, helmList, signedList)
	}
	if helmText, signedText, ok := bothAre[string](helm, signed); ok {
		return []ObjectDifference{diffText(path, helmText, signedText)}
	}
	return []ObjectDifference{{Path: path, Helm: formatValue(helm), Signed: formatValue(signed)}}
}

func bothAre[T any](a, b any) (T, T, bool) {
	left, leftOK := a.(T)
	right, rightOK := b.(T)
	return left, right, leftOK && rightOK
}

func diffLists(path string, helm, signed []any) []ObjectDifference {
	helmKeyed, helmNamed := keyListItems(helm)
	signedKeyed, signedNamed := keyListItems(signed)
	if !helmNamed || !signedNamed {
		helmKeyed, signedKeyed = indexListItems(helm), indexListItems(signed)
	}
	if diffs := diffMaps(path, helmKeyed, signedKeyed); len(diffs) > 0 {
		return diffs
	}
	return []ObjectDifference{{Path: path + " (order)", Helm: formatValue(helm), Signed: formatValue(signed)}}
}

func keyListItems(items []any) (map[string]any, bool) {
	keyed := make(map[string]any, len(items))
	for _, item := range items {
		m, _ := item.(map[string]any)
		name := stringField(m, "name")
		if name == "" {
			return nil, false
		}
		keyed["[name="+name+"]"] = item
	}
	return keyed, len(keyed) == len(items)
}

func indexListItems(items []any) map[string]any {
	keyed := make(map[string]any, len(items))
	for i, item := range items {
		keyed[fmt.Sprintf("[%d]", i)] = item
	}
	return keyed
}

func diffText(path, helm, signed string) ObjectDifference {
	helmLines, signedLines := strings.Split(helm, "\n"), strings.Split(signed, "\n")
	if len(helmLines) == 1 || len(signedLines) == 1 {
		return ObjectDifference{Path: path, Helm: formatValue(helm), Signed: formatValue(signed)}
	}
	line := 0
	for line < min(len(helmLines), len(signedLines)) && helmLines[line] == signedLines[line] {
		line++
	}
	return ObjectDifference{
		Path:   fmt.Sprintf("%s (first different line: %d)", path, line+1),
		Helm:   formatLine(helmLines, line),
		Signed: formatLine(signedLines, line),
	}
}

func formatLine(lines []string, i int) string {
	if i >= len(lines) {
		return absentValue
	}
	return formatValue(lines[i])
}

func presentValue(v any, present bool) string {
	if !present {
		return absentValue
	}
	return formatValue(v)
}

func formatValue(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(raw)
}

func joinPath(path, key string) string {
	if path == "" || strings.HasPrefix(key, "[") {
		return path + key
	}
	return path + "." + key
}

func unionKeys[V any](a, b map[string]V) []string {
	all := maps.Clone(a)
	if all == nil {
		all = map[string]V{}
	}
	maps.Copy(all, b)
	return sortedKeys(all)
}
