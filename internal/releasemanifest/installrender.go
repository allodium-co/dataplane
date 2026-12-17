package releasemanifest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	planConfigMapType     = "kubernetes_config_map"
	policySidecarImageEnv = "TRINO_OPA_IMAGE"
)

var ErrInstallRefused = errors.New("the applier would refuse this render")

type RenderInstallOptions struct {
	ChartsDir     string
	ImageRegistry string
}

type ComponentObjects struct {
	Component string
	Count     int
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

func PlannedInstallConfig(rawPlan []byte) (installconfig.Config, error) {
	var doc struct {
		PlannedValues struct {
			RootModule planModule `json:"root_module"`
		} `json:"planned_values"`
	}
	if err := json.Unmarshal(rawPlan, &doc); err != nil {
		return installconfig.Config{}, fmt.Errorf("decode plan: %w", err)
	}
	var found []map[string]string
	for _, r := range doc.PlannedValues.RootModule.allResources() {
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
	facts, err := installconfig.ParseFacts(found[0])
	return facts.Config, err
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

func RenderInstall(ctx context.Context, m release.Manifest, cfg installconfig.Config, opts RenderInstallOptions) ([]ComponentObjects, error) {
	namespaces := map[string]string{
		releaseverifier.NamespaceRoleIssuer:  cfg.Namespaces.Issuer,
		releaseverifier.NamespaceRoleStorage: cfg.Namespaces.Storage,
		releaseverifier.NamespaceRoleCompute: cfg.Namespaces.Compute,
	}
	objects, err := releaseverifier.RenderManifest(ctx, m, releaseverifier.NewDirChartSource(opts.ChartsDir), releaseverifier.RenderOptions{
		InstallConfig: &cfg,
		ImageRegistry: opts.ImageRegistry,
		NamespaceMap:  namespaces,
	})
	if err != nil {
		return nil, fmt.Errorf("render the signed release: %w", err)
	}
	listed, err := listedImageRefs(m, opts.ImageRegistry)
	if err != nil {
		return nil, err
	}
	byComponent := make(map[string][]releaseverifier.RenderedObject)
	for _, obj := range objects {
		byComponent[obj.Component] = append(byComponent[obj.Component], obj)
	}
	var rendered []ComponentObjects
	var errs []error
	for _, comp := range m.Components {
		own := byComponent[comp.Name]
		errs = append(errs, componentProblems(comp.Name, namespaces[comp.Namespace], own, listed)...)
		rendered = append(rendered, ComponentObjects{Component: comp.Name, Count: len(own)})
	}
	return rendered, errors.Join(errs...)
}

func componentProblems(component, namespace string, objects []releaseverifier.RenderedObject, listed map[string]string) []error {
	if len(objects) == 0 {
		return []error{fmt.Errorf("%w: component %s renders no objects", ErrInstallRefused, component)}
	}
	var errs []error
	seen := make(map[string]bool, len(objects))
	for _, obj := range objects {
		key := fmt.Sprintf("%s/%s/%s (%s)", obj.Kind, obj.Namespace, obj.Name, obj.APIVersion)
		if obj.Namespace != namespace {
			errs = append(errs, fmt.Errorf("%w: component %s: %s is outside namespace %s", ErrInstallRefused, component, key, namespace))
		}
		if seen[key] {
			errs = append(errs, fmt.Errorf("%w: component %s: %s is rendered twice", ErrInstallRefused, component, key))
		}
		seen[key] = true
	}
	return append(errs, unlistedUses(component, CollectImages(objects, agentDefaultsAnInstallMayUse()), listed)...)
}

func agentDefaultsAnInstallMayUse() map[string]string {
	defaults := executor.BuiltInImageDefaults()
	delete(defaults, policySidecarImageEnv)
	return defaults
}
