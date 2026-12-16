package releasemanifest

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"go.yaml.in/yaml/v3"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"
)

const (
	platformCRDGroup         = "lakehouse.allodium.dev"
	schemaRevisionAnnotation = platformCRDGroup + "/schema-revision"
)

var (
	ErrCRDRevision        = errors.New("platform CRD revision cannot be read from the charts")
	ErrRequirementsDiffer = errors.New("manifest requirements differ from what the charts need")
)

func chartRequirements(loaded []loadedComponent) (release.Requirements, error) {
	revision, err := crdRevision(loaded)
	if err != nil {
		return release.Requirements{}, err
	}
	return release.Requirements{
		Updater:      releasetrust.UpdaterVersion,
		CRDRevision:  revision,
		ConfigSchema: installconfig.CurrentSchemaVersion,
	}, nil
}

func crdRevision(loaded []loadedComponent) (int, error) {
	revisions := make(map[string]int)
	for _, lc := range loaded {
		ch, err := loader.LoadArchive(bytes.NewReader(lc.archive))
		if err != nil {
			return 0, fmt.Errorf("component %s: load chart: %w", lc.Name, err)
		}
		if err := collectCRDRevisions(ch.CRDObjects(), revisions); err != nil {
			return 0, fmt.Errorf("component %s: %w", lc.Name, err)
		}
	}
	if len(revisions) == 0 {
		return 0, fmt.Errorf("%w: no chart ships a %s CRD", ErrCRDRevision, platformCRDGroup)
	}
	sum := 0
	for _, revision := range revisions {
		sum += revision
	}
	return sum, nil
}

func collectCRDRevisions(crds []chart.CRD, revisions map[string]int) error {
	for _, crd := range crds {
		var doc struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name        string            `yaml:"name"`
				Annotations map[string]string `yaml:"annotations"`
			} `yaml:"metadata"`
			Spec struct {
				Group string `yaml:"group"`
			} `yaml:"spec"`
		}
		if err := yaml.Unmarshal(crd.File.Data, &doc); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrCRDRevision, crd.Filename, err)
		}
		if doc.Kind != "CustomResourceDefinition" || doc.Spec.Group != platformCRDGroup {
			continue
		}
		revision, err := strconv.Atoi(doc.Metadata.Annotations[schemaRevisionAnnotation])
		if err != nil || revision < 1 {
			return fmt.Errorf("%w: %s has no positive %s", ErrCRDRevision, doc.Metadata.Name, schemaRevisionAnnotation)
		}
		revisions[doc.Metadata.Name] = revision
	}
	return nil
}

func checkRequirements(m release.Manifest, loaded []loadedComponent) error {
	want, err := chartRequirements(loaded)
	if err != nil {
		return err
	}
	if got := m.Requires; got.CRDRevision != want.CRDRevision || got.ConfigSchema != want.ConfigSchema {
		return fmt.Errorf("%w: got crd_revision %d and config_schema %d, want %d and %d",
			ErrRequirementsDiffer, got.CRDRevision, got.ConfigSchema, want.CRDRevision, want.ConfigSchema)
	}
	return nil
}
