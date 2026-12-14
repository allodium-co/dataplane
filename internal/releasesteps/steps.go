package releasesteps

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/allodium-co/contract/release"
)

const (
	PlanFilename = "release-steps.json"
	maxPlanBytes = 1 << 20
)

var invalidJobVersionRun = regexp.MustCompile(`[^a-z0-9-]+`)

type ChartPlan struct {
	Component            string              `json:"component"`
	PolarisSchemaVersion int                 `json:"polaris_schema_version,omitempty"`
	Steps                []release.Step      `json:"steps"`
	Migrations           []release.Migration `json:"migrations"`
}

func SanitizeJobVersion(version string) string {
	lower := strings.ToLower(version)
	cleaned := invalidJobVersionRun.ReplaceAllString(lower, "-")
	return strings.Trim(cleaned, "-")
}

func LoadChartPlan(chartDir string) (ChartPlan, error) {
	root, err := os.OpenRoot(chartDir)
	if err != nil {
		return ChartPlan{}, fmt.Errorf("open chart dir %s: %w", chartDir, err)
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(PlanFilename)
	if err != nil {
		return ChartPlan{}, fmt.Errorf("open %s: %w", PlanFilename, err)
	}
	defer func() { _ = f.Close() }()
	raw, err := readBounded(f, maxPlanBytes)
	if err != nil {
		return ChartPlan{}, fmt.Errorf("read %s: %w", PlanFilename, err)
	}
	return ParseChartPlan(raw)
}

func LoadArchivePlan(tgz []byte) (ChartPlan, error) {
	gz, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return ChartPlan{}, fmt.Errorf("open chart archive gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()
	raw, err := findArchivePlan(tar.NewReader(gz))
	if err != nil {
		return ChartPlan{}, err
	}
	return ParseChartPlan(raw)
}

func ParseChartPlan(raw []byte) (ChartPlan, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var plan ChartPlan
	if err := dec.Decode(&plan); err != nil {
		return ChartPlan{}, fmt.Errorf("decode %s: %w", PlanFilename, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ChartPlan{}, fmt.Errorf("decode %s: unexpected trailing data", PlanFilename)
	}
	if strings.TrimSpace(plan.Component) == "" {
		return ChartPlan{}, fmt.Errorf("%s: component is required", PlanFilename)
	}
	return plan, nil
}

func AssemblePlan(plans []ChartPlan, prevPolarisSchemaVersion int) ([]release.Step, []release.Migration, error) {
	var steps []release.Step
	var migrations []release.Migration
	for _, plan := range plans {
		steps = append(steps, plan.Steps...)
		filtered, err := selectPlanMigrations(plan, prevPolarisSchemaVersion)
		if err != nil {
			return nil, nil, err
		}
		migrations = append(migrations, filtered...)
	}
	return steps, migrations, nil
}

func selectPlanMigrations(plan ChartPlan, prevPolarisSchemaVersion int) ([]release.Migration, error) {
	var out []release.Migration
	for _, mig := range plan.Migrations {
		include, err := includeMigration(plan, mig, prevPolarisSchemaVersion)
		if err != nil {
			return nil, err
		}
		if include {
			out = append(out, mig)
		}
	}
	return out, nil
}

func includeMigration(plan ChartPlan, mig release.Migration, prevPolarisSchemaVersion int) (bool, error) {
	if plan.PolarisSchemaVersion <= 0 || mig.Database != "polaris" {
		return true, nil
	}
	if prevPolarisSchemaVersion == plan.PolarisSchemaVersion {
		return false, nil
	}
	if mig.Class != release.MigrationIrreversible {
		return false, fmt.Errorf(
			"polaris migration %q crossing schema version %d -> %d must be %q, got %q",
			mig.ID, prevPolarisSchemaVersion, plan.PolarisSchemaVersion,
			release.MigrationIrreversible, mig.Class,
		)
	}
	return true, nil
}

func findArchivePlan(tr *tar.Reader) ([]byte, error) {
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%w: %s", os.ErrNotExist, PlanFilename)
		}
		if err != nil {
			return nil, fmt.Errorf("read chart archive tar: %w", err)
		}
		if isChartPlanEntry(hdr) {
			return readBounded(tr, maxPlanBytes)
		}
	}
}

func isChartPlanEntry(hdr *tar.Header) bool {
	if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != 0 {
		return false
	}
	clean := path.Clean(hdr.Name)
	parts := strings.Split(clean, "/")
	return len(parts) == 2 && parts[0] != "" && parts[0] != ".." && parts[1] == PlanFilename
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("exceeds %d bytes", limit)
	}
	return raw, nil
}
