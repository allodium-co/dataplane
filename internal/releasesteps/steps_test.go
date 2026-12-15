package releasesteps

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
	"go.yaml.in/yaml/v3"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/engine"
)

var (
	validJobNamePattern   = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	sqlMaxVersionPattern  = regexp.MustCompile(`IF\s+v\s*>\s*(\d+)\s+THEN`)
	helperSchemaVerRegexp = regexp.MustCompile(`define "polaris\.schemaVersion"[^}]*\}\}\s*(\d+)\s*\{\{`)
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve caller path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func TestSanitizeJobVersion(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{in: "1.2.3", want: "1-2-3"},
		{in: "V1.2.3-RC.1", want: "v1-2-3-rc-1"},
		{in: "0.1.0", want: "0-1-0"},
		{in: "0.0.0-local.1797261024", want: "0-0-0-local-1797261024"},
		{in: "1.2.3+build.42", want: "1-2-3-build-42"},
		{in: "..1.2.3..", want: "1-2-3"},
		{in: "---A_B---", want: "a-b"},
		{in: "!!!", want: ""},
	}
	for _, tc := range cases {
		if got := SanitizeJobVersion(tc.in); got != tc.want {
			t.Errorf("SanitizeJobVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseChartPlan(t *testing.T) {
	valid := []byte(`{
		"component": "compute",
		"polaris_schema_version": 6,
		"steps": [{"name": "compute-apply", "kind": "apply", "component": "compute", "timeout_seconds": 300}],
		"migrations": [{"id": "polaris-schema-v6", "component": "compute", "database": "polaris", "job": "polaris-schema-bootstrap-1-2-3", "class": "irreversible"}]
	}`)
	plan, err := ParseChartPlan(valid)
	if err != nil {
		t.Fatalf("ParseChartPlan valid: %v", err)
	}
	if plan.Component != "compute" || plan.PolarisSchemaVersion != 6 || len(plan.Steps) != 1 || len(plan.Migrations) != 1 {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	badInputs := []struct {
		name string
		raw  string
	}{
		{name: "invalid JSON", raw: `{not-json`},
		{name: "unknown field", raw: `{"component":"compute","unexpected":true}`},
		{name: "trailing JSON object", raw: `{"component":"compute"}{"extra":1}`},
		{name: "trailing garbage", raw: `{"component":"compute"} trailing`},
		{name: "empty component", raw: `{"component":""}`},
		{name: "whitespace component", raw: `{"component":"   "}`},
	}
	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseChartPlan([]byte(tc.raw)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestLoadChartPlan(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadChartPlan(filepath.Join(dir, "missing-dir")); err == nil {
		t.Fatal("expected error for missing directory")
	}
	if _, err := LoadChartPlan(dir); err == nil {
		t.Fatal("expected error for missing release-steps.json")
	}

	planPath := filepath.Join(dir, PlanFilename)
	if err := os.WriteFile(planPath, []byte(`{"component":"issuer","steps":[],"migrations":[]}`), 0o600); err != nil {
		t.Fatalf("write plan: %v", err)
	}
	plan, err := LoadChartPlan(dir)
	if err != nil {
		t.Fatalf("LoadChartPlan valid: %v", err)
	}
	if plan.Component != "issuer" {
		t.Fatalf("component = %q, want issuer", plan.Component)
	}

	if err := os.WriteFile(planPath, bytes.Repeat([]byte("a"), maxPlanBytes+10), 0o600); err != nil {
		t.Fatalf("write oversized plan: %v", err)
	}
	if _, err := LoadChartPlan(dir); err == nil {
		t.Fatal("expected error for oversized release-steps.json")
	}
}

func TestLoadArchivePlan(t *testing.T) {
	validJSON := `{"component":"storage","steps":[],"migrations":[]}`
	tgz := buildTestArchive(t, []archiveEntry{
		{name: "allodium-dataplane-storage/", typeflag: tar.TypeDir},
		{name: "allodium-dataplane-storage/charts/sub/release-steps.json", body: `{"component":"sub"}`},
		{name: "allodium-dataplane-storage/release-steps.json", body: validJSON},
	})
	plan, err := LoadArchivePlan(tgz)
	if err != nil {
		t.Fatalf("LoadArchivePlan valid: %v", err)
	}
	if plan.Component != "storage" {
		t.Fatalf("component = %q, want storage", plan.Component)
	}

	if _, err := LoadArchivePlan([]byte("not gzip")); err == nil {
		t.Fatal("expected error for corrupt gzip")
	}

	var corruptTar bytes.Buffer
	gz := gzip.NewWriter(&corruptTar)
	if _, err := gz.Write([]byte("not a valid tar stream")); err != nil {
		t.Fatalf("write corrupt tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	if _, err := LoadArchivePlan(corruptTar.Bytes()); err == nil {
		t.Fatal("expected error for corrupt tar")
	}

	missing := buildTestArchive(t, []archiveEntry{
		{name: "allodium-dataplane-storage/Chart.yaml", body: "apiVersion: v2\nname: x\nversion: 0.1.0\n"},
	})
	if _, err := LoadArchivePlan(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing plan error = %v, want os.ErrNotExist", err)
	}

	oversized := buildTestArchive(t, []archiveEntry{
		{name: "allodium-dataplane-storage/release-steps.json", body: strings.Repeat("x", maxPlanBytes+10)},
	})
	if _, err := LoadArchivePlan(oversized); err == nil {
		t.Fatal("expected error for oversized archive plan")
	}
}

func TestAssemblePlan(t *testing.T) {
	root := repoRoot(t)
	umbrellas := []string{
		"allodium-dataplane-issuer",
		"allodium-dataplane-storage",
		"allodium-dataplane-compute",
	}
	plans := make([]ChartPlan, 0, len(umbrellas))
	for _, name := range umbrellas {
		plan, err := LoadChartPlan(filepath.Join(root, "deployments", "common", name))
		if err != nil {
			t.Fatalf("LoadChartPlan %s: %v", name, err)
		}
		plans = append(plans, plan)
	}

	steps, migrations, err := AssemblePlan(plans)
	if err != nil {
		t.Fatalf("AssemblePlan: %v", err)
	}
	var every []release.Migration
	for _, plan := range plans {
		every = append(every, plan.Migrations...)
	}
	if !slices.Equal(migrations, every) {
		t.Fatalf("migrations = %+v, want every declared one: %+v", migrations, every)
	}
	assertHasMigration(t, migrations, "polaris-schema-v6", release.MigrationIrreversible)
	manifest := buildManifest("1.0.0", nil, steps, migrations)
	if err := manifest.Validate(); err != nil {
		t.Fatalf("Manifest.Validate: %v", err)
	}
}

func TestAssemblePlanRefusesPolarisMigrationNotMatchingTheSchema(t *testing.T) {
	migration := func(id string, class release.MigrationClass) release.Migration {
		return release.Migration{ID: id, Component: "compute", Database: "polaris", Job: "polaris-schema-bootstrap-1-0-0", Class: class}
	}
	v7 := migration("polaris-schema-v7", release.MigrationIrreversible)
	cases := []struct {
		name       string
		schema     int
		migrations []release.Migration
		want       []string
	}{
		{name: "no migration", schema: 7, want: []string{"no polaris migration", `"polaris-schema-v7"`}},
		{
			name: "only another database's migration", schema: 7,
			migrations: []release.Migration{{ID: "polaris-schema-v7", Database: "postgres", Class: release.MigrationIrreversible}},
			want:       []string{"no polaris migration", `"polaris-schema-v7"`},
		},
		{
			name: "stale ID", schema: 7,
			migrations: []release.Migration{migration("polaris-schema-v6", release.MigrationIrreversible)},
			want:       []string{`got "polaris-schema-v6"`, `want "polaris-schema-v7"`},
		},
		{
			name: "second migration with another ID", schema: 7,
			migrations: []release.Migration{v7, migration("polaris-schema-v7-extra", release.MigrationIrreversible)},
			want:       []string{`got "polaris-schema-v7-extra"`, `want "polaris-schema-v7"`},
		},
		{
			name: "reversible class", schema: 7,
			migrations: []release.Migration{migration("polaris-schema-v7", release.MigrationExpand)},
			want:       []string{`got "expand"`, `want "irreversible"`},
		},
		{
			name:       "migration without a schema version",
			migrations: []release.Migration{v7},
			want:       []string{`"polaris-schema-v7"`, "needs a polaris_schema_version"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := ChartPlan{Component: "compute", PolarisSchemaVersion: tc.schema, Migrations: tc.migrations}
			_, _, err := AssemblePlan([]ChartPlan{plan})
			if err == nil {
				t.Fatal("AssemblePlan accepted the plan")
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("AssemblePlan err = %v, want it to contain %q", err, want)
				}
			}
		})
	}
}

func TestPolarisSchemaVersionMatchesSQL(t *testing.T) {
	root := repoRoot(t)
	sqlRaw, err := readRepoFile(root, filepath.Join("charts", "polaris", "files", "schema-migration.sql"))
	if err != nil {
		t.Fatalf("read schema-migration.sql: %v", err)
	}
	sqlMatch := sqlMaxVersionPattern.FindSubmatch(sqlRaw)
	if len(sqlMatch) != 2 {
		t.Fatalf("schema-migration.sql missing IF v > N THEN guard")
	}
	sqlVer, err := strconv.Atoi(string(sqlMatch[1]))
	if err != nil {
		t.Fatalf("parse SQL version: %v", err)
	}

	helperRaw, err := readRepoFile(root, filepath.Join("charts", "polaris", "templates", "_helpers.tpl"))
	if err != nil {
		t.Fatalf("read polaris _helpers.tpl: %v", err)
	}
	helperMatch := helperSchemaVerRegexp.FindSubmatch(helperRaw)
	if len(helperMatch) != 2 {
		t.Fatalf("polaris _helpers.tpl missing polaris.schemaVersion definition")
	}
	helperVer, err := strconv.Atoi(string(helperMatch[1]))
	if err != nil {
		t.Fatalf("parse helper version: %v", err)
	}

	computePlan, err := LoadChartPlan(filepath.Join(root, "deployments", "common", "allodium-dataplane-compute"))
	if err != nil {
		t.Fatalf("LoadChartPlan compute: %v", err)
	}
	if computePlan.PolarisSchemaVersion != sqlVer || computePlan.PolarisSchemaVersion != helperVer {
		t.Fatalf("schema version mismatch: release-steps=%d sql=%d helper=%d",
			computePlan.PolarisSchemaVersion, sqlVer, helperVer)
	}
	if computePlan.PolarisSchemaVersion != 6 {
		t.Fatalf("polaris_schema_version = %d, want 6", computePlan.PolarisSchemaVersion)
	}
}

func TestPackagedChartsStepsMatchRenderedJobsAndHaveNoHooks(t *testing.T) {
	root := repoRoot(t)
	versions := []string{"1.2.3", "0.0.0-local.1797261024"}
	for _, version := range versions {
		t.Run(version, func(t *testing.T) {
			verifyPackagedVersion(t, root, version)
		})
	}
}

func TestStandaloneChartsHaveNoHooks(t *testing.T) {
	root := repoRoot(t)
	cases := []struct {
		relDir string
		vals   map[string]any
	}{
		{
			relDir: filepath.Join("charts", "allodium-agent"),
			vals:   nil,
		},
		{
			relDir: filepath.Join("charts", "polaris"),
			vals: map[string]any{
				"persistence": map[string]any{
					"type": "relational-jdbc",
					"postgres": map[string]any{
						"host":           "postgres.storage.svc.cluster.local",
						"passwordSecret": "polaris-db-password",
					},
				},
			},
		},
		{
			relDir: filepath.Join("charts", "allodium-dataplane-postgres"),
			vals: map[string]any{
				"database": map[string]any{
					"createSecret":        true,
					"adminPasswordSecret": "postgres-admin-password",
				},
				"roleSecrets": map[string]any{
					"create": true,
				},
				"polaris": map[string]any{
					"passwordSecret": "polaris-db-password",
				},
				"queryHistory": map[string]any{
					"writerPasswordSecret":     "query-log-writer-password",
					"readerPasswordSecret":     "query-log-reader-password",
					"maintainerPasswordSecret": "query-log-maintainer-password",
				},
				"accessRules": map[string]any{
					"verifierPasswordSecret": "access-rules-verifier-password",
				},
				"networkPolicy": map[string]any{
					"clientNamespace": "compute",
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(filepath.Base(tc.relDir), func(t *testing.T) {
			ch, err := loader.LoadDir(filepath.Join(root, tc.relDir))
			if err != nil {
				t.Fatalf("load chart %s: %v", tc.relDir, err)
			}
			docs := renderRawChart(t, ch, "test-release", "test-ns", tc.vals)
			assertNoHooks(t, tc.relDir, docs)
		})
	}
}

func verifyPackagedVersion(t *testing.T, root, version string) {
	t.Helper()
	pkgDir := packageCharts(t, root, version)

	type umbrellaSpec struct {
		component string
		chartName string
		namespace string
	}
	umbrellas := []umbrellaSpec{
		{component: "issuer", chartName: "allodium-dataplane-issuer", namespace: "render-check-issuer"},
		{component: "storage", chartName: "allodium-dataplane-storage", namespace: "render-check-storage"},
		{component: "compute", chartName: "allodium-dataplane-compute", namespace: "render-check-compute"},
	}

	plans := make([]ChartPlan, 0, len(umbrellas))
	charts := make(map[string]*release.Chart, len(umbrellas))
	for _, u := range umbrellas {
		tgzName := u.chartName + "-" + version + ".tgz"
		tgz, err := readFileInDir(pkgDir, tgzName)
		if err != nil {
			t.Fatalf("read %s: %v", tgzName, err)
		}
		plan, err := LoadArchivePlan(tgz)
		if err != nil {
			t.Fatalf("LoadArchivePlan %s: %v", tgzName, err)
		}
		plans = append(plans, plan)

		chartRef := release.Chart{
			Name:    u.chartName,
			Version: version,
			Digest:  release.DigestBytes(tgz),
		}
		charts[u.component] = &chartRef
		if err := releaseverifier.VerifyChartBytes(chartRef, tgz); err != nil {
			t.Fatalf("VerifyChartBytes %s: %v", u.chartName, err)
		}

		vals := loadValuesYAML(t, root, filepath.Join("deployments", "common", u.chartName, "ci", "render-values.yaml"))
		verifierObjs, err := releaseverifier.RenderChartArchive(u.component, u.component, u.namespace, chartRef, tgz, vals, "")
		if err != nil {
			t.Fatalf("RenderChartArchive %s: %v", u.chartName, err)
		}

		ch, err := loader.LoadArchive(bytes.NewReader(tgz))
		if err != nil {
			t.Fatalf("loader.LoadArchive %s: %v", u.chartName, err)
		}
		rawDocs := renderRawChart(t, ch, u.component, u.namespace, vals)
		assertNoHooks(t, u.chartName, rawDocs)

		verifierJobs := collectVerifierJobs(t, u.chartName, verifierObjs)
		rawJobs := collectRawJobs(rawDocs)
		if !maps.Equal(verifierJobs, rawJobs) {
			t.Fatalf("%s: RenderChartArchive jobs %v != raw jobs %v", u.chartName, slices.Sorted(maps.Keys(verifierJobs)), slices.Sorted(maps.Keys(rawJobs)))
		}
		assertPlanMatchesJobs(t, u.chartName, plan, verifierJobs)
	}

	steps, migrations, err := AssemblePlan(plans)
	if err != nil {
		t.Fatalf("AssemblePlan version=%s: %v", version, err)
	}
	manifest := buildManifest(version, charts, steps, migrations)
	if err := manifest.Validate(); err != nil {
		t.Fatalf("Manifest.Validate version=%s: %v", version, err)
	}
}

func packageCharts(t *testing.T, root, version string) string {
	t.Helper()
	outDir := t.TempDir()
	helmTmp := t.TempDir()
	scriptPath := filepath.Join(root, "scripts", "publish-charts.sh")
	cmd := exec.CommandContext(t.Context(), "bash", scriptPath, "--package-only", outDir)
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		"VERSION="+version,
		"AGENT_IMAGE=ghcr.io/allodium-co/dataplane/allodium-agent@sha256:1111111111111111111111111111111111111111111111111111111111111111",
		"SPARK_IMAGE=ghcr.io/allodium-co/dataplane/spark-connect@sha256:2222222222222222222222222222222222222222222222222222222222222222",
		"MARIMO_IMAGE=ghcr.io/allodium-co/dataplane/marimo@sha256:3333333333333333333333333333333333333333333333333333333333333333",
		"QUERY_LOG_IMAGE=ghcr.io/allodium-co/dataplane/query-log@sha256:4444444444444444444444444444444444444444444444444444444444444444",
		"ISSUER_IMAGE=ghcr.io/allodium-co/dataplane/issuer@sha256:5555555555555555555555555555555555555555555555555555555555555555",
		"HELM_REPOSITORY_CONFIG="+filepath.Join(helmTmp, "repositories.yaml"),
		"HELM_REPOSITORY_CACHE="+filepath.Join(helmTmp, "cache"),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("publish-charts.sh --package-only failed: %v\n%s", err, out)
	}
	return outDir
}

func renderRawChart(t *testing.T, ch *chart.Chart, releaseName, namespace string, vals map[string]any) []map[string]any {
	t.Helper()
	coalesced, err := chartutil.CoalesceValues(ch, vals)
	if err != nil {
		t.Fatalf("CoalesceValues: %v", err)
	}
	renderVals, err := chartutil.ToRenderValues(ch, coalesced, chartutil.ReleaseOptions{
		Name:      releaseName,
		Namespace: namespace,
		IsInstall: true,
	}, chartutil.DefaultCapabilities.Copy())
	if err != nil {
		t.Fatalf("ToRenderValues: %v", err)
	}
	var eng engine.Engine
	files, err := eng.Render(ch, renderVals)
	if err != nil {
		t.Fatalf("engine.Render: %v", err)
	}
	var docs []map[string]any
	for _, key := range slices.Sorted(maps.Keys(files)) {
		content := files[key]
		if strings.TrimSpace(content) == "" || strings.HasSuffix(key, "NOTES.txt") || strings.Contains(key, "/tests/") {
			continue
		}
		dec := yaml.NewDecoder(strings.NewReader(content))
		for {
			var doc any
			err := dec.Decode(&doc)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("decode YAML %s: %v", key, err)
			}
			if m, ok := doc.(map[string]any); ok && len(m) > 0 {
				docs = append(docs, m)
			}
		}
	}
	return docs
}

func assertNoHooks(t *testing.T, chartName string, docs []map[string]any) {
	t.Helper()
	hookKeys := []string{
		"helm.sh/hook",
		"helm.sh/hook-weight",
		"helm.sh/hook-delete-policy",
	}
	for _, doc := range docs {
		kind, _ := doc["kind"].(string)
		meta, _ := doc["metadata"].(map[string]any)
		ann, _ := meta["annotations"].(map[string]any)
		name, _ := meta["name"].(string)
		for _, hk := range hookKeys {
			if _, present := ann[hk]; present {
				t.Errorf("%s: %s/%s carries disallowed hook annotation %q", chartName, kind, name, hk)
			}
		}
	}
}

func collectVerifierJobs(t *testing.T, chartName string, objs []releaseverifier.RenderedObject) map[string]bool {
	t.Helper()
	jobs := make(map[string]bool)
	for _, obj := range objs {
		if obj.APIVersion != "batch/v1" || obj.Kind != "Job" {
			continue
		}
		if !validJobNamePattern.MatchString(obj.Name) || len(obj.Name) > 63 {
			t.Errorf("%s: invalid Job name %q (len=%d)", chartName, obj.Name, len(obj.Name))
		}
		jobs[obj.Name] = true
	}
	return jobs
}

func collectRawJobs(docs []map[string]any) map[string]bool {
	jobs := make(map[string]bool)
	for _, doc := range docs {
		apiVersion, _ := doc["apiVersion"].(string)
		kind, _ := doc["kind"].(string)
		if apiVersion != "batch/v1" || kind != "Job" {
			continue
		}
		meta, _ := doc["metadata"].(map[string]any)
		name, _ := meta["name"].(string)
		if name != "" {
			jobs[name] = true
		}
	}
	return jobs
}

func assertPlanMatchesJobs(t *testing.T, chartName string, plan ChartPlan, renderedJobs map[string]bool) {
	t.Helper()
	declaredStepJobs := make(map[string]bool)
	for _, step := range plan.Steps {
		if step.Kind != release.StepJob {
			continue
		}
		if !renderedJobs[step.Job] {
			t.Errorf("%s: step %q references job %q not found in rendered Jobs %v",
				chartName, step.Name, step.Job, slices.Sorted(maps.Keys(renderedJobs)))
		}
		declaredStepJobs[step.Job] = true
	}
	for _, mig := range plan.Migrations {
		if !renderedJobs[mig.Job] {
			t.Errorf("%s: migration %q references job %q not found in rendered Jobs %v",
				chartName, mig.ID, mig.Job, slices.Sorted(maps.Keys(renderedJobs)))
		}
	}
	for jobName := range renderedJobs {
		if strings.HasPrefix(jobName, "polaris-bootstrap-") {
			continue
		}
		if !declaredStepJobs[jobName] {
			t.Errorf("%s: rendered Job %q is not declared in release-steps.json", chartName, jobName)
		}
	}
}

func buildManifest(version string, charts map[string]*release.Chart, steps []release.Step, migrations []release.Migration) release.Manifest {
	digest := release.Digest("sha256:" + strings.Repeat("1", 64))
	components := []release.Component{
		{
			Name:      "issuer",
			Module:    release.ModuleBase,
			Namespace: "render-check-issuer",
			Chart:     charts["issuer"],
			Images:    []release.Image{{Name: "issuer", Digest: digest, Origin: release.OriginFirstParty}},
		},
		{
			Name:      "storage",
			Module:    release.ModuleBase,
			Namespace: "render-check-storage",
			Chart:     charts["storage"],
			Images:    []release.Image{{Name: "query-log", Digest: digest, Origin: release.OriginFirstParty}},
		},
		{
			Name:      "compute",
			Module:    release.ModuleBase,
			Namespace: "render-check-compute",
			Chart:     charts["compute"],
			Images:    []release.Image{{Name: "allodium-agent", Digest: digest, Origin: release.OriginFirstParty}},
		},
	}
	return release.Manifest{
		Schema:     release.CurrentSchemaVersion,
		Version:    version,
		Sequence:   1,
		Channel:    release.ChannelStable,
		Kind:       release.KindFeature,
		Disruption: release.DisruptionNone,
		Source:     release.Source{Repo: "allodium-co/dataplane", Tag: "v" + version, Commit: strings.Repeat("a", 40)},
		Requires:   release.Requirements{Updater: 1},
		Components: components,
		Steps:      steps,
		Migrations: migrations,
	}
}

func assertHasMigration(t *testing.T, migrations []release.Migration, id string, wantClass release.MigrationClass) {
	t.Helper()
	for _, mig := range migrations {
		if mig.ID == id {
			if mig.Class != wantClass {
				t.Fatalf("migration %q class = %q, want %q", id, mig.Class, wantClass)
			}
			return
		}
	}
	t.Fatalf("migration %q not found in %+v", id, migrations)
}

func loadValuesYAML(t *testing.T, root, relPath string) map[string]any {
	t.Helper()
	raw, err := readRepoFile(root, relPath)
	if err != nil {
		t.Fatalf("read %s: %v", relPath, err)
	}
	var vals map[string]any
	if err := yaml.Unmarshal(raw, &vals); err != nil {
		t.Fatalf("unmarshal %s: %v", relPath, err)
	}
	return vals
}

func readRepoFile(root, relPath string) ([]byte, error) {
	return readFileInDir(root, relPath)
}

func readFileInDir(dir, relPath string) ([]byte, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return r.ReadFile(relPath)
}

type archiveEntry struct {
	name     string
	body     string
	typeflag byte
}

func buildTestArchive(t *testing.T, entries []archiveEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     0o644,
			Size:     int64(len(e.body)),
			Typeflag: tf,
		}
		if tf == tar.TypeDir {
			hdr.Mode = 0o755
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %s: %v", e.name, err)
		}
		if tf != tar.TypeDir {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatalf("write tar body %s: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buf.Bytes()
}
