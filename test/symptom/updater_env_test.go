package symptom

import (
	"context"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/installwait"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	verifierDeployment = `resource "kubernetes_deployment" "updater"`
	applierDeployment  = `resource "kubernetes_deployment" "updater_applier"`
	awaitInstallJob    = `resource "kubernetes_job_v1" "await_install"`
	commonEnvHeader    = `updater_common_env = concat(`
)

var (
	moduleEnvEntry = regexp.MustCompile(`\{\s*name\s*=\s*"([A-Z][A-Z0-9_]*)"`)
	moduleEnvValue = regexp.MustCompile(`(?s)^\s*,?\s*value(?:_from)?\s*=?\s*(.*?)\s*\}?\s*$`)
	takesCommonEnv = regexp.MustCompile(`dynamic "env" \{\s*for_each\s*=\s*local\.updater_common_env\s`)
	moduleEnvBlock = regexp.MustCompile(`(?m)^\s*(?:dynamic "env"|env) \{`)
)

func dataPlaneModule(t *testing.T) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "terraform", "modules", "data-plane", "*.tf"))
	if err != nil || len(files) == 0 {
		t.Fatalf("list the module's files: %v (%d found)", err, len(files))
	}
	var module strings.Builder
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		module.Write(raw)
	}
	return module.String()
}

func upToClosing(t *testing.T, src string, opening, closing rune) string {
	t.Helper()
	depth := 0
	for i, r := range src {
		switch r {
		case opening:
			depth++
		case closing:
			depth--
			if depth == 0 {
				return src[:i+1]
			}
		}
	}
	t.Fatalf("%.40q has no closing %c", src, closing)
	return ""
}

func envEntries(t *testing.T, src string) map[string]string {
	t.Helper()
	entries := map[string]string{}
	for _, at := range moduleEnvEntry.FindAllStringSubmatchIndex(src, -1) {
		name, entry := src[at[2]:at[3]], upToClosing(t, src[at[0]:], '{', '}')
		value := moduleEnvValue.FindStringSubmatch(entry[at[1]-at[0]:])
		if value == nil {
			t.Fatalf("cannot read the value of %s in %q", name, entry)
		}
		if _, twice := entries[name]; twice {
			t.Errorf("%s is set twice", name)
		}
		entries[name] = value[1]
	}
	return entries
}

func commonUpdaterEnv(t *testing.T, module string) map[string]string {
	t.Helper()
	_, list, found := strings.Cut(module, commonEnvHeader)
	if !found {
		t.Fatalf("the module has no %s", commonEnvHeader)
	}
	return envEntries(t, upToClosing(t, "("+list, '(', ')'))
}

func moduleEnv(t *testing.T, module, header string) map[string]string {
	t.Helper()
	workload := extractHCLBlock(t, module, header)
	env := envEntries(t, workload)
	blocks := len(env)
	if takesCommonEnv.MatchString(workload) {
		blocks++
		for name, value := range commonUpdaterEnv(t, module) {
			if _, twice := env[name]; twice {
				t.Errorf("%s sets %s again beside updater_common_env", header, name)
			}
			env[name] = value
		}
	}
	if got := len(moduleEnvBlock.FindAllString(workload, -1)); got != blocks {
		t.Fatalf("%s has %d env blocks, of which this test reads %d", header, got, blocks)
	}
	return env
}

func updaterDeploymentEnvs(t *testing.T) map[string]map[string]string {
	t.Helper()
	module := dataPlaneModule(t)
	envs := map[string]map[string]string{}
	for _, header := range []string{verifierDeployment, applierDeployment} {
		if !takesCommonEnv.MatchString(extractHCLBlock(t, module, header)) {
			t.Errorf("%s does not take its environment from updater_common_env", header)
		}
		envs[header] = moduleEnv(t, module, header)
	}
	return envs
}

type updaterCommand func(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int

func variablesRead(t *testing.T, run updaterCommand, args ...string) map[string]bool {
	t.Helper()
	read := map[string]bool{}
	record := func(name string) string {
		read[name] = true
		return ""
	}
	if code := run(t.Context(), append(args, "--help"), record, io.Discard, io.Discard); code != 2 {
		t.Fatalf("--help exited %d, want 2 without running the command", code)
	}
	if len(read) == 0 {
		t.Fatal("the command reads no variables")
	}
	return read
}

func TestTheModuleSetsOnlyVariablesTheUpdaterReadsAndLeavesNoneOut(t *testing.T) {
	inClusterClient := []string{"VERIFIER_K8S_API_SERVER", "VERIFIER_K8S_CA_FILE", "VERIFIER_K8S_TOKEN_FILE"}
	chartsComeFromTheFeed := []string{"VERIFIER_CHART_BASE_URL", "VERIFIER_CHART_PREFIX"}
	module := dataPlaneModule(t)
	for _, tc := range []struct {
		workload string
		reads    map[string]bool
		leftOut  []string
	}{
		{
			workload: verifierDeployment,
			reads:    variablesRead(t, releaseverifier.RunCLIWithIO, "run"),
			leftOut:  slices.Concat(inClusterClient, chartsComeFromTheFeed, []string{"KUBECONFIG", "VERIFIER_RUNNING_VERSION"}),
		},
		{
			workload: applierDeployment,
			reads:    variablesRead(t, releaseapplier.RunCLIWithIO),
			leftOut:  slices.Concat(inClusterClient, chartsComeFromTheFeed, []string{"KUBECONFIG", "APPLIER_INTERVAL", "APPLIER_RELEASE_MAX_AGE"}),
		},
		{
			workload: awaitInstallJob,
			reads:    variablesRead(t, installwait.RunCLIWithIO),
			leftOut:  slices.Concat(inClusterClient, []string{"AWAIT_INTERVAL", "AWAIT_SETTLE"}),
		},
	} {
		t.Run(tc.workload, func(t *testing.T) {
			set := moduleEnv(t, module, tc.workload)
			for _, name := range slices.Sorted(maps.Keys(set)) {
				if !tc.reads[name] {
					t.Errorf("the module sets %s, which the command never reads", name)
				}
			}
			for _, name := range slices.Sorted(maps.Keys(tc.reads)) {
				_, isSet := set[name]
				if isLeftOut := slices.Contains(tc.leftOut, name); isSet == isLeftOut {
					t.Errorf("the module sets %s: %v, want %v", name, isSet, !isLeftOut)
				}
			}
			for _, name := range tc.leftOut {
				if !tc.reads[name] {
					t.Errorf("%s is expected to be left out, but the command never reads it", name)
				}
			}
		})
	}
}
