package releasemanifest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/allodium-co/contract/release"
	"go.yaml.in/yaml/v3"
)

const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2
)

const usage = `usage:
  release-manifest generate --charts-dir DIR --version V --sequence N --channel C --kind K
                            --source-repo R --source-tag T --source-commit SHA
                            [--values COMPONENT=FILE]... [--first-party-registry REG]
                            [--out FILE]
  release-manifest check    --manifest FILE --charts-dir DIR [--version V]
                            [--values COMPONENT=FILE]... [--previous-polaris-schema N]
                            [--changed-paths FILE] [--first-party-registry REG]
  release-manifest compare-install --manifest FILE --charts-dir DIR --plan FILE
                            [--first-party-registry REG]
`

type valuesFlag map[string][]string

func (v valuesFlag) String() string { return fmt.Sprint(map[string][]string(v)) }

func (v valuesFlag) Set(s string) error {
	comp, path, ok := strings.Cut(s, "=")
	if !ok || comp == "" || path == "" {
		return fmt.Errorf("want COMPONENT=FILE, got %q", s)
	}
	v[comp] = append(v[comp], path)
	return nil
}

type inputFlags struct {
	chartsDir string
	version   string
	registry  string
	values    valuesFlag
}

func (f *inputFlags) bind(fs *flag.FlagSet) {
	f.values = valuesFlag{}
	fs.StringVar(&f.chartsDir, "charts-dir", "", "directory holding the packaged platform chart archives")
	fs.StringVar(&f.version, "version", "", "release version, no leading v")
	fs.StringVar(&f.registry, "first-party-registry", DefaultFirstPartyRegistry, "registry path of the first-party images")
	fs.Var(f.values, "values", "COMPONENT=FILE values file rendered to discover images (repeatable)")
}

func (f *inputFlags) inputs() (Inputs, error) {
	if f.chartsDir == "" {
		return Inputs{}, errors.New("--charts-dir is required")
	}
	vals, err := loadValueSets(f.values)
	if err != nil {
		return Inputs{}, err
	}
	return Inputs{
		ChartsDir:          f.chartsDir,
		Version:            f.version,
		FirstPartyRegistry: strings.TrimRight(f.registry, "/"),
		Values:             vals,
	}, nil
}

func loadValueSets(files valuesFlag) (map[string][]map[string]any, error) {
	out := make(map[string][]map[string]any, len(files))
	for _, comp := range sortedKeys(files) {
		for _, path := range files[comp] {
			raw, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			var vals map[string]any
			if err := yaml.Unmarshal(raw, &vals); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			out[comp] = append(out[comp], vals)
		}
	}
	return out, nil
}

func RunCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usage)
		return exitUsage
	}
	switch args[0] {
	case "generate":
		return runGenerate(args[1:], stdout, stderr)
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "compare-install":
		return runCompareInstall(args[1:], stdout, stderr)
	default:
		_, _ = io.WriteString(stderr, usage)
		return exitUsage
	}
}

type generateFlags struct {
	inputFlags
	sequence int64
	channel  string
	kind     string
	source   release.Source
	out      string
}

func parseGenerateFlags(args []string, stderr io.Writer) (generateFlags, GenerateOptions, error) {
	var f generateFlags
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	f.bind(fs)
	fs.Int64Var(&f.sequence, "sequence", 0, "release sequence")
	fs.StringVar(&f.channel, "channel", "", "release channel")
	fs.StringVar(&f.kind, "kind", string(release.KindFeature), "release kind (feature|security)")
	fs.StringVar(&f.source.Repo, "source-repo", "", "source repository, owner/name")
	fs.StringVar(&f.source.Tag, "source-tag", "", "source tag")
	fs.StringVar(&f.source.Commit, "source-commit", "", "source commit SHA")
	fs.StringVar(&f.out, "out", "", "write the manifest here instead of stdout")
	if err := fs.Parse(args); err != nil {
		return f, GenerateOptions{}, err
	}
	in, err := f.inputs()
	if err != nil {
		return f, GenerateOptions{}, err
	}
	return f, GenerateOptions{
		Inputs:   in,
		Sequence: f.sequence,
		Channel:  release.Channel(f.channel),
		Kind:     release.Kind(f.kind),
		Source:   f.source,
	}, nil
}

func runGenerate(args []string, stdout, stderr io.Writer) int {
	f, opts, err := parseGenerateFlags(args, stderr)
	if err != nil {
		return usageError(stderr, "generate", err)
	}
	m, err := Generate(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "release-manifest generate: %v\n", err)
		return exitFailed
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "release-manifest generate: %v\n", err)
		return exitFailed
	}
	raw = append(raw, '\n')
	if f.out == "" {
		_, _ = stdout.Write(raw)
		return exitOK
	}
	if err := os.WriteFile(f.out, raw, 0o600); err != nil {
		_, _ = fmt.Fprintf(stderr, "release-manifest generate: %v\n", err)
		return exitFailed
	}
	return exitOK
}

type checkFlags struct {
	inputFlags
	manifest              string
	changedPaths          string
	previousPolarisSchema int
}

func parseCheckFlags(args []string, stderr io.Writer) (checkFlags, CheckOptions, error) {
	var f checkFlags
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	f.bind(fs)
	fs.StringVar(&f.manifest, "manifest", "", "release manifest to check")
	fs.StringVar(&f.changedPaths, "changed-paths", "", "file listing the paths changed since the previous release, one per line")
	fs.IntVar(&f.previousPolarisSchema, "previous-polaris-schema", 0, "polaris_schema_version of the previous release, 0 if none")
	if err := fs.Parse(args); err != nil {
		return f, CheckOptions{}, err
	}
	if f.manifest == "" {
		return f, CheckOptions{}, errors.New("--manifest is required")
	}
	in, err := f.inputs()
	if err != nil {
		return f, CheckOptions{}, err
	}
	changed, err := readLines(f.changedPaths)
	if err != nil {
		return f, CheckOptions{}, err
	}
	return f, CheckOptions{Inputs: in, PreviousPolarisSchema: f.previousPolarisSchema, ChangedPaths: changed}, nil
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	f, opts, err := parseCheckFlags(args, stderr)
	if err != nil {
		return usageError(stderr, "check", err)
	}
	raw, err := os.ReadFile(f.manifest)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "release-manifest check: %v\n", err)
		return exitFailed
	}
	if err := Check(raw, opts); err != nil {
		for _, line := range strings.Split(err.Error(), "\n") {
			_, _ = fmt.Fprintf(stderr, "release-manifest check: %s\n", line)
		}
		return exitFailed
	}
	_, _ = fmt.Fprintf(stdout, "release-manifest check: OK (%s)\n", f.manifest)
	return exitOK
}

type compareInstallFlags struct {
	manifest string
	plan     string
	opts     CompareInstallOptions
}

func parseCompareInstallFlags(args []string, stderr io.Writer) (compareInstallFlags, error) {
	var f compareInstallFlags
	fs := flag.NewFlagSet("compare-install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&f.manifest, "manifest", "", "release manifest whose signed render the install must equal")
	fs.StringVar(&f.plan, "plan", "", "terraform show -json output holding the install-config ConfigMap and the helm releases")
	fs.StringVar(&f.opts.ChartsDir, "charts-dir", "", "directory holding the packaged platform chart archives")
	fs.StringVar(&f.opts.FirstPartyRegistry, "first-party-registry", DefaultFirstPartyRegistry, "registry path of the first-party images")
	if err := fs.Parse(args); err != nil {
		return f, err
	}
	for _, required := range [][2]string{
		{"--manifest", f.manifest}, {"--charts-dir", f.opts.ChartsDir}, {"--plan", f.plan},
	} {
		if required[1] == "" {
			return f, fmt.Errorf("%s is required", required[0])
		}
	}
	return f, nil
}

func runCompareInstall(args []string, stdout, stderr io.Writer) int {
	f, err := parseCompareInstallFlags(args, stderr)
	if err != nil {
		return usageError(stderr, "compare-install", err)
	}
	result, err := compareInstallFiles(f)
	if err != nil {
		for _, line := range strings.Split(err.Error(), "\n") {
			_, _ = fmt.Fprintf(stderr, "release-manifest compare-install: %s\n", line)
		}
		return exitFailed
	}
	if len(result.Differences) > 0 {
		for _, d := range result.Differences {
			_, _ = fmt.Fprintln(stderr, d)
		}
		_, _ = fmt.Fprintf(stderr, "release-manifest compare-install: the helm install and the signed release differ in %d place(s)\n", len(result.Differences))
		return exitFailed
	}
	_, _ = fmt.Fprintf(stdout, "release-manifest compare-install: OK (objects compared: %s)\n", result.summary())
	return exitOK
}

func compareInstallFiles(f compareInstallFlags) (InstallComparison, error) {
	rawManifest, err := os.ReadFile(f.manifest)
	if err != nil {
		return InstallComparison{}, err
	}
	m, err := release.ParseManifest(rawManifest)
	if err != nil {
		return InstallComparison{}, fmt.Errorf("%s: %w", f.manifest, err)
	}
	rawPlan, err := os.ReadFile(f.plan)
	if err != nil {
		return InstallComparison{}, err
	}
	plan, err := ParseInstallPlan(rawPlan)
	if err != nil {
		return InstallComparison{}, fmt.Errorf("%s: %w", f.plan, err)
	}
	return CompareInstall(context.Background(), m, plan, f.opts)
}

func (c InstallComparison) summary() string {
	parts := make([]string, 0, len(c.Compared))
	for _, comp := range c.Compared {
		parts = append(parts, fmt.Sprintf("%s %d", comp.Component, comp.Count))
	}
	return strings.Join(parts, ", ")
}

func readLines(path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			lines = append(lines, line)
		}
	}
	return lines, sc.Err()
}

func usageError(stderr io.Writer, cmd string, err error) int {
	if !errors.Is(err, flag.ErrHelp) {
		_, _ = fmt.Fprintf(stderr, "release-manifest %s: %v\n", cmd, err)
	}
	_, _ = io.WriteString(stderr, usage)
	return exitUsage
}
