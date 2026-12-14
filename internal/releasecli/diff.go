package releasecli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

type DiffOptions struct {
	RepoDir        string
	ManifestPath   string
	FromPath       string
	ToPath         string
	ChartValuesDir string
}

type DiffReport struct {
	From            *release.Manifest
	To              release.Manifest
	ToDigest        release.Digest
	SecurityCheck   string
	Changes         []string
	ProvenanceLines []string
	Warnings        []string
}

var digestRefPattern = regexp.MustCompile(`sha256:[0-9a-f]{64}`)

func DiffReleases(opts DiffOptions) (DiffReport, error) {
	from, to, toRaw, err := resolveDiffInputs(opts)
	if err != nil {
		return DiffReport{}, err
	}
	report := DiffReport{
		From:          from,
		To:            to,
		ToDigest:      release.DigestBytes(toRaw),
		SecurityCheck: evaluateSecurityCheck(from, to),
		Changes:       computeManifestChanges(from, to),
	}
	pinnedDigests, err := collectChartPinnedDigests(opts.ChartValuesDir)
	if err != nil {
		return DiffReport{}, err
	}
	report.ProvenanceLines, report.Warnings = inspectEvidence(to, pinnedDigests)
	return report, nil
}

func (r DiffReport) Format() string {
	var b strings.Builder
	writeDiffHeader(&b, r)
	writeDiffChanges(&b, r.Changes)
	writeDiffEvidence(&b, r.ProvenanceLines, r.Warnings)
	return b.String()
}

func writeDiffHeader(b *strings.Builder, r DiffReport) {
	if r.From == nil {
		fmt.Fprintf(b, "Release diff: (initial) -> %s (seq %d, channel %s, kind %s)\n", r.To.Version, r.To.Sequence, r.To.Channel, r.To.Kind)
	} else {
		fmt.Fprintf(b, "Release diff: %s (seq %d) -> %s (seq %d, channel %s, kind %s)\n",
			r.From.Version, r.From.Sequence, r.To.Version, r.To.Sequence, r.To.Channel, r.To.Kind)
	}
	fmt.Fprintf(b, "Manifest digest: %s\n", r.ToDigest)
	fmt.Fprintf(b, "Source: %s tag=%s commit=%s\n", r.To.Source.Repo, r.To.Source.Tag, r.To.Source.Commit)
	if r.SecurityCheck != "" {
		fmt.Fprintf(b, "Security release check: %s\n", r.SecurityCheck)
	}
}

func writeDiffChanges(b *strings.Builder, changes []string) {
	b.WriteString("\nChanges:\n")
	if len(changes) == 0 {
		b.WriteString("  (none)\n")
		return
	}
	for _, line := range changes {
		fmt.Fprintf(b, "  %s\n", line)
	}
}

func writeDiffEvidence(b *strings.Builder, evidence, warnings []string) {
	b.WriteString("\nCI Provenance & Digest Evidence (verify independently before signing):\n")
	for _, line := range evidence {
		fmt.Fprintf(b, "  %s\n", line)
	}
	if len(warnings) == 0 {
		return
	}
	b.WriteString("\nWarnings:\n")
	for _, w := range warnings {
		fmt.Fprintf(b, "  WARNING: %s\n", w)
	}
}

func resolveDiffInputs(opts DiffOptions) (*release.Manifest, release.Manifest, []byte, error) {
	if opts.FromPath != "" || opts.ToPath != "" {
		return loadExplicitDiffPair(opts.FromPath, opts.ToPath)
	}
	if opts.ManifestPath != "" {
		return loadCandidateAgainstRepo(opts.RepoDir, opts.ManifestPath)
	}
	return loadLatestTwoFromRepo(opts.RepoDir)
}

func loadExplicitDiffPair(fromPath, toPath string) (*release.Manifest, release.Manifest, []byte, error) {
	if toPath == "" {
		return nil, release.Manifest{}, nil, fmt.Errorf("--to is required when --from is set")
	}
	toRaw, to, err := readAndParseManifest(toPath)
	if err != nil {
		return nil, release.Manifest{}, nil, err
	}
	if fromPath == "" {
		return nil, to, toRaw, nil
	}
	_, from, err := readAndParseManifest(fromPath)
	if err != nil {
		return nil, release.Manifest{}, nil, err
	}
	return &from, to, toRaw, nil
}

func loadCandidateAgainstRepo(repoDir, manifestPath string) (*release.Manifest, release.Manifest, []byte, error) {
	toRaw, to, err := readAndParseManifest(manifestPath)
	if err != nil {
		return nil, release.Manifest{}, nil, err
	}
	if repoDir == "" {
		return nil, to, toRaw, nil
	}
	prev, err := findLatestChannelManifest(repoDir, to)
	if err != nil {
		return nil, release.Manifest{}, nil, err
	}
	return prev, to, toRaw, nil
}

func loadLatestTwoFromRepo(repoDir string) (*release.Manifest, release.Manifest, []byte, error) {
	manifests, rawByPath, err := loadRepoManifests(repoDir)
	if err != nil {
		return nil, release.Manifest{}, nil, err
	}
	if len(manifests) == 0 {
		return nil, release.Manifest{}, nil, fmt.Errorf("no releases found in %s", repoDir)
	}
	latest := manifests[len(manifests)-1]
	prev := findPreviousOnChannel(manifests[:len(manifests)-1], latest.manifest)
	return prev, latest.manifest, rawByPath[latest.path], nil
}

func findPreviousOnChannel(manifests []indexedManifest, to release.Manifest) *release.Manifest {
	for i := len(manifests) - 1; i >= 0; i-- {
		m := manifests[i].manifest
		if m.Sequence < to.Sequence && matchesDiffPredecessor(m, to) {
			cp := m
			return &cp
		}
	}
	return nil
}

type indexedManifest struct {
	path     string
	manifest release.Manifest
}

func loadRepoManifests(repoDir string) ([]indexedManifest, map[string][]byte, error) {
	targets, err := loadLatestTargets(repoDir)
	if err != nil {
		return nil, nil, err
	}
	return unwrapTargetsList(repoDir, targets)
}

func unwrapTargetsList(repoDir string, targets *metadata.Metadata[metadata.TargetsType]) ([]indexedManifest, map[string][]byte, error) {
	var list []indexedManifest
	rawByPath := make(map[string][]byte)
	for path, tf := range targets.Signed.Targets {
		_, m, raw, err := unwrapTargetFromRepo(repoDir, path, tf)
		if err != nil {
			return nil, nil, err
		}
		list = append(list, indexedManifest{path: path, manifest: m})
		rawByPath[path] = raw
	}
	slices.SortFunc(list, func(a, b indexedManifest) int {
		return release.Compare(a.manifest, b.manifest)
	})
	return list, rawByPath, nil
}

func findLatestChannelManifest(repoDir string, to release.Manifest) (*release.Manifest, error) {
	if _, err := loadLatestRoot(repoDir); err != nil {
		return nil, err
	}
	targets, err := loadLatestTargets(repoDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	list, _, err := unwrapTargetsList(repoDir, targets)
	if err != nil {
		return nil, err
	}
	return latestChannelManifestBelow(list, to), nil
}

func latestChannelManifestBelow(list []indexedManifest, to release.Manifest) *release.Manifest {
	var best *release.Manifest
	for i := range list {
		m := list[i].manifest
		if m.Sequence >= to.Sequence || !matchesDiffPredecessor(m, to) {
			continue
		}
		cp := m
		best = &cp
	}
	return best
}

func matchesDiffPredecessor(cand, to release.Manifest) bool {
	if cand.Channel != to.Channel {
		return false
	}
	if to.Kind != release.KindSecurity {
		return true
	}
	return sameMinorVersions(cand.Version, to.Version)
}

func sameMinorVersions(a, b string) bool {
	verA, errA := releasetrust.ParseSemVer(a)
	verB, errB := releasetrust.ParseSemVer(b)
	if errA != nil || errB != nil {
		return false
	}
	return releasetrust.SameMinor(verA, verB)
}

func readAndParseManifest(path string) ([]byte, release.Manifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, release.Manifest{}, fmt.Errorf("read manifest %s: %w", path, err)
	}
	m, err := release.ParseManifest(raw)
	if err != nil {
		return nil, release.Manifest{}, fmt.Errorf("parse manifest %s: %w", path, err)
	}
	return raw, m, nil
}

func evaluateSecurityCheck(from *release.Manifest, to release.Manifest) string {
	if to.Kind != release.KindSecurity {
		return ""
	}
	if from == nil {
		return "PASS (no previous release on channel to compare)"
	}
	if err := to.CheckSecurityAgainst(*from); err != nil {
		return "FAIL: " + err.Error()
	}
	return "PASS"
}

func computeManifestChanges(from *release.Manifest, to release.Manifest) []string {
	var out []string
	if from == nil {
		out = append(out, describeInitialComponents(to.Components)...)
		out = append(out, describeMigrations(nil, to.Migrations)...)
		return out
	}
	out = append(out, diffRequirements(from.Requires, to.Requires)...)
	out = append(out, diffComponents(from.Components, to.Components)...)
	out = append(out, describeMigrations(from.Migrations, to.Migrations)...)
	return out
}

func describeInitialComponents(components []release.Component) []string {
	var out []string
	for _, c := range components {
		if c.Chart != nil {
			out = append(out, fmt.Sprintf("+ component %s (%s/%s) chart %s@%s %s", c.Name, c.Module, c.Namespace, c.Chart.Name, c.Chart.Version, c.Chart.Digest))
		}
		for _, img := range c.Images {
			out = append(out, fmt.Sprintf("+ image %s/%s (%s) %s", c.Name, img.Name, img.Origin, img.Digest))
		}
	}
	return out
}

func diffRequirements(a, b release.Requirements) []string {
	var out []string
	if a.Updater != b.Updater {
		out = append(out, fmt.Sprintf("~ requires.updater: %d -> %d", a.Updater, b.Updater))
	}
	if a.Module != b.Module {
		out = append(out, fmt.Sprintf("~ requires.module: %q -> %q", a.Module, b.Module))
	}
	if a.CRDRevision != b.CRDRevision {
		out = append(out, fmt.Sprintf("~ requires.crd_revision: %d -> %d", a.CRDRevision, b.CRDRevision))
	}
	if a.ConfigSchema != b.ConfigSchema {
		out = append(out, fmt.Sprintf("~ requires.config_schema: %d -> %d", a.ConfigSchema, b.ConfigSchema))
	}
	if a.Kubernetes != b.Kubernetes {
		out = append(out, fmt.Sprintf("~ requires.kubernetes: %q -> %q", a.Kubernetes, b.Kubernetes))
	}
	if a.UpgradeFromSequence != b.UpgradeFromSequence {
		out = append(out, fmt.Sprintf("~ requires.upgrade_from_sequence: %d -> %d", a.UpgradeFromSequence, b.UpgradeFromSequence))
	}
	return out
}

func diffComponents(prev, next []release.Component) []string {
	prevByName := indexComponents(prev)
	nextByName := indexComponents(next)
	var out []string
	for _, c := range next {
		old, ok := prevByName[c.Name]
		if !ok {
			out = append(out, describeInitialComponents([]release.Component{c})...)
			continue
		}
		out = append(out, diffSingleComponent(old, c)...)
	}
	for _, c := range prev {
		if _, ok := nextByName[c.Name]; !ok {
			out = append(out, fmt.Sprintf("- component %s removed", c.Name))
		}
	}
	return out
}

func indexComponents(list []release.Component) map[string]release.Component {
	m := make(map[string]release.Component, len(list))
	for _, c := range list {
		m[c.Name] = c
	}
	return m
}

func diffSingleComponent(old, cur release.Component) []string {
	var out []string
	out = append(out, diffComponentChart(cur.Name, old.Chart, cur.Chart)...)
	out = append(out, diffComponentImages(cur.Name, old.Images, cur.Images)...)
	return out
}

func diffComponentChart(compName string, old, cur *release.Chart) []string {
	switch {
	case old == nil && cur != nil:
		return []string{fmt.Sprintf("+ component %s chart %s@%s %s", compName, cur.Name, cur.Version, cur.Digest)}
	case old != nil && cur == nil:
		return []string{fmt.Sprintf("- component %s chart %s removed", compName, old.Name)}
	case old != nil && *old != *cur:
		return []string{fmt.Sprintf("~ component %s chart %s: %s (%s) -> %s (%s)", compName, cur.Name, old.Version, old.Digest, cur.Version, cur.Digest)}
	default:
		return nil
	}
}

func diffComponentImages(compName string, oldList, curList []release.Image) []string {
	oldImgs := indexImages(oldList)
	curImgs := indexImages(curList)
	var out []string
	for _, img := range curList {
		if line := diffSingleImage(compName, oldImgs, img); line != "" {
			out = append(out, line)
		}
	}
	for _, img := range oldList {
		if _, ok := curImgs[img.Name]; !ok {
			out = append(out, fmt.Sprintf("- image %s/%s removed", compName, img.Name))
		}
	}
	return out
}

func indexImages(list []release.Image) map[string]release.Image {
	m := make(map[string]release.Image, len(list))
	for _, img := range list {
		m[img.Name] = img
	}
	return m
}

func diffSingleImage(compName string, oldImgs map[string]release.Image, img release.Image) string {
	prevImg, ok := oldImgs[img.Name]
	if !ok {
		return fmt.Sprintf("+ image %s/%s (%s) %s", compName, img.Name, img.Origin, img.Digest)
	}
	if prevImg.Digest != img.Digest {
		return fmt.Sprintf("~ image %s/%s (%s): %s -> %s", compName, img.Name, img.Origin, prevImg.Digest, img.Digest)
	}
	return ""
}

func describeMigrations(prev, next []release.Migration) []string {
	prevIDs := make(map[string]struct{}, len(prev))
	for _, m := range prev {
		prevIDs[m.ID] = struct{}{}
	}
	var out []string
	for _, m := range next {
		if _, exists := prevIDs[m.ID]; !exists {
			out = append(out, fmt.Sprintf("+ migration %s component=%s class=%s job=%s", m.ID, m.Component, m.Class, m.Job))
		}
	}
	return out
}

func inspectEvidence(m release.Manifest, pinnedDigests map[release.Digest]struct{}) ([]string, []string) {
	var lines, warnings []string
	for _, c := range m.Components {
		for _, img := range c.Images {
			line, warn := inspectImageEvidence(c.Name, img, pinnedDigests)
			lines = append(lines, line)
			if warn != "" {
				warnings = append(warnings, warn)
			}
		}
	}
	for _, mig := range m.Migrations {
		if mig.Class == release.MigrationIrreversible {
			warnings = append(warnings, fmt.Sprintf("migration %s (%s) is irreversible", mig.ID, mig.Component))
		}
	}
	return lines, warnings
}

func inspectImageEvidence(comp string, img release.Image, pinnedDigests map[release.Digest]struct{}) (string, string) {
	if img.Origin == release.OriginFirstParty {
		return inspectFirstPartyImage(comp, img)
	}
	return inspectThirdPartyImage(comp, img, pinnedDigests)
}

func inspectFirstPartyImage(comp string, img release.Image) (string, string) {
	prov := string(img.Provenance)
	sbom := string(img.SBOM)
	var warn string
	if prov == "" {
		prov = "MISSING"
		warn = fmt.Sprintf("first-party image %s/%s has no CI provenance digest", comp, img.Name)
	}
	if sbom == "" {
		sbom = "none"
	}
	return fmt.Sprintf("[first-party] %s/%s digest=%s provenance=%s sbom=%s", comp, img.Name, img.Digest, prov, sbom), warn
}

func inspectThirdPartyImage(comp string, img release.Image, pinnedDigests map[release.Digest]struct{}) (string, string) {
	pinStatus := "not-checked"
	var warn string
	if pinnedDigests != nil {
		if _, ok := pinnedDigests[img.Digest]; ok {
			pinStatus = "matches-chart-values"
		} else {
			pinStatus = "UNPINNED-IN-CHARTS"
			warn = fmt.Sprintf("third-party image %s/%s digest %s not found in chart values", comp, img.Name, img.Digest)
		}
	}
	return fmt.Sprintf("[third-party] %s/%s upstream=%s digest=%s chart-pin=%s", comp, img.Name, img.Upstream, img.Digest, pinStatus), warn
}

func collectChartPinnedDigests(rootDir string) (map[release.Digest]struct{}, error) {
	if strings.TrimSpace(rootDir) == "" {
		return nil, nil
	}
	if _, err := os.Stat(rootDir); err != nil {
		return nil, fmt.Errorf("chart values directory %s: %w", rootDir, err)
	}
	found := make(map[release.Digest]struct{})
	scanned := 0
	for _, sub := range []string{"charts", filepath.Join("deployments", "common")} {
		ok, err := scanYAMLDirDigests(filepath.Join(rootDir, sub), found)
		if err != nil {
			return nil, err
		}
		if ok {
			scanned++
		}
	}
	if scanned == 0 {
		return nil, fmt.Errorf("chart values directory %s has neither charts/ nor deployments/common/", rootDir)
	}
	return found, nil
}

func scanYAMLDirDigests(dir string, found map[release.Digest]struct{}) (bool, error) {
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		return scanYAMLFileDigests(path, d, walkErr, found)
	})
	return true, err
}

func scanYAMLFileDigests(path string, d fs.DirEntry, walkErr error, found map[release.Digest]struct{}) error {
	if walkErr != nil || d.IsDir() || (!strings.HasSuffix(d.Name(), ".yaml") && !strings.HasSuffix(d.Name(), ".yml")) {
		return walkErr
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for _, match := range digestRefPattern.FindAllString(string(raw), -1) {
		found[release.Digest(match)] = struct{}{}
	}
	return nil
}
