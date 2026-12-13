package releasecli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
)

func TestDiffShowsProvenanceSecurityAndChartPins(t *testing.T) {
	dir := t.TempDir()
	raw1 := sampleManifestBytes(t, "1.4.0", 10, release.KindFeature, "1111111111111111111111111111111111111111111111111111111111111111")
	raw2 := sampleManifestBytes(t, "1.4.1", 11, release.KindSecurity, "2222222222222222222222222222222222222222222222222222222222222222")

	p1 := filepath.Join(dir, "1.4.0.json")
	p2 := filepath.Join(dir, "1.4.1.json")
	if err := os.WriteFile(p1, raw1, 0o600); err != nil {
		t.Fatalf("write p1: %v", err)
	}
	if err := os.WriteFile(p2, raw2, 0o600); err != nil {
		t.Fatalf("write p2: %v", err)
	}

	chartsDir := filepath.Join(dir, "charts", "demo")
	if err := os.MkdirAll(chartsDir, 0o750); err != nil {
		t.Fatalf("mkdir charts: %v", err)
	}
	if err := os.WriteFile(filepath.Join(chartsDir, "values.yaml"), []byte("image: trinodb/trino@sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\n"), 0o600); err != nil {
		t.Fatalf("write values.yaml: %v", err)
	}

	report, err := DiffReleases(DiffOptions{
		FromPath:       p1,
		ToPath:         p2,
		ChartValuesDir: dir,
	})
	if err != nil {
		t.Fatalf("DiffReleases: %v", err)
	}
	out := report.Format()
	for _, want := range []string{
		"1.4.0 (seq 10) -> 1.4.1 (seq 11, channel stable, kind security)",
		"Security release check: PASS",
		"provenance=sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"chart-pin=matches-chart-values",
		"~ image issuer/issuer",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("diff output missing %q:\n%s", want, out)
		}
	}
	if len(report.Warnings) != 0 {
		t.Fatalf("expected no warnings, got %v", report.Warnings)
	}
}

func TestDiffFlagsMissingProvenanceUnpinnedDigestAndIrreversibleMigration(t *testing.T) {
	dir := t.TempDir()
	raw := sampleManifestBytes(t, "1.5.0", 20, release.KindFeature, "3333333333333333333333333333333333333333333333333333333333333333")
	var m release.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	m.Components[0].Images[0].Provenance = ""
	m.Migrations = []release.Migration{
		{ID: "storage-0001", Component: "issuer", Job: "migrate", Class: release.MigrationIrreversible},
	}
	modRaw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	p := filepath.Join(dir, "1.5.0.json")
	if err := os.WriteFile(p, modRaw, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	chartsDir := filepath.Join(dir, "charts", "demo")
	if err := os.MkdirAll(chartsDir, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(chartsDir, "values.yaml"), []byte("image: other@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\n"), 0o600); err != nil {
		t.Fatalf("write values: %v", err)
	}

	report, err := DiffReleases(DiffOptions{ToPath: p, ChartValuesDir: dir})
	if err != nil {
		t.Fatalf("DiffReleases: %v", err)
	}
	out := report.Format()
	for _, want := range []string{
		"provenance=MISSING",
		"UNPINNED-IN-CHARTS",
		"irreversible",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected warning %q in:\n%s", want, out)
		}
	}
}

func TestDiffAgainstRepo(t *testing.T) {
	f := newStagingFixture(t)
	initSignedStagingRepo(t, f)
	t1, _ := f.opener.OpenSigner(f.targSpecs[0])
	t2, _ := f.opener.OpenSigner(f.targSpecs[1])
	defer func() { _ = t1.Close(); _ = t2.Close() }()

	raw1 := sampleManifestBytes(t, "1.4.0", 10, release.KindFeature, "1111111111111111111111111111111111111111111111111111111111111111")
	if _, err := AddRelease(context.Background(), AddReleaseOptions{
		RepoDir:      f.repoDir,
		RawManifest:  raw1,
		SigsumSubmit: f.sigsumLog,
		SigsumSigner: f.sigsumLog.submitSigner,
		Signers:      []Signer{t1, t2},
		Now:          f.now,
	}); err != nil {
		t.Fatalf("AddRelease 1.4.0: %v", err)
	}

	raw2 := sampleManifestBytes(t, "1.4.1", 11, release.KindSecurity, "2222222222222222222222222222222222222222222222222222222222222222")
	candPath := filepath.Join(t.TempDir(), "1.4.1.json")
	if err := os.WriteFile(candPath, raw2, 0o600); err != nil {
		t.Fatalf("write cand: %v", err)
	}
	report, err := DiffReleases(DiffOptions{RepoDir: f.repoDir, ManifestPath: candPath})
	if err != nil {
		t.Fatalf("DiffReleases candidate: %v", err)
	}
	if report.From == nil || report.From.Version != "1.4.0" || report.To.Version != "1.4.1" {
		t.Fatalf("unexpected repo diff: %+v", report)
	}
}
