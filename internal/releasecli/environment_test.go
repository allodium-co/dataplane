package releasecli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

const unmarkedRoot = releasetrust.RootEnvironment("")

func newSoftwareKeyFixture(t *testing.T) *stagingFixture {
	t.Helper()
	f := newStagingFixture(t)
	dir := t.TempDir()
	softSpec := func(name string) string {
		path := filepath.Join(dir, name+".pem")
		if _, err := generateAndWriteSoftwareKey(path, ""); err != nil {
			t.Fatalf("generate %s: %v", name, err)
		}
		return "file:" + path
	}
	f.rootSpecs = []string{softSpec("r1"), softSpec("r2")}
	f.targSpecs = []string{softSpec("t1"), softSpec("t2")}
	return f
}

func initOptionsFor(t *testing.T, f *stagingFixture, env releasetrust.RootEnvironment, signers []Signer) RootInitOptions {
	t.Helper()
	sigsumCfg := f.sigsumLog.rootConfig()
	return RootInitOptions{
		RepoDir:            f.repoDir,
		RootKeys:           loadKeysFromSpecs(t, f.opener, f.rootSpecs),
		RootThreshold:      2,
		TargetsKeys:        loadKeysFromSpecs(t, f.opener, f.targSpecs),
		TargetsThreshold:   2,
		SnapshotKeys:       loadKeysFromSpecs(t, f.opener, []string{f.snapFile}),
		SnapshotThreshold:  1,
		TimestampKeys:      loadKeysFromSpecs(t, f.opener, []string{f.tsFile}),
		TimestampThreshold: 1,
		Sigsum:             &sigsumCfg,
		Environment:        env,
		Signers:            signers,
		Now:                f.now,
	}
}

func initRepoMarkedWith(t *testing.T, f *stagingFixture, marker releasetrust.RootEnvironment) {
	t.Helper()
	var signers []Signer
	if marker.AllowsSoftwareKeys() {
		signers = openSignersFromSpecs(t, f.opener, f.rootSpecs)
	}
	if _, err := InitRoot(initOptionsFor(t, f, marker, signers)); err != nil {
		t.Fatalf("InitRoot: %v", err)
	}
	if marker != unmarkedRoot {
		return
	}
	editLatestRoot(t, f.repoDir, func(root *metadata.RootType) {
		delete(root.UnrecognizedFields, releasetrust.RootEnvironmentExtensionKey)
	})
}

func editLatestRoot(t *testing.T, repoDir string, edit func(*metadata.RootType)) {
	t.Helper()
	root, err := loadLatestRoot(repoDir)
	if err != nil {
		t.Fatalf("load root: %v", err)
	}
	edit(&root.Signed)
	if _, _, err := writeVersionedMetadata(repoDir, metadata.ROOT, root.Signed.Version, root); err != nil {
		t.Fatalf("write root: %v", err)
	}
}

func latestRootMarker(t *testing.T, repoDir string) any {
	t.Helper()
	root, err := loadLatestRoot(repoDir)
	if err != nil {
		t.Fatalf("load root: %v", err)
	}
	return root.Signed.UnrecognizedFields[releasetrust.RootEnvironmentExtensionKey]
}

func TestInitRootAlwaysStampsTheEnvironment(t *testing.T) {
	for env, want := range map[releasetrust.RootEnvironment]string{
		"":                                     "production",
		releasetrust.RootEnvironmentProduction: "production",
		releasetrust.RootEnvironmentStaging:    "staging",
		releasetrust.RootEnvironmentDev:        "dev",
	} {
		t.Run("environment="+string(env), func(t *testing.T) {
			f := newStagingFixture(t)
			if _, err := InitRoot(initOptionsFor(t, f, env, nil)); err != nil {
				t.Fatalf("InitRoot: %v", err)
			}
			if got := latestRootMarker(t, f.repoDir); got != want {
				t.Fatalf("root marker = %v, want %q", got, want)
			}
		})
	}
}

func TestInitRootWritesNothingWhenRefused(t *testing.T) {
	f := newSoftwareKeyFixture(t)
	software := openSignersFromSpecs(t, f.opener, f.rootSpecs)

	if _, err := InitRoot(initOptionsFor(t, f, "", software)); !errors.Is(err, ErrHardwareSignerRequired) {
		t.Fatalf("InitRoot with software keys and no environment: want ErrHardwareSignerRequired, got %v", err)
	}
	if _, err := InitRoot(initOptionsFor(t, f, "test", software)); err == nil {
		t.Fatal("InitRoot accepted an unknown environment")
	}
	if _, err := os.Stat(f.repoDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused InitRoot left %s behind: %v", f.repoDir, err)
	}
}

func TestEverySigningPathRefusesSoftwareKeysOutsideDevAndStaging(t *testing.T) {
	digest := release.DigestBytes([]byte("held manifest"))
	signRole := func(role string) func(*stagingFixture, Signer) error {
		return func(f *stagingFixture, s Signer) error {
			_, err := SignRole(SignRoleOptions{RepoDir: f.repoDir, Role: role, Signer: s, Now: f.now})
			return err
		}
	}
	rootSpec := func(f *stagingFixture) string { return f.rootSpecs[0] }
	targetsSpec := func(f *stagingFixture) string { return f.targSpecs[0] }
	snapshotSpec := func(f *stagingFixture) string { return f.snapFile }
	timestampSpec := func(f *stagingFixture) string { return f.tsFile }

	paths := []struct {
		name string
		spec func(*stagingFixture) string
		sign func(*stagingFixture, Signer) error
	}{
		{"sign root", rootSpec, signRole(metadata.ROOT)},
		{"sign targets", targetsSpec, signRole(metadata.TARGETS)},
		{"sign snapshot", snapshotSpec, signRole(metadata.SNAPSHOT)},
		{"sign timestamp", timestampSpec, signRole(metadata.TIMESTAMP)},
		{"sign revocations", rootSpec, signRole("revocations")},
		{"refresh revocations", rootSpec, func(f *stagingFixture, s Signer) error {
			_, err := RefreshRevocations(f.repoDir, 0, []Signer{s}, f.now)
			return err
		}},
		{"revoke release", rootSpec, func(f *stagingFixture, s Signer) error {
			_, err := RevokeRelease(RevokeReleaseOptions{
				RepoDir: f.repoDir, Digest: digest, Version: "1.4.0", Sequence: 10,
				MinReplacementSequence: 11, Reason: "defect", Signers: []Signer{s}, Now: f.now,
			})
			return err
		}},
		{"hold with root key", rootSpec, func(f *stagingFixture, s Signer) error {
			_, err := SignHold(HoldOptions{RepoDir: f.repoDir, Digest: digest, Reason: "soak", Signer: s, Now: f.now})
			return err
		}},
		{"hold with targets key", targetsSpec, func(f *stagingFixture, s Signer) error {
			_, err := SignHold(HoldOptions{RepoDir: f.repoDir, Digest: digest, Reason: "soak", Signer: s, Now: f.now})
			return err
		}},
		{"add release", targetsSpec, func(f *stagingFixture, s Signer) error {
			_, err := AddRelease(context.Background(), AddReleaseOptions{
				RepoDir:      f.repoDir,
				RawManifest:  sampleManifestBytes(t, "1.4.1", 11, strings.Repeat("2", 64)),
				SigsumSubmit: f.sigsumLog, SigsumSigner: f.sigsumLog.submitSigner,
				Signers: []Signer{s}, Now: f.now,
			})
			return err
		}},
		{"rotate root", rootSpec, func(f *stagingFixture, s Signer) error {
			_, err := RotateRoot(RootRotateOptions{RepoDir: f.repoDir, Signers: []Signer{s}, Now: f.now})
			return err
		}},
	}
	markers := []struct {
		env     releasetrust.RootEnvironment
		allowed bool
	}{
		{unmarkedRoot, false},
		{releasetrust.RootEnvironmentProduction, false},
		{releasetrust.RootEnvironmentStaging, true},
		{releasetrust.RootEnvironmentDev, true},
	}
	for _, marker := range markers {
		for _, path := range paths {
			t.Run(path.name+" under marker="+string(marker.env), func(t *testing.T) {
				f := newSoftwareKeyFixture(t)
				initRepoMarkedWith(t, f, marker.env)
				writeUnsignedTargetsAndSnapshot(t, f)
				signer := openSignersFromSpecs(t, f.opener, []string{path.spec(f)})[0]

				before := repoFiles(t, f.repoDir)
				err := path.sign(f, signer)
				if marker.allowed {
					if err != nil {
						t.Fatalf("want software key accepted, got %v", err)
					}
					return
				}
				if !errors.Is(err, ErrHardwareSignerRequired) {
					t.Fatalf("want ErrHardwareSignerRequired, got %v", err)
				}
				assertRepoFilesUnchanged(t, before, repoFiles(t, f.repoDir))
			})
		}
	}
}

func writeUnsignedTargetsAndSnapshot(t *testing.T, f *stagingFixture) {
	t.Helper()
	if _, err := AddRelease(context.Background(), AddReleaseOptions{
		RepoDir:      f.repoDir,
		RawManifest:  sampleManifestBytes(t, "1.4.0", 10, strings.Repeat("1", 64)),
		SigsumSubmit: f.sigsumLog,
		SigsumSigner: f.sigsumLog.submitSigner,
		Now:          f.now,
	}); err != nil {
		t.Fatalf("AddRelease unsigned: %v", err)
	}
	list, err := readRevocationsFile(f.repoDir)
	if err != nil {
		t.Fatalf("read revocations: %v", err)
	}
	snap := metadata.Snapshot(f.now.AddDate(0, 0, 1))
	snap.Signed.Meta[RevocationsMetaKey] = metaFilesForBytes(list.version(), list.raw)
	writeRepoFileForTest(t, versionedRevocationsPath(f.repoDir, list.version()), list.raw)
	if _, _, err := writeVersionedMetadata(f.repoDir, metadata.SNAPSHOT, 1, snap); err != nil {
		t.Fatalf("write unsigned snapshot: %v", err)
	}
}

func repoFiles(t *testing.T, repoDir string) map[string]string {
	t.Helper()
	files := make(map[string]string)
	repo := os.DirFS(repoDir)
	err := fs.WalkDir(repo, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		raw, err := fs.ReadFile(repo, path)
		files[path] = string(raw)
		return err
	})
	if err != nil {
		t.Fatalf("walk %s: %v", repoDir, err)
	}
	return files
}

func assertRepoFilesUnchanged(t *testing.T, before, after map[string]string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("repository has %d files, want %d", len(after), len(before))
	}
	for path, want := range before {
		if after[path] != want {
			t.Fatalf("%s changed", path)
		}
	}
}

func TestRefusalNamesTheEffectiveEnvironmentAndHowToMarkAnUnmarkedRoot(t *testing.T) {
	for marker, want := range map[releasetrust.RootEnvironment][]string{
		unmarkedRoot: {
			"no x-allodium-environment marker",
			"counts as production",
			"root rotate --environment staging",
		},
		releasetrust.RootEnvironmentProduction: {"environment is production"},
	} {
		t.Run("marker="+string(marker), func(t *testing.T) {
			f := newSoftwareKeyFixture(t)
			initRepoMarkedWith(t, f, marker)
			signer := openSignersFromSpecs(t, f.opener, f.rootSpecs[:1])[0]
			_, err := SignRole(SignRoleOptions{RepoDir: f.repoDir, Role: metadata.ROOT, Signer: signer, Now: f.now})
			if err == nil {
				t.Fatal("software key accepted")
			}
			for _, fragment := range want {
				if !strings.Contains(err.Error(), fragment) {
					t.Errorf("error %q does not mention %q", err, fragment)
				}
			}
		})
	}
}

func TestRotateRootEnvironment(t *testing.T) {
	const (
		production = releasetrust.RootEnvironmentProduction
		staging    = releasetrust.RootEnvironmentStaging
		dev        = releasetrust.RootEnvironmentDev
	)
	tests := []struct {
		from    releasetrust.RootEnvironment
		to      releasetrust.RootEnvironment
		want    any
		refused bool
	}{
		{from: unmarkedRoot, to: "", want: nil},
		{from: unmarkedRoot, to: production, want: "production"},
		{from: unmarkedRoot, to: staging, want: "staging"},
		{from: unmarkedRoot, to: dev, want: "dev"},
		{from: dev, to: "", want: "dev"},
		{from: dev, to: dev, want: "dev"},
		{from: dev, to: staging, want: "staging"},
		{from: dev, to: production, want: "production"},
		{from: staging, to: "", want: "staging"},
		{from: staging, to: production, want: "production"},
		{from: staging, to: dev, refused: true},
		{from: production, to: "", want: "production"},
		{from: production, to: production, want: "production"},
		{from: production, to: staging, refused: true},
		{from: production, to: dev, refused: true},
	}
	for _, tt := range tests {
		t.Run(string(tt.from)+" to "+string(tt.to), func(t *testing.T) {
			f := newStagingFixture(t)
			initRepoMarkedWith(t, f, tt.from)
			before := repoFiles(t, f.repoDir)
			_, err := RotateRoot(RootRotateOptions{
				RepoDir:     f.repoDir,
				Environment: tt.to,
				Signers:     openSignersFromSpecs(t, f.opener, f.rootSpecs[:2]),
				Now:         f.now,
			})
			if tt.refused {
				if !errors.Is(err, ErrEnvironmentLoosened) {
					t.Fatalf("want ErrEnvironmentLoosened, got %v", err)
				}
				assertRepoFilesUnchanged(t, before, repoFiles(t, f.repoDir))
				return
			}
			if err != nil {
				t.Fatalf("RotateRoot: %v", err)
			}
			if got := latestRootMarker(t, f.repoDir); got != tt.want {
				t.Fatalf("root marker = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRotateRootRefusesUnknownEnvironmentAndInvalidMarker(t *testing.T) {
	f := newStagingFixture(t)
	initRepoMarkedWith(t, f, unmarkedRoot)
	if _, err := RotateRoot(RootRotateOptions{RepoDir: f.repoDir, Environment: "test", Now: f.now}); err == nil {
		t.Fatal("RotateRoot accepted an unknown environment")
	}

	editLatestRoot(t, f.repoDir, func(root *metadata.RootType) {
		root.UnrecognizedFields[releasetrust.RootEnvironmentExtensionKey] = []string{"staging"}
	})
	if _, err := RotateRoot(RootRotateOptions{
		RepoDir: f.repoDir, Environment: releasetrust.RootEnvironmentStaging, Now: f.now,
	}); !errors.Is(err, ErrEnvironmentLoosened) {
		t.Fatalf("invalid marker must count as production: want ErrEnvironmentLoosened, got %v", err)
	}
}

func TestSignRootRefusesAPreparedRootThatLoosensTheEnvironment(t *testing.T) {
	f := newStagingFixture(t)
	initRepoMarkedWith(t, f, releasetrust.RootEnvironmentProduction)
	if _, err := RotateRoot(RootRotateOptions{RepoDir: f.repoDir, Now: f.now}); err != nil {
		t.Fatalf("RotateRoot: %v", err)
	}
	editLatestRoot(t, f.repoDir, func(root *metadata.RootType) {
		root.UnrecognizedFields[releasetrust.RootEnvironmentExtensionKey] = "dev"
	})
	hardware := openSignersFromSpecs(t, f.opener, f.rootSpecs[:1])[0]
	if _, err := SignRole(SignRoleOptions{
		RepoDir: f.repoDir, Role: metadata.ROOT, Signer: hardware, Now: f.now,
	}); !errors.Is(err, ErrEnvironmentLoosened) {
		t.Fatalf("want ErrEnvironmentLoosened, got %v", err)
	}
}
