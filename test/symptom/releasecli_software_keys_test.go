package symptom

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	"github.com/allodium-co/dataplane/internal/releasecli"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

type softwareKeyOperator struct {
	t       *testing.T
	dir     string
	repoDir string
	now     time.Time
}

func newSoftwareKeyOperator(t *testing.T) *softwareKeyOperator {
	t.Helper()
	dir := t.TempDir()
	o := &softwareKeyOperator{
		t:       t,
		dir:     dir,
		repoDir: filepath.Join(dir, "repo"),
		now:     time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC),
	}
	for _, name := range []string{"r1", "r2", "t1", "t2", "online"} {
		o.mustRun("key", "generate-software", "--out", filepath.Join(dir, name+".pem"))
	}
	for version, seq := range map[string]int64{"1.4.0": 10, "1.4.1": 11} {
		raw, err := json.Marshal(sampleManifest(version, seq, release.KindFeature, 1))
		if err != nil {
			t.Fatalf("marshal manifest: %v", err)
		}
		if err := os.WriteFile(o.manifest(version), raw, 0o600); err != nil {
			t.Fatalf("write manifest: %v", err)
		}
	}
	return o
}

func (o *softwareKeyOperator) key(name string) string {
	return "file:" + filepath.Join(o.dir, name+".pem")
}

func (o *softwareKeyOperator) manifest(version string) string {
	return filepath.Join(o.dir, version+".json")
}

func (o *softwareKeyOperator) run(args ...string) (int, string) {
	o.t.Helper()
	var stdout, stderr bytes.Buffer
	code := releasecli.RunCLIWithDeps(context.Background(), args, releasecli.CLIDeps{
		SignerOpener: releasecli.NewDefaultSignerOpener(nil),
		Now:          func() time.Time { return o.now },
		Stdout:       &stdout,
		Stderr:       &stderr,
	})
	return code, stderr.String()
}

func (o *softwareKeyOperator) mustRun(args ...string) {
	o.t.Helper()
	if code, stderr := o.run(args...); code != 0 {
		o.t.Fatalf("allodium-release %s: exit %d: %s", strings.Join(args, " "), code, stderr)
	}
}

func (o *softwareKeyOperator) mustRefuse(wantStderr string, args ...string) {
	o.t.Helper()
	before := o.repoTree()
	code, stderr := o.run(args...)
	if code == 0 {
		o.t.Fatalf("allodium-release %s: succeeded, want a refusal", strings.Join(args, " "))
	}
	if !strings.Contains(stderr, wantStderr) {
		o.t.Fatalf("allodium-release %s: stderr %q does not mention %q", strings.Join(args, " "), stderr, wantStderr)
	}
	if !maps.Equal(before, o.repoTree()) {
		o.t.Fatalf("allodium-release %s: refused, but changed the repository", strings.Join(args, " "))
	}
}

func (o *softwareKeyOperator) repoTree() map[string]string {
	o.t.Helper()
	tree := make(map[string]string)
	repo := os.DirFS(o.repoDir)
	err := fs.WalkDir(repo, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			tree[path] = "directory"
			return nil
		}
		raw, err := fs.ReadFile(repo, path)
		tree[path] = "file:" + string(raw)
		return err
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		o.t.Fatalf("walk %s: %v", o.repoDir, err)
	}
	return tree
}

func (o *softwareKeyOperator) rootInitArgs(extra ...string) []string {
	return append([]string{
		"root", "init", "--repo", o.repoDir,
		"--root-key", o.key("r1"), "--root-key", o.key("r2"),
		"--targets-key", o.key("t1"), "--targets-key", o.key("t2"),
		"--snapshot-key", o.key("online"), "--timestamp-key", o.key("online"),
		"--sigsum-mode", "warn",
		"--sign-key", o.key("r1"), "--sign-key", o.key("r2"),
	}, extra...)
}

func (o *softwareKeyOperator) publishWithSoftwareKeys(environment string) {
	o.t.Helper()
	o.mustRun(o.rootInitArgs("--environment", environment)...)
	o.mustRun("add-release", "--repo", o.repoDir, "--manifest", o.manifest("1.4.0"))
	o.mustRun("sign", "targets", "--repo", o.repoDir, "--key", o.key("t1"))
	o.mustRun("sign", "targets", "--repo", o.repoDir, "--key", o.key("t2"))
	o.mustRun("sign", "snapshot", "--repo", o.repoDir, "--key", o.key("online"))
	o.mustRun("sign", "timestamp", "--repo", o.repoDir, "--key", o.key("online"))
	o.mustRun("verify", "--repo", o.repoDir)
}

func (o *softwareKeyOperator) stripRootEnvironment() {
	o.t.Helper()
	path := filepath.Join(o.repoDir, "metadata", "1.root.json")
	root, err := metadata.Root().FromFile(path)
	if err != nil {
		o.t.Fatalf("load root: %v", err)
	}
	if !releasetrust.HasRootEnvironmentMarker(&root.Signed) {
		o.t.Fatal("root init did not mark the root")
	}
	delete(root.Signed.UnrecognizedFields, releasetrust.RootEnvironmentExtensionKey)
	if err := root.ToFile(path, true); err != nil {
		o.t.Fatalf("write root: %v", err)
	}
}

func TestReleaseCLIAcceptsSoftwareKeysForEveryRoleOnlyUnderDevAndStagingRoots(t *testing.T) {
	for _, environment := range []string{"staging", "dev"} {
		t.Run(environment, func(t *testing.T) {
			newSoftwareKeyOperator(t).publishWithSoftwareKeys(environment)
		})
	}

	refusing := []struct {
		name       string
		wantStderr string
		mark       func(*softwareKeyOperator)
	}{
		{
			name:       "unmarked",
			wantStderr: "root rotate --environment staging",
			mark:       (*softwareKeyOperator).stripRootEnvironment,
		},
		{
			name:       "production",
			wantStderr: "environment is production",
			mark: func(o *softwareKeyOperator) {
				o.mustRun("root", "rotate", "--repo", o.repoDir, "--environment", "production")
			},
		},
	}
	for _, tt := range refusing {
		t.Run(tt.name, func(t *testing.T) {
			o := newSoftwareKeyOperator(t)
			o.publishWithSoftwareKeys("staging")
			tt.mark(o)

			o.mustRefuse(tt.wantStderr, "sign", "root", "--repo", o.repoDir, "--key", o.key("r1"))
			o.mustRefuse(tt.wantStderr, "sign", "revocations", "--repo", o.repoDir, "--key", o.key("r1"))
			o.mustRefuse(tt.wantStderr, "sign", "targets", "--repo", o.repoDir, "--key", o.key("t1"))
			o.mustRefuse(tt.wantStderr, "sign", "snapshot", "--repo", o.repoDir, "--key", o.key("online"))
			o.mustRefuse(tt.wantStderr, "sign", "timestamp", "--repo", o.repoDir, "--key", o.key("online"))
			o.mustRefuse(tt.wantStderr, "add-release", "--repo", o.repoDir, "--manifest", o.manifest("1.4.1"), "--sign-key", o.key("t1"))
		})
	}
}

func TestReleaseCLIRootInitDefaultsToProductionAndRefusesSoftwareKeys(t *testing.T) {
	o := newSoftwareKeyOperator(t)
	o.mustRefuse("environment is production", o.rootInitArgs()...)
	o.mustRefuse("environment is production", o.rootInitArgs("--environment", "production")...)
	o.mustRefuse("unknown root environment", o.rootInitArgs("--environment", "test")...)
}

func TestReleaseCLIRefusesToLoosenAMarkedRoot(t *testing.T) {
	o := newSoftwareKeyOperator(t)
	o.publishWithSoftwareKeys("staging")
	o.mustRefuse("can only be tightened", "root", "rotate", "--repo", o.repoDir, "--environment", "dev", "--sign-key", o.key("r1"))

	o.mustRun("root", "rotate", "--repo", o.repoDir, "--environment", "production")
	for _, looser := range []string{"staging", "dev"} {
		o.mustRefuse("can only be tightened", "root", "rotate", "--repo", o.repoDir, "--environment", looser, "--sign-key", o.key("r1"))
		o.mustRefuse("can only be tightened", "root", "rotate", "--repo", o.repoDir, "--environment", looser)
	}
}
