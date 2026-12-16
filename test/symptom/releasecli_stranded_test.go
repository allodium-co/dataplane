package symptom

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"

	"github.com/allodium-co/dataplane/internal/releasecli"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

type upgradeChainOperator struct {
	*softwareKeyOperator
	digests map[string]release.Digest
}

func newUpgradeChainOperator(t *testing.T) *upgradeChainOperator {
	t.Helper()
	o := &upgradeChainOperator{softwareKeyOperator: newSoftwareKeyOperator(t), digests: map[string]release.Digest{}}
	o.mustRun(o.rootInitArgs("--environment", "staging")...)
	return o
}

func (o *upgradeChainOperator) addArgs(version string, sequence, upgradeFrom int64) []string {
	o.t.Helper()
	m := sampleManifest(version, sequence, releasetrust.UpdaterVersion)
	m.Requires.UpgradeFromSequence = upgradeFrom
	raw, err := json.Marshal(m)
	if err != nil {
		o.t.Fatalf("marshal manifest: %v", err)
	}
	if err := os.WriteFile(o.manifest(version), raw, 0o600); err != nil {
		o.t.Fatalf("write manifest: %v", err)
	}
	o.digests[version] = release.DigestBytes(raw)
	return []string{"add-release", "--repo", o.repoDir, "--manifest", o.manifest(version)}
}

func (o *upgradeChainOperator) revokeArgs(version string, sequence int64, extra ...string) []string {
	return append([]string{
		"root", "revoke", "--repo", o.repoDir, "--digest", string(o.digests[version]), "--version", version,
		"--sequence", strconv.FormatInt(sequence, 10), "--min-replacement-sequence", strconv.FormatInt(sequence+1, 10),
		"--reason", "defect", "--sign-key", o.key("r1"), "--sign-key", o.key("r2"),
	}, extra...)
}

func (o *upgradeChainOperator) mustPrint(wantStdout string, args ...string) {
	o.t.Helper()
	var stdout, stderr bytes.Buffer
	code := releasecli.RunCLIWithDeps(context.Background(), args, releasecli.CLIDeps{
		SignerOpener: releasecli.NewDefaultSignerOpener(nil),
		Now:          func() time.Time { return o.now },
		Stdout:       &stdout,
		Stderr:       &stderr,
	})
	if code != 0 {
		o.t.Fatalf("allodium-release %s: exit %d: %s", strings.Join(args, " "), code, stderr.String())
	}
	if !strings.Contains(stdout.String(), wantStdout) {
		o.t.Fatalf("allodium-release %s: stdout %q does not mention %q", strings.Join(args, " "), stdout.String(), wantStdout)
	}
}

func (o *upgradeChainOperator) assertRevoked(version string) {
	o.t.Helper()
	raw, err := os.ReadFile(filepath.Join(o.repoDir, "revocations.json"))
	if err != nil {
		o.t.Fatalf("read revocations: %v", err)
	}
	if !strings.Contains(string(raw), string(o.digests[version])) {
		o.t.Fatalf("revocations.json does not revoke %s: %s", version, raw)
	}
}

func TestReleaseCLIKeepsAPathToEveryReleaseThatNeedsAnEarlierOne(t *testing.T) {
	withOnlyOnePath := func(t *testing.T) *upgradeChainOperator {
		t.Helper()
		o := newUpgradeChainOperator(t)
		o.mustRun(o.addArgs("1.0.0", 1, 0)...)
		o.mustRun(o.addArgs("1.0.1", 2, 0)...)
		o.mustRun(o.addArgs("1.0.2", 3, 2)...)
		return o
	}

	t.Run("revoking the only release that leads to a newer one is refused", func(t *testing.T) {
		o := withOnlyOnePath(t)
		o.mustRefuse("1.0.2 ("+string(o.digests["1.0.2"])+")", o.revokeArgs("1.0.1", 2)...)
	})

	t.Run("an emergency revocation goes through and names what it strands", func(t *testing.T) {
		o := withOnlyOnePath(t)
		o.mustPrint("1.0.2 ("+string(o.digests["1.0.2"])+")", o.revokeArgs("1.0.1", 2, "--allow-stranded")...)
		o.assertRevoked("1.0.1")
	})

	t.Run("revoking a release is allowed while another leads to the newest", func(t *testing.T) {
		o := newUpgradeChainOperator(t)
		o.mustRun(o.addArgs("1.0.0", 1, 0)...)
		o.mustRun(o.addArgs("1.0.1", 2, 0)...)
		o.mustRun(o.addArgs("1.0.2", 3, 0)...)
		o.mustRun(o.addArgs("1.0.3", 4, 2)...)
		o.mustRun(o.revokeArgs("1.0.1", 2)...)
		o.assertRevoked("1.0.1")
	})

	t.Run("revoking is allowed once a newer release takes installs past the stranded one", func(t *testing.T) {
		o := withOnlyOnePath(t)
		o.mustRun(o.addArgs("1.0.3", 4, 0)...)
		o.mustRun(o.revokeArgs("1.0.1", 2)...)
		o.assertRevoked("1.0.1")
	})

	t.Run("adding a release that no listed release leads to is refused", func(t *testing.T) {
		o := newUpgradeChainOperator(t)
		o.mustRun(o.addArgs("1.0.0", 1, 0)...)
		args := o.addArgs("1.0.2", 3, 2)
		o.mustRefuse("1.0.2 ("+string(o.digests["1.0.2"])+")", args...)
	})
}
