package releasecli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
)

func chainRelease(version string, sequence, upgradeFrom int64) listedRelease {
	return listedRelease{
		digest: release.DigestBytes([]byte(version)),
		manifest: release.Manifest{
			Version:  version,
			Sequence: sequence,
			Channel:  release.ChannelStable,
			Requires: release.Requirements{UpgradeFromSequence: upgradeFrom},
		},
	}
}

func onBeta(r listedRelease) listedRelease {
	r.manifest.Channel = release.ChannelBeta
	return r
}

func migratingFrom(version string, r listedRelease) listedRelease {
	r.manifest.Migrations = []release.Migration{{RequiresFromVersion: version}}
	return r
}

func TestStrandedByRevoking(t *testing.T) {
	cases := map[string]struct {
		listed         []listedRelease
		revokedEarlier []string
		revoke         string
		want           []string
	}{
		"nothing needs it": {
			listed: []listedRelease{chainRelease("1.0.0", 1, 0), chainRelease("1.0.1", 2, 0), chainRelease("1.0.2", 3, 0)},
			revoke: "1.0.1",
		},
		"the only release with the needed sequence": {
			listed: []listedRelease{chainRelease("1.0.0", 1, 0), chainRelease("1.0.1", 2, 0), chainRelease("1.0.2", 3, 2)},
			revoke: "1.0.1",
			want:   []string{"1.0.2"},
		},
		"the only release with the version a migration needs": {
			listed: []listedRelease{chainRelease("1.0.0", 1, 0), chainRelease("1.0.1", 2, 0), migratingFrom("1.0.1", chainRelease("1.0.2", 3, 0))},
			revoke: "1.0.1",
			want:   []string{"1.0.2"},
		},
		"a release behind a stranded one": {
			listed: []listedRelease{chainRelease("1.0.0", 1, 0), chainRelease("1.0.3", 4, 3), chainRelease("1.0.2", 3, 2), chainRelease("1.0.1", 2, 0)},
			revoke: "1.0.1",
			want:   []string{"1.0.2", "1.0.3"},
		},
		"another release still leads there": {
			listed: []listedRelease{chainRelease("1.0.0", 1, 0), chainRelease("1.0.1", 2, 0), chainRelease("1.0.2", 3, 0), chainRelease("1.0.3", 4, 2)},
			revoke: "1.0.1",
		},
		"a newer replacement takes installs past it": {
			listed: []listedRelease{chainRelease("1.0.0", 1, 0), chainRelease("1.0.1", 2, 0), chainRelease("1.0.2", 3, 2), chainRelease("1.0.3", 4, 0)},
			revoke: "1.0.1",
		},
		"a replacement that needs the revoked release too": {
			listed: []listedRelease{chainRelease("1.0.0", 1, 0), chainRelease("1.0.1", 2, 0), chainRelease("1.0.2", 3, 2), chainRelease("1.0.3", 4, 2)},
			revoke: "1.0.1",
			want:   []string{"1.0.2", "1.0.3"},
		},
		"a later patch of an older minor is no replacement": {
			listed: []listedRelease{chainRelease("1.0.0", 1, 0), chainRelease("1.0.1", 2, 0), chainRelease("1.1.0", 3, 2), chainRelease("1.0.2", 4, 0)},
			revoke: "1.0.1",
			want:   []string{"1.1.0"},
		},
		"a newer release on another channel is no replacement": {
			listed: []listedRelease{chainRelease("1.0.0", 1, 0), chainRelease("1.0.1", 2, 0), chainRelease("1.0.2", 3, 2), onBeta(chainRelease("1.0.3", 4, 0))},
			revoke: "1.0.1",
			want:   []string{"1.0.2"},
		},
		"stranded before this revocation": {
			listed:         []listedRelease{chainRelease("1.0.0", 1, 0), chainRelease("1.0.1", 2, 0), chainRelease("1.0.2", 3, 2)},
			revokedEarlier: []string{"1.0.1"},
			revoke:         "1.0.0",
		},
		"the other path was revoked before": {
			listed:         []listedRelease{chainRelease("1.0.0", 1, 0), chainRelease("1.0.1", 2, 0), chainRelease("1.0.2", 3, 0), chainRelease("1.0.3", 4, 2)},
			revokedEarlier: []string{"1.0.2"},
			revoke:         "1.0.1",
			want:           []string{"1.0.3"},
		},
		"the dependent is revoked": {
			listed:         []listedRelease{chainRelease("1.0.0", 1, 0), chainRelease("1.0.1", 2, 0), chainRelease("1.0.2", 3, 2)},
			revokedEarlier: []string{"1.0.2"},
			revoke:         "1.0.1",
		},
		"another channel does not lead there": {
			listed: []listedRelease{chainRelease("1.0.0", 1, 0), chainRelease("1.0.1", 2, 0), onBeta(chainRelease("1.0.2", 3, 0)), chainRelease("1.0.3", 4, 2)},
			revoke: "1.0.1",
			want:   []string{"1.0.3"},
		},
		"another channel is not stranded": {
			listed: []listedRelease{onBeta(chainRelease("1.0.0", 1, 0)), chainRelease("1.0.1", 2, 0), onBeta(chainRelease("1.0.2", 3, 1))},
			revoke: "1.0.1",
		},
		"the oldest release, which every install already has or is past": {
			listed: []listedRelease{chainRelease("1.0.0", 1, 0), chainRelease("1.0.1", 2, 1), chainRelease("1.0.2", 3, 2)},
			revoke: "1.0.0",
		},
		"installs on a release revoked before still need it": {
			listed:         []listedRelease{chainRelease("1.0.0", 1, 0), chainRelease("1.0.1", 2, 0), chainRelease("1.0.2", 3, 2)},
			revokedEarlier: []string{"1.0.0"},
			revoke:         "1.0.1",
			want:           []string{"1.0.2"},
		},
		"a release that needs less still leads there": {
			listed: []listedRelease{chainRelease("1.0.0", 1, 0), chainRelease("1.0.1", 2, 0), chainRelease("1.0.2", 3, 1), chainRelease("1.0.3", 4, 2)},
			revoke: "1.0.1",
		},
		"a digest that is not listed": {
			listed: []listedRelease{chainRelease("1.0.1", 2, 0), chainRelease("1.0.2", 3, 2)},
			revoke: "9.9.9",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var next release.RevocationList
			for _, version := range append(tc.revokedEarlier, tc.revoke) {
				next.Revoked = append(next.Revoked, release.Revocation{Digest: release.DigestBytes([]byte(version))})
			}
			var got []string
			for _, r := range strandedByRevoking(release.DigestBytes([]byte(tc.revoke)), tc.listed, next) {
				got = append(got, r.manifest.Version)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("stranded = %v, want %v", got, tc.want)
			}
		})
	}
}

func chainManifest(t *testing.T, version string, sequence, upgradeFrom int64) []byte {
	t.Helper()
	var m release.Manifest
	if err := json.Unmarshal(sampleManifestBytes(t, version, sequence, strings.Repeat("1", 64)), &m); err != nil {
		t.Fatalf("unmarshal sample manifest: %v", err)
	}
	m.Requires.UpgradeFromSequence = upgradeFrom
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return raw
}

func mustAddRelease(t *testing.T, f *stagingFixture, raw []byte) {
	t.Helper()
	if err := addSignedRelease(t, f, raw); err != nil {
		t.Fatalf("add release: %v", err)
	}
}

func runRevoke(f *stagingFixture, extra ...string) (int, string) {
	var stderr bytes.Buffer
	code := RunCLIWithDeps(context.Background(), append([]string{"root", "revoke", "--repo", f.repoDir}, extra...), CLIDeps{
		SignerOpener: f.opener,
		Now:          func() time.Time { return f.now },
		Stdout:       io.Discard,
		Stderr:       &stderr,
	})
	return code, stderr.String()
}

func revokeDigestArgs(digest release.Digest, extra ...string) []string {
	return append([]string{"--digest", string(digest), "--min-replacement-sequence", "9", "--reason", "defect"}, extra...)
}

func readRevocations(t *testing.T, f *stagingFixture) release.RevocationList {
	t.Helper()
	env, _, err := loadRevocationsIfPresent(f.repoDir)
	if err != nil {
		t.Fatalf("load revocations: %v", err)
	}
	return env.Signed
}

func TestRevokeWhenTheRepositoryCannotBeReadNeedsAllowStranded(t *testing.T) {
	cases := map[string]string{
		"manifest":         filepath.Join("targets", "releases", "stable", "1.0.0.json"),
		"targets metadata": filepath.Join("metadata", "1.targets.json"),
	}
	for name, damaged := range cases {
		t.Run(name, func(t *testing.T) {
			f := initMinorLineFixture(t)
			raw := chainManifest(t, "1.0.0", 1, 0)
			mustAddRelease(t, f, raw)
			if err := os.WriteFile(filepath.Join(f.repoDir, damaged), []byte("damaged"), 0o600); err != nil {
				t.Fatalf("damage %s: %v", damaged, err)
			}
			digest := release.DigestBytes(raw)

			code, stderr := runRevoke(f, revokeDigestArgs(digest)...)
			if code != exitFailed || !strings.Contains(stderr, "cannot determine") || !strings.Contains(stderr, "--allow-stranded") {
				t.Fatalf("without the flag: exit %d, stderr %q", code, stderr)
			}
			if readRevocations(t, f).IsRevoked(digest) {
				t.Fatal("refused, but wrote the revocation")
			}

			code, stderr = runRevoke(f, revokeDigestArgs(digest, "--allow-stranded")...)
			if code != exitOK || !strings.Contains(stderr, "warning: could not determine") {
				t.Fatalf("with the flag: exit %d, stderr %q", code, stderr)
			}
			if !readRevocations(t, f).IsRevoked(digest) {
				t.Fatal("the flag did not write the revocation")
			}
		})
	}
}

func TestAllowStrandedWithoutDigestIsAUsageError(t *testing.T) {
	f := initMinorLineFixture(t)
	for _, args := range [][]string{
		{"--allow-stranded"},
		{"--allow-stranded", "--refresh"},
		{"--allow-stranded", "--role", "targets", "--key-id", "abc"},
	} {
		if code, stderr := runRevoke(f, args...); code != exitUsage || !strings.Contains(stderr, "--allow-stranded requires --digest") {
			t.Errorf("root revoke %v: exit %d, stderr %q", args, code, stderr)
		}
	}
}

func TestRevokeInARepositoryWithoutTargetsStrandsNothing(t *testing.T) {
	f := initMinorLineFixture(t)
	if code, stderr := runRevoke(f, revokeDigestArgs(release.DigestBytes([]byte("unlisted")))...); code != exitOK || stderr != "" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
}

func TestAddReleaseWithoutAPathIsRefusedBeforeTheLogSeesIt(t *testing.T) {
	bridge := func(t *testing.T) []byte { return chainManifest(t, "1.0.1", 2, 0) }
	cases := map[string]struct {
		prepare func(*testing.T, *stagingFixture)
		want    error
	}{
		"first release of the repository": {
			prepare: func(*testing.T, *stagingFixture) {},
			want:    ErrStrandedRelease,
		},
		"only an older release is listed": {
			prepare: func(t *testing.T, f *stagingFixture) { mustAddRelease(t, f, chainManifest(t, "1.0.0", 1, 0)) },
			want:    ErrStrandedRelease,
		},
		"the release that leads to it has an unsigned revocation": {
			prepare: func(t *testing.T, f *stagingFixture) {
				mustAddRelease(t, f, bridge(t))
				if code, stderr := runRevoke(f, revokeDigestArgs(release.DigestBytes(bridge(t)))...); code != exitOK {
					t.Fatalf("revoke: exit %d: %s", code, stderr)
				}
			},
			want: ErrStrandedRelease,
		},
		"the revocations cannot be read": {
			prepare: func(t *testing.T, f *stagingFixture) {
				mustAddRelease(t, f, bridge(t))
				if err := os.WriteFile(revocationsPath(f.repoDir), []byte("damaged"), 0o600); err != nil {
					t.Fatalf("damage revocations: %v", err)
				}
			},
			want: ErrInvalidRevocation,
		},
		"a listed manifest is missing": {
			prepare: func(t *testing.T, f *stagingFixture) {
				mustAddRelease(t, f, bridge(t))
				if err := os.Remove(filepath.Join(targetsDir(f.repoDir), "releases", "stable", "1.0.1.json")); err != nil {
					t.Fatalf("remove manifest: %v", err)
				}
			},
			want: os.ErrNotExist,
		},
		"a listed release leads to it": {
			prepare: func(t *testing.T, f *stagingFixture) { mustAddRelease(t, f, bridge(t)) },
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := initMinorLineFixture(t)
			tc.prepare(t, f)
			logged := f.sigsumLog.tree.Size()
			err := addSignedRelease(t, f, chainManifest(t, "1.0.2", 3, 2))
			if !errors.Is(err, tc.want) {
				t.Fatalf("AddRelease = %v, want %v", err, tc.want)
			}
			if submitted := f.sigsumLog.tree.Size() != logged; submitted != (tc.want == nil) {
				t.Errorf("submitted to the log = %v after AddRelease = %v", submitted, err)
			}
			_, statErr := os.Stat(filepath.Join(targetsDir(f.repoDir), "releases", "stable", "1.0.2.json"))
			if written := statErr == nil; written != (tc.want == nil) {
				t.Errorf("manifest written = %v after AddRelease = %v", written, err)
			}
		})
	}
}
