package releasecli

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"github.com/allodium-co/contract/release"
)

const revocationsTestImage = "1111111111111111111111111111111111111111111111111111111111111111"

func publishedRepoForRevocationsTest(t *testing.T) *stagingFixture {
	t.Helper()
	f := newStagingFixture(t)
	initSignedStagingRepo(t, f)
	addSampleReleaseForHoldsTest(t, f, "1.4.0", 10, revocationsTestImage)
	signOnlineRoles(t, f, f.now)
	return f
}

func refreshRevocationsForTest(t *testing.T, f *stagingFixture, rootSpecs []string) {
	t.Helper()
	if _, err := RefreshRevocations(f.repoDir, 0, openSignersFromSpecs(t, f.opener, rootSpecs), f.now); err != nil {
		t.Fatalf("RefreshRevocations: %v", err)
	}
}

func readRepoFileForTest(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return raw
}

func writeRepoFileForTest(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := writeRepoFile(path, raw); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func revokeForTest(t *testing.T, f *stagingFixture, digestChar string) {
	t.Helper()
	_, err := RevokeRelease(RevokeReleaseOptions{
		RepoDir: f.repoDir, Digest: release.Digest("sha256:" + strings.Repeat(digestChar, 64)),
		MinReplacementSequence: 11, Reason: "defect", Signers: openSignersFromSpecs(t, f.opener, f.rootSpecs[:2]), Now: f.now,
	})
	if err != nil {
		t.Fatalf("RevokeRelease: %v", err)
	}
}

func addWhitespaceForTest(t *testing.T, path string) {
	t.Helper()
	writeRepoFileForTest(t, path, append(readRepoFileForTest(t, path), '\n'))
}

func removeForTest(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove %s: %v", path, err)
	}
}

func signOnlineRole(t *testing.T, f *stagingFixture, role, spec string, now time.Time) error {
	t.Helper()
	signer := openSignersFromSpecs(t, f.opener, []string{spec})[0]
	_, err := SignRole(SignRoleOptions{RepoDir: f.repoDir, Role: role, Signer: signer, Now: now})
	return err
}

func assertRefusal(t *testing.T, err, want error, message string) {
	t.Helper()
	if !errors.Is(err, want) || !strings.Contains(err.Error(), message) {
		t.Fatalf("got %v, want %q mentioning %q", err, want, message)
	}
}

func TestSignSnapshotListsAndCopiesTheRevocationListUnderItsOwnVersion(t *testing.T) {
	f := publishedRepoForRevocationsTest(t)
	refreshRevocationsForTest(t, f, f.rootSpecs[:2])
	refreshRevocationsForTest(t, f, f.rootSpecs[:2])
	signOnlineRoles(t, f, f.now)

	snap, _, err := loadLatestSnapshotWithBytes(f.repoDir)
	if err != nil {
		t.Fatalf("load snapshot: %v", err)
	}
	if snap.Signed.Version != 2 {
		t.Fatalf("snapshot version = %d, want 2", snap.Signed.Version)
	}
	want := readRepoFileForTest(t, revocationsPath(f.repoDir))
	wantSum := sha256.Sum256(want)
	listed := snap.Signed.Meta["revocations.json"]
	if listed == nil || listed.Version != 3 || listed.Length != int64(len(want)) || !bytes.Equal(listed.Hashes["sha256"], wantSum[:]) {
		t.Fatalf("snapshot lists %+v, want v3 with length %d and sha256 %x", listed, len(want), wantSum)
	}
	if got := readRepoFileForTest(t, filepath.Join(metadataDir(f.repoDir), "3.revocations.json")); !bytes.Equal(got, want) {
		t.Fatalf("3.revocations.json = %q, want %q", got, want)
	}
	if _, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now}); err != nil {
		t.Fatalf("VerifyRepo: %v", err)
	}
}

func TestSignSnapshotRefusesARevocationListClientsWouldRefuse(t *testing.T) {
	tests := []struct {
		name    string
		now     func(*stagingFixture) time.Time
		want    error
		message string
		breakIt func(*testing.T, *stagingFixture)
	}{
		{
			name: "missing", want: ErrInvalidRevocation, message: "revocations.json is missing",
			breakIt: func(t *testing.T, f *stagingFixture) { removeForTest(t, revocationsPath(f.repoDir)) },
		},
		{
			name: "malformed", want: ErrInvalidRevocation, message: "invalid revocation envelope",
			breakIt: func(t *testing.T, f *stagingFixture) {
				writeRepoFileForTest(t, revocationsPath(f.repoDir), []byte(`{"signed":`))
			},
		},
		{
			name: "expired", want: ErrInvalidRevocation, message: "expired",
			now:     func(f *stagingFixture) time.Time { return f.now.AddDate(0, 0, DefaultRevocationExpiryDays+1) },
			breakIt: func(*testing.T, *stagingFixture) {},
		},
		{
			name: "half signed", want: ErrInvalidRevocation, message: "insufficient valid signatures: got 1, need 2",
			breakIt: func(t *testing.T, f *stagingFixture) { refreshRevocationsForTest(t, f, f.rootSpecs[:1]) },
		},
		{
			name: "older than the latest snapshot lists", want: ErrInvalidRevocation,
			message: "revocations.json v1 is older than the v2 that snapshot v2 lists",
			breakIt: func(t *testing.T, f *stagingFixture) {
				older := readRepoFileForTest(t, revocationsPath(f.repoDir))
				refreshRevocationsForTest(t, f, f.rootSpecs[:2])
				signOnlineRoles(t, f, f.now)
				writeRepoFileForTest(t, revocationsPath(f.repoDir), older)
			},
		},
		{
			name: "other content under the version the latest snapshot lists", want: ErrInvalidRevocation,
			message: "revocations.json v2 is not shown to have the content of the v2 that snapshot v2 lists",
			breakIt: func(t *testing.T, f *stagingFixture) {
				older := readRepoFileForTest(t, revocationsPath(f.repoDir))
				refreshRevocationsForTest(t, f, f.rootSpecs[:2])
				signOnlineRoles(t, f, f.now)
				writeRepoFileForTest(t, revocationsPath(f.repoDir), older)
				revokeForTest(t, f, "b")
			},
		},
		{
			name: "other signatures while the published copy is gone", want: ErrInvalidRevocation,
			message: "revocations.json v1 is not shown to have the content of the v1",
			breakIt: func(t *testing.T, f *stagingFixture) {
				addWhitespaceForTest(t, revocationsPath(f.repoDir))
				removeForTest(t, versionedRevocationsPath(f.repoDir, 1))
			},
		},
		{
			name: "other signatures while the published copy is altered", want: ErrInvalidRevocation,
			message: "revocations.json v1 is not shown to have the content of the v1",
			breakIt: func(t *testing.T, f *stagingFixture) {
				addWhitespaceForTest(t, revocationsPath(f.repoDir))
				addWhitespaceForTest(t, versionedRevocationsPath(f.repoDir, 1))
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := publishedRepoForRevocationsTest(t)
			tt.breakIt(t, f)
			now := f.now
			if tt.now != nil {
				now = tt.now(f)
			}
			before := repoFiles(t, f.repoDir)

			assertRefusal(t, signOnlineRole(t, f, metadata.SNAPSHOT, f.snapFile, now), tt.want, tt.message)
			assertRepoFilesUnchanged(t, before, repoFiles(t, f.repoDir))
		})
	}
}

func TestSignSnapshotRefusesWhenTheLatestSnapshotCannotShowWhichListClientsHold(t *testing.T) {
	f := publishedRepoForRevocationsTest(t)
	writeRepoFileForTest(t, filepath.Join(metadataDir(f.repoDir), "2.snapshot.json"), []byte(`{"signed":`))
	before := repoFiles(t, f.repoDir)

	err := signOnlineRole(t, f, metadata.SNAPSHOT, f.snapFile, f.now)
	if err == nil || !strings.Contains(err.Error(), "read the latest snapshot, 2.snapshot.json") {
		t.Fatalf("got %v, want a refusal to read the latest snapshot", err)
	}
	assertRepoFilesUnchanged(t, before, repoFiles(t, f.repoDir))
}

func TestSignTimestampRefusesUntilASnapshotCoversTheCurrentRevocationList(t *testing.T) {
	tests := []struct {
		name    string
		want    error
		message string
		breakIt func(*testing.T, *stagingFixture)
	}{
		{
			name: "snapshot lists an older version", want: ErrRevocationsNotCovered,
			message: "revocations.json v2 is not covered by snapshot v1, which lists v1; sign a new snapshot first",
			breakIt: func(t *testing.T, f *stagingFixture) { refreshRevocationsForTest(t, f, f.rootSpecs[:2]) },
		},
		{
			name: "snapshot lists no list", want: ErrRevocationsNotCovered,
			message: "revocations.json v1 is not covered by snapshot v2, which lists no revocations.json; sign a new snapshot first",
			breakIt: func(t *testing.T, f *stagingFixture) {
				resignCustomSnapshotAndTimestamp(t, f, func(s *metadata.Metadata[metadata.SnapshotType]) {
					delete(s.Signed.Meta, RevocationsMetaKey)
				})
			},
		},
		{
			name: "same version with another length", want: ErrRevocationsNotCovered, message: "length mismatch",
			breakIt: func(t *testing.T, f *stagingFixture) {
				path := revocationsPath(f.repoDir)
				writeRepoFileForTest(t, path, append(readRepoFileForTest(t, path), '\n'))
			},
		},
		{
			name: "same version and length with other bytes", want: ErrRevocationsNotCovered, message: "sha256 mismatch",
			breakIt: func(t *testing.T, f *stagingFixture) {
				path := revocationsPath(f.repoDir)
				raw := readRepoFileForTest(t, path)
				raw[len(raw)-1] = ' '
				writeRepoFileForTest(t, path, raw)
			},
		},
		{
			name: "published copy is missing", want: ErrRevocationsNotCovered, message: "signing a new snapshot writes the copy again",
			breakIt: func(t *testing.T, f *stagingFixture) { removeForTest(t, versionedRevocationsPath(f.repoDir, 1)) },
		},
		{
			name: "list is missing", want: ErrInvalidRevocation, message: "revocations.json is missing",
			breakIt: func(t *testing.T, f *stagingFixture) { removeForTest(t, revocationsPath(f.repoDir)) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := publishedRepoForRevocationsTest(t)
			tt.breakIt(t, f)
			before := repoFiles(t, f.repoDir)

			assertRefusal(t, signOnlineRole(t, f, metadata.TIMESTAMP, f.tsFile, f.now), tt.want, tt.message)
			assertRepoFilesUnchanged(t, before, repoFiles(t, f.repoDir))
		})
	}
}

func TestOnlineRolesRefuseAnUnauthorizedKeyBeforeReadingTheRevocationList(t *testing.T) {
	f := publishedRepoForRevocationsTest(t)
	removeForTest(t, revocationsPath(f.repoDir))

	assertRefusal(t, signOnlineRole(t, f, metadata.SNAPSHOT, f.tsFile, f.now), ErrUnauthorizedKey, "snapshot")
	assertRefusal(t, signOnlineRole(t, f, metadata.TIMESTAMP, f.snapFile, f.now), ErrUnauthorizedKey, "timestamp")
}

func TestVerifyRepoRefusesARevocationListTheSnapshotDoesNotCover(t *testing.T) {
	relist := func(change func(*metadata.MetaFiles)) func(*testing.T, *stagingFixture) {
		return func(t *testing.T, f *stagingFixture) {
			resignCustomSnapshotAndTimestamp(t, f, func(s *metadata.Metadata[metadata.SnapshotType]) {
				s.Signed.Meta[HoldsIndexMetaKey] = metaFilesForBytes(s.Signed.Version, []byte(`{"schema":1,"holds":{}}`))
				change(s.Signed.Meta[RevocationsMetaKey])
			})
		}
	}
	versionedCopy := func(f *stagingFixture) string { return versionedRevocationsPath(f.repoDir, 1) }
	tests := []struct {
		name    string
		message string
		breakIt func(*testing.T, *stagingFixture)
	}{
		{"snapshot lists none", "snapshot metadata missing revocations.json entry", func(t *testing.T, f *stagingFixture) {
			resignCustomSnapshotAndTimestamp(t, f, func(s *metadata.Metadata[metadata.SnapshotType]) {
				delete(s.Signed.Meta, RevocationsMetaKey)
			})
		}},
		{"entry names another version", "which lists v7", relist(func(m *metadata.MetaFiles) { m.Version = 7 })},
		{"entry has no length", "length must be positive, got 0", relist(func(m *metadata.MetaFiles) { m.Length = 0 })},
		{"entry has a short hash", "missing valid sha256 hash", relist(func(m *metadata.MetaFiles) {
			m.Hashes = metadata.Hashes{"sha256": metadata.HexBytes{1, 2, 3}}
		})},
		{"newer list without a new snapshot", "v2 is not covered by snapshot v1, which lists v1", func(t *testing.T, f *stagingFixture) {
			refreshRevocationsForTest(t, f, f.rootSpecs[:2])
		}},
		{"versioned copy is missing", "read 1.revocations.json", func(t *testing.T, f *stagingFixture) {
			removeForTest(t, versionedCopy(f))
		}},
		{"versioned copy has another length", "1.revocations.json length mismatch", func(t *testing.T, f *stagingFixture) {
			writeRepoFileForTest(t, versionedCopy(f), []byte("{}"))
		}},
		{"versioned copy has other bytes", "1.revocations.json sha256 mismatch", func(t *testing.T, f *stagingFixture) {
			raw := readRepoFileForTest(t, versionedCopy(f))
			raw[len(raw)-1] = ' '
			writeRepoFileForTest(t, versionedCopy(f), raw)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := publishedRepoForRevocationsTest(t)
			tt.breakIt(t, f)
			_, err := VerifyRepo(VerifyOptions{RepoDir: f.repoDir, Now: f.now})
			assertRefusal(t, err, ErrRevocationsNotCovered, tt.message)
		})
	}
}

func TestCLISaysARevocationListReachesInstallsOnlyThroughSnapshotAndTimestamp(t *testing.T) {
	f := publishedRepoForRevocationsTest(t)
	deps := CLIDeps{SignerOpener: f.opener, Now: func() time.Time { return f.now }}
	const hint = "The list reaches installs only after `allodium-release sign snapshot` and then `allodium-release sign timestamp`.\n"
	digest := "sha256:" + strings.Repeat("a", 64)

	commands := []struct {
		args     []string
		wantHint bool
	}{
		{[]string{"root", "revoke", "--digest", digest, "--reason", "defect", "--min-replacement-sequence", "11", "--sign-key", f.rootSpecs[0]}, true},
		{[]string{"sign", "revocations", "--key", f.rootSpecs[1]}, true},
		{[]string{"root", "revoke", "--refresh", "--sign-key", f.rootSpecs[0], "--sign-key", f.rootSpecs[1]}, true},
		{[]string{"sign", "snapshot", "--key", f.snapFile}, false},
		{[]string{"sign", "timestamp", "--key", f.tsFile}, false},
	}
	for _, c := range commands {
		code, out, errOut := runCLIForTest(t, deps, append(c.args, "--repo", f.repoDir)...)
		name := fmt.Sprintf("%s %s", c.args[0], c.args[1])
		if code != exitOK {
			t.Fatalf("%s: code=%d err=%q", name, code, errOut)
		}
		if strings.HasSuffix(out, hint) != c.wantHint {
			t.Fatalf("%s: out=%q, want hint=%t", name, out, c.wantHint)
		}
	}
}

func TestRepoFilesAreReplacedWholeAndReadable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "metadata", "revocations.json")
	for _, want := range []string{"a longer first version", "second"} {
		writeRepoFileForTest(t, path, []byte(want))
		if got := string(readRepoFileForTest(t, path)); got != want {
			t.Fatalf("content = %q, want %q", got, want)
		}
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("mode = %v, err = %v, want 0644", info, err)
	}

	blocked := filepath.Join(dir, "blocked")
	if err := os.MkdirAll(filepath.Join(blocked, "child"), 0o750); err != nil {
		t.Fatalf("make a directory in the way: %v", err)
	}
	if err := writeRepoFile(blocked, []byte("x")); err == nil {
		t.Fatal("replaced a directory, want an error")
	}
	if left, err := filepath.Glob(filepath.Join(dir, ".new-*")); err != nil || len(left) != 0 {
		t.Fatalf("left %v behind, err = %v", left, err)
	}
}
