package releasecli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"github.com/allodium-co/dataplane/internal/releasetrust"
)

func TestRotateAndVerifyRefuseARepositoryWithAMissingEarlierRoot(t *testing.T) {
	f := newSoftwareKeyFixture(t)
	initRepoMarkedWith(t, f, releasetrust.RootEnvironmentDev)
	rotate := func() error {
		_, err := RotateRoot(RootRotateOptions{
			RepoDir: f.repoDir, Now: f.now,
			Signers: openSignersFromSpecs(t, f.opener, f.rootSpecs),
		})
		return err
	}
	if err := rotate(); err != nil {
		t.Fatalf("RotateRoot: %v", err)
	}
	if err := os.Remove(filepath.Join(metadataDir(f.repoDir), "1.root.json")); err != nil {
		t.Fatalf("remove first root: %v", err)
	}

	_, verifyErr := VerifyRepo(VerifyOptions{
		RepoDir: f.repoDir, Now: f.now,
		PinnedRootPath: filepath.Join(metadataDir(f.repoDir), "2.root.json"),
	})
	for command, err := range map[string]error{"rotate": rotate(), "verify": verifyErr} {
		if !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "load root version 1") {
			t.Errorf("%s error = %v, want root version 1 reported missing", command, err)
		}
	}
	if latest := latestMetadataVersion(f.repoDir, metadata.ROOT); latest != 2 {
		t.Errorf("latest root version = %d, want 2", latest)
	}
}

func TestReturningKeyCheckFailsOnOnlineKeysItCannotCompare(t *testing.T) {
	const badID = "badkey"
	listBadKey := func(role string, key *metadata.Key) func(*metadata.RootType) {
		return func(root *metadata.RootType) {
			root.Roles[role].KeyIDs = append(root.Roles[role].KeyIDs, badID)
			if key != nil {
				root.Keys[badID] = key
			}
		}
	}
	unparsable := &metadata.Key{Type: metadata.KeyTypeECDSA_SHA2_P256, Scheme: metadata.KeySchemeECDSA_SHA2_P256, Value: metadata.KeyVal{PublicKey: "not a PEM"}}
	tests := []struct {
		name string
		edit func(*metadata.RootType)
		want string
	}{
		{"timestamp key without an entry", listBadKey(metadata.TIMESTAMP, nil), "root version 1: timestamp key badkey: listed for the role but missing"},
		{"snapshot key without an entry", listBadKey(metadata.SNAPSHOT, nil), "root version 1: snapshot key badkey: listed for the role but missing"},
		{"unparsable key", listBadKey(metadata.TIMESTAMP, unparsable), "root version 1: timestamp key badkey: parse public key"},
		{"role missing", func(root *metadata.RootType) { delete(root.Roles, metadata.SNAPSHOT) }, `load root version 1: value error: roles is missing required top-level role "snapshot"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newSoftwareKeyFixture(t)
			initRepoMarkedWith(t, f, releasetrust.RootEnvironmentDev)
			editLatestRoot(t, f.repoDir, tt.edit)

			err := refuseReturningKeysInRepo(f.repoDir)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.want)
			}
			if errors.Is(err, ErrReturningKey) {
				t.Errorf("error = %v, want an unreadable key, not a returning one", err)
			}
		})
	}
}
