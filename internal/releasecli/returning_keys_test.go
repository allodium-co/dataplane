package releasecli

import (
	"crypto/ed25519"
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

func TestDroppingAnOnlineKeyBesideAKeptOneWarns(t *testing.T) {
	t.Parallel()
	newKey := func() *metadata.Key {
		public, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		key, err := metadata.KeyFromPublicKey(public)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	a, b, c := newKey(), newKey(), newKey()
	aliasOfA := &metadata.Key{Type: a.Type, Scheme: a.Scheme, Value: metadata.KeyVal{PublicKey: strings.ToUpper(a.Value.PublicKey)}}
	idOf := func(key *metadata.Key) string {
		id, err := key.ID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	if idOf(a) == idOf(aliasOfA) {
		t.Fatal("control: the alias has the same key ID")
	}
	rootListing := func(version int64, role string, keys []*metadata.Key) *metadata.RootType {
		root := metadata.Root()
		root.Signed.Version = version
		for _, key := range keys {
			if err := root.Signed.AddKey(key, role); err != nil {
				t.Fatal(err)
			}
		}
		return &root.Signed
	}
	tests := map[string]struct {
		before, after, dropped []*metadata.Key
	}{
		"nothing changed":                       {[]*metadata.Key{a, b}, []*metadata.Key{b, a}, nil},
		"a key added":                           {[]*metadata.Key{a}, []*metadata.Key{a, b}, nil},
		"the only key replaced":                 {[]*metadata.Key{a}, []*metadata.Key{b}, nil},
		"every key replaced":                    {[]*metadata.Key{a, b}, []*metadata.Key{c}, nil},
		"one of two IDs of a key removed":       {[]*metadata.Key{a, aliasOfA}, []*metadata.Key{aliasOfA}, nil},
		"one key removed":                       {[]*metadata.Key{a, b}, []*metadata.Key{b}, []*metadata.Key{a}},
		"one key replaced":                      {[]*metadata.Key{a, b}, []*metadata.Key{b, c}, []*metadata.Key{a}},
		"two keys removed":                      {[]*metadata.Key{a, b, c}, []*metadata.Key{c}, []*metadata.Key{a, b}},
		"a key removed and the other ID listed": {[]*metadata.Key{a, b}, []*metadata.Key{aliasOfA}, []*metadata.Key{b}},
	}
	for name, tt := range tests {
		for _, role := range metadata.TOP_LEVEL_ROLE_NAMES {
			t.Run(name+" for "+role, func(t *testing.T) {
				t.Parallel()
				got, err := droppedKeyWarnings(rootListing(2, role, tt.before), rootListing(3, role, tt.after))
				if err != nil {
					t.Fatal(err)
				}
				if len(tt.dropped) == 0 || role == metadata.ROOT || role == metadata.TARGETS {
					if len(got) != 0 {
						t.Errorf("warnings = %q, want none", got)
					}
					return
				}
				if len(got) != 1 {
					t.Fatalf("warnings = %q, want one", got)
				}
				want := []string{"root version 3 drops " + role + " key ", "delete 3.root.json", "replacing every " + role + " key at once"}
				for _, key := range tt.dropped {
					want = append(want, idOf(key))
				}
				for _, part := range want {
					if !strings.Contains(got[0], part) {
						t.Errorf("warning = %q, want %q in it", got[0], part)
					}
				}
				for _, key := range tt.after {
					if strings.Contains(got[0], idOf(key)) {
						t.Errorf("warning = %q names a kept key", got[0])
					}
				}
			})
		}
	}
}

func TestDroppedKeyWarningsNeedReadableKeys(t *testing.T) {
	t.Parallel()
	withUnknownKey := func(role string) *metadata.RootType {
		root := metadata.Root()
		root.Signed.Roles[role].KeyIDs = []string{"unknown"}
		return &root.Signed
	}
	for _, role := range []string{metadata.TIMESTAMP, metadata.SNAPSHOT} {
		readable, unreadable := metadata.Root(), withUnknownKey(role)
		for name, pair := range map[string][2]*metadata.RootType{"before": {unreadable, &readable.Signed}, "after": {&readable.Signed, unreadable}} {
			if _, err := droppedKeyWarnings(pair[0], pair[1]); err == nil || !strings.Contains(err.Error(), role+" key unknown") {
				t.Errorf("%s key unreadable %s the rotation: %v, want it named", role, name, err)
			}
		}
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
