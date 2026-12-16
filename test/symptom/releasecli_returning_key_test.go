package symptom

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"github.com/allodium-co/dataplane/internal/releasecli"
)

var onlineRoles = []string{metadata.TIMESTAMP, metadata.SNAPSHOT}

func newPublishedOperatorWithSpareKeys(t *testing.T, spares ...string) *softwareKeyOperator {
	t.Helper()
	o := newSoftwareKeyOperator(t)
	o.publishWithSoftwareKeys("staging")
	for _, name := range spares {
		o.mustRun("key", "generate-software", "--out", filepath.Join(o.dir, name+".pem"))
	}
	return o
}

func (o *softwareKeyOperator) publicKey(name string) (*metadata.Key, string) {
	o.t.Helper()
	key, err := releasecli.NewDefaultSignerOpener(nil).LoadPublicKey(o.key(name))
	if err != nil {
		o.t.Fatalf("load public key %s: %v", name, err)
	}
	return key, o.idOf(key)
}

func (o *softwareKeyOperator) idOf(key *metadata.Key) string {
	o.t.Helper()
	id, err := key.ID()
	if err != nil {
		o.t.Fatalf("key ID: %v", err)
	}
	return id
}

func (o *softwareKeyOperator) addKey(role, name string) []string {
	return []string{"--add-key", role + ":" + o.key(name)}
}

func (o *softwareKeyOperator) swapKey(role, from, to string) []string {
	o.t.Helper()
	_, id := o.publicKey(from)
	return append([]string{"--remove-key", role + ":" + id}, o.addKey(role, to)...)
}

func (o *softwareKeyOperator) rotateArgs(change ...string) []string {
	return append([]string{"root", "rotate", "--repo", o.repoDir}, change...)
}

func (o *softwareKeyOperator) rotateFullySigned(change ...string) {
	o.t.Helper()
	o.mustRun(append(o.rotateArgs(change...), "--sign-key", o.key("r1"), "--sign-key", o.key("r2"))...)
}

func (o *softwareKeyOperator) signOnlineMetadata(snapshotKey, timestampKey string) {
	o.t.Helper()
	o.mustRun("sign", "snapshot", "--repo", o.repoDir, "--key", o.key(snapshotKey))
	o.mustRun("sign", "timestamp", "--repo", o.repoDir, "--key", o.key(timestampKey))
}

func (o *softwareKeyOperator) rootPath(version int64) string {
	return filepath.Join(o.repoDir, "metadata", fmt.Sprintf("%d.root.json", version))
}

func (o *softwareKeyOperator) handWriteNextRoot(signedBy []string, change func(*metadata.RootType)) {
	o.t.Helper()
	root, err := metadata.Root().FromFile(filepath.Join(o.repoDir, "metadata", "root.json"))
	if err != nil {
		o.t.Fatalf("load latest root: %v", err)
	}
	root.Signed.Version++
	change(&root.Signed)
	root.ClearSignatures()
	for _, name := range signedBy {
		signer, err := releasecli.NewDefaultSignerOpener(nil).OpenSigner(o.key(name))
		if err != nil {
			o.t.Fatalf("open %s: %v", name, err)
		}
		sig, err := releasecli.SignCanonical(root.Signed, signer)
		if err != nil {
			o.t.Fatalf("sign root with %s: %v", name, err)
		}
		root.Signatures = append(root.Signatures, sig)
	}
	for _, path := range []string{o.rootPath(root.Signed.Version), filepath.Join(o.repoDir, "metadata", "root.json")} {
		if err := root.ToFile(path, true); err != nil {
			o.t.Fatalf("write root version %d: %v", root.Signed.Version, err)
		}
	}
}

func (o *softwareKeyOperator) handAddKey(role string, key *metadata.Key, signedBy ...string) {
	o.t.Helper()
	o.handWriteNextRoot(signedBy, func(root *metadata.RootType) {
		if err := root.AddKey(key, role); err != nil {
			o.t.Fatalf("add key to %s: %v", role, err)
		}
	})
}

func (o *softwareKeyOperator) handRemoveKey(role, keyID string) {
	o.t.Helper()
	o.handWriteNextRoot([]string{"r1", "r2"}, func(root *metadata.RootType) {
		if err := root.RevokeKey(keyID, role); err != nil {
			o.t.Fatalf("remove key from %s: %v", role, err)
		}
	})
}

func returnedKeyMessage(role, keyID string, returnedIn int) string {
	return fmt.Sprintf("use a new key: %s key %s in root version %d was dropped by root version 2", role, keyID, returnedIn)
}

func TestReleaseCLIRootRotateRefusesToBringBackAReplacedOnlineKey(t *testing.T) {
	for _, role := range onlineRoles {
		for _, rootsInBetween := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s with %d roots in between", role, rootsInBetween), func(t *testing.T) {
				o := newPublishedOperatorWithSpareKeys(t, "fresh")
				_, replacedID := o.publicKey("online")
				o.rotateFullySigned(o.swapKey(role, "online", "fresh")...)
				for range rootsInBetween {
					o.rotateFullySigned("--expires-days", "200")
				}

				refusal := returnedKeyMessage(role, replacedID, 3+rootsInBetween)
				back := o.rotateArgs(o.swapKey(role, "fresh", "online")...)
				o.mustRefuse(refusal, back...)
				o.mustRefuse(refusal, append(slices.Clone(back), "--sign-key", o.key("r1"), "--sign-key", o.key("r2"))...)
				o.mustRefuse(refusal, o.rotateArgs(o.addKey(role, "online")...)...)

				signerThatMayNotSignRoots := o.key("t1")
				o.mustRefuse(refusal, append(slices.Clone(back), "--sign-key", signerThatMayNotSignRoots)...)
			})
		}
	}
}

func TestReleaseCLIRootRotateKeepsAddsAndReplacesOnlineKeys(t *testing.T) {
	tests := []struct {
		name         string
		rotate       func(*softwareKeyOperator)
		snapshotKey  string
		timestampKey string
	}{
		{
			name: "keeping the key twice",
			rotate: func(o *softwareKeyOperator) {
				o.rotateFullySigned("--expires-days", "200")
				o.rotateFullySigned("--expires-days", "300")
			},
			snapshotKey: "online", timestampKey: "online",
		},
		{
			name: "adding a second key next to it",
			rotate: func(o *softwareKeyOperator) {
				o.rotateFullySigned(append(o.addKey(metadata.SNAPSHOT, "fresh"), o.addKey(metadata.TIMESTAMP, "fresh")...)...)
			},
			snapshotKey: "online", timestampKey: "fresh",
		},
		{
			name: "replacing it with a new key every time",
			rotate: func(o *softwareKeyOperator) {
				for _, role := range onlineRoles {
					o.rotateFullySigned(o.swapKey(role, "online", "fresh")...)
					o.rotateFullySigned(o.swapKey(role, "fresh", "fresher")...)
				}
			},
			snapshotKey: "fresher", timestampKey: "fresher",
		},
		{
			name: "giving the snapshot role a key only the timestamp role dropped",
			rotate: func(o *softwareKeyOperator) {
				o.rotateFullySigned(o.swapKey(metadata.TIMESTAMP, "online", "fresh")...)
				o.rotateFullySigned(o.swapKey(metadata.TIMESTAMP, "fresh", "fresher")...)
				o.rotateFullySigned(o.swapKey(metadata.SNAPSHOT, "online", "fresh")...)
			},
			snapshotKey: "fresh", timestampKey: "fresher",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := newPublishedOperatorWithSpareKeys(t, "fresh", "fresher")
			tt.rotate(o)
			o.signOnlineMetadata(tt.snapshotKey, tt.timestampKey)
			o.mustRun("verify", "--repo", o.repoDir)
		})
	}
}

func TestReleaseCLIVerifyRefusesAFullySignedRootChainThatBringsBackAReplacedOnlineKey(t *testing.T) {
	chains := []struct {
		name        string
		bringBack   func(o *softwareKeyOperator, role string) (returnedID string)
		latestRoot  int64
		signingKeys []string
	}{
		{
			name: "the newest root lists the key again",
			bringBack: func(o *softwareKeyOperator, role string) string {
				key, id := o.publicKey("online")
				o.handAddKey(role, key, "r1", "r2")
				return id
			},
			latestRoot:  3,
			signingKeys: []string{"online", "fresh"},
		},
		{
			name: "a later root dropped the key again",
			bringBack: func(o *softwareKeyOperator, role string) string {
				key, id := o.publicKey("online")
				o.handAddKey(role, key, "r1", "r2")
				o.handRemoveKey(role, id)
				return id
			},
			latestRoot:  4,
			signingKeys: []string{"fresh"},
		},
		{
			name: "the key returns under another key ID",
			bringBack: func(o *softwareKeyOperator, role string) string {
				key, replacedID := o.publicKey("online")
				alias := &metadata.Key{Type: metadata.KeyTypeECDSA_SHA2_P256_COMPAT, Scheme: key.Scheme, Value: key.Value}
				aliasID := o.idOf(alias)
				if aliasID == replacedID {
					o.t.Fatal("the other keytype did not change the key ID")
				}
				o.handAddKey(role, alias, "r1", "r2")
				return aliasID
			},
			latestRoot:  3,
			signingKeys: []string{"fresh"},
		},
	}
	for _, chain := range chains {
		for _, role := range onlineRoles {
			for _, signingKey := range chain.signingKeys {
				t.Run(fmt.Sprintf("%s/%s signed with the %s key", chain.name, role, signingKey), func(t *testing.T) {
					o := newPublishedOperatorWithSpareKeys(t, "fresh")
					o.rotateFullySigned(o.swapKey(role, "online", "fresh")...)
					returnedID := chain.bringBack(o, role)
					signWith := map[string]string{metadata.SNAPSHOT: "online", metadata.TIMESTAMP: "online"}
					signWith[role] = signingKey
					o.signOnlineMetadata(signWith[metadata.SNAPSHOT], signWith[metadata.TIMESTAMP])

					refusal := returnedKeyMessage(role, returnedID, 3)
					o.mustRefuse(refusal, "verify", "--repo", o.repoDir)
					o.mustRefuse(refusal, "verify", "--repo", o.repoDir, "--pinned-root", o.rootPath(chain.latestRoot))
				})
			}
		}
	}
}

func TestReleaseCLIRootRotateReplacesAnOnlineKeyThatASignedRootBroughtBack(t *testing.T) {
	for _, role := range onlineRoles {
		t.Run(role, func(t *testing.T) {
			o := newPublishedOperatorWithSpareKeys(t, "fresh", "fresher")
			returned, returnedID := o.publicKey("online")
			o.rotateFullySigned(o.swapKey(role, "online", "fresh")...)
			o.handAddKey(role, returned, "r1", "r2")

			o.mustRefuse(returnedKeyMessage(role, returnedID, 4), o.rotateArgs(o.swapKey(role, "fresh", "fresher")...)...)
			o.rotateFullySigned(o.swapKey(role, "online", "fresher")...)
		})
	}
}

func TestReleaseCLISignRootRefusesTheLastSignatureOnARootThatBringsBackAReplacedOnlineKey(t *testing.T) {
	for _, role := range onlineRoles {
		t.Run(role, func(t *testing.T) {
			o := newPublishedOperatorWithSpareKeys(t, "fresh")
			returned, returnedID := o.publicKey("online")
			o.rotateFullySigned(o.swapKey(role, "online", "fresh")...)
			o.handAddKey(role, returned, "r1")

			o.mustRefuse(returnedKeyMessage(role, returnedID, 3), "sign", "root", "--repo", o.repoDir, "--key", o.key("r2"))
		})
	}
}

func TestReleaseCLISignRootSignsARootThatDropsTheKeyASignedRootBroughtBack(t *testing.T) {
	for _, role := range onlineRoles {
		t.Run(role, func(t *testing.T) {
			o := newPublishedOperatorWithSpareKeys(t, "fresh")
			returned, returnedID := o.publicKey("online")
			o.rotateFullySigned(o.swapKey(role, "online", "fresh")...)
			o.handAddKey(role, returned, "r1", "r2")

			o.mustRun(o.rotateArgs("--remove-key", role+":"+returnedID)...)
			for _, signer := range []string{"r1", "r2"} {
				o.mustRun("sign", "root", "--repo", o.repoDir, "--key", o.key(signer))
			}
		})
	}
}

func TestReleaseCLIRootRotateBringsBackATargetsKey(t *testing.T) {
	o := newPublishedOperatorWithSpareKeys(t, "t3")
	o.rotateFullySigned(o.swapKey(metadata.TARGETS, "t1", "t3")...)
	o.rotateFullySigned(o.swapKey(metadata.TARGETS, "t3", "t1")...)
	o.mustRun("verify", "--repo", o.repoDir)
}
