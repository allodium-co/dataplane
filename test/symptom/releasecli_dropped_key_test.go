package symptom

import (
	"os"
	"strings"
	"testing"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func (o *softwareKeyOperator) rotationOutput(args ...string) string {
	o.t.Helper()
	code, stderr := o.run(args...)
	if code != 0 {
		o.t.Fatalf("allodium-release %s: exit %d: %s", strings.Join(args, " "), code, stderr)
	}
	return stderr
}

func (o *softwareKeyOperator) wantNoWarning(args ...string) {
	o.t.Helper()
	if stderr := o.rotationOutput(args...); stderr != "" {
		o.t.Errorf("allodium-release %s: stderr = %q, want nothing", strings.Join(args, " "), stderr)
	}
}

func (o *softwareKeyOperator) wantDroppedKeyWarning(role, keyID, rootFile string, args ...string) {
	o.t.Helper()
	stderr := o.rotationOutput(args...)
	if !strings.HasPrefix(stderr, "warning: ") || strings.Count(stderr, "warning: ") != 1 {
		o.t.Fatalf("allodium-release %s: stderr = %q, want one warning", strings.Join(args, " "), stderr)
	}
	for _, part := range []string{
		"drops " + role + " key " + keyID,
		"older " + role + " metadata signed with a kept key is accepted again until it expires",
		"do not publish this root: delete " + rootFile,
		"replacing every " + role + " key at once",
	} {
		if !strings.Contains(stderr, part) {
			o.t.Errorf("stderr = %q, want %q in it", stderr, part)
		}
	}
}

func TestReleaseCLIWarnsWhenARootDropsAnOnlineKeyAndKeepsAnother(t *testing.T) {
	for _, role := range onlineRoles {
		t.Run(role, func(t *testing.T) {
			o := newPublishedOperatorWithSpareKeys(t, "second", "third", "fourth")
			_, firstID := o.publicKey("online")
			_, secondID := o.publicKey("second")
			o.wantNoWarning(o.rotateArgs(o.addKey(role, "second")...)...)

			o.wantDroppedKeyWarning(role, firstID, "3.root.json", o.rotateArgs(o.swapKey(role, "online", "third")...)...)
			if err := os.Remove(o.rootPath(3)); err != nil {
				t.Fatal(err)
			}
			o.wantDroppedKeyWarning(role, secondID, "3.root.json", "root", "revoke", "--repo", o.repoDir, "--role", role, "--key-id", secondID)
			if err := os.Remove(o.rootPath(3)); err != nil {
				t.Fatal(err)
			}

			replaceBoth := append(o.swapKey(role, "online", "third"), o.swapKey(role, "second", "fourth")...)
			o.wantNoWarning(o.rotateArgs(replaceBoth...)...)
		})
	}
}

func TestReleaseCLIDoesNotWarnWhenNoOnlineKeyIsForgotten(t *testing.T) {
	for _, role := range onlineRoles {
		t.Run("one of two IDs of the "+role+" key", func(t *testing.T) {
			o := newPublishedOperatorWithSpareKeys(t)
			key, _ := o.publicKey("online")
			alias := &metadata.Key{Type: metadata.KeyTypeECDSA_SHA2_P256_COMPAT, Scheme: key.Scheme, Value: key.Value}
			o.handAddKey(role, alias, "r1", "r2")
			o.wantNoWarning(o.rotateArgs("--remove-key", role+":"+o.idOf(alias))...)
		})
	}
	t.Run("a root and a targets key", func(t *testing.T) {
		o := newPublishedOperatorWithSpareKeys(t, "r3", "t3")
		o.wantNoWarning(o.rotateArgs(append(o.swapKey(metadata.ROOT, "r2", "r3"), o.swapKey(metadata.TARGETS, "t1", "t3")...)...)...)
	})
}
