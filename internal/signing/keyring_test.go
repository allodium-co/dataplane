package signing_test

import (
	"bytes"
	"crypto/elliptic"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/signing"
)

func TestFileKeyRingRotationOverlapAndReload(t *testing.T) {
	k1 := generateEC(t, elliptic.P256())
	k2 := generateEC(t, elliptic.P256())
	key1, err := signing.NewP256Key(k1)
	if err != nil {
		t.Fatalf("NewP256Key k1: %v", err)
	}
	key2, err := signing.NewP256Key(k2)
	if err != nil {
		t.Fatalf("NewP256Key k2: %v", err)
	}

	dir := t.TempDir()
	writeFile(t, dir, signing.DefaultActiveKeyFile, marshalSEC1(t, k1))
	writeFile(t, dir, "..hidden.pub.pem", []byte("ignored"))

	var changes []signing.KeySetChange
	ring, err := signing.LoadFileKeyRing(dir, "", func(c signing.KeySetChange) {
		changes = append(changes, c)
	})
	if err != nil {
		t.Fatalf("LoadFileKeyRing: %v", err)
	}
	if ring.KeyID() != key1.KeyID() || ring.Alg() != signing.AlgES256 || ring.PublicJWK().KeyID != key1.KeyID() {
		t.Fatalf("initial ring active kid=%q alg=%q", ring.KeyID(), ring.Alg())
	}
	if got := len(ring.PublicJWKS().Keys); got != 1 {
		t.Fatalf("initial JWKS has %d keys, want 1", got)
	}

	var logBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("ring", "ring", ring)
	formatted := fmt.Sprintf("%v %#v", ring, ring) + logBuf.String()
	if !strings.Contains(formatted, key1.KeyID()) {
		t.Fatalf("ring formatting missing active kid: %s", formatted)
	}

	changed, err := ring.Reload()
	if err != nil || changed {
		t.Fatalf("unchanged Reload() = (%v, %v), want (false, nil)", changed, err)
	}

	writeFile(t, dir, "next.pub.pem", marshalPublic(t, &k2.PublicKey))
	writeFile(t, dir, "dup.pub.pem", marshalPublic(t, &k1.PublicKey))
	changed, err = ring.Reload()
	if err != nil || !changed {
		t.Fatalf("step 1 Reload() = (%v, %v), want (true, nil)", changed, err)
	}
	if got := len(ring.PublicJWKS().Keys); got != 2 {
		t.Fatalf("step 1 JWKS has %d keys, want 2", got)
	}
	if len(changes) != 1 || !slices.Equal(changes[0].AddedKIDs, []string{key2.KeyID()}) || len(changes[0].RemovedKIDs) != 0 {
		t.Fatalf("unexpected step 1 change: %+v", changes)
	}

	tok1, err := ring.SignJWT(t.Context(), map[string]any{"sub": "u1"})
	if err != nil {
		t.Fatalf("SignJWT with k1: %v", err)
	}
	if tok1 == "" {
		t.Fatal("empty token")
	}

	writeFile(t, dir, signing.DefaultActiveKeyFile, marshalSEC1(t, k2))
	if err := os.Remove(filepath.Join(dir, "next.pub.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "dup.pub.pem")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "previous.pub.pem", marshalPublic(t, &k1.PublicKey))

	changed, err = ring.Reload()
	if err != nil || !changed {
		t.Fatalf("step 2 Reload() = (%v, %v), want (true, nil)", changed, err)
	}
	if ring.KeyID() != key2.KeyID() {
		t.Fatalf("step 2 active kid = %q, want %q", ring.KeyID(), key2.KeyID())
	}
	if got := len(ring.PublicJWKS().Keys); got != 2 {
		t.Fatalf("step 2 JWKS has %d keys, want 2", got)
	}

	if err := os.Remove(filepath.Join(dir, "previous.pub.pem")); err != nil {
		t.Fatal(err)
	}
	changed, err = ring.Reload()
	if err != nil || !changed {
		t.Fatalf("step 3 Reload() = (%v, %v), want (true, nil)", changed, err)
	}
	if got := len(ring.PublicJWKS().Keys); got != 1 || ring.PublicJWKS().Keys[0].KeyID != key2.KeyID() {
		t.Fatalf("step 3 JWKS = %+v, want only k2", ring.PublicJWKS().Keys)
	}
	if !slices.Equal(changes[len(changes)-1].RemovedKIDs, []string{key1.KeyID()}) {
		t.Fatalf("step 3 removed = %v, want [%s]", changes[len(changes)-1].RemovedKIDs, key1.KeyID())
	}
}

func TestFileKeyRingReloadFailurePreservesLastGoodKeys(t *testing.T) {
	k1 := generateEC(t, elliptic.P256())
	key1, err := signing.NewP256Key(k1)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	writeFile(t, dir, signing.DefaultActiveKeyFile, marshalSEC1(t, k1))

	ring, err := signing.LoadFileKeyRing(dir, "", nil)
	if err != nil {
		t.Fatalf("LoadFileKeyRing: %v", err)
	}

	writeFile(t, dir, "corrupt.pub.pem", []byte("not a pem"))
	changed, err := ring.Reload()
	if err == nil || changed {
		t.Fatalf("Reload with corrupt pub key = (%v, %v), want (false, err)", changed, err)
	}
	if ring.KeyID() != key1.KeyID() || len(ring.PublicJWKS().Keys) != 1 {
		t.Fatalf("ring lost previous good snapshot after failed reload")
	}

	if err := os.Remove(filepath.Join(dir, "corrupt.pub.pem")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, signing.DefaultActiveKeyFile, []byte("corrupt active"))
	if changed, err := ring.Reload(); err == nil || changed {
		t.Fatalf("Reload with corrupt active key = (%v, %v), want (false, err)", changed, err)
	}
	if ring.KeyID() != key1.KeyID() {
		t.Fatalf("ring lost active key after corrupt active reload")
	}
}

func TestLoadFileKeyRingErrors(t *testing.T) {
	if _, err := signing.LoadFileKeyRing(filepath.Join(t.TempDir(), "missing"), "", nil); err == nil {
		t.Fatal("expected error for missing directory")
	}

	dir := t.TempDir()
	k1 := generateEC(t, elliptic.P256())
	writeFile(t, dir, signing.DefaultActiveKeyFile, marshalSEC1(t, k1))
	writeFile(t, dir, "bad.pub.pem", []byte("bad"))
	if _, err := signing.LoadFileKeyRing(dir, "", nil); err == nil {
		t.Fatal("expected error for invalid extra public key")
	}
}
