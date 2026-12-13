package releasecli

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSoftwareSignerP256AndEd25519(t *testing.T) {
	dir := t.TempDir()

	p256Key, err := GenerateSoftwareP256Key()
	if err != nil {
		t.Fatalf("GenerateSoftwareP256Key: %v", err)
	}
	p256Path := filepath.Join(dir, "p256.pem")
	if err := WritePrivateKeyPEM(p256Path, p256Key); err != nil {
		t.Fatalf("WritePrivateKeyPEM: %v", err)
	}
	s, err := LoadSoftwareSigner(p256Path)
	if err != nil {
		t.Fatalf("LoadSoftwareSigner: %v", err)
	}
	if s.Hardware() {
		t.Fatal("SoftwareSigner.Hardware() must be false")
	}
	if !strings.Contains(s.Description(), p256Path) {
		t.Fatalf("unexpected description %q", s.Description())
	}
	kid, err := s.KeyID()
	if err != nil || len(kid) != 64 {
		t.Fatalf("unexpected key ID %q err=%v", kid, err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 key: %v", err)
	}
	edPath := filepath.Join(dir, "ed25519.pem")
	if err := WritePrivateKeyPEM(edPath, edPriv); err != nil {
		t.Fatalf("WritePrivateKeyPEM ed25519: %v", err)
	}
	edSigner, err := LoadSoftwareSigner(edPath)
	if err != nil {
		t.Fatalf("LoadSoftwareSigner ed25519: %v", err)
	}
	if edSigner.Hardware() {
		t.Fatal("ed25519 software signer must not report hardware")
	}

	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("p384: %v", err)
	}
	if _, err := NewSoftwareSigner(p384Key, "p384"); err == nil {
		t.Fatal("expected P-384 software signer to be rejected")
	}

	ecDER, err := x509.MarshalECPrivateKey(p256Key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})
	if _, err := ParsePrivateKeyPEM(ecPEM); err != nil {
		t.Fatalf("ParsePrivateKeyPEM EC PRIVATE KEY: %v", err)
	}
	if _, err := ParsePrivateKeyPEM([]byte("not pem")); err == nil {
		t.Fatal("expected error for non-PEM private key")
	}
	if _, err := ParsePrivateKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1}})); err == nil {
		t.Fatal("expected error for wrong PEM block type")
	}
	if _, err := ParsePublicKeyPEM([]byte("not pem")); err == nil {
		t.Fatal("expected error for non-PEM public key")
	}
	if _, err := ParsePublicKeyPEM(ecPEM); err == nil {
		t.Fatal("expected error for private key passed to ParsePublicKeyPEM")
	}
}

func TestPIVSpecAndSlotParsing(t *testing.T) {
	cases := []struct {
		raw  string
		want PIVSlot
		ok   bool
	}{
		{"", SlotSignature, true},
		{"9c", SlotSignature, true},
		{"signature", SlotSignature, true},
		{"9a", SlotAuthentication, true},
		{"9d", SlotKeyManagement, true},
		{"9e", SlotCardAuthentication, true},
		{"82", PIVSlot("82"), true},
		{"95", PIVSlot("95"), true},
		{"ff", "", false},
	}
	for _, tc := range cases {
		got, err := ParsePIVSlot(tc.raw)
		if tc.ok && (err != nil || got != tc.want) {
			t.Fatalf("ParsePIVSlot(%q) = %q, %v; want %q", tc.raw, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Fatalf("ParsePIVSlot(%q) succeeded, want error", tc.raw)
		}
	}

	spec, err := ParsePIVSpec("piv:serial=12345,slot=9a,reader=YubiKey,pin=654321")
	if err != nil {
		t.Fatalf("ParsePIVSpec: %v", err)
	}
	if spec.Serial != 12345 || spec.Slot != SlotAuthentication || spec.Reader != "YubiKey" || spec.PIN != "654321" {
		t.Fatalf("unexpected spec %+v", spec)
	}
	shorthand, err := ParsePIVSpec("piv:9d")
	if err != nil || shorthand.Slot != SlotKeyManagement {
		t.Fatalf("shorthand ParsePIVSpec: %+v err=%v", shorthand, err)
	}
	if _, err := ParsePIVSpec("file:/tmp/k"); err == nil {
		t.Fatal("expected non-piv spec to fail")
	}
	if _, err := ParsePIVSpec("piv:unknown=1"); err == nil {
		t.Fatal("expected unknown option to fail")
	}
	if _, err := ParsePIVSpec("piv:serial=notanumber"); err == nil {
		t.Fatal("expected invalid serial to fail")
	}
}

func TestPIVSignerOperationsAndKeyGeneration(t *testing.T) {
	backend := newFakePIVBackend()
	card := newFakePIVCard(t, 424242, "112233")
	backend.add("Yubico YubiKey 5", card)
	backend.add("Other SmartCard", newFakePIVCard(t, 999999, "112233"))

	devices, err := ListPIVDevices(backend)
	if err != nil || len(devices) != 1 || devices[0].Serial != 424242 {
		t.Fatalf("ListPIVDevices = %+v, %v", devices, err)
	}
	if _, err := ListPIVDevices(nil); !errors.Is(err, ErrPIVUnavailable) {
		t.Fatalf("expected ErrPIVUnavailable, got %v", err)
	}

	promptCalled := false
	signer, err := OpenPIVSigner(backend, PIVSpec{Slot: SlotSignature, Serial: 424242}, func(string) (string, error) {
		promptCalled = true
		return "112233", nil
	})
	if err != nil {
		t.Fatalf("OpenPIVSigner: %v", err)
	}
	defer func() { _ = signer.Close() }()
	if !promptCalled {
		t.Fatal("expected PIN prompt to be called")
	}
	if !signer.Hardware() {
		t.Fatal("PIVSigner.Hardware() must be true")
	}
	if signer.Serial() != 424242 {
		t.Fatalf("unexpected serial %d", signer.Serial())
	}
	if !strings.Contains(signer.Description(), "424242") {
		t.Fatalf("unexpected description %q", signer.Description())
	}
	if _, err := OpenPIVSigner(backend, PIVSpec{Slot: SlotSignature, Serial: 777777}, nil); !errors.Is(err, ErrPIVKeyNotFound) {
		t.Fatalf("expected ErrPIVKeyNotFound, got %v", err)
	}

	gen, err := GeneratePIVKey(backend, PIVSpec{Slot: SlotAuthentication, Serial: 424242}, "")
	if err != nil {
		t.Fatalf("GeneratePIVKey: %v", err)
	}
	if gen.Slot != SlotAuthentication || len(gen.KeyID) != 64 || gen.SlotCert == nil {
		t.Fatalf("unexpected generated key: %+v", gen)
	}
	if _, err := parseManagementKey("zz"); err == nil {
		t.Fatal("expected invalid hex management key error")
	}
	if _, err := parseManagementKey("aabbcc"); err == nil {
		t.Fatal("expected short management key error")
	}

	dir := t.TempDir()
	pubPEM, err := MarshalPublicKeyPEM(signer.Public())
	if err != nil {
		t.Fatalf("MarshalPublicKeyPEM: %v", err)
	}
	pubPath := filepath.Join(dir, "k.pub.pem")
	if err := os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
		t.Fatalf("write pub: %v", err)
	}
	opener := &DefaultSignerOpener{PIV: backend}
	k, err := opener.LoadPublicKey("pub:" + pubPath)
	if err != nil {
		t.Fatalf("LoadPublicKey pub: %v", err)
	}
	wantID, _ := signer.KeyID()
	gotID, _ := k.ID()
	if gotID != wantID {
		t.Fatalf("key ID mismatch: got %s want %s", gotID, wantID)
	}
}
