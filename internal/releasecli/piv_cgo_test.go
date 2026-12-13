//go:build cgo

package releasecli

import "testing"

func TestPIVSlotConversionAndErrors(t *testing.T) {
	for _, slot := range []PIVSlot{SlotAuthentication, SlotSignature, SlotKeyManagement, SlotCardAuthentication, PIVSlot("82"), PIVSlot("95")} {
		if _, err := toLibrarySlot(slot); err != nil {
			t.Fatalf("toLibrarySlot(%q): %v", slot, err)
		}
	}
	if _, err := toLibrarySlot(PIVSlot("not-hex")); err == nil {
		t.Fatal("expected error for invalid hex slot")
	}
	if _, err := toLibrarySlot(PIVSlot("ff")); err == nil {
		t.Fatal("expected error for out-of-range retired slot")
	}
	if _, err := asCryptoSigner("not-a-signer"); err == nil {
		t.Fatal("expected error for non-crypto.Signer")
	}
	priv, err := GenerateSoftwareP256Key()
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	if _, err := asCryptoSigner(priv); err != nil {
		t.Fatalf("asCryptoSigner valid key: %v", err)
	}
}
