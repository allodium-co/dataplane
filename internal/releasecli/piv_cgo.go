//go:build cgo

package releasecli

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"strconv"

	"github.com/go-piv/piv-go/v2/piv"
)

type pcscPIVBackend struct{}

type pcscPIVCard struct {
	yk *piv.YubiKey
}

var standardLibrarySlots = map[PIVSlot]piv.Slot{
	SlotAuthentication:     piv.SlotAuthentication,
	SlotSignature:          piv.SlotSignature,
	SlotKeyManagement:      piv.SlotKeyManagement,
	SlotCardAuthentication: piv.SlotCardAuthentication,
}

func defaultPIVBackend() PIVBackend {
	return pcscPIVBackend{}
}

func (pcscPIVBackend) Cards() ([]string, error) {
	return piv.Cards()
}

func (pcscPIVBackend) Open(card string) (PIVCard, error) {
	yk, err := piv.Open(card)
	if err != nil {
		return nil, err
	}
	return &pcscPIVCard{yk: yk}, nil
}

func (c *pcscPIVCard) Serial() (uint32, error) {
	return c.yk.Serial()
}

func (c *pcscPIVCard) PublicKey(slot PIVSlot) (crypto.PublicKey, error) {
	s, err := toLibrarySlot(slot)
	if err != nil {
		return nil, err
	}
	return c.readCertOrAttestationPubKey(slot, s)
}

func (c *pcscPIVCard) readCertOrAttestationPubKey(slot PIVSlot, s piv.Slot) (crypto.PublicKey, error) {
	if cert, err := c.yk.Certificate(s); err == nil {
		return cert.PublicKey, nil
	}
	return c.readAttestationPubKey(slot, s)
}

func (c *pcscPIVCard) readAttestationPubKey(slot PIVSlot, s piv.Slot) (crypto.PublicKey, error) {
	att, err := c.yk.Attest(s)
	if err != nil {
		return nil, fmt.Errorf("read slot %s certificate or attestation: %w", slot, err)
	}
	return att.PublicKey, nil
}

func (c *pcscPIVCard) PrivateKey(slot PIVSlot, pub crypto.PublicKey, pin string, pinPrompt func() (string, error)) (crypto.Signer, error) {
	s, err := toLibrarySlot(slot)
	if err != nil {
		return nil, err
	}
	return c.openCryptoSigner(s, pub, pin, pinPrompt)
}

func (c *pcscPIVCard) openCryptoSigner(s piv.Slot, pub crypto.PublicKey, pin string, pinPrompt func() (string, error)) (crypto.Signer, error) {
	raw, err := c.yk.PrivateKey(s, pub, piv.KeyAuth{
		PIN:       pin,
		PINPrompt: pinPrompt,
		PINPolicy: piv.PINPolicyAlways,
	})
	if err != nil {
		return nil, err
	}
	return asCryptoSigner(raw)
}

func asCryptoSigner(raw crypto.PrivateKey) (crypto.Signer, error) {
	signer, ok := raw.(crypto.Signer)
	if !ok {
		return nil, errors.New("PIV key does not implement crypto.Signer")
	}
	return signer, nil
}

func (c *pcscPIVCard) GenerateP256Key(managementKey []byte, slot PIVSlot) (crypto.PublicKey, error) {
	s, err := toLibrarySlot(slot)
	if err != nil {
		return nil, err
	}
	return c.yk.GenerateKey(managementKey, s, piv.Key{
		Algorithm:   piv.AlgorithmEC256,
		PINPolicy:   piv.PINPolicyAlways,
		TouchPolicy: piv.TouchPolicyAlways,
	})
}

func (c *pcscPIVCard) Attest(slot PIVSlot) (*x509.Certificate, error) {
	s, err := toLibrarySlot(slot)
	if err != nil {
		return nil, err
	}
	return c.yk.Attest(s)
}

func (c *pcscPIVCard) AttestationCertificate() (*x509.Certificate, error) {
	return c.yk.AttestationCertificate()
}

func (c *pcscPIVCard) Close() error {
	return c.yk.Close()
}

func toLibrarySlot(slot PIVSlot) (piv.Slot, error) {
	if s, ok := standardLibrarySlots[slot]; ok {
		return s, nil
	}
	return parseRetiredSlot(slot)
}

func parseRetiredSlot(slot PIVSlot) (piv.Slot, error) {
	v, err := strconv.ParseUint(string(slot), 16, 32)
	if err != nil {
		return piv.Slot{}, fmt.Errorf("invalid PIV slot %q", slot)
	}
	s, ok := piv.RetiredKeyManagementSlot(uint32(v))
	if !ok {
		return piv.Slot{}, fmt.Errorf("invalid retired PIV slot %q", slot)
	}
	return s, nil
}
