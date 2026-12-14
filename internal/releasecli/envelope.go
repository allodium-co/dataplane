package releasecli

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/secure-systems-lab/go-securesystemslib/cjson"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

const (
	CurrentHoldSchemaVersion = 1
	MaxHoldDuration          = 7 * 24 * time.Hour
	MaxHoldClockSkew         = 5 * time.Minute
)

type RevocationEnvelope struct {
	Signed     release.RevocationList `json:"signed"`
	Signatures []metadata.Signature   `json:"signatures"`
}

type Hold struct {
	Schema   int            `json:"schema"`
	Digest   release.Digest `json:"digest"`
	Reason   string         `json:"reason"`
	IssuedAt string         `json:"issued_at"`
	Expires  string         `json:"expires"`
}

type HoldEnvelope struct {
	Signed     Hold                 `json:"signed"`
	Signatures []metadata.Signature `json:"signatures"`
}

func (h Hold) Validate() error {
	if h.Schema != CurrentHoldSchemaVersion {
		return fmt.Errorf("%w: unsupported hold schema %d", ErrInvalidHold, h.Schema)
	}
	if !h.Digest.Valid() {
		return fmt.Errorf("%w: invalid digest %q", ErrInvalidHold, h.Digest)
	}
	if strings.TrimSpace(h.Reason) == "" {
		return fmt.Errorf("%w: reason is required", ErrInvalidHold)
	}
	return validateHoldWindow(h.IssuedAt, h.Expires)
}

func validateHoldWindow(issuedRaw, expiresRaw string) error {
	issued, err := time.Parse(time.RFC3339, issuedRaw)
	if err != nil {
		return fmt.Errorf("%w: issued_at: %w", ErrInvalidHold, err)
	}
	expires, err := time.Parse(time.RFC3339, expiresRaw)
	if err != nil {
		return fmt.Errorf("%w: expires: %w", ErrInvalidHold, err)
	}
	if !expires.After(issued) {
		return fmt.Errorf("%w: expires must be after issued_at", ErrInvalidHold)
	}
	if expires.Sub(issued) > MaxHoldDuration {
		return fmt.Errorf("%w: duration exceeds maximum 7 days", ErrInvalidHold)
	}
	return nil
}

func (h Hold) IsActive(now time.Time) bool {
	issued, err := time.Parse(time.RFC3339, h.IssuedAt)
	if err != nil || issued.After(now.Add(MaxHoldClockSkew)) {
		return false
	}
	exp, err := time.Parse(time.RFC3339, h.Expires)
	if err != nil {
		return false
	}
	return now.Before(exp)
}

func SignCanonical(signed any, s Signer) (metadata.Signature, error) {
	payload, err := cjson.EncodeCanonical(signed)
	if err != nil {
		return metadata.Signature{}, fmt.Errorf("canonical JSON: %w", err)
	}
	tufSigner, err := newTUFSigner(s)
	if err != nil {
		return metadata.Signature{}, err
	}
	keyID, err := s.KeyID()
	if err != nil {
		return metadata.Signature{}, err
	}
	sig, err := tufSigner.SignMessage(bytes.NewReader(payload))
	if err != nil {
		return metadata.Signature{}, fmt.Errorf("sign payload: %w", err)
	}
	return metadata.Signature{KeyID: keyID, Signature: metadata.HexBytes(sig)}, nil
}

func upsertSignature(sigs []metadata.Signature, sig metadata.Signature) []metadata.Signature {
	for i := range sigs {
		if sigs[i].KeyID == sig.KeyID {
			sigs[i] = sig
			return sigs
		}
	}
	return append(sigs, sig)
}

func verifyCanonicalThreshold(signed any, sigs []metadata.Signature, keys map[string]*metadata.Key, allowedKeyIDs []string, threshold int) error {
	if threshold < 1 {
		return fmt.Errorf("%w: threshold must be at least 1", ErrInvalidThreshold)
	}
	payload, err := cjson.EncodeCanonical(signed)
	if err != nil {
		return fmt.Errorf("canonical JSON: %w", err)
	}
	verified := countValidSignatures(payload, sigs, keys, allowedKeyIDs)
	if verified < threshold {
		return fmt.Errorf("insufficient valid signatures: got %d, need %d", verified, threshold)
	}
	return nil
}

func countValidSignatures(payload []byte, sigs []metadata.Signature, keys map[string]*metadata.Key, allowedKeyIDs []string) int {
	verified := make(map[string]struct{})
	for _, sig := range sigs {
		if fp, ok := verifyAuthorizedSignature(payload, sig, keys, allowedKeyIDs); ok {
			verified[fp] = struct{}{}
		}
	}
	return len(verified)
}

func verifyAuthorizedSignature(payload []byte, sig metadata.Signature, keys map[string]*metadata.Key, allowedKeyIDs []string) (string, bool) {
	if !slices.Contains(allowedKeyIDs, sig.KeyID) {
		return "", false
	}
	k, ok := keys[sig.KeyID]
	if !ok || k == nil {
		return "", false
	}
	return verifySingleSignature(k, payload, sig.Signature)
}

func verifySingleSignature(k *metadata.Key, payload, sig []byte) (string, bool) {
	pub, err := k.ToPublicKey()
	if err != nil {
		return "", false
	}
	if !verifyPublicSignature(pub, payload, sig) {
		return "", false
	}
	pkix, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", false
	}
	sum := sha256.Sum256(pkix)
	return hex.EncodeToString(sum[:]), true
}

func verifyPublicSignature(pub crypto.PublicKey, payload, sig []byte) bool {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(payload)
		return ecdsa.VerifyASN1(k, digest[:], sig)
	case ed25519.PublicKey:
		return ed25519.Verify(k, payload, sig)
	default:
		return false
	}
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("trailing data after JSON object")
	}
	return nil
}

func checkUniqueEnvelopeKeyIDs(sigs []metadata.Signature) error {
	seen := make(map[string]struct{}, len(sigs))
	for _, s := range sigs {
		if s.KeyID == "" {
			return fmt.Errorf("signature keyid is required")
		}
		if _, dup := seen[s.KeyID]; dup {
			return fmt.Errorf("duplicate signature keyid %q", s.KeyID)
		}
		seen[s.KeyID] = struct{}{}
	}
	return nil
}

func ParseRevocationEnvelope(raw []byte) (RevocationEnvelope, error) {
	var rawEnv struct {
		Signed     json.RawMessage      `json:"signed"`
		Signatures []metadata.Signature `json:"signatures"`
	}
	if err := decodeStrictJSON(raw, &rawEnv); err != nil {
		return RevocationEnvelope{}, fmt.Errorf("%w: %w", ErrInvalidRevocation, err)
	}
	if err := checkUniqueEnvelopeKeyIDs(rawEnv.Signatures); err != nil {
		return RevocationEnvelope{}, fmt.Errorf("%w: %w", ErrInvalidRevocation, err)
	}
	rl, err := release.ParseRevocationList(rawEnv.Signed)
	if err != nil {
		return RevocationEnvelope{}, fmt.Errorf("%w: %w", ErrInvalidRevocation, err)
	}
	return RevocationEnvelope{Signed: rl, Signatures: rawEnv.Signatures}, nil
}

func VerifyRevocationEnvelope(env RevocationEnvelope, root *metadata.RootType, now time.Time) error {
	if err := env.Signed.CheckFresh(now); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidRevocation, err)
	}
	role := root.Roles[metadata.ROOT]
	if role == nil {
		return fmt.Errorf("%w: root role missing", ErrInvalidRevocation)
	}
	if err := verifyCanonicalThreshold(env.Signed, env.Signatures, root.Keys, role.KeyIDs, role.Threshold); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidRevocation, err)
	}
	return nil
}

func ParseHoldEnvelope(raw []byte) (HoldEnvelope, error) {
	var env HoldEnvelope
	if err := decodeStrictJSON(raw, &env); err != nil {
		return HoldEnvelope{}, fmt.Errorf("%w: %w", ErrInvalidHold, err)
	}
	if err := checkUniqueEnvelopeKeyIDs(env.Signatures); err != nil {
		return HoldEnvelope{}, fmt.Errorf("%w: %w", ErrInvalidHold, err)
	}
	if err := env.Signed.Validate(); err != nil {
		return HoldEnvelope{}, err
	}
	return env, nil
}

func VerifyHoldEnvelope(env HoldEnvelope, root *metadata.RootType) error {
	if err := env.Signed.Validate(); err != nil {
		return err
	}
	allowed := holdAllowedKeyIDs(root)
	if err := verifyCanonicalThreshold(env.Signed, env.Signatures, root.Keys, allowed, 1); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidHold, err)
	}
	return nil
}

func holdAllowedKeyIDs(root *metadata.RootType) []string {
	var allowed []string
	if r := root.Roles[metadata.ROOT]; r != nil {
		allowed = append(allowed, r.KeyIDs...)
	}
	if t := root.Roles[metadata.TARGETS]; t != nil {
		allowed = append(allowed, t.KeyIDs...)
	}
	return allowed
}
