package releasetrust

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/allodium-co/contract/release"
	"github.com/secure-systems-lab/go-securesystemslib/cjson"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

type EnvelopeSignature struct {
	KeyID     string            `json:"keyid"`
	Signature metadata.HexBytes `json:"sig"`
}

type SignedEnvelope struct {
	Signed     json.RawMessage     `json:"signed"`
	Signatures []EnvelopeSignature `json:"signatures"`
}

func SignEnvelope(payload any, signers ...signature.Signer) ([]byte, error) {
	if len(signers) == 0 {
		return nil, errors.New("at least one signer is required")
	}
	signedJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal signed payload: %w", err)
	}
	canonical, err := cjson.EncodeCanonical(json.RawMessage(signedJSON))
	if err != nil {
		return nil, fmt.Errorf("canonicalize signed payload: %w", err)
	}
	sigs := make([]EnvelopeSignature, 0, len(signers))
	for _, s := range signers {
		sig, err := signCanonical(canonical, s)
		if err != nil {
			return nil, err
		}
		sigs = upsertEnvelopeSignature(sigs, sig)
	}
	return json.Marshal(SignedEnvelope{
		Signed:     signedJSON,
		Signatures: sigs,
	})
}

func signCanonical(canonical []byte, s signature.Signer) (EnvelopeSignature, error) {
	tufKey, pub, keyID, err := signerTUFKey(s)
	if err != nil {
		return EnvelopeSignature{}, err
	}
	sigBytes, err := s.SignMessage(bytes.NewReader(canonical))
	if err != nil {
		return EnvelopeSignature{}, fmt.Errorf("sign canonical payload: %w", err)
	}
	if ok, err := verifyKeySignature(tufKey, pub, canonical, sigBytes); err != nil || !ok {
		return EnvelopeSignature{}, fmt.Errorf("self-verify signature for key %s: %w", keyID, err)
	}
	return EnvelopeSignature{
		KeyID:     keyID,
		Signature: sigBytes,
	}, nil
}

func signerTUFKey(s signature.Signer) (*metadata.Key, crypto.PublicKey, string, error) {
	pub, err := s.PublicKey()
	if err != nil {
		return nil, nil, "", fmt.Errorf("read signer public key: %w", err)
	}
	tufKey, err := metadata.KeyFromPublicKey(pub)
	if err != nil {
		return nil, nil, "", fmt.Errorf("convert signer key: %w", err)
	}
	keyID, err := tufKey.ID()
	if err != nil {
		return nil, nil, "", fmt.Errorf("compute signer key ID: %w", err)
	}
	return tufKey, pub, keyID, nil
}

func upsertEnvelopeSignature(sigs []EnvelopeSignature, next EnvelopeSignature) []EnvelopeSignature {
	for i := range sigs {
		if sigs[i].KeyID == next.KeyID {
			sigs[i] = next
			return sigs
		}
	}
	return append(sigs, next)
}

func ParseSignedEnvelope(raw []byte) (SignedEnvelope, error) {
	var env SignedEnvelope
	if err := decodeStrict(raw, &env); err != nil {
		return SignedEnvelope{}, err
	}
	if len(bytes.TrimSpace(env.Signed)) == 0 {
		return SignedEnvelope{}, fmt.Errorf("%w: missing signed payload", release.ErrInvalidJSON)
	}
	if err := checkUniqueEnvelopeKeyIDs(env.Signatures); err != nil {
		return SignedEnvelope{}, err
	}
	return env, nil
}

func checkUniqueEnvelopeKeyIDs(sigs []EnvelopeSignature) error {
	seen := make(map[string]struct{}, len(sigs))
	for _, s := range sigs {
		if s.KeyID == "" {
			return fmt.Errorf("%w: signature keyid is required", release.ErrInvalidJSON)
		}
		if _, dup := seen[s.KeyID]; dup {
			return fmt.Errorf("%w: duplicate signature keyid %q", release.ErrDuplicateKey, s.KeyID)
		}
		seen[s.KeyID] = struct{}{}
	}
	return nil
}

func VerifyEnvelopeSignatures(
	signedRaw []byte,
	sigs []EnvelopeSignature,
	keys map[string]*metadata.Key,
	allowedKeyIDs []string,
	threshold int,
) error {
	if threshold < 1 || len(allowedKeyIDs) == 0 {
		return errors.New("invalid verification threshold or empty key set")
	}
	if err := checkUniqueEnvelopeKeyIDs(sigs); err != nil {
		return err
	}
	canonical, err := cjson.EncodeCanonical(json.RawMessage(signedRaw))
	if err != nil {
		return fmt.Errorf("canonicalize signed payload: %w", err)
	}
	verified, err := countVerifiedSigners(canonical, sigs, keys, allowedKeyIDs)
	if err != nil {
		return err
	}
	if verified < threshold {
		return fmt.Errorf("insufficient valid signatures: got %d, want %d", verified, threshold)
	}
	return nil
}

func countVerifiedSigners(
	canonical []byte,
	sigs []EnvelopeSignature,
	keys map[string]*metadata.Key,
	allowedKeyIDs []string,
) (int, error) {
	sigByKeyID := indexSignaturesByKeyID(sigs)
	verified := make(map[string]struct{})
	for _, keyID := range allowedKeyIDs {
		fp, ok, err := verifyAllowedKey(keyID, keys, sigByKeyID, canonical)
		if err != nil {
			return 0, err
		}
		if ok {
			verified[fp] = struct{}{}
		}
	}
	return len(verified), nil
}

func indexSignaturesByKeyID(sigs []EnvelopeSignature) map[string]EnvelopeSignature {
	out := make(map[string]EnvelopeSignature, len(sigs))
	for _, s := range sigs {
		out[s.KeyID] = s
	}
	return out
}

func verifyAllowedKey(
	keyID string,
	keys map[string]*metadata.Key,
	sigByKeyID map[string]EnvelopeSignature,
	canonical []byte,
) (string, bool, error) {
	key, sig, hasSig, err := lookupAllowedKeyAndSig(keyID, keys, sigByKeyID)
	if err != nil || !hasSig {
		return "", false, err
	}
	pub, err := key.ToPublicKey()
	if err != nil {
		return "", false, err
	}
	verified, err := verifyKeySignature(key, pub, canonical, sig.Signature)
	if err != nil || !verified {
		return "", false, err
	}
	fp, err := publicKeyFingerprint(pub)
	if err != nil {
		return "", false, err
	}
	return fp, true, nil
}

func lookupAllowedKeyAndSig(
	keyID string,
	keys map[string]*metadata.Key,
	sigByKeyID map[string]EnvelopeSignature,
) (*metadata.Key, EnvelopeSignature, bool, error) {
	key, ok := keys[keyID]
	if !ok || key == nil {
		return nil, EnvelopeSignature{}, false, fmt.Errorf("key %q not found in root keys", keyID)
	}
	sig, hasSig := sigByKeyID[keyID]
	if !hasSig || len(sig.Signature) == 0 {
		return key, EnvelopeSignature{}, false, nil
	}
	return key, sig, true, nil
}

func publicKeyFingerprint(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

func verifyKeySignature(key *metadata.Key, pub crypto.PublicKey, payload, sig []byte) (bool, error) {
	verifier, err := loadTUFVerifier(key, pub)
	if err != nil {
		return false, err
	}
	if err := verifier.VerifySignature(bytes.NewReader(sig), bytes.NewReader(payload)); err != nil {
		return false, nil
	}
	return true, nil
}

func loadTUFVerifier(key *metadata.Key, pub crypto.PublicKey) (signature.Verifier, error) {
	if key.Type == metadata.KeyTypeRSASSA_PSS_SHA256 {
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("invalid RSA public key")
		}
		return signature.LoadRSAPSSVerifier(rsaPub, crypto.SHA256, &rsa.PSSOptions{Hash: crypto.SHA256})
	}
	hashFunc := hashFuncForTUFKey(key)
	return signature.LoadVerifier(pub, hashFunc)
}

func hashFuncForTUFKey(key *metadata.Key) crypto.Hash {
	if key.Type == metadata.KeyTypeEd25519 {
		return crypto.Hash(0)
	}
	if key.Scheme == metadata.KeySchemeECDSA_SHA2_P384 {
		return crypto.SHA384
	}
	return crypto.SHA256
}

func SignRevocationList(rl release.RevocationList, signers ...signature.Signer) ([]byte, error) {
	if err := rl.Validate(); err != nil {
		return nil, err
	}
	return SignEnvelope(rl, signers...)
}

func ParseAndVerifyRevocationList(raw []byte, root *metadata.Metadata[metadata.RootType]) (release.RevocationList, error) {
	if root == nil {
		return release.RevocationList{}, errors.New("root metadata is required")
	}
	role := root.Signed.Roles[metadata.ROOT]
	if role == nil {
		return release.RevocationList{}, errors.New("root role missing from root metadata")
	}
	env, err := ParseSignedEnvelope(raw)
	if err != nil {
		return release.RevocationList{}, err
	}
	rl, err := release.ParseRevocationList(env.Signed)
	if err != nil {
		return release.RevocationList{}, err
	}
	if err := VerifyEnvelopeSignatures(env.Signed, env.Signatures, root.Signed.Keys, role.KeyIDs, role.Threshold); err != nil {
		return release.RevocationList{}, err
	}
	return rl, nil
}
