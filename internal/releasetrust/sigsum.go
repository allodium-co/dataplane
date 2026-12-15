package releasetrust

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	sigsumcrypto "sigsum.org/sigsum-go/pkg/crypto"
	sigsumkey "sigsum.org/sigsum-go/pkg/key"
	"sigsum.org/sigsum-go/pkg/policy"
	"sigsum.org/sigsum-go/pkg/proof"
)

const RootSigsumExtensionKey = "x-allodium-sigsum"

type LogProofMode string

const (
	LogProofRequired LogProofMode = "required"
	LogProofWarn     LogProofMode = "warn"
)

func (m LogProofMode) Valid() bool {
	return m == LogProofRequired || m == LogProofWarn
}

type SigsumConfig struct {
	Mode       LogProofMode `json:"mode,omitempty"`
	Policy     string       `json:"policy,omitempty"`
	SubmitKeys []string     `json:"submit_keys,omitempty"`
}

type resolvedSigsum struct {
	mode       LogProofMode
	rootMode   LogProofMode
	policy     *policy.Policy
	submitKeys map[sigsumcrypto.Hash]sigsumcrypto.PublicKey
}

func (c SigsumConfig) EffectiveMode() (LogProofMode, error) {
	if c.Mode == "" {
		return LogProofRequired, nil
	}
	if !c.Mode.Valid() {
		return "", fmt.Errorf("unknown sigsum log proof mode %q", c.Mode)
	}
	return c.Mode, nil
}

func ExtractRootSigsumConfig(root *metadata.Metadata[metadata.RootType]) (*SigsumConfig, bool, error) {
	if root == nil || len(root.Signed.UnrecognizedFields) == 0 {
		return nil, false, nil
	}
	rawVal, ok := root.Signed.UnrecognizedFields[RootSigsumExtensionKey]
	if !ok {
		return nil, false, nil
	}
	rawBytes, err := json.Marshal(rawVal)
	if err != nil {
		return nil, true, fmt.Errorf("marshal %s: %w", RootSigsumExtensionKey, err)
	}
	var cfg SigsumConfig
	if err := decodeStrict(rawBytes, &cfg); err != nil {
		return nil, true, fmt.Errorf("parse %s: %w", RootSigsumExtensionKey, err)
	}
	return &cfg, true, nil
}

func ParseSigsumConfig(cfg SigsumConfig) (*policy.Policy, map[sigsumcrypto.Hash]sigsumcrypto.PublicKey, error) {
	if _, err := cfg.EffectiveMode(); err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(cfg.Policy) == "" {
		return nil, nil, errors.New("sigsum policy is required")
	}
	pol, err := policy.ParseConfig(strings.NewReader(cfg.Policy))
	if err != nil {
		return nil, nil, fmt.Errorf("parse sigsum policy: %w", err)
	}
	keys, err := parseSigsumSubmitKeys(cfg.SubmitKeys)
	if err != nil {
		return nil, nil, err
	}
	return pol, keys, nil
}

func parseResolvedSigsum(cfg SigsumConfig) (resolvedSigsum, error) {
	mode, err := cfg.EffectiveMode()
	if err != nil {
		return resolvedSigsum{}, err
	}
	hasPolicy := strings.TrimSpace(cfg.Policy) != ""
	hasKeys := len(cfg.SubmitKeys) > 0
	if mode == LogProofWarn && !hasPolicy && !hasKeys {
		return resolvedSigsum{mode: mode}, nil
	}
	pol, keys, err := ParseSigsumConfig(cfg)
	if err != nil {
		return resolvedSigsum{}, err
	}
	return resolvedSigsum{
		mode:       mode,
		policy:     pol,
		submitKeys: keys,
	}, nil
}

func parseSigsumSubmitKeys(rawKeys []string) (map[sigsumcrypto.Hash]sigsumcrypto.PublicKey, error) {
	if len(rawKeys) == 0 {
		return nil, errors.New("at least one sigsum submit key is required")
	}
	out := make(map[sigsumcrypto.Hash]sigsumcrypto.PublicKey, len(rawKeys))
	for _, raw := range rawKeys {
		pub, err := parseSigsumPublicKey(raw)
		if err != nil {
			return nil, err
		}
		out[pub.Hash()] = pub
	}
	return out, nil
}

func parseSigsumPublicKey(raw string) (sigsumcrypto.PublicKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return sigsumcrypto.PublicKey{}, errors.New("empty sigsum submit key")
	}
	if len(trimmed) == sigsumcrypto.PublicKeySize*2 {
		pub, err := sigsumcrypto.PublicKeyFromHex(trimmed)
		if err != nil {
			return sigsumcrypto.PublicKey{}, fmt.Errorf("parse hex sigsum public key: %w", err)
		}
		return pub, nil
	}
	pub, err := sigsumkey.ParsePublicKey(trimmed)
	if err != nil {
		return sigsumcrypto.PublicKey{}, fmt.Errorf("parse openssh sigsum public key: %w", err)
	}
	return pub, nil
}

func VerifySigsumProof(
	rawManifest []byte,
	proofBytes []byte,
	pol *policy.Policy,
	submitKeys map[sigsumcrypto.Hash]sigsumcrypto.PublicKey,
) error {
	if pol == nil || len(submitKeys) == 0 {
		return errors.New("sigsum policy and submit keys are required")
	}
	var sp proof.SigsumProof
	if err := sp.FromASCII(bytes.NewReader(proofBytes)); err != nil {
		return fmt.Errorf("parse sigsum proof: %w", err)
	}
	msg := sigsumcrypto.HashBytes(rawManifest)
	if err := sp.Verify(&msg, submitKeys, pol); err != nil {
		return fmt.Errorf("verify sigsum proof: %w", err)
	}
	return nil
}
