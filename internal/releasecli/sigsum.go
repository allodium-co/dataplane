package releasecli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	sigsumcrypto "sigsum.org/sigsum-go/pkg/crypto"
	sigsumkey "sigsum.org/sigsum-go/pkg/key"
	"sigsum.org/sigsum-go/pkg/policy"
	"sigsum.org/sigsum-go/pkg/proof"
	"sigsum.org/sigsum-go/pkg/submit"
)

const rootSigsumField = releasetrust.RootSigsumExtensionKey

type SigsumSubmitRequest struct {
	Message    sigsumcrypto.Hash
	Signer     sigsumcrypto.Signer
	Policy     *policy.Policy
	Domain     string
	HTTPClient *http.Client
}

type SigsumSubmitter interface {
	Submit(ctx context.Context, req SigsumSubmitRequest) (proof.SigsumProof, error)
}

type LiveSigsumSubmitter struct {
	Timeout        time.Duration
	RequestTimeout time.Duration
	PollDelay      time.Duration
}

func (l LiveSigsumSubmitter) Submit(ctx context.Context, req SigsumSubmitRequest) (proof.SigsumProof, error) {
	if req.Signer == nil {
		return proof.SigsumProof{}, errors.New("sigsum submitter signer is required")
	}
	if req.Policy == nil {
		return proof.SigsumProof{}, errors.New("sigsum policy is required")
	}
	cfg := &submit.Config{
		Domain:          req.Domain,
		RateLimitSigner: req.Signer,
		Timeout:         l.Timeout,
		RequestTimeout:  l.RequestTimeout,
		PollDelay:       l.PollDelay,
		UserAgent:       "allodium-release",
		Policy:          req.Policy,
		HTTPClient:      req.HTTPClient,
	}
	return submit.SubmitMessage(ctx, cfg, req.Signer, &req.Message)
}

type SigsumRootConfig = releasetrust.SigsumConfig

func ParseSigsumMode(raw string) (releasetrust.LogProofMode, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return releasetrust.LogProofRequired, nil
	}
	mode := releasetrust.LogProofMode(trimmed)
	if !mode.Valid() {
		return "", fmt.Errorf("invalid --sigsum-mode %q (want %q or %q)", raw, releasetrust.LogProofRequired, releasetrust.LogProofWarn)
	}
	return mode, nil
}

func SetRootSigsumConfig(root *metadata.RootType, cfg SigsumRootConfig) error {
	normalized, err := normalizeSigsumRootConfig(cfg)
	if err != nil {
		return err
	}
	if root.UnrecognizedFields == nil {
		root.UnrecognizedFields = make(map[string]any)
	}
	ext := map[string]any{"mode": string(normalized.Mode)}
	if strings.TrimSpace(normalized.Policy) != "" {
		ext["policy"] = normalized.Policy
	}
	if len(normalized.SubmitKeys) > 0 {
		ext["submit_keys"] = normalized.SubmitKeys
	}
	root.UnrecognizedFields[rootSigsumField] = ext
	return nil
}

func GetRootSigsumConfig(root *metadata.RootType) (SigsumRootConfig, error) {
	if root == nil || root.UnrecognizedFields == nil {
		return SigsumRootConfig{}, ErrMissingSigsumPolicy
	}
	rawVal, ok := root.UnrecognizedFields[rootSigsumField]
	if !ok {
		return SigsumRootConfig{}, ErrMissingSigsumPolicy
	}
	return decodeRootSigsumConfig(rawVal)
}

func decodeRootSigsumConfig(rawVal any) (SigsumRootConfig, error) {
	encoded, err := json.Marshal(rawVal)
	if err != nil {
		return SigsumRootConfig{}, fmt.Errorf("encode root sigsum config: %w", err)
	}
	var cfg SigsumRootConfig
	if err := json.Unmarshal(encoded, &cfg); err != nil {
		return SigsumRootConfig{}, fmt.Errorf("decode root sigsum config: %w", err)
	}
	return normalizeSigsumRootConfig(cfg)
}

func normalizeSigsumRootConfig(cfg SigsumRootConfig) (SigsumRootConfig, error) {
	mode, err := cfg.EffectiveMode()
	if err != nil {
		return SigsumRootConfig{}, err
	}
	cfg.Mode = mode
	hasPolicy := strings.TrimSpace(cfg.Policy) != ""
	hasKeys := len(cfg.SubmitKeys) > 0
	if mode == releasetrust.LogProofWarn && !hasPolicy && !hasKeys {
		return cfg, nil
	}
	if err := validateSigsumPolicyAndKeys(cfg.Policy, cfg.SubmitKeys); err != nil {
		return SigsumRootConfig{}, err
	}
	return cfg, nil
}

func validateSigsumPolicyAndKeys(policyText string, submitKeys []string) error {
	if strings.TrimSpace(policyText) == "" {
		return ErrMissingSigsumPolicy
	}
	if _, err := policy.ParseConfig(strings.NewReader(policyText)); err != nil {
		return fmt.Errorf("parse sigsum policy: %w", err)
	}
	if _, err := ParseSigsumSubmitKeys(submitKeys); err != nil {
		return fmt.Errorf("parse sigsum submit keys: %w", err)
	}
	return nil
}

func ParseSigsumPolicyText(text string) (*policy.Policy, error) {
	p, err := policy.ParseConfig(strings.NewReader(text))
	if err != nil {
		return nil, fmt.Errorf("parse sigsum policy: %w", err)
	}
	return p, nil
}

func ParseSigsumSubmitKeys(lines []string) (map[sigsumcrypto.Hash]sigsumcrypto.PublicKey, error) {
	joined := strings.Join(lines, "\n") + "\n"
	keys, err := sigsumkey.ParsePublicKeys(strings.NewReader(joined))
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("at least one sigsum submit key is required")
	}
	return keys, nil
}

func LoadSigsumSubmitKeyLines(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read sigsum submit keys %s: %w", path, err)
	}
	var lines []string
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lines = append(lines, trimmed)
	}
	if _, err := ParseSigsumSubmitKeys(lines); err != nil {
		return nil, fmt.Errorf("parse sigsum submit keys %s: %w", path, err)
	}
	return lines, nil
}

func LoadSigsumPrivateKey(path string) (sigsumcrypto.Signer, error) {
	s, err := sigsumkey.ReadPrivateKeyFile(path)
	if err != nil {
		return nil, fmt.Errorf("read sigsum private key %s: %w", path, err)
	}
	return s, nil
}

func EncodeSigsumProof(sp proof.SigsumProof) ([]byte, error) {
	var buf bytes.Buffer
	if err := sp.ToASCII(&buf); err != nil {
		return nil, fmt.Errorf("encode sigsum proof: %w", err)
	}
	return buf.Bytes(), nil
}

func VerifySigsumProof(rawManifest, rawProof []byte, cfg SigsumRootConfig) error {
	pol, err := ParseSigsumPolicyText(cfg.Policy)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSigsumProof, err)
	}
	keys, err := ParseSigsumSubmitKeys(cfg.SubmitKeys)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSigsumProof, err)
	}
	var sp proof.SigsumProof
	if err := sp.FromASCII(bytes.NewReader(rawProof)); err != nil {
		return fmt.Errorf("%w: parse proof: %w", ErrInvalidSigsumProof, err)
	}
	msg := sigsumcrypto.HashBytes(rawManifest)
	if err := sp.Verify(&msg, keys, pol); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSigsumProof, err)
	}
	return nil
}
