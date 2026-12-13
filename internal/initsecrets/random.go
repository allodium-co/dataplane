package initsecrets

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

const (
	alphaNumAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	defaultManagedBy = "allodium-init-secrets"
	maxRandomLength  = 256
)

type RandomConfig struct {
	Namespace   string
	SecretName  string
	Key         string
	Length      int
	AdoptSecret string
	ManagedBy   string
}

func (c RandomConfig) validate() error {
	if strings.TrimSpace(c.Namespace) == "" {
		return errors.New("initsecrets: random: namespace is required")
	}
	if strings.TrimSpace(c.SecretName) == "" {
		return errors.New("initsecrets: random: secret is required")
	}
	if strings.TrimSpace(c.Key) == "" {
		return errors.New("initsecrets: random: key is required")
	}
	if c.Length < 1 || c.Length > maxRandomLength {
		return fmt.Errorf("initsecrets: random: length %d must be between 1 and %d", c.Length, maxRandomLength)
	}
	if c.AdoptSecret != "" && c.AdoptSecret == c.SecretName {
		return errors.New("initsecrets: random: adopt-secret must differ from secret")
	}
	return nil
}

func (c RandomConfig) managedBy() string {
	if m := strings.TrimSpace(c.ManagedBy); m != "" {
		return m
	}
	return defaultManagedBy
}

func EnsureRandomSecret(ctx context.Context, client *Client, cfg RandomConfig) (string, error) {
	if err := cfg.validate(); err != nil {
		return "", err
	}
	existing, found, err := client.GetSecret(ctx, cfg.Namespace, cfg.SecretName)
	if err != nil {
		return "", err
	}
	if found {
		return ensureRandomKeyOnExisting(ctx, client, cfg, existing)
	}
	return createOrAdoptRandomSecret(ctx, client, cfg)
}

func ensureRandomKeyOnExisting(ctx context.Context, client *Client, cfg RandomConfig, existing *Secret) (string, error) {
	if hasNonEmptyKey(existing, cfg.Key) {
		return "kept", nil
	}
	encoded, _, err := resolveRandomEncodedValue(ctx, client, cfg)
	if err != nil {
		return "", err
	}
	payload := map[string]any{
		"data": map[string]string{
			cfg.Key: encoded,
		},
	}
	if err := client.PatchSecret(ctx, cfg.Namespace, cfg.SecretName, payload); err != nil {
		return "", err
	}
	return "patched", nil
}

func createOrAdoptRandomSecret(ctx context.Context, client *Client, cfg RandomConfig) (string, error) {
	encoded, action, err := resolveRandomEncodedValue(ctx, client, cfg)
	if err != nil {
		return "", err
	}
	sec := Secret{
		Metadata: SecretMetadata{
			Name:      cfg.SecretName,
			Namespace: cfg.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": cfg.managedBy(),
			},
		},
		Type: "Opaque",
		Data: map[string]string{
			cfg.Key: encoded,
		},
	}
	created, err := client.CreateSecret(ctx, sec)
	if err != nil {
		return "", err
	}
	if created {
		return action, nil
	}
	return verifySecretAfterConflict(ctx, client, cfg)
}

func verifySecretAfterConflict(ctx context.Context, client *Client, cfg RandomConfig) (string, error) {
	existing, found, err := client.GetSecret(ctx, cfg.Namespace, cfg.SecretName)
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("initsecrets: secret %s/%s disappeared after conflict", cfg.Namespace, cfg.SecretName)
	}
	return ensureRandomKeyOnExisting(ctx, client, cfg, existing)
}

func resolveRandomEncodedValue(ctx context.Context, client *Client, cfg RandomConfig) (string, string, error) {
	if cfg.AdoptSecret != "" {
		legacy, found, err := client.GetSecret(ctx, cfg.Namespace, cfg.AdoptSecret)
		if err != nil {
			return "", "", err
		}
		if found && hasNonEmptyKey(legacy, cfg.Key) {
			return legacy.Data[cfg.Key], "adopted", nil
		}
	}
	raw, err := GenerateAlphaNum(cfg.Length)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString([]byte(raw)), "created", nil
}

func hasNonEmptyKey(sec *Secret, key string) bool {
	if sec == nil || len(sec.Data) == 0 {
		return false
	}
	encoded := sec.Data[key]
	if encoded == "" {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	return err == nil && len(raw) > 0
}

func GenerateAlphaNum(length int) (string, error) {
	maxIdx := big.NewInt(int64(len(alphaNumAlphabet)))
	out := make([]byte, length)
	for i := range out {
		n, err := rand.Int(rand.Reader, maxIdx)
		if err != nil {
			return "", fmt.Errorf("initsecrets: generate random value: %w", err)
		}
		out[i] = alphaNumAlphabet[n.Int64()]
	}
	return string(out), nil
}
