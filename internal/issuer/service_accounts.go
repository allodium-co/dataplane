package issuer

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ServiceAccountSecretPrefix = "alm_svc_"
	serviceAccountSecretBody   = 43
	serviceAccountSecretCRC    = 6
	serviceAccountSecretLen    = len(ServiceAccountSecretPrefix) + serviceAccountSecretBody + serviceAccountSecretCRC
	base62Alphabet             = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	secretHashAlgHMACSHA256    = "hmac-sha256"
	secretSaltLen              = 16
	secretHashLen              = sha256.Size
	maxServiceAccountSecrets   = 2
)

var ErrServiceAccountRefused = errors.New("issuer: service account credential refused")

type ServiceAccountSecretHash struct {
	Alg  string `json:"alg"`
	Salt []byte `json:"salt"`
	Hash []byte `json:"hash"`
}

type StoredServiceAccount struct {
	Enabled   bool                       `json:"enabled"`
	ExpiresAt string                     `json:"expires_at,omitempty"`
	Secrets   []ServiceAccountSecretHash `json:"secrets,omitempty"`
}

type ServiceAccountsFile struct {
	Accounts map[string]StoredServiceAccount `json:"accounts"`
}

type ServiceAccountChange struct {
	Accounts int
}

type ServiceAccountStore interface {
	Verify(ctx context.Context, clientID, secret string, now time.Time) error
}

type DenyAllServiceAccountStore struct{}

var _ ServiceAccountStore = DenyAllServiceAccountStore{}

func (DenyAllServiceAccountStore) Verify(context.Context, string, string, time.Time) error {
	return ErrServiceAccountRefused
}

type compiledServiceAccount struct {
	enabled   bool
	expiresAt time.Time
	secrets   []ServiceAccountSecretHash
}

func (a compiledServiceAccount) accepts(secret string, now time.Time) bool {
	if !a.enabled {
		return false
	}
	if !a.expiresAt.IsZero() && !now.Before(a.expiresAt) {
		return false
	}
	for _, s := range a.secrets {
		if s.matches(secret) {
			return true
		}
	}
	return false
}

func (s ServiceAccountSecretHash) validate() error {
	if s.Alg != secretHashAlgHMACSHA256 {
		return fmt.Errorf("unsupported secret hash alg %q", s.Alg)
	}
	if len(s.Salt) != secretSaltLen {
		return fmt.Errorf("salt is %d bytes, want %d", len(s.Salt), secretSaltLen)
	}
	if len(s.Hash) != secretHashLen {
		return fmt.Errorf("hash is %d bytes, want %d", len(s.Hash), secretHashLen)
	}
	return nil
}

func (s ServiceAccountSecretHash) matches(secret string) bool {
	if s.validate() != nil {
		return false
	}
	return hmac.Equal(hmacSHA256Secret(s.Salt, secret), s.Hash)
}

func NewServiceAccountSecret() (string, error) {
	body := make([]byte, 0, serviceAccountSecretBody)
	buf := make([]byte, 64)
	for len(body) < serviceAccountSecretBody {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("issuer: read random bytes: %w", err)
		}
		body = appendBase62Bytes(body, buf)
	}
	unchecked := ServiceAccountSecretPrefix + string(body)
	return unchecked + secretCRC32(unchecked), nil
}

func appendBase62Bytes(dst, src []byte) []byte {
	for _, b := range src {
		if b < 248 && len(dst) < serviceAccountSecretBody {
			dst = append(dst, base62Alphabet[b%62])
		}
	}
	return dst
}

func ValidServiceAccountSecret(secret string) bool {
	if len(secret) != serviceAccountSecretLen || !strings.HasPrefix(secret, ServiceAccountSecretPrefix) {
		return false
	}
	for i := len(ServiceAccountSecretPrefix); i < len(secret); i++ {
		if !isBase62Byte(secret[i]) {
			return false
		}
	}
	split := len(secret) - serviceAccountSecretCRC
	return secretCRC32(secret[:split]) == secret[split:]
}

func secretCRC32(unchecked string) string {
	sum := crc32.ChecksumIEEE([]byte(unchecked))
	out := make([]byte, serviceAccountSecretCRC)
	for i := len(out) - 1; i >= 0; i-- {
		out[i] = base62Alphabet[sum%62]
		sum /= 62
	}
	return string(out)
}

func isBase62Byte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func HashServiceAccountSecret(secret string) (ServiceAccountSecretHash, error) {
	if !ValidServiceAccountSecret(secret) {
		return ServiceAccountSecretHash{}, errors.New("issuer: malformed service account secret")
	}
	salt := make([]byte, secretSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return ServiceAccountSecretHash{}, fmt.Errorf("issuer: read salt bytes: %w", err)
	}
	return ServiceAccountSecretHash{
		Alg:  secretHashAlgHMACSHA256,
		Salt: salt,
		Hash: hmacSHA256Secret(salt, secret),
	}, nil
}

func hmacSHA256Secret(salt []byte, secret string) []byte {
	m := hmac.New(sha256.New, salt)
	m.Write([]byte(secret))
	return m.Sum(nil)
}

type FileServiceAccountStore struct {
	path     string
	onChange func(ServiceAccountChange)

	mu      sync.Mutex
	rawHash [sha256.Size]byte
	snap    atomic.Pointer[map[string]compiledServiceAccount]
}

var _ ServiceAccountStore = (*FileServiceAccountStore)(nil)

func LoadFileServiceAccountStore(path string, onChange func(ServiceAccountChange)) (*FileServiceAccountStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("issuer service accounts: file path is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("issuer service accounts: read %s: %w", path, err)
	}
	compiled, err := parseServiceAccountsFile(raw)
	if err != nil {
		return nil, err
	}
	store := &FileServiceAccountStore{
		path:     path,
		onChange: onChange,
		rawHash:  sha256.Sum256(raw),
	}
	store.snap.Store(&compiled)
	return store, nil
}

func (s *FileServiceAccountStore) Reload() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := os.ReadFile(s.path)
	if err != nil {
		return false, fmt.Errorf("issuer service accounts: read %s: %w", s.path, err)
	}
	hash := sha256.Sum256(raw)
	if hash == s.rawHash {
		return false, nil
	}
	compiled, err := parseServiceAccountsFile(raw)
	if err != nil {
		return false, err
	}
	s.snap.Store(&compiled)
	s.rawHash = hash
	if s.onChange != nil {
		s.onChange(ServiceAccountChange{Accounts: len(compiled)})
	}
	return true, nil
}

func (s *FileServiceAccountStore) Loaded() bool {
	return s != nil && s.snap.Load() != nil
}

func (s *FileServiceAccountStore) Verify(ctx context.Context, clientID, secret string, now time.Time) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	if !ValidServiceAccountClientID(clientID) || !ValidServiceAccountSecret(secret) {
		return ErrServiceAccountRefused
	}
	if now.IsZero() {
		now = time.Now()
	}
	snap := s.snap.Load()
	account, ok := (*snap)[clientID]
	if !ok || !account.accepts(secret, now) {
		return ErrServiceAccountRefused
	}
	return nil
}

func parseServiceAccountsFile(raw []byte) (map[string]compiledServiceAccount, error) {
	doc, err := decodeServiceAccountsJSON(raw)
	if err != nil {
		return nil, err
	}
	return compileServiceAccountsFile(doc)
}

func decodeServiceAccountsJSON(raw []byte) (ServiceAccountsFile, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ServiceAccountsFile{}, errors.New("issuer service accounts: config must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var doc ServiceAccountsFile
	if err := dec.Decode(&doc); err != nil {
		return ServiceAccountsFile{}, fmt.Errorf("issuer service accounts: decode json: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return ServiceAccountsFile{}, errors.New("issuer service accounts: unexpected trailing data")
	}
	return doc, nil
}

func compileServiceAccountsFile(doc ServiceAccountsFile) (map[string]compiledServiceAccount, error) {
	out := make(map[string]compiledServiceAccount, len(doc.Accounts))
	for clientID, acc := range doc.Accounts {
		compiled, err := compileStoredAccount(clientID, acc)
		if err != nil {
			return nil, err
		}
		out[clientID] = compiled
	}
	return out, nil
}

func compileStoredAccount(clientID string, acc StoredServiceAccount) (compiledServiceAccount, error) {
	if !ValidServiceAccountClientID(clientID) {
		return compiledServiceAccount{}, fmt.Errorf("issuer service accounts: invalid client id %q", clientID)
	}
	exp, err := parseOptionalRFC3339(acc.ExpiresAt)
	if err != nil {
		return compiledServiceAccount{}, fmt.Errorf("issuer service accounts: %s expires_at: %w", clientID, err)
	}
	if len(acc.Secrets) > maxServiceAccountSecrets {
		return compiledServiceAccount{}, fmt.Errorf("issuer service accounts: %s has %d secrets, max %d", clientID, len(acc.Secrets), maxServiceAccountSecrets)
	}
	for i, h := range acc.Secrets {
		if err := h.validate(); err != nil {
			return compiledServiceAccount{}, fmt.Errorf("issuer service accounts: %s secrets[%d]: %w", clientID, i, err)
		}
	}
	return compiledServiceAccount{
		enabled:   acc.Enabled,
		expiresAt: exp,
		secrets:   acc.Secrets,
	}, nil
}

func parseOptionalRFC3339(raw string) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, trimmed)
	if err != nil {
		return time.Time{}, fmt.Errorf("must be RFC3339 timestamp: %w", err)
	}
	return t.UTC(), nil
}
