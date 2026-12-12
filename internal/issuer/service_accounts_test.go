package issuer

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServiceAccountSecretGenerationAndValidation(t *testing.T) {
	sec, err := NewServiceAccountSecret()
	if err != nil {
		t.Fatalf("NewServiceAccountSecret: %v", err)
	}
	if !strings.HasPrefix(sec, ServiceAccountSecretPrefix) || len(sec) != serviceAccountSecretLen {
		t.Fatalf("unexpected secret shape: len=%d", len(sec))
	}
	if !ValidServiceAccountSecret(sec) {
		t.Fatalf("ValidServiceAccountSecret returned false for generated secret")
	}
	bad := sec[:len(sec)-1] + "!"
	if ValidServiceAccountSecret(bad) {
		t.Fatalf("ValidServiceAccountSecret accepted non-base62 character")
	}
	flipped := flipLastChar(sec)
	if ValidServiceAccountSecret(flipped) {
		t.Fatalf("ValidServiceAccountSecret accepted bad checksum")
	}
	if ValidServiceAccountSecret("short") {
		t.Fatalf("ValidServiceAccountSecret accepted short string")
	}
	hash, err := HashServiceAccountSecret(sec)
	if err != nil {
		t.Fatalf("HashServiceAccountSecret: %v", err)
	}
	if !hash.matches(sec) {
		t.Fatalf("hash did not match original secret")
	}
	if hash.matches(flipped) {
		t.Fatalf("hash matched wrong secret")
	}
	if _, err := HashServiceAccountSecret("bad"); err == nil {
		t.Fatalf("expected error hashing malformed secret")
	}
}

func flipLastChar(s string) string {
	last := s[len(s)-1]
	if last == 'A' {
		return s[:len(s)-1] + "B"
	}
	return s[:len(s)-1] + "A"
}

func TestFileServiceAccountStoreVerifyAndReload(t *testing.T) {
	sec1, err := NewServiceAccountSecret()
	if err != nil {
		t.Fatal(err)
	}
	h1, err := HashServiceAccountSecret(sec1)
	if err != nil {
		t.Fatal(err)
	}
	sec2, err := NewServiceAccountSecret()
	if err != nil {
		t.Fatal(err)
	}
	h2, err := HashServiceAccountSecret(sec2)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "accounts.json")
	writeAccountsJSON(t, path, ServiceAccountsFile{
		Accounts: map[string]StoredServiceAccount{
			"svc-dbt":      {Enabled: true, ExpiresAt: now.Add(time.Hour).Format(time.RFC3339), Secrets: []ServiceAccountSecretHash{h1}},
			"svc-disabled": {Enabled: false, Secrets: []ServiceAccountSecretHash{h2}},
			"svc-expired":  {Enabled: true, ExpiresAt: now.Add(-time.Minute).Format(time.RFC3339), Secrets: []ServiceAccountSecretHash{h2}},
		},
	})
	var changes int
	store, err := LoadFileServiceAccountStore(path, func(ServiceAccountChange) { changes++ })
	if err != nil {
		t.Fatalf("LoadFileServiceAccountStore: %v", err)
	}
	if err := store.Verify(context.Background(), "svc-dbt", sec1, now); err != nil {
		t.Fatalf("Verify valid account: %v", err)
	}
	if err := store.Verify(context.Background(), "svc-dbt", sec2, now); !errors.Is(err, ErrServiceAccountRefused) {
		t.Fatalf("wrong secret err = %v, want ErrServiceAccountRefused", err)
	}
	if err := store.Verify(context.Background(), "svc-disabled", sec2, now); !errors.Is(err, ErrServiceAccountRefused) {
		t.Fatalf("disabled err = %v, want ErrServiceAccountRefused", err)
	}
	if err := store.Verify(context.Background(), "svc-expired", sec2, now); !errors.Is(err, ErrServiceAccountRefused) {
		t.Fatalf("expired err = %v, want ErrServiceAccountRefused", err)
	}
	if err := store.Verify(context.Background(), "svc-missing", sec1, now); !errors.Is(err, ErrServiceAccountRefused) {
		t.Fatalf("missing err = %v, want ErrServiceAccountRefused", err)
	}
	if err := store.Verify(context.Background(), "not-svc", sec1, now); !errors.Is(err, ErrServiceAccountRefused) {
		t.Fatalf("bad client id err = %v, want ErrServiceAccountRefused", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := store.Verify(ctx, "svc-dbt", sec1, now); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ctx err = %v, want context.Canceled", err)
	}
	changed, err := store.Reload()
	if err != nil || changed {
		t.Fatalf("unchanged Reload = (%v, %v), want (false, nil)", changed, err)
	}
	writeAccountsJSON(t, path, ServiceAccountsFile{
		Accounts: map[string]StoredServiceAccount{
			"svc-dbt": {Enabled: false, Secrets: []ServiceAccountSecretHash{h1}},
		},
	})
	changed, err = store.Reload()
	if err != nil || !changed || changes != 1 {
		t.Fatalf("changed Reload = (%v, %v, changes=%d), want (true, nil, 1)", changed, err, changes)
	}
	if err := store.Verify(context.Background(), "svc-dbt", sec1, now); !errors.Is(err, ErrServiceAccountRefused) {
		t.Fatalf("after disable reload err = %v, want ErrServiceAccountRefused", err)
	}
	if err := os.WriteFile(path, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Reload(); err == nil {
		t.Fatalf("expected reload error on invalid JSON")
	}
	if err := (DenyAllServiceAccountStore{}).Verify(context.Background(), "svc-dbt", sec1, now); !errors.Is(err, ErrServiceAccountRefused) {
		t.Fatalf("DenyAllServiceAccountStore err = %v", err)
	}
}

func TestLoadFileServiceAccountStoreErrors(t *testing.T) {
	if _, err := LoadFileServiceAccountStore("", nil); err == nil {
		t.Fatal("expected error for empty path")
	}
	if _, err := LoadFileServiceAccountStore(filepath.Join(t.TempDir(), "missing.json"), nil); err == nil {
		t.Fatal("expected error for missing file")
	}
	cases := []struct {
		name string
		raw  string
	}{
		{name: "not object", raw: "[]"},
		{name: "unknown field", raw: `{"extra":1}`},
		{name: "trailing data", raw: `{"accounts":{}}{}`},
		{name: "bad client id", raw: `{"accounts":{"bad":{"enabled":true}}}`},
		{name: "bad expires_at", raw: `{"accounts":{"svc-a":{"enabled":true,"expires_at":"nope"}}}`},
		{name: "too many secrets", raw: `{"accounts":{"svc-a":{"enabled":true,"secrets":[{"alg":"hmac-sha256"},{"alg":"hmac-sha256"},{"alg":"hmac-sha256"}]}}}`},
		{name: "bad alg", raw: `{"accounts":{"svc-a":{"enabled":true,"secrets":[{"alg":"sha1"}]}}}`},
		{name: "bad salt len", raw: `{"accounts":{"svc-a":{"enabled":true,"secrets":[{"alg":"hmac-sha256","salt":"AAAA"}]}}}`},
		{name: "bad hash len", raw: `{"accounts":{"svc-a":{"enabled":true,"secrets":[{"alg":"hmac-sha256","salt":"AAAAAAAAAAAAAAAAAAAAAA==","hash":"AAAA"}]}}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "accounts.json")
			if err := os.WriteFile(p, []byte(tc.raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadFileServiceAccountStore(p, nil); err == nil {
				t.Fatalf("case %s: expected error", tc.name)
			}
		})
	}
}

func writeAccountsJSON(t *testing.T, path string, doc ServiceAccountsFile) {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}
