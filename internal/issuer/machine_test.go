package issuer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/allodium-co/contract/tokenclaims"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/signing"
	jose "github.com/go-jose/go-jose/v4"
)

type stubMachineAuth struct {
	err error
}

func (s stubMachineAuth) Authenticate(_ context.Context, header string) error {
	if s.err != nil {
		return s.err
	}
	if header != "Bearer gw-token" {
		return ErrCallerTokenRefused
	}
	return nil
}

type stubMachineMapping struct {
	claims map[string]MappedClaims
	err    error
}

func (s stubMachineMapping) MapUser(context.Context, IdentityInput) (MappedClaims, error) {
	return MappedClaims{}, nil
}

func (s stubMachineMapping) MapServiceAccount(_ context.Context, clientID string) (MappedClaims, error) {
	if s.err != nil {
		return MappedClaims{}, s.err
	}
	c, ok := s.claims[clientID]
	if !ok {
		return MappedClaims{}, ErrUnmappedServiceAccount
	}
	return c, nil
}

func newTestSignerKey(t *testing.T) *signing.P256Key {
	t.Helper()
	raw, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := signing.NewP256Key(raw)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestMachineTokenServiceMintAndVerify(t *testing.T) {
	key := newTestSignerKey(t)
	sec, err := NewServiceAccountSecret()
	if err != nil {
		t.Fatal(err)
	}
	h, err := HashServiceAccountSecret(sec)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	saPath := filepath.Join(t.TempDir(), "accounts.json")
	writeAccountsJSON(t, saPath, ServiceAccountsFile{
		Accounts: map[string]StoredServiceAccount{
			"svc-dbt":      {Enabled: true, Secrets: []ServiceAccountSecretHash{h}},
			"svc-unmapped": {Enabled: true, Secrets: []ServiceAccountSecretHash{h}},
			"svc-admin":    {Enabled: true, Secrets: []ServiceAccountSecretHash{h}},
			"svc-disabled": {Enabled: false, Secrets: []ServiceAccountSecretHash{h}},
			"svc-expired":  {Enabled: true, ExpiresAt: now.Add(-time.Second).Format(time.RFC3339), Secrets: []ServiceAccountSecretHash{h}},
		},
	})
	saStore, err := LoadFileServiceAccountStore(saPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	mapping := stubMachineMapping{claims: map[string]MappedClaims{
		"svc-dbt":   {Groups: []string{"analysts"}, Roles: []tokenclaims.Role{tokenclaims.RoleComputeUser}},
		"svc-admin": {Groups: []string{"analysts"}, Roles: []tokenclaims.Role{tokenclaims.RoleWorkspaceAdmin}},
	}}
	svc, err := NewMachineTokenService(MachineTokenServiceConfig{
		IssuerURL:   "https://login.dp.example.com",
		WorkspaceID: "ws-abc123",
	}, key, mapping, saStore, stubMachineAuth{}, func() time.Time { return now }, nil)
	if err != nil {
		t.Fatalf("NewMachineTokenService: %v", err)
	}

	rec := postMachineJSON(t, svc, "Bearer gw-token", map[string]any{"client_id": "svc-dbt", "client_secret": sec})
	if rec.Code != http.StatusOK {
		t.Fatalf("mint status = %d, want 200", rec.Code)
	}
	var resp machineTokenResponseBody
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.TokenType != tokenclaims.TokenTypeBearer || resp.ExpiresIn != int64(DefaultMachineTokenLifetime/time.Second) {
		t.Fatalf("unexpected response metadata: %+v", resp)
	}
	verified, err := domain.VerifyMachineToken(resp.AccessToken, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key.PublicJWK()}}, domain.MachinePolicy{
		Issuer:    "https://login.dp.example.com",
		Audience:  tokenclaims.Audience("ws-abc123"),
		TokenAlgs: []string{signing.AlgES256},
	}, "svc-dbt", now)
	if err != nil {
		t.Fatalf("VerifyMachineToken: %v", err)
	}
	if verified.Subject != "sa:svc-dbt" || verified.PreferredUsername != "service-account-svc-dbt" {
		t.Fatalf("unexpected identity: sub=%q user=%q", verified.Subject, verified.PreferredUsername)
	}
	if !slices.Equal(verified.Groups, []string{"analysts"}) || !slices.Equal(verified.Roles, []string{"compute:user"}) {
		t.Fatalf("unexpected claims: groups=%v roles=%v", verified.Groups, verified.Roles)
	}

	verifyRec := postMachineJSON(t, svc, "Bearer gw-token", map[string]any{"client_id": "svc-dbt", "client_secret": sec, "verify_only": true})
	if verifyRec.Code != http.StatusOK {
		t.Fatalf("verify_only status = %d, want 200", verifyRec.Code)
	}
	var vResp machineTokenResponseBody
	if err := json.Unmarshal(verifyRec.Body.Bytes(), &vResp); err != nil || !vResp.Verified || vResp.AccessToken != "" {
		t.Fatalf("verify_only body = %+v, err=%v", vResp, err)
	}

	cases := []struct {
		name string
		auth string
		body map[string]any
		want int
	}{
		{name: "missing gw auth", auth: "", body: map[string]any{"client_id": "svc-dbt", "client_secret": sec}, want: http.StatusUnauthorized},
		{name: "wrong gw auth", auth: "Bearer bogus", body: map[string]any{"client_id": "svc-dbt", "client_secret": sec}, want: http.StatusUnauthorized},
		{name: "wrong secret", auth: "Bearer gw-token", body: map[string]any{"client_id": "svc-dbt", "client_secret": flipLastChar(sec)}, want: http.StatusUnauthorized},
		{name: "disabled", auth: "Bearer gw-token", body: map[string]any{"client_id": "svc-disabled", "client_secret": sec}, want: http.StatusUnauthorized},
		{name: "expired", auth: "Bearer gw-token", body: map[string]any{"client_id": "svc-expired", "client_secret": sec}, want: http.StatusUnauthorized},
		{name: "unmapped", auth: "Bearer gw-token", body: map[string]any{"client_id": "svc-unmapped", "client_secret": sec}, want: http.StatusForbidden},
		{name: "forbidden admin role", auth: "Bearer gw-token", body: map[string]any{"client_id": "svc-admin", "client_secret": sec}, want: http.StatusForbidden},
		{name: "missing fields", auth: "Bearer gw-token", body: map[string]any{"client_id": "svc-dbt"}, want: http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := postMachineJSON(t, svc, tc.auth, tc.body)
			if r.Code != tc.want {
				t.Fatalf("status = %d, want %d", r.Code, tc.want)
			}
		})
	}

	getRec := httptest.NewRecorder()
	svc.ServeHTTP(getRec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, PathInternalMachineToken, nil))
	if getRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", getRec.Code)
	}

	unavailSvc, err := NewMachineTokenService(MachineTokenServiceConfig{
		IssuerURL:   "https://login.dp.example.com",
		WorkspaceID: "ws-abc123",
	}, key, mapping, saStore, stubMachineAuth{err: errors.New("api down")}, func() time.Time { return now }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := postMachineJSON(t, unavailSvc, "Bearer gw-token", map[string]any{"client_id": "svc-dbt", "client_secret": sec}); r.Code != http.StatusServiceUnavailable {
		t.Fatalf("auth outage status = %d, want 503", r.Code)
	}
}

func TestSignMachineAccessTokenValidation(t *testing.T) {
	key := newTestSignerKey(t)
	if _, err := SignMachineAccessToken(context.Background(), nil, MachineTokenRequest{}); err == nil {
		t.Fatal("expected error with nil signer")
	}
	cases := []MachineTokenRequest{
		{WorkspaceID: "ws-1", ClientID: "svc-a"},
		{Issuer: "https://login.example.com", ClientID: "svc-a"},
		{Issuer: "https://login.example.com", WorkspaceID: "ws-1", ClientID: "bad"},
		{Issuer: "https://login.example.com", WorkspaceID: "ws-1", ClientID: "svc-a", Lifetime: -time.Second},
		{Issuer: "https://login.example.com", WorkspaceID: "ws-1", ClientID: "svc-a", Roles: []tokenclaims.Role{"unknown:role"}},
		{Issuer: "https://login.example.com", WorkspaceID: "ws-1", ClientID: "svc-a", Roles: []tokenclaims.Role{tokenclaims.RoleWorkspaceAdmin}},
		{Issuer: "https://login.example.com", WorkspaceID: "ws-1", ClientID: "svc-a", Roles: []tokenclaims.Role{tokenclaims.RoleCatalogAdmin}},
	}
	for i, tc := range cases {
		if _, err := SignMachineAccessToken(context.Background(), key, tc); err == nil {
			t.Fatalf("case %d: expected error", i)
		}
	}
}

func postMachineJSON(t *testing.T, h http.Handler, auth string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, PathInternalMachineToken, bytes.NewReader(raw))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestMachineServiceDepsAndConfigValidation(t *testing.T) {
	key := newTestSignerKey(t)
	mapping := stubMachineMapping{}
	accounts := DenyAllServiceAccountStore{}
	auth := stubMachineAuth{}
	validCfg := MachineTokenServiceConfig{
		IssuerURL:   "https://login.dp.example.com",
		WorkspaceID: "ws-abc123",
	}
	if _, err := NewMachineTokenService(MachineTokenServiceConfig{WorkspaceID: "ws-abc123"}, key, mapping, accounts, auth, nil, nil); err == nil {
		t.Fatal("expected error for empty IssuerURL")
	}
	if _, err := NewMachineTokenService(MachineTokenServiceConfig{IssuerURL: "https://login.dp.example.com"}, key, mapping, accounts, auth, nil, nil); err == nil {
		t.Fatal("expected error for invalid WorkspaceID")
	}
	if _, err := NewMachineTokenService(MachineTokenServiceConfig{IssuerURL: "https://login.dp.example.com", WorkspaceID: "ws-abc123", Lifetime: -time.Second}, key, mapping, accounts, auth, nil, nil); err == nil {
		t.Fatal("expected error for negative lifetime")
	}
	if _, err := NewMachineTokenService(validCfg, nil, mapping, accounts, auth, nil, nil); err == nil {
		t.Fatal("expected error for nil signer")
	}
	if _, err := NewMachineTokenService(validCfg, key, nil, accounts, auth, nil, nil); err == nil {
		t.Fatal("expected error for nil mapping")
	}
	if _, err := NewMachineTokenService(validCfg, key, mapping, nil, auth, nil, nil); err == nil {
		t.Fatal("expected error for nil accounts")
	}
	if _, err := NewMachineTokenService(validCfg, key, mapping, accounts, nil, nil, nil); err == nil {
		t.Fatal("expected error for nil auth")
	}

	if err := validateMachineConfig(Config{}); err != nil {
		t.Fatalf("disabled machine config: %v", err)
	}
	if err := validateMachineConfig(Config{Machine: MachineTokenConfig{Audience: "aud"}}); err == nil {
		t.Fatal("expected error for missing workspace ID")
	}
	if err := validateMachineConfig(Config{WorkspaceID: "ws-abc123", Machine: MachineTokenConfig{Authenticator: auth}}); err != nil {
		t.Fatalf("injected authenticator: %v", err)
	}
	if err := validateMachineConfig(Config{WorkspaceID: "ws-abc123", Machine: MachineTokenConfig{Audience: "aud"}}); err == nil {
		t.Fatal("expected error for missing service account")
	}
	if err := validateMachineConfig(Config{WorkspaceID: "ws-abc123", Machine: MachineTokenConfig{Audience: "aud", ServiceAccount: "bad-user"}}); err == nil {
		t.Fatal("expected error for invalid service account format")
	}
	if err := validateMachineConfig(Config{WorkspaceID: "ws-abc123", Machine: MachineTokenConfig{Audience: "aud", ServiceAccount: "system:serviceaccount:compute:gateway"}}); err == nil {
		t.Fatal("expected error for missing API server")
	}
	if err := validateMachineConfig(Config{WorkspaceID: "ws-abc123", Machine: MachineTokenConfig{Audience: "aud", ServiceAccount: "system:serviceaccount:compute:gateway", APIServer: "https://10.96.0.1:443"}}); err != nil {
		t.Fatalf("valid machine config: %v", err)
	}

	if code := RunCLI(context.Background(), []string{"init-service-accounts", "--bad-flag"}, func(string) string { return "" }); code != 2 {
		t.Fatalf("RunCLI init-service-accounts bad flag = %d, want 2", code)
	}
	if code := RunCLI(context.Background(), nil, func(string) string { return "" }); code != 2 {
		t.Fatalf("RunCLI serve missing env = %d, want 2", code)
	}
}
