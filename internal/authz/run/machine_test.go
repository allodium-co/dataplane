package run

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/domain"
)

type stubMachineTarget struct {
	got app.MachineAccess
	err error
}

func (s *stubMachineTarget) EnableMachineAccess(m app.MachineAccess) error {
	s.got = m
	return s.err
}

type stubReplayStore struct{}

func (stubReplayStore) Claim(context.Context, string, string, time.Duration, int) (domain.ProofClaim, error) {
	return domain.ProofClaim{Outcome: domain.ClaimFirstUse}, nil
}

func TestEnableMachineAccessOffAndErrors(t *testing.T) {
	var target stubMachineTarget
	if err := enableMachineAccess(Config{}, &target, os.ReadFile); err != nil {
		t.Fatalf("off: %v", err)
	}
	if target.got.Credentials != nil || target.got.Tokens != nil {
		t.Fatalf("expected nil credentials/tokens when off")
	}

	cfg := Config{
		JWKSCAFile: "/missing/ca.crt",
		Machine: MachineConfig{
			WarehouseDomain: "dp.example.com",
			TokenEndpoint:   "https://issuer:8443/internal/machine-token",
			SATokenFile:     "/var/run/token",
		},
	}
	if err := enableMachineAccess(cfg, &target, func(string) ([]byte, error) { return nil, errors.New("no file") }); err == nil || !strings.Contains(err.Error(), "AUTHZ_JWKS_CA_FILE") {
		t.Fatalf("missing CA err = %v", err)
	}
	if err := enableMachineAccess(cfg, &target, func(string) ([]byte, error) { return []byte("not pem"), nil }); err == nil || !strings.Contains(err.Error(), "AUTHZ_JWKS_CA_FILE") {
		t.Fatalf("bad CA err = %v", err)
	}

	badDomain := Config{
		Machine: MachineConfig{
			WarehouseDomain: "BAD",
			TokenEndpoint:   "https://issuer:8443/internal/machine-token",
			SATokenFile:     "/var/run/token",
		},
	}
	target.err = errors.New("bad domain")
	if err := enableMachineAccess(badDomain, &target, os.ReadFile); err == nil || !strings.Contains(err.Error(), "AUTHZ_MACHINE_WAREHOUSE_DOMAIN") {
		t.Fatalf("bad domain err = %v", err)
	}
}

func TestEnableMachineAccessEndToEndThroughIssuerEndpoint(t *testing.T) {
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := clusterspec.NewServiceAccountSecret()
	if err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("projected-gateway-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const (
		issuerURL = "https://login.dp.example.com"
		audience  = "dataplane-ws-1"
	)
	minted := signTestMachineJWT(t, issuerKey, issuerURL, audience, "svc-dbt")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer projected-gateway-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body struct {
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
			VerifyOnly   bool   `json:"verify_only"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ClientID != "svc-dbt" || body.ClientSecret != secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if body.VerifyOnly {
			_ = json.NewEncoder(w).Encode(map[string]any{"verified": true})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": minted, "token_type": "Bearer"})
	}))
	t.Cleanup(srv.Close)

	caFile := filepath.Join(t.TempDir(), "ca.crt")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	jwksJSON, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: &issuerKey.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Policy: domain.Config{
			Issuer:        issuerURL,
			Audience:      audience,
			AllowedOrigin: "https://app.example.com",
		}.WithDefaults(),
		JWKSJSON:   string(jwksJSON),
		JWKSCAFile: caFile,
		Machine: MachineConfig{
			WarehouseDomain: "dp.example.com",
			TokenEndpoint:   srv.URL + "/internal/machine-token",
			SATokenFile:     tokenFile,
		},
	}
	keys, err := newKeySource(cfg, os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	checker, err := app.NewChecker(cfg.Policy, keys, stubReplayStore{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := enableMachineAccess(cfg, checker, os.ReadFile); err != nil {
		t.Fatalf("enableMachineAccess: %v", err)
	}
	dec := checker.Check(context.Background(), domain.Request{
		Method:        http.MethodPost,
		Host:          "wh-1.dp.example.com",
		Path:          "/v1/statement",
		Authorization: "Basic " + base64.StdEncoding.EncodeToString([]byte("svc-dbt:"+secret)),
	})
	if !dec.Allow {
		t.Fatalf("expected Basic auth allowed, got %+v", dec)
	}
}

func signTestMachineJWT(t *testing.T, key *ecdsa.PrivateKey, iss, aud, clientID string) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.ES256,
		Key:       jose.JSONWebKey{Key: key, KeyID: "k1"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	payload, err := json.Marshal(map[string]any{
		"iss":                iss,
		"sub":                "sa:" + clientID,
		"aud":                aud,
		"typ":                "Bearer",
		"azp":                clientID,
		"allodium_machine":   true,
		"preferred_username": "service-account-" + clientID,
		"groups":             []string{"analysts"},
		"allodium_roles":     []string{"compute:user"},
		"iat":                now.Unix(),
		"exp":                now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return compact
}
