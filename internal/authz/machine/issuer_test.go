package machine

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/domain"
)

func TestIssuerTokensVerifyAndMint(t *testing.T) {
	secret, err := clusterspec.NewServiceAccountSecret()
	if err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("gw-projected-sa-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gw-projected-sa-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client"})
			return
		}
		var req issuerTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch req.ClientID {
		case "svc-dbt":
			if req.ClientSecret != secret {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client"})
				return
			}
			if req.VerifyOnly {
				_ = json.NewEncoder(w).Encode(map[string]any{"verified": true})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "minted.jwt.value", "token_type": "Bearer"})
		case "svc-unmapped":
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "access_denied"})
		case "svc-outage":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "svc-redirect":
			http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(srv.Close)

	src, err := NewIssuerTokens(IssuerConfig{
		TokenEndpoint: srv.URL + "/internal/machine-token",
		TokenFile:     tokenFile,
		HTTPClient:    srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewIssuerTokens: %v", err)
	}
	id, err := src.Verify(context.Background(), domain.NewClientCredentials("svc-dbt", secret))
	if err != nil {
		t.Fatalf("Verify valid: %v", err)
	}
	if id.ClientID != "svc-dbt" || id.Secret() != secret {
		t.Fatalf("unexpected identity: %+v", id)
	}
	if strings.Contains(id.String(), secret) {
		t.Fatalf("MachineIdentity.String leaked secret")
	}
	tok, err := src.Mint(context.Background(), id)
	if err != nil || tok != "minted.jwt.value" {
		t.Fatalf("Mint = (%q, %v)", tok, err)
	}

	if _, err := src.Verify(context.Background(), domain.NewClientCredentials("svc-dbt", "not-a-valid-secret")); !errors.Is(err, app.ErrCredentialRefused) {
		t.Fatalf("malformed secret err = %v, want ErrCredentialRefused", err)
	}
	if _, err := src.Verify(context.Background(), domain.NewClientCredentials("bad-id", secret)); !errors.Is(err, app.ErrCredentialRefused) {
		t.Fatalf("bad client id err = %v, want ErrCredentialRefused", err)
	}
	otherSecret, _ := clusterspec.NewServiceAccountSecret()
	if _, err := src.Verify(context.Background(), domain.NewClientCredentials("svc-dbt", otherSecret)); !errors.Is(err, app.ErrCredentialRefused) || strings.Contains(err.Error(), otherSecret) {
		t.Fatalf("wrong secret err = %v", err)
	}
	if _, err := src.Verify(context.Background(), domain.NewClientCredentials("svc-unmapped", secret)); !errors.Is(err, app.ErrCredentialRefused) {
		t.Fatalf("unmapped err = %v, want ErrCredentialRefused", err)
	}
	if _, err := src.Verify(context.Background(), domain.NewClientCredentials("svc-outage", secret)); err == nil || errors.Is(err, app.ErrCredentialRefused) {
		t.Fatalf("outage err = %v, want transient error", err)
	}
	if _, err := src.Verify(context.Background(), domain.NewClientCredentials("svc-redirect", secret)); err == nil || errors.Is(err, app.ErrCredentialRefused) {
		t.Fatalf("redirect err = %v, want transient error", err)
	}
	if _, err := src.Mint(context.Background(), app.NewMachineIdentity("svc-unmapped", secret)); !errors.Is(err, app.ErrTokenRefused) {
		t.Fatalf("mint refused err = %v, want ErrTokenRefused", err)
	}
	if _, err := src.Mint(context.Background(), app.NewMachineIdentity("svc-outage", secret)); err == nil || errors.Is(err, app.ErrTokenRefused) {
		t.Fatalf("mint outage err = %v, want transient error", err)
	}
	if _, err := src.Mint(context.Background(), app.MachineIdentity{}); err == nil {
		t.Fatal("expected error for empty identity")
	}
}

func TestNewIssuerTokensValidation(t *testing.T) {
	badEndpoints := []string{
		"",
		"://bad",
		"ftp://issuer:8443/internal/machine-token",
		"https://user:pass@issuer:8443/internal/machine-token",
		"https://issuer:8443/internal/machine-token?x=1",
		"https://issuer:8443/internal/machine-token#frag",
	}
	for _, ep := range badEndpoints {
		if _, err := NewIssuerTokens(IssuerConfig{TokenEndpoint: ep, TokenFile: "/t"}); err == nil {
			t.Fatalf("endpoint %q: expected error", ep)
		}
	}
	if _, err := NewIssuerTokens(IssuerConfig{TokenEndpoint: "https://issuer:8443/internal/machine-token"}); err == nil {
		t.Fatal("expected error for empty token file")
	}
}
