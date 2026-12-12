package symptom

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/allodium-co/contract/tokenclaims"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/jwks"
	"github.com/allodium-co/dataplane/internal/issuer"
	"github.com/allodium-co/dataplane/internal/signing"
)

type symptomStubOIDC struct {
	server        *httptest.Server
	caFile        string
	key           *ecdsa.PrivateKey
	kid           string
	clientID      string
	clientSecret  string
	mu            sync.Mutex
	claims        map[string]any
	lastAuthQuery url.Values
}

func newSymptomStubOIDC(t *testing.T, clientID, clientSecret string, claims map[string]any) *symptomStubOIDC {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := &symptomStubOIDC{
		key:          key,
		kid:          "stub-idp-k1",
		clientID:     clientID,
		clientSecret: clientSecret,
		claims:       claims,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                s.server.URL,
			"authorization_endpoint":                s.server.URL + "/authorize",
			"token_endpoint":                        s.server.URL + "/token",
			"jwks_uri":                              s.server.URL + "/jwks",
			"token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		jwk := jose.JSONWebKey{Key: &s.key.PublicKey, KeyID: s.kid, Algorithm: string(jose.ES256), Use: "sig"}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != url.QueryEscape(s.clientID) || p != url.QueryEscape(s.clientSecret) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = r.ParseForm()
		s.mu.Lock()
		authQ := s.lastAuthQuery
		claimCopy := make(map[string]any, len(s.claims))
		for k, v := range s.claims {
			claimCopy[k] = v
		}
		s.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != authQ.Get("code_challenge") {
			http.Error(w, "pkce mismatch", http.StatusBadRequest)
			return
		}
		now := time.Now()
		payload := map[string]any{
			"iss":   s.server.URL,
			"aud":   s.clientID,
			"exp":   now.Add(5 * time.Minute).Unix(),
			"iat":   now.Unix(),
			"nonce": authQ.Get("nonce"),
		}
		for k, v := range claimCopy {
			payload[k] = v
		}
		signer, _ := jose.NewSigner(
			jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: s.key, KeyID: s.kid, Algorithm: string(jose.ES256)}},
			(&jose.SignerOptions{}).WithType("JWT"),
		)
		tok, _ := jwt.Signed(signer).Claims(payload).Serialize()
		_ = json.NewEncoder(w).Encode(map[string]any{"id_token": tok})
	})
	s.server = httptest.NewTLSServer(mux)
	t.Cleanup(s.server.Close)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.server.Certificate().Raw})
	s.caFile = filepath.Join(t.TempDir(), "stub-idp-ca.crt")
	if err := os.WriteFile(s.caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return s
}

func symptomDPoPKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := jose.JSONWebKey{Key: &key.PublicKey, Algorithm: string(jose.ES256)}
	tp, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return key, base64.RawURLEncoding.EncodeToString(tp)
}

func symptomDPoPProof(t *testing.T, key *ecdsa.PrivateKey, htu, jti, accessToken string) string {
	t.Helper()
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithType("dpop+jwt").WithHeader("jwk", &jose.JSONWebKey{Key: &key.PublicKey}),
	)
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{
		"jti": jti,
		"htm": http.MethodPost,
		"htu": htu,
		"iat": time.Now().Unix(),
	}
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		claims["ath"] = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

type symptomIssuerEnv struct {
	rt              *issuer.Runtime
	idp             *symptomStubOIDC
	mappingFile     string
	caPEM           []byte
	issuerURL       string
	workspaceOrigin string
	workspaceID     string
	clientID        string
	redirectURI     string
	httpClient      *http.Client
}

func startSymptomIssuer(t *testing.T, preset, hostedDomain string, initialClaims map[string]any, mappingJSON string) *symptomIssuerEnv {
	t.Helper()
	const (
		issuerURL       = "https://login.lakehouse.example.com"
		workspaceOrigin = "https://acme.app.allodium.io"
		workspaceID     = "ws-signin-test"
	)
	keyDir := t.TempDir()
	tlsDir := t.TempDir()
	mappingFile := filepath.Join(t.TempDir(), "mapping.json")
	if err := os.WriteFile(mappingFile, []byte(mappingJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	_, privPEM, _ := issuerTestKeyPEMs(t)
	if err := os.WriteFile(filepath.Join(keyDir, signing.DefaultActiveKeyFile), privPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	caPEM, leafCertPEM, leafKeyPEM := issuerTestPrivateCA(t)
	if err := os.WriteFile(filepath.Join(tlsDir, "tls.crt"), leafCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tlsDir, "tls.key"), leafKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	mr := miniredis.RunT(t)
	mr.RequireAuth("vk-pw")
	plainDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	idp := newSymptomStubOIDC(t, "dp-client", "dp-secret", initialClaims)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	rt, err := issuer.NewRuntime(ctx, issuer.Config{
		IssuerURL:       issuerURL,
		WorkspaceOrigin: workspaceOrigin,
		WorkspaceID:     workspaceID,
		SigningKeyDir:   keyDir,
		SigningKeyFile:  signing.DefaultActiveKeyFile,
		JWKSTLSDir:      tlsDir,
		MappingFile:     mappingFile,
		PublicAddr:      "127.0.0.1:0",
		JWKSAddr:        "127.0.0.1:0",
		HealthAddr:      "127.0.0.1:0",
		ReloadInterval:  20 * time.Millisecond,
		ValkeyAddr:      mr.Addr(),
		ValkeyPassword:  "vk-pw",
		ValkeyDial:      plainDial,
		IdP: issuer.IdPConfig{
			Issuer:       idp.server.URL,
			ClientID:     "dp-client",
			ClientSecret: "dp-secret",
			CAFile:       idp.caFile,
			Preset:       preset,
			HostedDomain: hostedDomain,
		},
	}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	if _, err := rt.ReplayStore.Arm(ctx, 2*time.Minute); err != nil {
		t.Fatal(err)
	}
	mr.FastForward(2*time.Minute + 5*time.Second)

	done := make(chan error, 1)
	go func() { done <- rt.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("issuer shutdown: %v", err)
		}
	})
	return &symptomIssuerEnv{
		rt:              rt,
		idp:             idp,
		mappingFile:     mappingFile,
		caPEM:           caPEM,
		issuerURL:       issuerURL,
		workspaceOrigin: workspaceOrigin,
		workspaceID:     workspaceID,
		clientID:        tokenclaims.Audience(workspaceID),
		redirectURI:     workspaceOrigin + "/auth/dataplane/callback",
		httpClient: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (e *symptomIssuerEnv) updateMappingFile(t *testing.T, content string) {
	t.Helper()
	if err := os.WriteFile(e.mappingFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	store, ok := e.rt.Mapping.(*issuer.FileMappingStore)
	if !ok {
		t.Fatalf("rt.Mapping has type %T, want *issuer.FileMappingStore", e.rt.Mapping)
	}
	if _, err := store.Reload(); err != nil {
		t.Fatalf("reload mapping store: %v", err)
	}
}

func (e *symptomIssuerEnv) runSignInUpToCallback(t *testing.T, verifier, jkt string) (int, string, *url.URL) {
	t.Helper()
	sum := sha256.Sum256([]byte(verifier))
	authQ := url.Values{
		"response_type":         {"code"},
		"client_id":             {e.clientID},
		"redirect_uri":          {e.redirectURI},
		"state":                 {"ws-st"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
		"dpop_jkt":              {jkt},
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+e.rt.PublicAddr+issuer.PathAuthorize+"?"+authQ.Encode(), http.NoBody)
	resp, err := e.httpClient.Do(req)
	if err != nil {
		t.Fatalf("GET /oauth/authorize: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("/oauth/authorize status = %d, want 302", resp.StatusCode)
	}
	var txCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "__Host-issuer-tx" {
			txCookie = c
		}
	}
	upURL, _ := url.Parse(resp.Header.Get("Location"))
	e.idp.mu.Lock()
	e.idp.lastAuthQuery = upURL.Query()
	e.idp.mu.Unlock()

	cbQ := url.Values{"state": {upURL.Query().Get("state")}, "code": {"up-code"}}
	cbReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+e.rt.PublicAddr+issuer.PathOIDCCallback+"?"+cbQ.Encode(), http.NoBody)
	cbReq.AddCookie(txCookie)
	cbResp, err := e.httpClient.Do(cbReq)
	if err != nil {
		t.Fatalf("GET /oidc/callback: %v", err)
	}
	body, _ := io.ReadAll(cbResp.Body)
	_ = cbResp.Body.Close()
	loc, _ := url.Parse(cbResp.Header.Get("Location"))
	return cbResp.StatusCode, string(body), loc
}

func TestIssuerBrowserOIDCSignInProducesVerifiedDPoPTokenAcrossGenericAndEntraIdPs(t *testing.T) {
	cases := []struct {
		name         string
		preset       string
		idpClaims    map[string]any
		mappingJSON  string
		wantSubject  string
		wantUsername string
	}{
		{
			name:   "generic_oidc_idp_ignores_upstream_privileges",
			preset: issuer.IdPPresetGeneric,
			idpClaims: map[string]any{
				"sub":                "kc-sub-alice",
				"preferred_username": "alice@acme.example",
				"groups":             []string{"analysts"},
				"allodium_roles":     []string{"workspace:admin", "catalog:admin"},
				"realm_access":       map[string]any{"roles": []string{"admin"}},
			},
			mappingJSON:  `{"groups":{"analysts":"data-analysts"},"role_bindings":{"by_group":{"analysts":["workspace:viewer","compute:user"]}}}`,
			wantSubject:  "kc-sub-alice",
			wantUsername: "alice@acme.example",
		},
		{
			name:   "entra_oidc_idp_uses_oid_and_upn",
			preset: issuer.IdPPresetEntra,
			idpClaims: map[string]any{
				"sub":            "pairwise-ignored",
				"oid":            "entra-oid-777",
				"upn":            "bob@contoso.example",
				"groups":         []string{"entra-group-guid"},
				"allodium_roles": []string{"workspace:admin"},
			},
			mappingJSON:  `{"groups":{"entra-group-guid":"data-analysts"},"role_bindings":{"by_group":{"entra-group-guid":["workspace:viewer","compute:user"]}}}`,
			wantSubject:  "entra-oid-777",
			wantUsername: "bob@contoso.example",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := startSymptomIssuer(t, tc.preset, "", tc.idpClaims, tc.mappingJSON)
			browserKey, jkt := symptomDPoPKey(t)
			verifier := "symptom-browser-pkce-verifier-0123456789-abcdef"

			status, body, loc := env.runSignInUpToCallback(t, verifier, jkt)
			if status != http.StatusFound || loc.Query().Get("code") == "" {
				t.Fatalf("/oidc/callback status = %d, want 302 (body=%s)", status, body)
			}

			tokForm := url.Values{
				"grant_type":    {"authorization_code"},
				"code":          {loc.Query().Get("code")},
				"code_verifier": {verifier},
				"client_id":     {env.clientID},
				"redirect_uri":  {env.redirectURI},
			}
			tokReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+env.rt.PublicAddr+issuer.PathToken, strings.NewReader(tokForm.Encode()))
			tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			tokReq.Header.Set("Origin", env.workspaceOrigin)
			tokReq.Header.Set("DPoP", symptomDPoPProof(t, browserKey, env.issuerURL+issuer.PathToken, "proof-1", ""))
			tokResp, err := env.httpClient.Do(tokReq)
			if err != nil {
				t.Fatalf("POST /oauth/token: %v", err)
			}
			tokBody, _ := io.ReadAll(tokResp.Body)
			_ = tokResp.Body.Close()
			if tokResp.StatusCode != http.StatusOK {
				t.Fatalf("POST /oauth/token status = %d, want 200 (body=%s)", tokResp.StatusCode, string(tokBody))
			}
			var tokenPayload struct {
				AccessToken  string `json:"access_token"`
				TokenType    string `json:"token_type"`
				ExpiresIn    int64  `json:"expires_in"`
				RefreshToken string `json:"refresh_token"`
			}
			if err := json.Unmarshal(tokBody, &tokenPayload); err != nil {
				t.Fatal(err)
			}
			if tokenPayload.TokenType != "DPoP" || tokenPayload.ExpiresIn != 300 || tokenPayload.RefreshToken == "" {
				t.Fatalf("unexpected token response: %+v", tokenPayload)
			}

			trustedClient, err := jwks.NewHTTPClient(env.caPEM)
			if err != nil {
				t.Fatal(err)
			}
			liveJWKS, err := jwks.NewLive("https://"+env.rt.JWKSAddr+issuer.PathJWKS, trustedClient, nil)
			if err != nil {
				t.Fatal(err)
			}
			keySet, err := liveJWKS.KeySet(t.Context())
			if err != nil {
				t.Fatalf("fetch issuer JWKS over private CA: %v", err)
			}
			verifyCfg := domain.Config{
				Issuer:         env.issuerURL,
				Audience:       env.clientID,
				AllowedOrigin:  env.workspaceOrigin,
				TokenAlgs:      []string{signing.AlgES256},
				ProofAlgs:      []string{signing.AlgES256},
				ProofMaxAge:    domain.DefaultProofMaxAge,
				ProofMaxFuture: domain.DefaultProofMaxFuture,
				Leeway:         5 * time.Second,
			}
			verified, err := domain.VerifyAccessToken(tokenPayload.AccessToken, keySet, verifyCfg, time.Now())
			if err != nil {
				t.Fatalf("gateway VerifyAccessToken failed: %v", err)
			}
			if verified.Subject != tc.wantSubject || verified.PreferredUsername != tc.wantUsername || verified.JKT != jkt {
				t.Fatalf("verified token identity mismatch: got=%+v want sub=%q user=%q jkt=%q", verified, tc.wantSubject, tc.wantUsername, jkt)
			}
			if !slices.Equal(verified.Groups, []string{"data-analysts"}) || verified.WorkspaceAdmin() || verified.CatalogAdmin() || !verified.UsesCompute() {
				t.Fatalf("verified token privileges mismatch: groups=%v roles=%v", verified.Groups, verified.Roles)
			}

			gwProof := symptomDPoPProof(t, browserKey, "https://wh-1.lakehouse.example.com/v1/statement", "proof-2", tokenPayload.AccessToken)
			gwReq := domain.Request{
				Method: http.MethodPost,
				Host:   "wh-1.lakehouse.example.com",
				Path:   "/v1/statement",
				Origin: env.workspaceOrigin,
			}
			if _, err := domain.VerifyProof(gwProof, gwReq, verified, verifyCfg, time.Now()); err != nil {
				t.Fatalf("gateway VerifyProof against issued DPoP token failed: %v", err)
			}

			refForm := url.Values{
				"grant_type":    {"refresh_token"},
				"refresh_token": {tokenPayload.RefreshToken},
				"client_id":     {env.clientID},
			}
			refReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+env.rt.PublicAddr+issuer.PathToken, strings.NewReader(refForm.Encode()))
			refReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			refReq.Header.Set("Origin", env.workspaceOrigin)
			refReq.Header.Set("DPoP", symptomDPoPProof(t, browserKey, env.issuerURL+issuer.PathToken, "proof-3", ""))
			refResp, err := env.httpClient.Do(refReq)
			if err != nil {
				t.Fatal(err)
			}
			refBody, _ := io.ReadAll(refResp.Body)
			_ = refResp.Body.Close()
			if refResp.StatusCode != http.StatusOK {
				t.Fatalf("refresh status = %d, want 200 (body=%s)", refResp.StatusCode, string(refBody))
			}
			var rotated struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
			}
			_ = json.Unmarshal(refBody, &rotated)
			if rotated.RefreshToken == "" || rotated.RefreshToken == tokenPayload.RefreshToken {
				t.Fatal("refresh token did not rotate")
			}
			if _, err := domain.VerifyAccessToken(rotated.AccessToken, keySet, verifyCfg, time.Now()); err != nil {
				t.Fatalf("rotated access token failed verification: %v", err)
			}

			reuseReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+env.rt.PublicAddr+issuer.PathToken, strings.NewReader(refForm.Encode()))
			reuseReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			reuseReq.Header.Set("Origin", env.workspaceOrigin)
			reuseReq.Header.Set("DPoP", symptomDPoPProof(t, browserKey, env.issuerURL+issuer.PathToken, "proof-4", ""))
			reuseResp, err := env.httpClient.Do(reuseReq)
			if err != nil {
				t.Fatal(err)
			}
			_ = reuseResp.Body.Close()
			if reuseResp.StatusCode != http.StatusBadRequest {
				t.Fatalf("reused refresh status = %d, want 400", reuseResp.StatusCode)
			}

			revokedForm := url.Values{
				"grant_type":    {"refresh_token"},
				"refresh_token": {rotated.RefreshToken},
				"client_id":     {env.clientID},
			}
			revokedReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+env.rt.PublicAddr+issuer.PathToken, strings.NewReader(revokedForm.Encode()))
			revokedReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			revokedReq.Header.Set("Origin", env.workspaceOrigin)
			revokedReq.Header.Set("DPoP", symptomDPoPProof(t, browserKey, env.issuerURL+issuer.PathToken, "proof-5", ""))
			revokedResp, err := env.httpClient.Do(revokedReq)
			if err != nil {
				t.Fatal(err)
			}
			_ = revokedResp.Body.Close()
			if revokedResp.StatusCode != http.StatusBadRequest {
				t.Fatalf("rotated refresh after family revocation status = %d, want 400", revokedResp.StatusCode)
			}
		})
	}
}

func TestIssuerGooglePresetRefusesPersonalGmailAndForeignWorkspaceDomain(t *testing.T) {
	if _, err := issuer.NewRuntime(t.Context(), issuer.Config{
		IssuerURL:       "https://login.lakehouse.example.com",
		WorkspaceOrigin: "https://acme.app.allodium.io",
		WorkspaceID:     "ws-google",
		ValkeyAddr:      "127.0.0.1:6379",
		ValkeyCAFile:    "/nonexistent",
		IdP: issuer.IdPConfig{
			Issuer:       "https://accounts.google.com",
			ClientID:     "g-client",
			ClientSecret: "g-secret",
			Preset:       issuer.IdPPresetGoogle,
		},
	}, nil, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("expected google preset without hosted_domain to fail at issuer startup")
	}

	env := startSymptomIssuer(
		t,
		issuer.IdPPresetGoogle,
		"acme.example",
		map[string]any{
			"sub":            "google-alice",
			"email":          "alice@acme.example",
			"email_verified": true,
			"hd":             "acme.example",
		},
		`{"role_bindings":{"by_subject":{"google-alice":["workspace:viewer"]}}}`,
	)

	browserKey, jkt := symptomDPoPKey(t)
	verifier := "google-symptom-pkce-verifier-0123456789-abcdefg"

	status, body, loc := env.runSignInUpToCallback(t, verifier, jkt)
	if status != http.StatusFound || loc.Query().Get("code") == "" {
		t.Fatalf("matching Google Workspace user failed sign-in: status=%d body=%s", status, body)
	}
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {loc.Query().Get("code")},
		"code_verifier": {verifier},
		"client_id":     {env.clientID},
		"redirect_uri":  {env.redirectURI},
	}
	tokReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+env.rt.PublicAddr+issuer.PathToken, strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.Header.Set("Origin", env.workspaceOrigin)
	tokReq.Header.Set("DPoP", symptomDPoPProof(t, browserKey, env.issuerURL+issuer.PathToken, "google-1", ""))
	tokResp, err := env.httpClient.Do(tokReq)
	if err != nil {
		t.Fatal(err)
	}
	tokBody, _ := io.ReadAll(tokResp.Body)
	_ = tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK {
		t.Fatalf("matching Google Workspace token exchange = %d %s, want 200", tokResp.StatusCode, string(tokBody))
	}

	env.idp.mu.Lock()
	env.idp.claims = map[string]any{
		"sub":            "gmail-stranger",
		"email":          "stranger@gmail.com",
		"email_verified": true,
	}
	env.idp.mu.Unlock()
	gmailStatus, gmailBody, _ := env.runSignInUpToCallback(t, verifier, jkt)
	if gmailStatus != http.StatusForbidden {
		t.Fatalf("personal Gmail account status = %d body=%s, want 403", gmailStatus, gmailBody)
	}

	env.idp.mu.Lock()
	env.idp.claims = map[string]any{
		"sub":            "foreign-ws-user",
		"email":          "mallory@other.example",
		"email_verified": true,
		"hd":             "other.example",
	}
	env.idp.mu.Unlock()
	foreignStatus, foreignBody, _ := env.runSignInUpToCallback(t, verifier, jkt)
	if foreignStatus != http.StatusForbidden {
		t.Fatalf("foreign Workspace domain status = %d body=%s, want 403", foreignStatus, foreignBody)
	}
}

func TestIssuerRefusesUnmappedUserAtSignInAndAtRefreshWhileAdmittingGroupsOnlyUser(t *testing.T) {
	env := startSymptomIssuer(
		t,
		issuer.IdPPresetGeneric,
		"",
		map[string]any{
			"sub":                "user-access-check",
			"preferred_username": "dana@acme.example",
			"groups":             []string{"idp-readers"},
		},
		`{}`,
	)

	browserKey, jkt := symptomDPoPKey(t)
	verifier := "mapping-symptom-pkce-verifier-0123456789-abcdef"

	unmappedStatus, unmappedBody, _ := env.runSignInUpToCallback(t, verifier, jkt)
	if unmappedStatus != http.StatusForbidden || !strings.Contains(unmappedBody, "you have no access to this workspace") {
		t.Fatalf("unmapped sign-in = (%d, %s), want 403 with clear no-access diagnostic", unmappedStatus, unmappedBody)
	}

	env.updateMappingFile(t, `{"groups":{"idp-readers":"catalog-readers"}}`)
	okStatus, okBody, loc := env.runSignInUpToCallback(t, verifier, jkt)
	if okStatus != http.StatusFound || loc.Query().Get("code") == "" {
		t.Fatalf("groups-only user failed sign-in: status=%d body=%s", okStatus, okBody)
	}

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {loc.Query().Get("code")},
		"code_verifier": {verifier},
		"client_id":     {env.clientID},
		"redirect_uri":  {env.redirectURI},
	}
	tokReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+env.rt.PublicAddr+issuer.PathToken, strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.Header.Set("Origin", env.workspaceOrigin)
	tokReq.Header.Set("DPoP", symptomDPoPProof(t, browserKey, env.issuerURL+issuer.PathToken, "map-1", ""))
	tokResp, err := env.httpClient.Do(tokReq)
	if err != nil {
		t.Fatal(err)
	}
	tokBody, _ := io.ReadAll(tokResp.Body)
	_ = tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK {
		t.Fatalf("groups-only token exchange = %d %s, want 200", tokResp.StatusCode, string(tokBody))
	}
	var tokenPayload struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(tokBody, &tokenPayload)

	trustedClient, err := jwks.NewHTTPClient(env.caPEM)
	if err != nil {
		t.Fatal(err)
	}
	liveJWKS, err := jwks.NewLive("https://"+env.rt.JWKSAddr+issuer.PathJWKS, trustedClient, nil)
	if err != nil {
		t.Fatal(err)
	}
	keySet, err := liveJWKS.KeySet(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	verified, err := domain.VerifyAccessToken(tokenPayload.AccessToken, keySet, domain.Config{
		Issuer:    env.issuerURL,
		Audience:  env.clientID,
		TokenAlgs: []string{signing.AlgES256},
		Leeway:    5 * time.Second,
	}, time.Now())
	if err != nil {
		t.Fatalf("groups-only access token verification failed: %v", err)
	}
	if !slices.Equal(verified.Groups, []string{"catalog-readers"}) || len(verified.Roles) != 0 {
		t.Fatalf("groups-only claims mismatch: groups=%v roles=%v", verified.Groups, verified.Roles)
	}

	env.updateMappingFile(t, `{}`)
	refForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokenPayload.RefreshToken},
		"client_id":     {env.clientID},
	}
	refReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+env.rt.PublicAddr+issuer.PathToken, strings.NewReader(refForm.Encode()))
	refReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	refReq.Header.Set("Origin", env.workspaceOrigin)
	refReq.Header.Set("DPoP", symptomDPoPProof(t, browserKey, env.issuerURL+issuer.PathToken, "map-2", ""))
	refResp, err := env.httpClient.Do(refReq)
	if err != nil {
		t.Fatal(err)
	}
	refBody, _ := io.ReadAll(refResp.Body)
	_ = refResp.Body.Close()
	if refResp.StatusCode != http.StatusForbidden || !strings.Contains(string(refBody), "you have no access to this workspace") {
		t.Fatalf("refresh after losing all mapped groups = (%d, %s), want 403 no access", refResp.StatusCode, string(refBody))
	}

	env.updateMappingFile(t, `{"groups":{"idp-readers":"catalog-readers"}}`)
	retryReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+env.rt.PublicAddr+issuer.PathToken, strings.NewReader(refForm.Encode()))
	retryReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	retryReq.Header.Set("Origin", env.workspaceOrigin)
	retryReq.Header.Set("DPoP", symptomDPoPProof(t, browserKey, env.issuerURL+issuer.PathToken, "map-3", ""))
	retryResp, err := env.httpClient.Do(retryReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = retryResp.Body.Close()
	if retryResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("refresh after family revocation = %d, want 400", retryResp.StatusCode)
	}
}
