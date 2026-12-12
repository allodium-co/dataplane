package issuer_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/allodium-co/contract/tokenclaims"
	"github.com/allodium-co/dataplane/internal/authz/replay"
	"github.com/allodium-co/dataplane/internal/issuer"
	"github.com/allodium-co/dataplane/internal/signing"
)

type stubOIDCIdP struct {
	server        *httptest.Server
	caFile        string
	key           *ecdsa.PrivateKey
	kid           string
	clientID      string
	clientSecret  string
	mu            sync.Mutex
	nextClaims    map[string]any
	overrideNonce string
	lastAuthQuery url.Values
}

func newStubOIDCIdP(t *testing.T, clientID, clientSecret string) *stubOIDCIdP {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stub := &stubOIDCIdP{
		key:          key,
		kid:          "upstream-k1",
		clientID:     clientID,
		clientSecret: clientSecret,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", stub.handleDiscovery)
	mux.HandleFunc("/jwks", stub.handleJWKS)
	mux.HandleFunc("/authorize", stub.handleAuthorize)
	mux.HandleFunc("/token", stub.handleToken)
	stub.server = httptest.NewTLSServer(mux)
	t.Cleanup(stub.server.Close)

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: stub.server.Certificate().Raw})
	stub.caFile = filepath.Join(t.TempDir(), "idp-ca.crt")
	if err := os.WriteFile(stub.caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return stub
}

func (s *stubOIDCIdP) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	base := s.server.URL
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                base,
		"authorization_endpoint":                base + "/authorize",
		"token_endpoint":                        base + "/token",
		"jwks_uri":                              base + "/jwks",
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
	})
}

func (s *stubOIDCIdP) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	jwk := jose.JSONWebKey{Key: &s.key.PublicKey, KeyID: s.kid, Algorithm: string(jose.ES256), Use: "sig"}
	_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
}

func (s *stubOIDCIdP) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.lastAuthQuery = r.URL.Query()
	s.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (s *stubOIDCIdP) handleToken(w http.ResponseWriter, r *http.Request) {
	u, p, ok := r.BasicAuth()
	if !ok || u != url.QueryEscape(s.clientID) || p != url.QueryEscape(s.clientSecret) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	authQ := s.lastAuthQuery
	overrideNonce := s.overrideNonce
	extra := make(map[string]any, len(s.nextClaims))
	for k, v := range s.nextClaims {
		extra[k] = v
	}
	s.mu.Unlock()

	if authQ.Get("code_challenge") != "" {
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != authQ.Get("code_challenge") {
			http.Error(w, "upstream pkce mismatch", http.StatusBadRequest)
			return
		}
	}
	now := time.Now()
	nonce := authQ.Get("nonce")
	if overrideNonce != "" {
		nonce = overrideNonce
	}
	claims := map[string]any{
		"iss":   s.server.URL,
		"aud":   s.clientID,
		"exp":   now.Add(5 * time.Minute).Unix(),
		"iat":   now.Unix(),
		"nonce": nonce,
	}
	for k, v := range extra {
		claims[k] = v
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: s.key, KeyID: s.kid, Algorithm: string(jose.ES256)}},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		http.Error(w, "signer", http.StatusInternalServerError)
		return
	}
	idToken, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		http.Error(w, "sign", http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"id_token": idToken})
}

type fixedMappingStore struct {
	mu    sync.Mutex
	out   issuer.MappedClaims
	err   error
	calls int
}

func (m *fixedMappingStore) MapUser(_ context.Context, _ issuer.IdentityInput) (issuer.MappedClaims, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if m.err != nil {
		return issuer.MappedClaims{}, m.err
	}
	return m.out, nil
}

func (m *fixedMappingStore) MapServiceAccount(context.Context, string) (issuer.MappedClaims, error) {
	return issuer.MappedClaims{}, issuer.ErrUnmappedServiceAccount
}

type oauthHarness struct {
	t               *testing.T
	handler         http.Handler
	signer          *signing.P256Key
	mr              *miniredis.Miniredis
	idp             *stubOIDCIdP
	mapping         *fixedMappingStore
	issuerURL       string
	workspaceOrigin string
	workspaceID     string
	clientID        string
	redirectURI     string
}

func newOAuthHarness(t *testing.T, preset string) *oauthHarness {
	t.Helper()
	const (
		issuerURL       = "https://login.lakehouse.example.com"
		workspaceOrigin = "https://acme.app.allodium.io"
		workspaceID     = "ws-abc123"
	)
	rawKey, _ := generateP256PEM(t)
	signer, err := signing.NewP256Key(rawKey)
	if err != nil {
		t.Fatal(err)
	}
	mr := miniredis.RunT(t)
	mr.RequireAuth("vk-pass")
	sessStore := issuer.NewSessionStore(mr.Addr(), "vk-pass", plaintextDial)
	t.Cleanup(func() { _ = sessStore.Close() })
	replayStore := replay.New(mr.Addr(), "vk-pass", "issuer:dpop:", plaintextDial)
	t.Cleanup(func() { _ = replayStore.Close() })
	if _, err := replayStore.Arm(t.Context(), 2*time.Minute); err != nil {
		t.Fatal(err)
	}
	mr.FastForward(2*time.Minute + 5*time.Second)

	idp := newStubOIDCIdP(t, "issuer-client", "super-secret")
	upstream, err := issuer.NewUpstreamOIDCClient(issuer.IdPConfig{
		Issuer:       idp.server.URL,
		ClientID:     "issuer-client",
		ClientSecret: "super-secret",
		CAFile:       idp.caFile,
		Preset:       preset,
	}, nil)
	if err != nil {
		t.Fatalf("NewUpstreamOIDCClient: %v", err)
	}
	mapping := &fixedMappingStore{
		out: issuer.MappedClaims{
			Groups: []string{"mapped-analysts"},
			Roles:  []tokenclaims.Role{tokenclaims.RoleWorkspaceViewer, tokenclaims.RoleComputeUser},
		},
	}
	svc, err := issuer.NewOAuthService(
		issuer.OAuthConfig{
			IssuerURL:       issuerURL,
			WorkspaceOrigin: workspaceOrigin,
			WorkspaceID:     workspaceID,
		},
		signer,
		mapping,
		sessStore,
		replayStore,
		upstream,
		nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	if err != nil {
		t.Fatalf("NewOAuthService: %v", err)
	}
	h := issuer.NewPublicHandler(issuer.PublicConfig{
		IssuerURL:       issuerURL,
		WorkspaceOrigin: workspaceOrigin,
		OAuth:           svc,
	})
	return &oauthHarness{
		t:               t,
		handler:         h,
		signer:          signer,
		mr:              mr,
		idp:             idp,
		mapping:         mapping,
		issuerURL:       issuerURL,
		workspaceOrigin: workspaceOrigin,
		workspaceID:     workspaceID,
		clientID:        tokenclaims.Audience(workspaceID),
		redirectURI:     workspaceOrigin + "/auth/dataplane/callback",
	}
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (h *oauthHarness) startAuthorize(verifier, jkt, clientState string) (*http.Cookie, url.Values) {
	h.t.Helper()
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {h.clientID},
		"redirect_uri":          {h.redirectURI},
		"state":                 {clientState},
		"code_challenge":        {pkceS256(verifier)},
		"code_challenge_method": {"S256"},
		"dpop_jkt":              {jkt},
	}
	req := httptest.NewRequestWithContext(h.t.Context(), http.MethodGet, issuer.PathAuthorize+"?"+q.Encode(), http.NoBody)
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		h.t.Fatalf("authorize status = %d body=%s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-issuer-tx" || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Path != "/" {
		h.t.Fatalf("unexpected tx cookie: %+v", cookies)
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		h.t.Fatalf("parse authorize redirect: %v", err)
	}
	h.idp.mu.Lock()
	h.idp.lastAuthQuery = loc.Query()
	h.idp.mu.Unlock()
	return cookies[0], loc.Query()
}

func (h *oauthHarness) callCallback(txCookie *http.Cookie, state, code string) *httptest.ResponseRecorder {
	h.t.Helper()
	q := url.Values{"state": {state}, "code": {code}}
	req := httptest.NewRequestWithContext(h.t.Context(), http.MethodGet, issuer.PathOIDCCallback+"?"+q.Encode(), http.NoBody)
	if txCookie != nil {
		req.AddCookie(txCookie)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func (h *oauthHarness) callToken(form url.Values, origin, dpopHeader string) *httptest.ResponseRecorder {
	h.t.Helper()
	req := httptest.NewRequestWithContext(h.t.Context(), http.MethodPost, issuer.PathToken, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if dpopHeader != "" {
		req.Header.Set("DPoP", dpopHeader)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func TestOAuthFullFlowRefreshRotationAndMappingReevaluation(t *testing.T) {
	h := newOAuthHarness(t, issuer.IdPPresetGeneric)
	h.idp.nextClaims = map[string]any{
		"sub":                "user-1",
		"preferred_username": "alice@acme.test",
		"groups":             []string{"idp-eng"},
		"allodium_roles":     []string{"workspace:admin", "catalog:admin"},
		"realm_access":       map[string]any{"roles": []string{"admin"}},
		"resource_access":    map[string]any{"polaris": map[string]any{"roles": []string{"service_admin"}}},
	}

	key, jkt := newDPoPBrowserKey(t)
	verifier := "abcdefghijklmnopqrstuvwxyz0123456789-._~ABCDE"
	txCookie, upQ := h.startAuthorize(verifier, jkt, "client-state-1")

	cbRec := h.callCallback(txCookie, upQ.Get("state"), "up-code-1")
	if cbRec.Code != http.StatusFound {
		t.Fatalf("callback status = %d body=%s", cbRec.Code, cbRec.Body.String())
	}
	cbLoc, err := url.Parse(cbRec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if cbLoc.Query().Get("state") != "client-state-1" {
		t.Fatalf("callback client state = %q", cbLoc.Query().Get("state"))
	}
	issuerCode := cbLoc.Query().Get("code")
	if issuerCode == "" {
		t.Fatal("callback returned empty code")
	}

	proof1 := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-token-1", time.Now())
	tokRec := h.callToken(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {issuerCode},
		"code_verifier": {verifier},
		"client_id":     {h.clientID},
		"redirect_uri":  {h.redirectURI},
	}, h.workspaceOrigin, proof1)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("token status = %d body=%s", tokRec.Code, tokRec.Body.String())
	}
	if got := tokRec.Header().Get("Access-Control-Allow-Origin"); got != h.workspaceOrigin {
		t.Fatalf("token ACAO = %q, want %q", got, h.workspaceOrigin)
	}
	var tokResp struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int64  `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(tokRec.Body.Bytes(), &tokResp); err != nil {
		t.Fatal(err)
	}
	if tokResp.TokenType != "DPoP" || tokResp.ExpiresIn != 300 || tokResp.RefreshToken == "" {
		t.Fatalf("unexpected token response: %+v", tokResp)
	}

	jws, err := jose.ParseSignedCompact(tokResp.AccessToken, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	payloadBytes, err := jws.Verify(h.signer.PublicJWK())
	if err != nil {
		t.Fatal(err)
	}
	var claims tokenclaims.Payload
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "user-1" || claims.PreferredUsername != "alice@acme.test" || claims.Audience != h.clientID {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if !slices.Equal(claims.Groups, []string{"mapped-analysts"}) ||
		!slices.Equal(claims.Roles, []tokenclaims.Role{tokenclaims.RoleWorkspaceViewer, tokenclaims.RoleComputeUser}) {
		t.Fatalf("upstream privilege claims leaked or mapping ignored: groups=%v roles=%v", claims.Groups, claims.Roles)
	}

	h.mapping.mu.Lock()
	h.mapping.out = issuer.MappedClaims{
		Groups: []string{"mapped-leads"},
		Roles:  []tokenclaims.Role{tokenclaims.RoleComputeManager},
	}
	h.mapping.mu.Unlock()

	proof2 := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-refresh-1", time.Now())
	refRec := h.callToken(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokResp.RefreshToken},
		"client_id":     {h.clientID},
	}, h.workspaceOrigin, proof2)
	if refRec.Code != http.StatusOK {
		t.Fatalf("refresh status = %d body=%s", refRec.Code, refRec.Body.String())
	}
	var refResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(refRec.Body.Bytes(), &refResp)
	if refResp.RefreshToken == "" || refResp.RefreshToken == tokResp.RefreshToken {
		t.Fatal("refresh token did not rotate")
	}
	jws2, _ := jose.ParseSignedCompact(refResp.AccessToken, []jose.SignatureAlgorithm{jose.ES256})
	pb2, _ := jws2.Verify(h.signer.PublicJWK())
	var claims2 tokenclaims.Payload
	_ = json.Unmarshal(pb2, &claims2)
	if !slices.Equal(claims2.Groups, []string{"mapped-leads"}) || !slices.Equal(claims2.Roles, []tokenclaims.Role{tokenclaims.RoleComputeManager}) {
		t.Fatalf("mapping was not re-evaluated on refresh: %+v", claims2)
	}

	proof3 := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-reuse-1", time.Now())
	reuseRec := h.callToken(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokResp.RefreshToken},
		"client_id":     {h.clientID},
	}, h.workspaceOrigin, proof3)
	if reuseRec.Code != http.StatusBadRequest {
		t.Fatalf("reused refresh status = %d, want 400", reuseRec.Code)
	}

	proof4 := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-after-revoke", time.Now())
	revokedRec := h.callToken(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refResp.RefreshToken},
		"client_id":     {h.clientID},
	}, h.workspaceOrigin, proof4)
	if revokedRec.Code != http.StatusBadRequest {
		t.Fatalf("rotated token after family revocation status = %d, want 400", revokedRec.Code)
	}
}

func TestOAuthAuthorizeRefusalPaths(t *testing.T) {
	h := newOAuthHarness(t, issuer.IdPPresetGeneric)
	_, jkt := newDPoPBrowserKey(t)
	validChallenge := pkceS256("abcdefghijklmnopqrstuvwxyz0123456789-._~ABCDE")

	cases := []struct {
		name string
		edit func(q url.Values)
	}{
		{"wrong redirect host", func(q url.Values) { q.Set("redirect_uri", "https://evil.example.com/auth/dataplane/callback") }},
		{"redirect prefix attack", func(q url.Values) { q.Set("redirect_uri", h.redirectURI+"/extra") }},
		{"redirect with query", func(q url.Values) { q.Set("redirect_uri", h.redirectURI+"?next=evil") }},
		{"wrong client id", func(q url.Values) { q.Set("client_id", "other-client") }},
		{"wrong response_type", func(q url.Values) { q.Set("response_type", "token") }},
		{"plain pkce refused", func(q url.Values) { q.Set("code_challenge_method", "plain") }},
		{"missing pkce challenge", func(q url.Values) { q.Del("code_challenge") }},
		{"missing dpop_jkt", func(q url.Values) { q.Del("dpop_jkt") }},
		{"missing state", func(q url.Values) { q.Del("state") }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q := url.Values{
				"response_type":         {"code"},
				"client_id":             {h.clientID},
				"redirect_uri":          {h.redirectURI},
				"state":                 {"st-1"},
				"code_challenge":        {validChallenge},
				"code_challenge_method": {"S256"},
				"dpop_jkt":              {jkt},
			}
			tc.edit(q)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathAuthorize+"?"+q.Encode(), http.NoBody)
			req.Header.Set("Origin", h.workspaceOrigin)
			rec := httptest.NewRecorder()
			h.handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatal("/oauth/authorize must not emit CORS headers")
			}
		})
	}
}

func TestOAuthCallbackAndTokenSecurityRefusals(t *testing.T) {
	h := newOAuthHarness(t, issuer.IdPPresetEntra)
	key1, jkt1 := newDPoPBrowserKey(t)
	key2, _ := newDPoPBrowserKey(t)
	verifier := "abcdefghijklmnopqrstuvwxyz0123456789-._~ABCDE"

	t.Run("bad state refused", func(t *testing.T) {
		txCookie, _ := h.startAuthorize(verifier, jkt1, "st")
		rec := h.callCallback(txCookie, "unknown-state", "code")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad state status = %d, want 400", rec.Code)
		}
	})

	t.Run("missing or mismatched cookie refused", func(t *testing.T) {
		_, upQ := h.startAuthorize(verifier, jkt1, "st")
		if rec := h.callCallback(nil, upQ.Get("state"), "code"); rec.Code != http.StatusBadRequest {
			t.Fatalf("missing cookie status = %d, want 400", rec.Code)
		}
		_, upQ2 := h.startAuthorize(verifier, jkt1, "st")
		badCookie := &http.Cookie{Name: "__Host-issuer-tx", Value: "wrong-tx"}
		if rec := h.callCallback(badCookie, upQ2.Get("state"), "code"); rec.Code != http.StatusBadRequest {
			t.Fatalf("wrong cookie status = %d, want 400", rec.Code)
		}
	})

	t.Run("bad nonce in upstream ID token refused", func(t *testing.T) {
		h.idp.mu.Lock()
		h.idp.nextClaims = map[string]any{"oid": "entra-1", "preferred_username": "alice@contoso.com"}
		h.idp.overrideNonce = "wrong-nonce"
		h.idp.mu.Unlock()
		defer func() {
			h.idp.mu.Lock()
			h.idp.overrideNonce = ""
			h.idp.mu.Unlock()
		}()
		txCookie, upQ := h.startAuthorize(verifier, jkt1, "st")
		if rec := h.callCallback(txCookie, upQ.Get("state"), "code"); rec.Code != http.StatusBadRequest {
			t.Fatalf("bad nonce status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
		}
	})

	t.Run("entra overage refused with diagnostic", func(t *testing.T) {
		h.idp.mu.Lock()
		h.idp.nextClaims = map[string]any{"oid": "entra-2", "preferred_username": "alice@contoso.com", "hasgroups": true}
		h.idp.mu.Unlock()
		txCookie, upQ := h.startAuthorize(verifier, jkt1, "st")
		rec := h.callCallback(txCookie, upQ.Get("state"), "code")
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "overage") {
			t.Fatalf("entra overage = (%d, %s), want 403 mentioning overage", rec.Code, rec.Body.String())
		}
	})

	t.Run("empty sub or username refused", func(t *testing.T) {
		h.idp.mu.Lock()
		h.idp.nextClaims = map[string]any{"oid": "", "preferred_username": "alice@contoso.com"}
		h.idp.mu.Unlock()
		txCookie, upQ := h.startAuthorize(verifier, jkt1, "st")
		if rec := h.callCallback(txCookie, upQ.Get("state"), "code"); rec.Code != http.StatusForbidden {
			t.Fatalf("empty sub status = %d, want 403", rec.Code)
		}

		h.idp.mu.Lock()
		h.idp.nextClaims = map[string]any{"oid": "entra-3", "preferred_username": ""}
		h.idp.mu.Unlock()
		txCookie2, upQ2 := h.startAuthorize(verifier, jkt1, "st")
		if rec := h.callCallback(txCookie2, upQ2.Get("state"), "code"); rec.Code != http.StatusForbidden {
			t.Fatalf("empty username status = %d, want 403", rec.Code)
		}
	})

	issueCode := func(t *testing.T) string {
		t.Helper()
		h.idp.mu.Lock()
		h.idp.nextClaims = map[string]any{"oid": "entra-ok", "upn": "alice@contoso.com", "groups": []string{"g1"}}
		h.idp.mu.Unlock()
		txCookie, upQ := h.startAuthorize(verifier, jkt1, "st-ok")
		cbRec := h.callCallback(txCookie, upQ.Get("state"), "up-code")
		if cbRec.Code != http.StatusFound {
			t.Fatalf("callback failed: %d %s", cbRec.Code, cbRec.Body.String())
		}
		loc, _ := url.Parse(cbRec.Header().Get("Location"))
		return loc.Query().Get("code")
	}

	t.Run("wrong Origin refused", func(t *testing.T) {
		proof := makeDPoPProof(t, key1, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-origin", time.Now())
		rec := h.callToken(url.Values{"grant_type": {"authorization_code"}}, "https://evil.example.com", proof)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("wrong origin status = %d, want 403", rec.Code)
		}
	})

	t.Run("missing DPoP proof refused", func(t *testing.T) {
		rec := h.callToken(url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {"some-code"},
			"code_verifier": {verifier},
			"client_id":     {h.clientID},
			"redirect_uri":  {h.redirectURI},
		}, h.workspaceOrigin, "")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_dpop_proof") {
			t.Fatalf("missing DPoP = (%d, %s), want 400 invalid_dpop_proof", rec.Code, rec.Body.String())
		}
	})

	t.Run("wrong PKCE verifier refused and consumes code", func(t *testing.T) {
		code := issueCode(t)
		proof := makeDPoPProof(t, key1, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-pkce-1", time.Now())
		rec := h.callToken(url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"code_verifier": {"wrong-verifier-that-is-at-least-43-characters-long-000"},
			"client_id":     {h.clientID},
			"redirect_uri":  {h.redirectURI},
		}, h.workspaceOrigin, proof)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("wrong PKCE status = %d, want 400", rec.Code)
		}
	})

	t.Run("DPoP jkt mismatch refused", func(t *testing.T) {
		code := issueCode(t)
		proofWrongKey := makeDPoPProof(t, key2, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-jkt-mismatch", time.Now())
		rec := h.callToken(url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"code_verifier": {verifier},
			"client_id":     {h.clientID},
			"redirect_uri":  {h.redirectURI},
		}, h.workspaceOrigin, proofWrongKey)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_dpop_proof") {
			t.Fatalf("jkt mismatch = (%d, %s), want 400 invalid_dpop_proof", rec.Code, rec.Body.String())
		}
	})

	t.Run("replayed DPoP proof refused", func(t *testing.T) {
		code := issueCode(t)
		proof := makeDPoPProof(t, key1, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-replay-dup", time.Now())
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"code_verifier": {verifier},
			"client_id":     {h.clientID},
			"redirect_uri":  {h.redirectURI},
		}
		if rec := h.callToken(form, h.workspaceOrigin, proof); rec.Code != http.StatusOK {
			t.Fatalf("first use status = %d, want 200", rec.Code)
		}
		rec2 := h.callToken(form, h.workspaceOrigin, proof)
		if rec2.Code != http.StatusBadRequest || !strings.Contains(rec2.Body.String(), "invalid_dpop_proof") {
			t.Fatalf("replayed DPoP = (%d, %s), want 400 invalid_dpop_proof", rec2.Code, rec2.Body.String())
		}
	})
}

func TestUnconfiguredOAuthEndpointsFailClosed(t *testing.T) {
	h := issuer.NewPublicHandler(issuer.PublicConfig{
		IssuerURL:       "https://login.lakehouse.example.com",
		WorkspaceOrigin: "https://acme.app.allodium.io",
	})
	for _, tc := range []struct {
		method, path string
	}{
		{http.MethodGet, issuer.PathAuthorize},
		{http.MethodGet, issuer.PathOIDCCallback},
		{http.MethodPost, issuer.PathToken},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, http.NoBody))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s status = %d, want 503", tc.method, tc.path, rec.Code)
		}
	}
}

func TestConfigFromEnvIdPValidation(t *testing.T) {
	base := map[string]string{
		"ISSUER_URL":                "https://login.lakehouse.example.com",
		"ISSUER_WORKSPACE_ORIGIN":   "https://acme.app.allodium.io",
		"ISSUER_WORKSPACE_ID":       "ws-1",
		"ISSUER_VALKEY_ADDR":        "issuer-valkey.ns.svc:6379",
		"ISSUER_VALKEY_PASSWORD":    "pw",
		"ISSUER_VALKEY_CA_FILE":     "/etc/issuer/valkey-ca/ca.crt",
		"ISSUER_IDP_ISSUER":         "https://idp.example.com",
		"ISSUER_IDP_CLIENT_ID":      "cid",
		"ISSUER_IDP_CLIENT_SECRET":  "csec",
		"ISSUER_IDP_PRESET":         "entra",
		"ISSUER_IDP_PROXY_URL":      "http://proxy.internal:3128",
		"ISSUER_PROOF_MAX_AGE":      "45s",
		"ISSUER_PROOF_MAX_FUTURE":   "30s",
		"ISSUER_PROOFS_PER_SUBJECT": "200",
	}
	cfg, err := issuer.ConfigFromEnv(func(k string) string { return base[k] })
	if err != nil {
		t.Fatalf("valid IdP env failed: %v", err)
	}
	if !cfg.IdP.Enabled() || cfg.IdP.Preset != "entra" || cfg.ProofsPerSubject != 200 {
		t.Fatalf("unexpected parsed IdP cfg: %+v", cfg)
	}

	mutations := []struct {
		name string
		key  string
		val  string
	}{
		{"http idp issuer", "ISSUER_IDP_ISSUER", "http://idp.example.com"},
		{"missing client id", "ISSUER_IDP_CLIENT_ID", ""},
		{"missing client secret", "ISSUER_IDP_CLIENT_SECRET", ""},
		{"bad preset", "ISSUER_IDP_PRESET", "badpreset"},
		{"google missing hosted domain", "ISSUER_IDP_PRESET", "google"},
		{"bad hosted domain", "ISSUER_IDP_HOSTED_DOMAIN", "NOT_A_DOMAIN"},
		{"bad proxy url", "ISSUER_IDP_PROXY_URL", "socks5://proxy:1080"},
		{"missing workspace id", "ISSUER_WORKSPACE_ID", ""},
		{"missing valkey addr", "ISSUER_VALKEY_ADDR", ""},
		{"missing valkey ca file", "ISSUER_VALKEY_CA_FILE", ""},
		{"bad proofs per subject", "ISSUER_PROOFS_PER_SUBJECT", "0"},
		{"bad proof max age", "ISSUER_PROOF_MAX_AGE", "-5s"},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			env := make(map[string]string, len(base))
			for k, v := range base {
				env[k] = v
			}
			env[m.key] = m.val
			if _, err := issuer.ConfigFromEnv(func(k string) string { return env[k] }); err == nil {
				t.Fatalf("mutation %s succeeded, want error", m.name)
			}
		})
	}
}

func TestRuntimeWithValkeyArmsReplayAndChecksReadiness(t *testing.T) {
	keyDir := t.TempDir()
	tlsDir := t.TempDir()
	mappingFile := filepath.Join(t.TempDir(), "mapping.json")
	writeBytes(t, mappingFile, []byte(`{}`))
	_, privPEM := generateP256PEM(t)
	writeBytes(t, filepath.Join(keyDir, signing.DefaultActiveKeyFile), privPEM)
	_, leafCert, leafKey := generateTestCAAndLeaf(t, "localhost")
	writeBytes(t, filepath.Join(tlsDir, "tls.crt"), leafCert)
	writeBytes(t, filepath.Join(tlsDir, "tls.key"), leafKey)

	mr := miniredis.RunT(t)
	mr.RequireAuth("vk-secret")
	idp := newStubOIDCIdP(t, "cid", "csec")

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	rt, err := issuer.NewRuntime(ctx, issuer.Config{
		IssuerURL:       "https://login.lakehouse.example.com",
		WorkspaceOrigin: "https://acme.app.allodium.io",
		WorkspaceID:     "ws-rt",
		SigningKeyDir:   keyDir,
		SigningKeyFile:  signing.DefaultActiveKeyFile,
		JWKSTLSDir:      tlsDir,
		MappingFile:     mappingFile,
		PublicAddr:      "127.0.0.1:0",
		JWKSAddr:        "127.0.0.1:0",
		HealthAddr:      "127.0.0.1:0",
		ReloadInterval:  time.Hour,
		ValkeyAddr:      mr.Addr(),
		ValkeyPassword:  "vk-secret",
		ValkeyDial:      plaintextDial,
		IdP: issuer.IdPConfig{
			Issuer:       idp.server.URL,
			ClientID:     "cid",
			ClientSecret: "csec",
			CAFile:       idp.caFile,
		},
	}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewRuntime with Valkey + IdP: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- rt.Serve(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for !mr.Exists("issuer:dpop:warm") {
		if time.Now().After(deadline) {
			t.Fatal("replay store was never armed by Serve")
		}
		time.Sleep(10 * time.Millisecond)
	}

	readyReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+rt.HealthAddr+issuer.PathReadyz, http.NoBody)
	resp, err := http.DefaultClient.Do(readyReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("readyz with healthy Valkey = %d, want 200", resp.StatusCode)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve shutdown: %v", err)
	}
}

func TestOAuthEdgeCasesAndUpstreamKeyRotation(t *testing.T) {
	if _, err := issuer.NewOAuthService(issuer.OAuthConfig{}, nil, nil, nil, nil, nil, nil, nil); err == nil {
		t.Fatal("expected error for nil oauth deps")
	}

	h := newOAuthHarness(t, issuer.IdPPresetGeneric)
	key, jkt := newDPoPBrowserKey(t)
	verifier := "abcdefghijklmnopqrstuvwxyz0123456789-._~ABCDE"

	getTokRec := httptest.NewRecorder()
	h.handler.ServeHTTP(getTokRec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathToken, http.NoBody))
	if getTokRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /oauth/token = %d, want 405", getTokRec.Code)
	}

	postCBRec := httptest.NewRecorder()
	h.handler.ServeHTTP(postCBRec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, issuer.PathOIDCCallback, http.NoBody))
	if postCBRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /oidc/callback = %d, want 405", postCBRec.Code)
	}

	_, upErrQ := h.startAuthorize(verifier, jkt, "st-up-err")
	errCBRec := httptest.NewRecorder()
	h.handler.ServeHTTP(errCBRec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathOIDCCallback+"?error=access_denied&state="+upErrQ.Get("state"), http.NoBody))
	if errCBRec.Code != http.StatusForbidden {
		t.Fatalf("upstream error callback = %d, want 403", errCBRec.Code)
	}

	proof := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-edge-1", time.Now())
	if rec := h.callToken(url.Values{"grant_type": {"client_credentials"}}, h.workspaceOrigin, proof); rec.Code != http.StatusBadRequest {
		t.Fatalf("unsupported grant_type = %d, want 400", rec.Code)
	}

	proof2 := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-edge-2", time.Now())
	if rec := h.callToken(url.Values{"grant_type": {"authorization_code"}}, h.workspaceOrigin, proof2); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing auth code params = %d, want 400", rec.Code)
	}

	proof3 := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-edge-3", time.Now())
	if rec := h.callToken(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {"unknown-code"},
		"code_verifier": {verifier},
		"client_id":     {h.clientID},
		"redirect_uri":  {h.redirectURI},
	}, h.workspaceOrigin, proof3); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown auth code = %d, want 400", rec.Code)
	}

	h.idp.mu.Lock()
	h.idp.nextClaims = map[string]any{"sub": "u-rot", "preferred_username": "rot@acme.test"}
	h.idp.mu.Unlock()
	txCookie1, upQ1 := h.startAuthorize(verifier, jkt, "st-rot-1")
	if rec := h.callCallback(txCookie1, upQ1.Get("state"), "c1"); rec.Code != http.StatusFound {
		t.Fatalf("initial sign-in failed: %d %s", rec.Code, rec.Body.String())
	}

	newKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h.idp.mu.Lock()
	h.idp.key = newKey
	h.idp.kid = "upstream-k2"
	h.idp.mu.Unlock()
	txCookie2, upQ2 := h.startAuthorize(verifier, jkt, "st-rot-2")
	if rec := h.callCallback(txCookie2, upQ2.Get("state"), "c2"); rec.Code != http.StatusFound {
		t.Fatalf("sign-in after upstream JWKS key rotation failed: %d %s", rec.Code, rec.Body.String())
	}

	if _, err := issuer.NewUpstreamOIDCClient(issuer.IdPConfig{
		Issuer:       h.idp.server.URL,
		ClientID:     "cid",
		ClientSecret: "csec",
		CAFile:       h.idp.caFile,
		ProxyURL:     "http://proxy.internal:3128",
	}, nil); err != nil {
		t.Fatalf("NewUpstreamOIDCClient with proxy failed: %v", err)
	}
	if _, err := issuer.NewUpstreamOIDCClient(issuer.IdPConfig{
		Issuer:       h.idp.server.URL,
		ClientID:     "cid",
		ClientSecret: "csec",
		CAFile:       filepath.Join(t.TempDir(), "missing.crt"),
	}, nil); err == nil {
		t.Fatal("expected error for missing CAFile")
	}

	t.Run("unmapped user refused at sign-in and refresh while groups-only succeeds", func(t *testing.T) {
		h.mapping.mu.Lock()
		h.mapping.out = issuer.MappedClaims{}
		h.mapping.mu.Unlock()
		h.idp.mu.Lock()
		h.idp.nextClaims = map[string]any{"sub": "u-unmapped", "preferred_username": "nobody@acme.test"}
		h.idp.mu.Unlock()
		txC, q := h.startAuthorize(verifier, jkt, "st-unmapped")
		cbRec := h.callCallback(txC, q.Get("state"), "c-unmapped")
		if cbRec.Code != http.StatusForbidden || !strings.Contains(cbRec.Body.String(), "you have no access to this workspace") {
			t.Fatalf("unmapped sign-in = (%d, %s), want 403 no access", cbRec.Code, cbRec.Body.String())
		}

		h.mapping.mu.Lock()
		h.mapping.out = issuer.MappedClaims{Groups: []string{"catalog-readers"}}
		h.mapping.mu.Unlock()
		txC2, q2 := h.startAuthorize(verifier, jkt, "st-groups-only")
		cbRec2 := h.callCallback(txC2, q2.Get("state"), "c-groups-only")
		if cbRec2.Code != http.StatusFound {
			t.Fatalf("groups-only callback = %d %s, want 302", cbRec2.Code, cbRec2.Body.String())
		}
		loc, _ := url.Parse(cbRec2.Header().Get("Location"))
		proofA := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-groups-only-1", time.Now())
		tokRec := h.callToken(url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {loc.Query().Get("code")},
			"code_verifier": {verifier},
			"client_id":     {h.clientID},
			"redirect_uri":  {h.redirectURI},
		}, h.workspaceOrigin, proofA)
		if tokRec.Code != http.StatusOK {
			t.Fatalf("groups-only token = %d %s, want 200", tokRec.Code, tokRec.Body.String())
		}
		var tokResp struct {
			RefreshToken string `json:"refresh_token"`
		}
		_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)

		h.mapping.mu.Lock()
		h.mapping.out = issuer.MappedClaims{}
		h.mapping.mu.Unlock()
		proofB := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-groups-only-2", time.Now())
		refRec := h.callToken(url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {tokResp.RefreshToken},
			"client_id":     {h.clientID},
		}, h.workspaceOrigin, proofB)
		if refRec.Code != http.StatusForbidden || !strings.Contains(refRec.Body.String(), "you have no access to this workspace") {
			t.Fatalf("unmapped refresh = (%d, %s), want 403 no access", refRec.Code, refRec.Body.String())
		}
	})
}

func TestTokenEndpointValidatesFormBeforeWritingDPoPToValkey(t *testing.T) {
	h := newOAuthHarness(t, issuer.IdPPresetGeneric)
	key, _ := newDPoPBrowserKey(t)

	badForms := []struct {
		name string
		form url.Values
		jti  string
	}{
		{"unsupported grant_type", url.Values{"grant_type": {"client_credentials"}}, "jti-bad-form-1"},
		{"auth code missing fields", url.Values{"grant_type": {"authorization_code"}, "code": {"c"}}, "jti-bad-form-2"},
		{"refresh missing fields", url.Values{"grant_type": {"refresh_token"}}, "jti-bad-form-3"},
	}

	keysBefore := len(h.mr.Keys())
	for _, tc := range badForms {
		t.Run(tc.name, func(t *testing.T) {
			proof := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, tc.jti, time.Now())
			rec := h.callToken(tc.form, h.workspaceOrigin, proof)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
			}
		})
	}
	if got := len(h.mr.Keys()); got != keysBefore {
		t.Fatalf("Valkey key count grew from %d to %d on invalid token forms: %v", keysBefore, got, h.mr.Keys())
	}
}

func TestRefreshTransientMapUserErrorPreservesFamilyWhileUnmappedRevokes(t *testing.T) {
	h := newOAuthHarness(t, issuer.IdPPresetGeneric)
	h.idp.nextClaims = map[string]any{"sub": "u-transient", "preferred_username": "transient@acme.test", "groups": []string{"eng"}}

	key, jkt := newDPoPBrowserKey(t)
	verifier := "abcdefghijklmnopqrstuvwxyz0123456789-._~ABCDE"
	txCookie, upQ := h.startAuthorize(verifier, jkt, "st-tr")
	cbRec := h.callCallback(txCookie, upQ.Get("state"), "code-tr")
	if cbRec.Code != http.StatusFound {
		t.Fatalf("callback failed: %d %s", cbRec.Code, cbRec.Body.String())
	}
	cbLoc, _ := url.Parse(cbRec.Header().Get("Location"))
	proof1 := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-tr-1", time.Now())
	tokRec := h.callToken(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {cbLoc.Query().Get("code")},
		"code_verifier": {verifier},
		"client_id":     {h.clientID},
		"redirect_uri":  {h.redirectURI},
	}, h.workspaceOrigin, proof1)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("token exchange failed: %d %s", tokRec.Code, tokRec.Body.String())
	}
	var initial struct {
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &initial)

	h.mapping.mu.Lock()
	h.mapping.err = io.ErrUnexpectedEOF
	h.mapping.mu.Unlock()
	proof2 := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-tr-2", time.Now())
	errRec := h.callToken(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {initial.RefreshToken},
		"client_id":     {h.clientID},
	}, h.workspaceOrigin, proof2)
	if errRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("transient MapUser error status = %d, want 503", errRec.Code)
	}

	h.mapping.mu.Lock()
	h.mapping.err = nil
	h.mapping.mu.Unlock()
	proof3 := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-tr-3", time.Now())
	retryRec := h.callToken(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {initial.RefreshToken},
		"client_id":     {h.clientID},
	}, h.workspaceOrigin, proof3)
	if retryRec.Code != http.StatusOK {
		t.Fatalf("retry after transient MapUser error status = %d body=%s, want 200", retryRec.Code, retryRec.Body.String())
	}
	var rotated struct {
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(retryRec.Body.Bytes(), &rotated)

	h.mapping.mu.Lock()
	h.mapping.out = issuer.MappedClaims{}
	h.mapping.mu.Unlock()
	proof4 := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-tr-4", time.Now())
	unmappedRec := h.callToken(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rotated.RefreshToken},
		"client_id":     {h.clientID},
	}, h.workspaceOrigin, proof4)
	if unmappedRec.Code != http.StatusForbidden {
		t.Fatalf("genuine unmapped refresh status = %d, want 403", unmappedRec.Code)
	}

	h.mapping.mu.Lock()
	h.mapping.out = issuer.MappedClaims{Groups: []string{"mapped-analysts"}}
	h.mapping.mu.Unlock()
	proof5 := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-tr-5", time.Now())
	afterRevokeRec := h.callToken(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rotated.RefreshToken},
		"client_id":     {h.clientID},
	}, h.workspaceOrigin, proof5)
	if afterRevokeRec.Code != http.StatusBadRequest {
		t.Fatalf("refresh after unmapped family revocation status = %d, want 400", afterRevokeRec.Code)
	}
}

func TestUpstreamOIDCClientRefusesRedirects(t *testing.T) {
	realIDP := newStubOIDCIdP(t, "cid", "csec")
	realIDP.nextClaims = map[string]any{"sub": "u1", "preferred_username": "u1@acme.test"}

	for _, mode := range []string{"discovery", "token", "jwks"} {
		t.Run(mode, func(t *testing.T) {
			var targetHits atomic.Int32
			var redirSrv *httptest.Server
			signToken := func() string {
				now := time.Now()
				signer, _ := jose.NewSigner(
					jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: realIDP.key, KeyID: realIDP.kid, Algorithm: string(jose.ES256)}},
					(&jose.SignerOptions{}).WithType("JWT"),
				)
				tok, _ := jwt.Signed(signer).Claims(map[string]any{
					"iss": redirSrv.URL, "aud": "cid", "exp": now.Add(5 * time.Minute).Unix(),
					"iat": now.Unix(), "nonce": "n1", "sub": "u1", "preferred_username": "u1@acme.test",
				}).Serialize()
				return tok
			}
			targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targetHits.Add(1)
				switch r.URL.Path {
				case "/.well-known/openid-configuration":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"issuer":                 redirSrv.URL,
						"authorization_endpoint": redirSrv.URL + "/authorize",
						"token_endpoint":         redirSrv.URL + "/token",
						"jwks_uri":               redirSrv.URL + "/jwks",
					})
				case "/token":
					_ = json.NewEncoder(w).Encode(map[string]any{"id_token": signToken()})
				case "/jwks":
					pub := jose.JSONWebKey{Key: &realIDP.key.PublicKey, KeyID: realIDP.kid, Algorithm: string(jose.ES256), Use: "sig"}
					_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{pub}})
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(targetSrv.Close)

			mux := http.NewServeMux()
			mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
				if mode == "discovery" {
					http.Redirect(w, r, targetSrv.URL+"/.well-known/openid-configuration", http.StatusFound)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"issuer":                 redirSrv.URL,
					"authorization_endpoint": redirSrv.URL + "/authorize",
					"token_endpoint":         redirSrv.URL + "/token",
					"jwks_uri":               redirSrv.URL + "/jwks",
				})
			})
			mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
				if mode == "token" {
					http.Redirect(w, r, targetSrv.URL+"/token", http.StatusTemporaryRedirect)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"id_token": signToken()})
			})
			mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, targetSrv.URL+"/jwks", http.StatusFound)
			})
			redirSrv = httptest.NewTLSServer(mux)
			t.Cleanup(redirSrv.Close)

			caPEM := append(
				pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: redirSrv.Certificate().Raw}),
				pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: targetSrv.Certificate().Raw})...,
			)
			caFile := filepath.Join(t.TempDir(), "redir-ca.crt")
			writeBytes(t, caFile, caPEM)

			client, err := issuer.NewUpstreamOIDCClient(issuer.IdPConfig{
				Issuer:       redirSrv.URL,
				ClientID:     "cid",
				ClientSecret: "csec",
				CAFile:       caFile,
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			var callErr error
			if mode == "discovery" {
				_, callErr = client.AuthorizationURL(t.Context(), "https://login.example.com/oidc/callback", "s1", "n1", "ch1")
			} else {
				_, callErr = client.ExchangeAndVerify(t.Context(), "code1", "https://login.example.com/oidc/callback", "verifier", "n1")
			}
			if callErr == nil {
				t.Fatalf("expected %s 3xx redirect to be refused", mode)
			}
			if mode != "jwks" && !strings.Contains(callErr.Error(), "redirects are not allowed") {
				t.Fatalf("expected redirect refusal error for %s, got: %v", mode, callErr)
			}
			if got := targetHits.Load(); got != 0 {
				t.Fatalf("expected redirect target to receive 0 hits for %s, got %d", mode, got)
			}
		})
	}
}
