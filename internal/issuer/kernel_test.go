package issuer_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	jose "github.com/go-jose/go-jose/v4"

	"github.com/allodium-co/contract/tokenclaims"
	"github.com/allodium-co/dataplane/internal/authz/replay"
	"github.com/allodium-co/dataplane/internal/issuer"
	"github.com/allodium-co/dataplane/internal/signing"
)

type kernelHarness struct {
	t                *testing.T
	idp              *stubOIDCIdP
	mr               *miniredis.Miniredis
	mapping          *fixedMappingStore
	ring             *signing.FileKeyRing
	publicHandler    http.Handler
	internalHandler  http.Handler
	issuerURL        string
	workspaceOrigin  string
	toolsDomain      string
	internalTokenURL string
	workspaceID      string
	workspaceCID     string
	kernelCID        string
	kernelRedirect   string
	clock            time.Time
}

func newKernelHarness(t *testing.T, toolsDomain, internalTokenURL string) *kernelHarness {
	t.Helper()
	mr := miniredis.RunT(t)
	idp := newStubOIDCIdP(t, "dp-upstream-client", "dp-upstream-secret")
	keyDir := t.TempDir()
	_, pemBytes := generateP256PEM(t)
	if err := os.WriteFile(filepath.Join(keyDir, signing.DefaultActiveKeyFile), pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	ring, err := signing.LoadFileKeyRing(keyDir, signing.DefaultActiveKeyFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	mapping := &fixedMappingStore{
		out: issuer.MappedClaims{
			Groups: []string{"analysts"},
			Roles: []tokenclaims.Role{
				tokenclaims.RoleWorkspaceAdmin,
				tokenclaims.RoleWorkspaceViewer,
				tokenclaims.RoleComputeManager,
				tokenclaims.RoleComputeMonitor,
				tokenclaims.RoleComputeUser,
				tokenclaims.RoleSparkUser,
				tokenclaims.RoleCatalogAdmin,
			},
		},
	}
	h := &kernelHarness{
		t:                t,
		idp:              idp,
		mr:               mr,
		mapping:          mapping,
		ring:             ring,
		issuerURL:        "https://login.lakehouse.example.com",
		workspaceOrigin:  "https://acme.app.allodium.io",
		toolsDomain:      toolsDomain,
		internalTokenURL: internalTokenURL,
		workspaceID:      "ws-acme",
		workspaceCID:     "dataplane-ws-acme",
		kernelCID:        "dataplane-kernel-ws-acme",
		kernelRedirect:   "https://tools-callback." + toolsDomain + "/sess-1",
		clock:            time.Now().Truncate(time.Second),
	}
	nowFn := func() time.Time { return h.clock }
	upstream, err := issuer.NewUpstreamOIDCClient(issuer.IdPConfig{
		Issuer:       idp.server.URL,
		ClientID:     idp.clientID,
		ClientSecret: idp.clientSecret,
		CAFile:       idp.caFile,
		Preset:       issuer.IdPPresetGeneric,
	}, nowFn)
	if err != nil {
		t.Fatal(err)
	}
	sessStore := issuer.NewSessionStore(mr.Addr(), "", plaintextDial)
	t.Cleanup(func() { _ = sessStore.Close() })
	replayStore := replay.New(mr.Addr(), "", "issuer:dpop:", plaintextDial)
	t.Cleanup(func() { _ = replayStore.Close() })
	if _, err := replayStore.Arm(t.Context(), 2*time.Minute); err != nil {
		t.Fatal(err)
	}
	mr.FastForward(2*time.Minute + 5*time.Second)
	svc, err := issuer.NewOAuthService(
		issuer.OAuthConfig{
			IssuerURL:        h.issuerURL,
			WorkspaceOrigin:  h.workspaceOrigin,
			WorkspaceID:      h.workspaceID,
			ToolsDomain:      toolsDomain,
			InternalTokenURL: internalTokenURL,
		},
		ring,
		mapping,
		sessStore,
		replayStore,
		upstream,
		nowFn,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	h.publicHandler = issuer.NewPublicHandler(issuer.PublicConfig{
		IssuerURL:       h.issuerURL,
		WorkspaceOrigin: h.workspaceOrigin,
		OAuth:           svc,
	})
	h.internalHandler = issuer.NewInternalHandler(ring, svc, nil)
	return h
}

func (h *kernelHarness) startKernelAuthorize(verifier, jkt, state, redirectURI, scope string) (*httptest.ResponseRecorder, *http.Cookie, url.Values) {
	h.t.Helper()
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {h.kernelCID},
		"redirect_uri":          {redirectURI},
		"state":                 {state},
		"code_challenge":        {pkceS256(verifier)},
		"code_challenge_method": {"S256"},
		"dpop_jkt":              {jkt},
		"prompt":                {"none"},
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	req := httptest.NewRequestWithContext(h.t.Context(), http.MethodGet, issuer.PathAuthorize+"?"+q.Encode(), http.NoBody)
	rec := httptest.NewRecorder()
	h.publicHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		return rec, nil, nil
	}
	var txCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__Host-issuer-tx" {
			txCookie = c
		}
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		h.t.Fatalf("parse authorize redirect: %v", err)
	}
	h.idp.mu.Lock()
	h.idp.lastAuthQuery = loc.Query()
	h.idp.mu.Unlock()
	return rec, txCookie, loc.Query()
}

func (h *kernelHarness) completeCallback(txCookie *http.Cookie, upState string) *httptest.ResponseRecorder {
	h.t.Helper()
	q := url.Values{"code": {"up-code"}, "state": {upState}}
	req := httptest.NewRequestWithContext(h.t.Context(), http.MethodGet, issuer.PathOIDCCallback+"?"+q.Encode(), http.NoBody)
	if txCookie != nil {
		req.AddCookie(txCookie)
	}
	rec := httptest.NewRecorder()
	h.publicHandler.ServeHTTP(rec, req)
	return rec
}

func (h *kernelHarness) postInternalToken(form url.Values, dpopHeader, origin string) *httptest.ResponseRecorder {
	h.t.Helper()
	req := httptest.NewRequestWithContext(h.t.Context(), http.MethodPost, issuer.PathToken, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if dpopHeader != "" {
		req.Header.Set("DPoP", dpopHeader)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rec := httptest.NewRecorder()
	h.internalHandler.ServeHTTP(rec, req)
	return rec
}

func (h *kernelHarness) postPublicToken(form url.Values, dpopHeader string) *httptest.ResponseRecorder {
	h.t.Helper()
	req := httptest.NewRequestWithContext(h.t.Context(), http.MethodPost, issuer.PathToken, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if dpopHeader != "" {
		req.Header.Set("DPoP", dpopHeader)
	}
	rec := httptest.NewRecorder()
	h.publicHandler.ServeHTTP(rec, req)
	return rec
}

func decodeVerifiedPayload(t *testing.T, signer issuer.JWKSProvider, rawJWT string) tokenclaims.Payload {
	t.Helper()
	jws, err := jose.ParseSignedCompact(rawJWT, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("parse jwt: %v", err)
	}
	rawPayload, err := jws.Verify(signer.PublicJWKS().Keys[0].Public())
	if err != nil {
		t.Fatalf("verify jwt: %v", err)
	}
	var p tokenclaims.Payload
	if err := json.Unmarshal(rawPayload, &p); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	return p
}

func TestKernelFullFlowRoleIntersectionAndInternalRefresh(t *testing.T) {
	internalURL := "https://issuer-jwks.tenant-acme-issuer.svc.cluster.local:8443/oauth/token"
	h := newKernelHarness(t, "lakehouse-tools.example.net", internalURL)
	h.idp.mu.Lock()
	h.idp.nextClaims = map[string]any{
		"sub":                "idp-alice-sub",
		"preferred_username": "alice@example.com",
		"groups":             []string{"idp-analysts"},
	}
	h.idp.mu.Unlock()

	key, jkt := newDPoPBrowserKey(t)
	verifier := "kernel-pkce-verifier-0123456789-abcdefghijklmnopqrstuvwxyz"
	authRec, txCookie, upQ := h.startKernelAuthorize(verifier, jkt, "k-state-1", h.kernelRedirect, h.workspaceCID)
	if authRec.Code != http.StatusFound || txCookie == nil {
		t.Fatalf("authorize = %d, cookie=%v, body=%s", authRec.Code, txCookie, authRec.Body.String())
	}

	cbRec := h.completeCallback(txCookie, upQ.Get("state"))
	if cbRec.Code != http.StatusFound {
		t.Fatalf("callback = %d %s", cbRec.Code, cbRec.Body.String())
	}
	cbLoc, err := url.Parse(cbRec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got := cbLoc.Scheme + "://" + cbLoc.Host + cbLoc.Path; got != h.kernelRedirect {
		t.Fatalf("callback redirect = %q, want %q", got, h.kernelRedirect)
	}
	if cbLoc.Query().Get("state") != "k-state-1" {
		t.Fatalf("callback state = %q, want k-state-1", cbLoc.Query().Get("state"))
	}
	code := cbLoc.Query().Get("code")
	if code == "" {
		t.Fatal("missing authorization code")
	}

	publicProof := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-k-pub", h.clock)
	pubDeny := h.postPublicToken(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"code_verifier": {verifier},
		"client_id":     {h.kernelCID},
		"redirect_uri":  {h.kernelRedirect},
	}, publicProof)
	if pubDeny.Code != http.StatusBadRequest || !strings.Contains(pubDeny.Body.String(), "unauthorized_client") {
		t.Fatalf("public token endpoint with kernel client = (%d, %s), want 400 unauthorized_client", pubDeny.Code, pubDeny.Body.String())
	}

	wrongHTUProof := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "jti-k-wrong-htu", h.clock)
	htuDeny := h.postInternalToken(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"code_verifier": {verifier},
		"client_id":     {h.kernelCID},
		"redirect_uri":  {h.kernelRedirect},
	}, wrongHTUProof, "")
	if htuDeny.Code != http.StatusBadRequest || !strings.Contains(htuDeny.Body.String(), "invalid_dpop_proof") {
		t.Fatalf("internal token with public htu = (%d, %s), want 400 invalid_dpop_proof", htuDeny.Code, htuDeny.Body.String())
	}

	internalProof := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, internalURL, "jti-k-1", h.clock)
	tokRec := h.postInternalToken(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"code_verifier": {verifier},
		"client_id":     {h.kernelCID},
		"redirect_uri":  {h.kernelRedirect},
	}, internalProof, "")
	if tokRec.Code != http.StatusOK {
		t.Fatalf("internal token = %d %s", tokRec.Code, tokRec.Body.String())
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
	if tokResp.TokenType != tokenclaims.TokenTypeDPoP || tokResp.RefreshToken == "" {
		t.Fatalf("unexpected token response: %+v", tokResp)
	}

	payload := decodeVerifiedPayload(t, h.ring, tokResp.AccessToken)
	if payload.AuthorizedParty != h.kernelCID {
		t.Errorf("azp = %q, want %q", payload.AuthorizedParty, h.kernelCID)
	}
	if payload.Subject != "idp-alice-sub" || payload.PreferredUsername != "alice@example.com" {
		t.Errorf("sub/username = (%q, %q)", payload.Subject, payload.PreferredUsername)
	}
	if payload.Audience != h.workspaceCID || payload.Type != tokenclaims.TokenTypeDPoP {
		t.Errorf("aud/typ = (%q, %q)", payload.Audience, payload.Type)
	}
	if payload.Confirmation == nil || payload.Confirmation.JKT != jkt {
		t.Errorf("cnf.jkt = %+v, want %q", payload.Confirmation, jkt)
	}
	if !slices.Equal(payload.Groups, []string{"analysts"}) {
		t.Errorf("groups = %v, want [analysts]", payload.Groups)
	}
	wantRoles := []tokenclaims.Role{tokenclaims.RoleWorkspaceViewer, tokenclaims.RoleComputeUser}
	gotRoles := slices.Clone(payload.Roles)
	slices.Sort(gotRoles)
	slices.Sort(wantRoles)
	if !slices.Equal(gotRoles, wantRoles) {
		t.Errorf("roles = %v, want %v", payload.Roles, wantRoles)
	}

	h.mapping.mu.Lock()
	h.mapping.out = issuer.MappedClaims{
		Groups: []string{"analysts"},
		Roles:  []tokenclaims.Role{tokenclaims.RoleComputeUser, tokenclaims.RoleCatalogAdmin},
	}
	h.mapping.mu.Unlock()

	h.clock = h.clock.Add(3 * time.Hour)
	h.mr.FastForward(3 * time.Hour)
	refProof := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, internalURL, "jti-k-2", h.clock)
	refRec := h.postInternalToken(url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {h.kernelCID},
		"refresh_token": {tokResp.RefreshToken},
	}, refProof, "")
	if refRec.Code != http.StatusOK {
		t.Fatalf("refresh after 3h (within 4h kernel idle TTL) = %d %s", refRec.Code, refRec.Body.String())
	}
	var refResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(refRec.Body.Bytes(), &refResp); err != nil {
		t.Fatal(err)
	}
	refPayload := decodeVerifiedPayload(t, h.ring, refResp.AccessToken)
	if !slices.Equal(refPayload.Roles, []tokenclaims.Role{tokenclaims.RoleComputeUser}) {
		t.Errorf("refreshed roles = %v, want [compute:user]", refPayload.Roles)
	}
	if refPayload.AuthorizedParty != h.kernelCID {
		t.Errorf("refreshed azp = %q, want %q", refPayload.AuthorizedParty, h.kernelCID)
	}

	h.clock = h.clock.Add(4*time.Hour + time.Minute)
	h.mr.FastForward(4*time.Hour + time.Minute)
	expiredProof := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, internalURL, "jti-k-3", h.clock)
	expiredRec := h.postInternalToken(url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {h.kernelCID},
		"refresh_token": {refResp.RefreshToken},
	}, expiredProof, "")
	if expiredRec.Code != http.StatusBadRequest || !strings.Contains(expiredRec.Body.String(), "invalid_grant") {
		t.Fatalf("refresh past 4h idle TTL = (%d, %s), want 400 invalid_grant", expiredRec.Code, expiredRec.Body.String())
	}
}

func TestKernelRedirectScopeAndEndpointRefusals(t *testing.T) {
	internalURL := "https://issuer-jwks.tenant-acme-issuer.svc.cluster.local:8443/oauth/token"
	h := newKernelHarness(t, "lakehouse-tools.example.net", internalURL)
	key, jkt := newDPoPBrowserKey(t)
	verifier := "kernel-pkce-verifier-0123456789-abcdefghijklmnopqrstuvwxyz"

	badRedirects := []struct {
		name string
		uri  string
	}{
		{"dataplane domain instead of tools domain", "https://tools-callback.lakehouse.example.com/s1"},
		{"tool host instead of tools-callback", "https://t-s1.lakehouse-tools.example.net/cb"},
		{"evil suffix", "https://tools-callback.lakehouse-tools.example.net.evil.com/s1"},
		{"plaintext http", "http://tools-callback.lakehouse-tools.example.net/s1"},
		{"explicit port", "https://tools-callback.lakehouse-tools.example.net:8443/s1"},
		{"root path only", "https://tools-callback.lakehouse-tools.example.net/"},
		{"query string", "https://tools-callback.lakehouse-tools.example.net/s1?next=evil"},
		{"fragment", "https://tools-callback.lakehouse-tools.example.net/s1#frag"},
		{"path traversal", "https://tools-callback.lakehouse-tools.example.net/a/../b"},
		{"userinfo", "https://user@tools-callback.lakehouse-tools.example.net/s1"},
	}
	for _, tc := range badRedirects {
		t.Run("redirect/"+tc.name, func(t *testing.T) {
			rec, _, _ := h.startKernelAuthorize(verifier, jkt, "st-r", tc.uri, h.workspaceCID)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
			}
		})
	}

	badScopes := []string{
		"workspace:admin",
		"catalog:admin",
		"spark:user",
		"compute:manager",
		"dataplane-ws-acme workspace:admin",
		"dataplane-ws-other",
		"openid",
	}
	for _, sc := range badScopes {
		t.Run("authorize-scope/"+sc, func(t *testing.T) {
			rec, _, _ := h.startKernelAuthorize(verifier, jkt, "st-s", h.kernelRedirect, sc)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_scope") {
				t.Fatalf("scope %q = (%d, %s), want 400 invalid_scope", sc, rec.Code, rec.Body.String())
			}
		})
	}

	t.Run("authorize resource and audience refused", func(t *testing.T) {
		for _, param := range []string{"resource", "audience"} {
			q := url.Values{
				"response_type":         {"code"},
				"client_id":             {h.kernelCID},
				"redirect_uri":          {h.kernelRedirect},
				"state":                 {"st-res"},
				"code_challenge":        {pkceS256(verifier)},
				"code_challenge_method": {"S256"},
				"dpop_jkt":              {jkt},
				param:                   {"https://other.example.com"},
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathAuthorize+"?"+q.Encode(), http.NoBody)
			rec := httptest.NewRecorder()
			h.publicHandler.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_scope") {
				t.Fatalf("%s = (%d, %s), want 400 invalid_scope", param, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("internal token endpoint refusals", func(t *testing.T) {
		getReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathToken, http.NoBody)
		getRec := httptest.NewRecorder()
		h.internalHandler.ServeHTTP(getRec, getReq)
		if getRec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET internal token = %d, want 405", getRec.Code)
		}

		proof := makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, internalURL, "jti-orig", h.clock)
		origRec := h.postInternalToken(url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {h.kernelCID},
			"refresh_token": {"rt"},
		}, proof, "https://t-s1.lakehouse-tools.example.net")
		if origRec.Code != http.StatusForbidden {
			t.Fatalf("Origin on internal token = %d, want 403", origRec.Code)
		}

		wsRec := h.postInternalToken(url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {h.workspaceCID},
			"refresh_token": {"rt"},
		}, proof, "")
		if wsRec.Code != http.StatusBadRequest || !strings.Contains(wsRec.Body.String(), "unauthorized_client") {
			t.Fatalf("workspace client on internal token = (%d, %s), want 400 unauthorized_client", wsRec.Code, wsRec.Body.String())
		}

		scopeRec := h.postInternalToken(url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {h.kernelCID},
			"refresh_token": {"rt"},
			"scope":         {"workspace:admin"},
		}, proof, "")
		if scopeRec.Code != http.StatusBadRequest || !strings.Contains(scopeRec.Body.String(), "invalid_scope") {
			t.Fatalf("scope on internal token = (%d, %s), want 400 invalid_scope", scopeRec.Code, scopeRec.Body.String())
		}
		if len(h.mr.Keys()) != 1 {
			t.Fatalf("rejected scope request wrote to Valkey: keys=%v", h.mr.Keys())
		}
	})

	t.Run("kernel user with only stripped roles and no groups refused", func(t *testing.T) {
		h.mapping.mu.Lock()
		h.mapping.out = issuer.MappedClaims{
			Roles: []tokenclaims.Role{tokenclaims.RoleWorkspaceAdmin, tokenclaims.RoleSparkUser},
		}
		h.mapping.mu.Unlock()
		h.idp.mu.Lock()
		h.idp.nextClaims = map[string]any{"sub": "admin-only", "preferred_username": "admin@example.com"}
		h.idp.mu.Unlock()

		_, txCookie, upQ := h.startKernelAuthorize(verifier, jkt, "st-strip", h.kernelRedirect, h.workspaceCID)
		cbRec := h.completeCallback(txCookie, upQ.Get("state"))
		if cbRec.Code != http.StatusForbidden {
			t.Fatalf("admin-only kernel callback = (%d, %s), want 403", cbRec.Code, cbRec.Body.String())
		}
	})

	t.Run("unset toolsDomain and internalTokenURL fail closed", func(t *testing.T) {
		closed := newKernelHarness(t, "", "")
		authRec, _, _ := closed.startKernelAuthorize(verifier, jkt, "st-closed", "https://tools-callback.lakehouse.example.com/s1", closed.workspaceCID)
		if authRec.Code != http.StatusBadRequest {
			t.Fatalf("authorize without toolsDomain = %d, want 400", authRec.Code)
		}
		tokRec := closed.postInternalToken(url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {closed.kernelCID},
			"refresh_token": {"rt"},
		}, "", "")
		if tokRec.Code != http.StatusServiceUnavailable {
			t.Fatalf("internal token without InternalTokenURL = %d, want 503", tokRec.Code)
		}
	})

	t.Run("unconfigured internal handler fails closed on token", func(t *testing.T) {
		unconf := issuer.NewInternalHandler(h.ring, nil, nil)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, issuer.PathToken, http.NoBody)
		rec := httptest.NewRecorder()
		unconf.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("unconfigured internal token = %d, want 503", rec.Code)
		}
	})
}

func TestConfigFromEnvKernelValidation(t *testing.T) {
	baseEnv := func(overrides map[string]string) func(string) string {
		env := map[string]string{
			"ISSUER_URL":              "https://login.lakehouse.example.com",
			"ISSUER_WORKSPACE_ORIGIN": "https://acme.app.allodium.io",
		}
		for k, v := range overrides {
			env[k] = v
		}
		return func(k string) string { return env[k] }
	}

	cfg, err := issuer.ConfigFromEnv(baseEnv(map[string]string{
		"ISSUER_TOOLS_DOMAIN":       "lakehouse-tools.example.net",
		"ISSUER_INTERNAL_TOKEN_URL": "https://issuer-jwks.tenant-acme-issuer.svc.cluster.local:8443/oauth/token",
	}))
	if err != nil {
		t.Fatalf("valid kernel config failed: %v", err)
	}
	if cfg.ToolsDomain != "lakehouse-tools.example.net" || cfg.InternalTokenURL != "https://issuer-jwks.tenant-acme-issuer.svc.cluster.local:8443/oauth/token" {
		t.Fatalf("unexpected kernel config: %+v", cfg)
	}

	for _, tc := range []struct {
		name string
		env  map[string]string
	}{
		{"invalid tools domain", map[string]string{"ISSUER_TOOLS_DOMAIN": "https://tools.example.net"}},
		{"single label tools domain", map[string]string{"ISSUER_TOOLS_DOMAIN": "localhost"}},
		{"http internal token url", map[string]string{"ISSUER_INTERNAL_TOKEN_URL": "http://issuer-jwks:8443/oauth/token"}},
		{"wrong internal token path", map[string]string{"ISSUER_INTERNAL_TOKEN_URL": "https://issuer-jwks.ns.svc.cluster.local:8443/token"}},
		{"internal token url with query", map[string]string{"ISSUER_INTERNAL_TOKEN_URL": "https://issuer-jwks.ns.svc.cluster.local:8443/oauth/token?a=1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := issuer.ConfigFromEnv(baseEnv(tc.env)); err == nil {
				t.Fatalf("ConfigFromEnv(%s) succeeded, want error", tc.name)
			}
		})
	}
}
