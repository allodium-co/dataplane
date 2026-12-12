package issuer_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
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
	authzdomain "github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/replay"
	"github.com/allodium-co/dataplane/internal/issuer"
	"github.com/allodium-co/dataplane/internal/signing"
)

type spyEventRecorder struct {
	mu     sync.Mutex
	events []issuer.BreakGlassAuditEvent
	err    error
}

func (s *spyEventRecorder) RecordBreakGlassEvent(_ context.Context, ev issuer.BreakGlassAuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
	return s.err
}

func (s *spyEventRecorder) snapshot() []issuer.BreakGlassAuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.events)
}

type failingMappingStore struct{}

func (failingMappingStore) MapUser(context.Context, issuer.IdentityInput) (issuer.MappedClaims, error) {
	return issuer.MappedClaims{}, errors.New("broken mapping store")
}

func (failingMappingStore) MapServiceAccount(context.Context, string) (issuer.MappedClaims, error) {
	return issuer.MappedClaims{}, errors.New("broken mapping store")
}

type directUpstreamStub struct {
	id issuer.UpstreamIdentity
}

func (d directUpstreamStub) AuthorizationURL(context.Context, string, string, string, string) (string, error) {
	return "https://idp.example.com/authorize?state=st", nil
}

func (d directUpstreamStub) ExchangeAndVerify(context.Context, string, string, string, string) (issuer.UpstreamIdentity, error) {
	return d.id, nil
}

type bgHarness struct {
	t               *testing.T
	mr              *miniredis.Miniredis
	store           *issuer.SessionStore
	svc             *issuer.OAuthService
	pubHandler      http.Handler
	adminHandler    http.Handler
	metrics         *issuer.Metrics
	events          *spyEventRecorder
	logBuf          *bytes.Buffer
	now             time.Time
	mu              sync.Mutex
	issuerURL       string
	workspaceOrigin string
	workspaceID     string
	clientID        string
	redirectURI     string
}

func newBreakGlassHarness(t *testing.T, mapping issuer.MappingStore, upstream issuer.UpstreamAuthenticator) *bgHarness {
	t.Helper()
	mr := miniredis.RunT(t)
	mr.RequireAuth("vk-pw")
	plainDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	store := issuer.NewSessionStore(mr.Addr(), "vk-pw", plainDial)
	t.Cleanup(func() { _ = store.Close() })
	rep := replay.New(mr.Addr(), "vk-pw", "issuer:dpop:", plainDial)
	t.Cleanup(func() { _ = rep.Close() })
	if _, err := rep.Arm(t.Context(), 2*time.Minute); err != nil {
		t.Fatal(err)
	}
	mr.FastForward(2*time.Minute + 5*time.Second)

	rawKey, _ := generateP256PEM(t)
	signer, err := signing.NewP256Key(rawKey)
	if err != nil {
		t.Fatal(err)
	}

	h := &bgHarness{
		t:               t,
		mr:              mr,
		store:           store,
		metrics:         issuer.NewMetrics(1),
		events:          &spyEventRecorder{},
		logBuf:          &bytes.Buffer{},
		now:             time.Unix(1750000000, 0).UTC(),
		issuerURL:       "https://login.lakehouse.example.com",
		workspaceOrigin: "https://acme.app.allodium.io",
		workspaceID:     "ws-bg-unit",
		clientID:        tokenclaims.Audience("ws-bg-unit"),
		redirectURI:     "https://acme.app.allodium.io/auth/dataplane/callback",
	}
	logger := slog.New(slog.NewJSONHandler(h.logBuf, nil))
	auditor := issuer.NewBreakGlassAuditor(logger, h.metrics, h.events).WithRefusalEventWindow(issuer.DefaultRefusalEventInterval, h.clock)
	svc, err := issuer.NewOAuthService(issuer.OAuthConfig{
		IssuerURL:       h.issuerURL,
		WorkspaceOrigin: h.workspaceOrigin,
		WorkspaceID:     h.workspaceID,
		ToolsDomain:     "tools.example.net",
		Auditor:         auditor,
	}, signer, mapping, store, rep, upstream, h.clock, logger)
	if err != nil {
		t.Fatalf("NewOAuthService: %v", err)
	}
	h.svc = svc
	h.pubHandler = issuer.NewPublicHandler(issuer.PublicConfig{
		IssuerURL:       h.issuerURL,
		WorkspaceOrigin: h.workspaceOrigin,
		OAuth:           svc,
	})
	h.adminHandler = issuer.NewAdminHandler(svc)
	return h
}

func (h *bgHarness) clock() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.now
}

func (h *bgHarness) advance(d time.Duration) {
	h.mu.Lock()
	h.now = h.now.Add(d)
	h.mu.Unlock()
	h.mr.FastForward(d)
}

func (h *bgHarness) buildRedeemURL(rawLink, clientID, verifier, jkt string) string {
	u, err := url.Parse(rawLink)
	if err != nil {
		h.t.Fatalf("parse break-glass url: %v", err)
	}
	sum := sha256.Sum256([]byte(verifier))
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", h.redirectURI)
	q.Set("state", "bg-state-1")
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	q.Set("code_challenge_method", "S256")
	q.Set("dpop_jkt", jkt)
	u.RawQuery = q.Encode()
	return u.Path + "?" + u.RawQuery
}

func (h *bgHarness) exchangeToken(form url.Values, proof string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(h.t.Context(), http.MethodPost, issuer.PathToken, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", h.workspaceOrigin)
	req.Header.Set("DPoP", proof)
	rec := httptest.NewRecorder()
	h.pubHandler.ServeHTTP(rec, req)
	return rec
}

func TestBreakGlassSingleUseExpirySessionCapAndAuditWithoutSecret(t *testing.T) {
	h := newBreakGlassHarness(t, failingMappingStore{}, nil)

	minted, err := h.svc.MintBreakGlass(t.Context(), "alice@acme.example", "IdP outage recovery")
	if err != nil {
		t.Fatalf("MintBreakGlass: %v", err)
	}
	parsedLink, err := url.Parse(minted.URL)
	if err != nil {
		t.Fatalf("parse minted URL: %v", err)
	}
	secret := parsedLink.Query().Get("token")
	if secret == "" || !strings.HasPrefix(minted.Subject, issuer.BreakGlassSubjectPrefix) {
		t.Fatalf("unexpected minted response: %+v", minted)
	}

	key, jkt := newDPoPBrowserKey(t)
	verifier := "bg-unit-pkce-verifier-0123456789-abcdefghijkl"

	kernelReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		h.buildRedeemURL(minted.URL, "dataplane-kernel-"+h.workspaceID, verifier, jkt), http.NoBody)
	kernelReq.Header.Set("X-Forwarded-For", "198.51.100.40")
	kernelRec := httptest.NewRecorder()
	h.pubHandler.ServeHTTP(kernelRec, kernelReq)
	if kernelRec.Code != http.StatusBadRequest {
		t.Fatalf("kernel client redeem status = %d, want 400", kernelRec.Code)
	}

	redeemReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		h.buildRedeemURL(minted.URL, h.clientID, verifier, jkt), http.NoBody)
	redeemReq.Header.Set("X-Forwarded-For", "203.0.113.10, 198.51.100.77")
	redeemRec := httptest.NewRecorder()
	h.pubHandler.ServeHTTP(redeemRec, redeemReq)
	if redeemRec.Code != http.StatusFound {
		t.Fatalf("redeem status = %d, want 302 (body=%s)", redeemRec.Code, redeemRec.Body.String())
	}
	if redeemRec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q, want no-referrer", redeemRec.Header().Get("Referrer-Policy"))
	}
	cbURL, _ := url.Parse(redeemRec.Header().Get("Location"))
	code := cbURL.Query().Get("code")
	if code == "" || cbURL.Query().Get("state") != "bg-state-1" {
		t.Fatalf("unexpected callback redirect: %s", redeemRec.Header().Get("Location"))
	}

	replayRec := httptest.NewRecorder()
	h.pubHandler.ServeHTTP(replayRec, redeemReq)
	if replayRec.Code != http.StatusForbidden {
		t.Fatalf("second redeem status = %d, want 403", replayRec.Code)
	}

	tokRec := h.exchangeToken(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"code_verifier": {verifier},
		"client_id":     {h.clientID},
		"redirect_uri":  {h.redirectURI},
	}, makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "bg-jti-1", h.clock()))
	if tokRec.Code != http.StatusOK {
		t.Fatalf("auth code exchange status = %d, want 200 (body=%s)", tokRec.Code, tokRec.Body.String())
	}
	var tokResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(tokRec.Body.Bytes(), &tokResp); err != nil {
		t.Fatal(err)
	}
	if tokResp.ExpiresIn != 300 {
		t.Fatalf("initial expires_in = %d, want 300", tokResp.ExpiresIn)
	}
	parsedJWT, err := jwt.ParseSigned(tokResp.AccessToken, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	var claims tokenclaims.Payload
	if err := parsedJWT.UnsafeClaimsWithoutVerification(&claims); err != nil {
		t.Fatal(err)
	}
	if claims.Subject != minted.Subject || claims.PreferredUsername != minted.Subject {
		t.Fatalf("claims identity = (%q, %q), want %q", claims.Subject, claims.PreferredUsername, minted.Subject)
	}
	if !slices.Equal(claims.Roles, tokenclaims.AllRoles()) || len(claims.Groups) != 0 {
		t.Fatalf("claims roles/groups = (%v, %v), want all human roles and no groups", claims.Roles, claims.Groups)
	}

	h.advance(58 * time.Minute)
	refRec := h.exchangeToken(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokResp.RefreshToken},
		"client_id":     {h.clientID},
	}, makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "bg-jti-2", h.clock()))
	if refRec.Code != http.StatusOK {
		t.Fatalf("refresh at +58m status = %d, want 200 (body=%s)", refRec.Code, refRec.Body.String())
	}
	var refResp struct {
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(refRec.Body.Bytes(), &refResp); err != nil {
		t.Fatal(err)
	}
	if refResp.ExpiresIn != 120 {
		t.Fatalf("clamped expires_in at +58m = %d, want 120", refResp.ExpiresIn)
	}

	h.advance(2 * time.Minute)
	capRec := h.exchangeToken(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refResp.RefreshToken},
		"client_id":     {h.clientID},
	}, makeDPoPProof(t, key, "dpop+jwt", http.MethodPost, h.issuerURL+issuer.PathToken, "bg-jti-3", h.clock()))
	if capRec.Code != http.StatusBadRequest || !strings.Contains(capRec.Body.String(), "invalid_grant") {
		t.Fatalf("refresh at +60m = (%d, %s), want 400 invalid_grant", capRec.Code, capRec.Body.String())
	}

	if strings.Contains(h.logBuf.String(), secret) {
		t.Fatal("break-glass secret leaked into structured stdout logs")
	}
	for _, ev := range h.events.snapshot() {
		if strings.Contains(ev.Reason, secret) || strings.Contains(ev.Operator, secret) || strings.Contains(ev.Subject, secret) {
			t.Fatalf("break-glass secret leaked into k8s event: %+v", ev)
		}
	}
	var prom bytes.Buffer
	h.metrics.WritePrometheus(&prom)
	for _, want := range []string{
		`allodium_issuer_break_glass_events_total{action="minted"} 1`,
		`allodium_issuer_break_glass_events_total{action="redeemed"} 1`,
		`allodium_issuer_break_glass_events_total{action="refused"} 2`,
	} {
		if !strings.Contains(prom.String(), want) {
			t.Errorf("metrics missing %q in:\n%s", want, prom.String())
		}
	}
}

func TestBreakGlassExpiryAndRefusalPaths(t *testing.T) {
	h := newBreakGlassHarness(t, issuer.DenyAllMappingStore{}, nil)
	minted, err := h.svc.MintBreakGlass(t.Context(), "bob", "expired link test")
	if err != nil {
		t.Fatal(err)
	}
	_, jkt := newDPoPBrowserKey(t)
	verifier := "bg-expiry-pkce-verifier-0123456789-abcdefghijk"

	kernelU, err := url.Parse(minted.URL)
	if err != nil {
		t.Fatal(err)
	}
	kernelQ := kernelU.Query()
	kernelSum := sha256.Sum256([]byte(verifier))
	kernelQ.Set("response_type", "code")
	kernelQ.Set("client_id", authzdomain.KernelClientIDPrefix+h.workspaceID)
	kernelQ.Set("redirect_uri", "https://tools-callback.tools.example.net/cb")
	kernelQ.Set("state", "bg-kernel-state")
	kernelQ.Set("code_challenge", base64.RawURLEncoding.EncodeToString(kernelSum[:]))
	kernelQ.Set("code_challenge_method", "S256")
	kernelQ.Set("dpop_jkt", jkt)
	kernelRec := httptest.NewRecorder()
	h.pubHandler.ServeHTTP(kernelRec, httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		issuer.PathBreakGlass+"?"+kernelQ.Encode(), http.NoBody))
	if kernelRec.Code != http.StatusForbidden || !strings.Contains(kernelRec.Body.String(), "access_denied") {
		t.Fatalf("kernel client on /break-glass = (%d, %s), want 403 access_denied", kernelRec.Code, kernelRec.Body.String())
	}

	h.mu.Lock()
	h.now = h.now.Add(issuer.BreakGlassLinkTTL)
	h.mu.Unlock()

	rec := httptest.NewRecorder()
	h.pubHandler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		h.buildRedeemURL(minted.URL, h.clientID, verifier, jkt), http.NoBody))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "expired") {
		t.Fatalf("expired link = (%d, %s), want 403 expired", rec.Code, rec.Body.String())
	}

	postRec := httptest.NewRecorder()
	h.pubHandler.ServeHTTP(postRec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, issuer.PathBreakGlass, http.NoBody))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /break-glass = %d, want 405", postRec.Code)
	}

	missingTokRec := httptest.NewRecorder()
	h.pubHandler.ServeHTTP(missingTokRec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathBreakGlass, http.NoBody))
	if missingTokRec.Code != http.StatusBadRequest {
		t.Fatalf("missing token = %d, want 400", missingTokRec.Code)
	}

	unconfRec := httptest.NewRecorder()
	h.pubHandler.ServeHTTP(unconfRec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathAuthorize, http.NoBody))
	if unconfRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured upstream /oauth/authorize = %d, want 503", unconfRec.Code)
	}
	unconfCBRec := httptest.NewRecorder()
	h.pubHandler.ServeHTTP(unconfCBRec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathOIDCCallback, http.NoBody))
	if unconfCBRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured upstream /oidc/callback = %d, want 503", unconfCBRec.Code)
	}

	if _, err := h.svc.MintBreakGlass(t.Context(), "", "reason"); err == nil {
		t.Fatal("empty operator accepted")
	}
	if _, err := h.svc.MintBreakGlass(t.Context(), "alice", ""); err == nil {
		t.Fatal("empty reason accepted")
	}
	if _, err := h.svc.MintBreakGlass(t.Context(), "alice\nbad", "reason"); err == nil {
		t.Fatal("control character in operator accepted")
	}
	if _, err := h.svc.MintBreakGlass(t.Context(), strings.Repeat("a", 300), "reason"); err == nil {
		t.Fatal("oversized operator accepted")
	}
}

func TestUpstreamReservedBreakGlassPrefixRefused(t *testing.T) {
	ext, err := issuer.NewClaimExtractor(issuer.ClaimExtractorConfig{Preset: issuer.IdPPresetGeneric})
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"break-glass:forged", "Break-Glass:forged", "  break-glass:spaced"} {
		payload, _ := json.Marshal(map[string]any{"sub": sub, "preferred_username": "mallory@example.com"})
		if _, err := ext.Extract(payload); !errors.Is(err, issuer.ErrReservedSubjectPrefix) {
			t.Fatalf("Extract(%q) err = %v, want ErrReservedSubjectPrefix", sub, err)
		}
	}

	h := newBreakGlassHarness(t, issuer.DenyAllMappingStore{}, directUpstreamStub{
		id: issuer.UpstreamIdentity{Subject: "break-glass:direct-spoof", PreferredUsername: "spoof@example.com"},
	})
	_, jkt := newDPoPBrowserKey(t)
	verifier := "bg-spoof-pkce-verifier-0123456789-abcdefghijk"
	sum := sha256.Sum256([]byte(verifier))
	authQ := url.Values{
		"response_type":         {"code"},
		"client_id":             {h.clientID},
		"redirect_uri":          {h.redirectURI},
		"state":                 {"st-1"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
		"dpop_jkt":              {jkt},
	}
	authRec := httptest.NewRecorder()
	h.pubHandler.ServeHTTP(authRec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathAuthorize+"?"+authQ.Encode(), http.NoBody))
	if authRec.Code != http.StatusFound {
		t.Fatalf("authorize status = %d, want 302", authRec.Code)
	}
	var txCookie *http.Cookie
	for _, c := range authRec.Result().Cookies() {
		if c.Name == "__Host-issuer-tx" {
			txCookie = c
		}
	}
	cbReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathOIDCCallback+"?state=st&code=c", http.NoBody)
	cbReq.AddCookie(txCookie)
	txErr := h.store.SaveTransaction(t.Context(), "st", issuer.AuthTransaction{
		TxIDHash:            txHashForTest(txCookie.Value),
		ClientID:            h.clientID,
		RedirectURI:         h.redirectURI,
		ClientState:         "st-1",
		ClientCodeChallenge: authQ.Get("code_challenge"),
		ClientDPoPJKT:       jkt,
	}, time.Minute)
	if txErr != nil {
		t.Fatal(txErr)
	}
	cbRec := httptest.NewRecorder()
	h.pubHandler.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusForbidden {
		t.Fatalf("spoofed upstream callback status = %d, want 403 (body=%s)", cbRec.Code, cbRec.Body.String())
	}
	evs := h.events.snapshot()
	if len(evs) != 1 || evs[0].Action != issuer.BreakGlassActionRefused || evs[0].RefusalReason != "reserved_subject_prefix" {
		t.Fatalf("expected reserved_subject_prefix audit event, got %+v", evs)
	}
}

func txHashForTest(v string) string {
	sum := sha256.Sum256([]byte(v))
	const hexDigits = "0123456789abcdef"
	out := make([]byte, len(sum)*2)
	for i, b := range sum {
		out[i*2] = hexDigits[b>>4]
		out[i*2+1] = hexDigits[b&0x0f]
	}
	return string(out)
}

func TestAdminHandlerAndRunCLIBreakGlass(t *testing.T) {
	h := newBreakGlassHarness(t, issuer.DenyAllMappingStore{}, nil)
	srv := httptest.NewServer(h.adminHandler)
	t.Cleanup(srv.Close)
	adminAddr := strings.TrimPrefix(srv.URL, "http://")

	var stdout, stderr bytes.Buffer
	code := issuer.RunCLIWithIO(t.Context(),
		[]string{"break-glass", "--operator", "alice", "--reason", "outage"},
		func(k string) string {
			if k == "ISSUER_ADMIN_ADDR" {
				return adminAddr
			}
			return ""
		},
		&stdout, &stderr,
	)
	if code != 0 {
		t.Fatalf("RunCLIWithIO exit = %d (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "https://login.lakehouse.example.com/break-glass?token=") {
		t.Fatalf("unexpected CLI stdout:\n%s", stdout.String())
	}

	stderr.Reset()
	if got := issuer.RunCLIWithIO(t.Context(), []string{"unknown"}, func(string) string { return "" }, &stdout, &stderr); got != 2 {
		t.Fatalf("unknown command exit = %d, want 2", got)
	}
	stderr.Reset()
	if got := issuer.RunCLIWithIO(t.Context(), []string{"break-glass", "extra"}, func(string) string { return "" }, &stdout, &stderr); got != 2 {
		t.Fatalf("extra positional arg exit = %d, want 2", got)
	}
	stderr.Reset()
	if got := issuer.RunCLIWithIO(t.Context(), []string{"break-glass", "--operator", "a", "--reason", "b"}, func(k string) string {
		if k == "ISSUER_ADMIN_ADDR" {
			return "0.0.0.0:8082"
		}
		return ""
	}, &stdout, &stderr); got != 2 {
		t.Fatalf("non-loopback admin addr exit = %d, want 2", got)
	}

	badMethod := httptest.NewRecorder()
	h.adminHandler.ServeHTTP(badMethod, httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathInternalBreakGlass, http.NoBody))
	if badMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET admin = %d, want 405", badMethod.Code)
	}

	unconf := issuer.NewAdminHandler(nil)
	unconfRec := httptest.NewRecorder()
	unconf.ServeHTTP(unconfRec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, issuer.PathInternalBreakGlass, strings.NewReader(`{"operator":"a","reason":"b"}`)))
	if unconfRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured admin = %d, want 503", unconfRec.Code)
	}

	badJSON := httptest.NewRecorder()
	h.adminHandler.ServeHTTP(badJSON, httptest.NewRequestWithContext(t.Context(), http.MethodPost, issuer.PathInternalBreakGlass, strings.NewReader(`{`)))
	if badJSON.Code != http.StatusBadRequest {
		t.Fatalf("invalid JSON admin = %d, want 400", badJSON.Code)
	}

	unconfSrv := httptest.NewServer(issuer.NewAdminHandler(nil))
	t.Cleanup(unconfSrv.Close)
	if _, err := issuer.RequestBreakGlassLink(t.Context(), strings.TrimPrefix(unconfSrv.URL, "http://"), "alice", "outage"); err == nil || !strings.Contains(err.Error(), "temporarily_unavailable") {
		t.Fatalf("unconfigured admin client err = %v, want temporarily_unavailable", err)
	}

	plainErrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(plainErrSrv.Close)
	if _, err := issuer.RequestBreakGlassLink(t.Context(), strings.TrimPrefix(plainErrSrv.URL, "http://"), "alice", "outage"); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("plain HTTP error err = %v, want boom", err)
	}
}

func TestK8sEventRecorderPostsWarningEventsAndHandlesErrors(t *testing.T) {
	var gotPath, gotAuth string
	var gotBody map[string]any
	status := http.StatusCreated
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &gotBody)
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	tokenFile := filepath.Join(dir, "token")
	writeBytes(t, caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	writeBytes(t, tokenFile, []byte("sa-jwt-token\n"))

	rec := issuer.NewK8sEventRecorder(issuer.K8sEventConfig{
		APIServer: srv.URL,
		CAFile:    caFile,
		TokenFile: tokenFile,
		Namespace: "tenant-acme-issuer",
		PodName:   "issuer-abc",
	}, func() time.Time { return time.Unix(1750000000, 0).UTC() })

	ev := issuer.BreakGlassAuditEvent{
		Action:        issuer.BreakGlassActionRedeemed,
		InvocationID:  "inv-123",
		Subject:       "break-glass:inv-123",
		Operator:      "alice",
		Reason:        "idp down",
		Roles:         []string{"workspace:admin", "catalog:admin"},
		ExpiresAt:     "2025-06-15T18:33:20Z",
		RedeemingAddr: "203.0.113.5",
		EventCount:    5,
	}
	if err := rec.RecordBreakGlassEvent(t.Context(), ev); err != nil {
		t.Fatalf("RecordBreakGlassEvent: %v", err)
	}
	if gotPath != "/api/v1/namespaces/tenant-acme-issuer/events" || gotAuth != "Bearer sa-jwt-token" {
		t.Fatalf("unexpected request: path=%q auth=%q", gotPath, gotAuth)
	}
	if gotBody["type"] != "Warning" || gotBody["reason"] != "BreakGlassRedeemed" || gotBody["count"] != float64(5) {
		t.Fatalf("unexpected event body: %+v", gotBody)
	}
	if msg, _ := gotBody["message"].(string); !strings.Contains(msg, "count=5") {
		t.Fatalf("expected count=5 in message, got %q", msg)
	}

	status = http.StatusForbidden
	if err := rec.RecordBreakGlassEvent(t.Context(), issuer.BreakGlassAuditEvent{Action: issuer.BreakGlassActionMinted}); err == nil {
		t.Fatal("expected error on HTTP 403")
	}

	writeBytes(t, tokenFile, []byte("   "))
	if err := rec.RecordBreakGlassEvent(t.Context(), issuer.BreakGlassAuditEvent{Action: issuer.BreakGlassActionRefused}); err == nil {
		t.Fatal("expected error on empty token file")
	}

	_ = os.Remove(caFile)
	writeBytes(t, tokenFile, []byte("sa-jwt-token"))
	recBadCA := issuer.NewK8sEventRecorder(issuer.K8sEventConfig{
		APIServer: srv.URL,
		CAFile:    caFile,
		TokenFile: tokenFile,
		Namespace: "tenant-acme-issuer",
	}, nil)
	if err := recBadCA.RecordBreakGlassEvent(t.Context(), ev); err == nil {
		t.Fatal("expected error on missing CA file")
	}
}

func TestConfigRejectsNonLoopbackAdminAddr(t *testing.T) {
	env := map[string]string{
		"ISSUER_URL":              "https://login.lakehouse.example.com",
		"ISSUER_WORKSPACE_ORIGIN": "https://acme.app.allodium.io",
		"ISSUER_ADMIN_ADDR":       "0.0.0.0:8082",
	}
	if _, err := issuer.ConfigFromEnv(func(k string) string { return env[k] }); err == nil {
		t.Fatal("expected non-loopback ISSUER_ADMIN_ADDR to be rejected")
	}
}

func TestBreakGlassRefusalEventsAreRateLimitedWhileLogsMetricsMintsAndRedemptionsAreNot(t *testing.T) {
	h := newBreakGlassHarness(t, issuer.DenyAllMappingStore{}, nil)
	_, jkt := newDPoPBrowserKey(t)
	verifier := "bg-burst-pkce-verifier-0123456789-abcdefghijk"

	const burst = 15
	for i := range burst {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
			h.buildRedeemURL(h.issuerURL+issuer.PathBreakGlass+"?token=bogus-secret", h.clientID, verifier, jkt), http.NoBody)
		req.Header.Set("X-Forwarded-For", "198.51.100.55")
		rec := httptest.NewRecorder()
		h.pubHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("bogus attempt %d status = %d, want 403", i, rec.Code)
		}
		h.advance(2 * time.Second)
	}

	for i := range 2 {
		minted, err := h.svc.MintBreakGlass(t.Context(), "ops-alice", "recovery")
		if err != nil {
			t.Fatalf("mint %d: %v", i, err)
		}
		rec := httptest.NewRecorder()
		h.pubHandler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet,
			h.buildRedeemURL(minted.URL, h.clientID, verifier, jkt), http.NoBody))
		if rec.Code != http.StatusFound {
			t.Fatalf("redeem %d status = %d, want 302", i, rec.Code)
		}
	}

	var mintedEvs, redeemedEvs, refusedEvs []issuer.BreakGlassAuditEvent
	for _, ev := range h.events.snapshot() {
		switch ev.Action {
		case issuer.BreakGlassActionMinted:
			mintedEvs = append(mintedEvs, ev)
		case issuer.BreakGlassActionRedeemed:
			redeemedEvs = append(redeemedEvs, ev)
		case issuer.BreakGlassActionRefused:
			refusedEvs = append(refusedEvs, ev)
		}
	}
	if len(mintedEvs) != 2 || len(redeemedEvs) != 2 {
		t.Fatalf("mint/redeem K8s events = (%d, %d), want (2, 2) unthrottled", len(mintedEvs), len(redeemedEvs))
	}
	if len(refusedEvs) != 1 || refusedEvs[0].EventCount != 1 {
		t.Fatalf("refused K8s events during burst = %+v, want exactly 1 event with count 1", refusedEvs)
	}

	h.advance(issuer.DefaultRefusalEventInterval)
	afterRec := httptest.NewRecorder()
	h.pubHandler.ServeHTTP(afterRec, httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		h.buildRedeemURL(h.issuerURL+issuer.PathBreakGlass+"?token=bogus-after", h.clientID, verifier, jkt), http.NoBody))
	if afterRec.Code != http.StatusForbidden {
		t.Fatalf("post-window refusal status = %d, want 403", afterRec.Code)
	}

	refusedEvs = nil
	for _, ev := range h.events.snapshot() {
		if ev.Action == issuer.BreakGlassActionRefused {
			refusedEvs = append(refusedEvs, ev)
		}
	}
	if len(refusedEvs) != 2 || refusedEvs[1].EventCount != burst {
		t.Fatalf("post-window refused K8s events = %+v, want 2 events with second count=%d", refusedEvs, burst)
	}

	var stdoutRefused int
	for line := range strings.SplitSeq(strings.TrimSpace(h.logBuf.String()), "\n") {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) == nil && rec["audit"] == "break_glass" && rec["action"] == "refused" {
			stdoutRefused++
		}
	}
	if stdoutRefused != burst+1 {
		t.Fatalf("stdout refused records = %d, want %d", stdoutRefused, burst+1)
	}

	var prom bytes.Buffer
	h.metrics.WritePrometheus(&prom)
	if want := `allodium_issuer_break_glass_events_total{action="refused"} 16`; !strings.Contains(prom.String(), want) {
		t.Fatalf("metrics missing %q in:\n%s", want, prom.String())
	}
}
