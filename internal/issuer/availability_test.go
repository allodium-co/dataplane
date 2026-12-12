package issuer_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	jose "github.com/go-jose/go-jose/v4"

	"github.com/allodium-co/contract/tokenclaims"
	"github.com/allodium-co/dataplane/internal/authz/jwks"
	"github.com/allodium-co/dataplane/internal/issuer"
	"github.com/allodium-co/dataplane/internal/signing"
)

type recordingEvents struct {
	mu     sync.Mutex
	events []issuer.BreakGlassAuditEvent
}

func (r *recordingEvents) RecordBreakGlassEvent(_ context.Context, ev issuer.BreakGlassAuditEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
	return nil
}

func (r *recordingEvents) snapshot() []issuer.BreakGlassAuditEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]issuer.BreakGlassAuditEvent, len(r.events))
	copy(out, r.events)
	return out
}

type failingSigner struct{}

func (failingSigner) SignJWT(context.Context, any) (string, error) {
	return "", errors.New("hsm unavailable")
}

func (failingSigner) KeyID() string              { return "kid-1" }
func (failingSigner) PublicJWK() jose.JSONWebKey { return jose.JSONWebKey{} }
func (failingSigner) Alg() string                { return signing.AlgES256 }

type allowMachineAuth struct{}

func (allowMachineAuth) Authenticate(context.Context, string) error { return nil }

func TestSharedBreakGlassRefusalLimiterAcrossReplicas(t *testing.T) {
	mr := miniredis.RunT(t)
	mr.RequireAuth("vk-pw")
	storeA := issuer.NewSessionStore(mr.Addr(), "vk-pw", plaintextDial)
	storeB := issuer.NewSessionStore(mr.Addr(), "vk-pw", plaintextDial)
	t.Cleanup(func() {
		_ = storeA.Close()
		_ = storeB.Close()
	})

	cur := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return cur }

	rec := &recordingEvents{}
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	auditorA := issuer.NewBreakGlassAuditor(discard, nil, rec).
		WithRefusalEventWindow(time.Minute, nowFn).
		WithRefusalEventLimiter(storeA)
	auditorB := issuer.NewBreakGlassAuditor(discard, nil, rec).
		WithRefusalEventWindow(time.Minute, nowFn).
		WithRefusalEventLimiter(storeB)

	refused := issuer.BreakGlassAuditEvent{
		Action:        issuer.BreakGlassActionRefused,
		RefusalReason: "invalid_or_expired_token",
	}
	ctx := t.Context()

	auditorA.Record(ctx, refused)
	auditorB.Record(ctx, refused)
	auditorA.Record(ctx, refused)
	auditorB.Record(ctx, refused)

	got := rec.snapshot()
	if len(got) != 1 || got[0].EventCount != 1 {
		t.Fatalf("events within window = %+v, want 1 event with count=1", got)
	}

	cur = cur.Add(time.Minute)
	auditorB.Record(ctx, refused)

	got = rec.snapshot()
	if len(got) != 2 || got[1].EventCount != 4 {
		t.Fatalf("events after window = %+v, want 2 events with second count=4", got)
	}

	mr.Close()
	auditorA.Record(ctx, refused)
	auditorA.Record(ctx, refused)
	got = rec.snapshot()
	if len(got) != 3 {
		t.Fatalf("events with Valkey down fallback = %d, want 3 (local rate limit)", len(got))
	}
}

func TestIssuerReadinessAndValkeyDownBehavior(t *testing.T) {
	mr := miniredis.RunT(t)
	mr.RequireAuth("vk-secret")

	keyDir := t.TempDir()
	tlsDir := t.TempDir()
	_, privPEM := generateP256PEM(t)
	writeBytes(t, filepath.Join(keyDir, signing.DefaultActiveKeyFile), privPEM)
	caPEM, leafCert, leafKey := generateTestCAAndLeaf(t, "issuer-jwks.ns.svc.cluster.local")
	writeBytes(t, filepath.Join(tlsDir, "tls.crt"), leafCert)
	writeBytes(t, filepath.Join(tlsDir, "tls.key"), leafKey)

	mappingFile := filepath.Join(t.TempDir(), "mapping.json")
	writeBytes(t, mappingFile, []byte(`{
		"groups": {"analysts": "analysts"},
		"role_bindings": {"by_group": {"analysts": ["workspace:viewer", "compute:user"]}},
		"service_accounts": {"svc-dbt": {"groups": ["analysts"], "allodium_roles": ["compute:user"]}}
	}`))

	saSecret, err := issuer.NewServiceAccountSecret()
	if err != nil {
		t.Fatal(err)
	}
	saHash, err := issuer.HashServiceAccountSecret(saSecret)
	if err != nil {
		t.Fatal(err)
	}
	saDoc, err := json.Marshal(issuer.ServiceAccountsFile{
		Accounts: map[string]issuer.StoredServiceAccount{
			"svc-dbt": {Enabled: true, Secrets: []issuer.ServiceAccountSecretHash{saHash}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	saFile := filepath.Join(t.TempDir(), "accounts.json")
	writeBytes(t, saFile, saDoc)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	rt, err := issuer.NewRuntime(ctx, issuer.Config{
		IssuerURL:           "https://login.lakehouse.example.com",
		WorkspaceOrigin:     "https://acme.app.allodium.io",
		WorkspaceID:         "ws-avail",
		SigningKeyDir:       keyDir,
		SigningKeyFile:      signing.DefaultActiveKeyFile,
		JWKSTLSDir:          tlsDir,
		MappingFile:         mappingFile,
		ServiceAccountsFile: saFile,
		PublicAddr:          "127.0.0.1:0",
		JWKSAddr:            "127.0.0.1:0",
		HealthAddr:          "127.0.0.1:0",
		ReloadInterval:      time.Hour,
		ShutdownDelay:       150 * time.Millisecond,
		ValkeyAddr:          mr.Addr(),
		ValkeyPassword:      "vk-secret",
		ValkeyDial:          plaintextDial,
		Machine: issuer.MachineTokenConfig{
			Authenticator: allowMachineAuth{},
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

	internalClient, err := jwks.NewHTTPClient(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	checkReadyz := func() int {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+rt.HealthAddr+issuer.PathReadyz, http.NoBody)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET /readyz: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	checkMetrics := func() string {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+rt.HealthAddr+issuer.PathMetrics, http.NoBody)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET /metrics: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return string(b)
	}
	callMachineMint := func() int {
		body, _ := json.Marshal(map[string]string{"client_id": "svc-dbt", "client_secret": saSecret})
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+rt.JWKSAddr+issuer.PathInternalMachineToken, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer gateway-token")
		req.Header.Set("Content-Type", "application/json")
		resp, err := internalClient.Do(req)
		if err != nil {
			t.Fatalf("POST /internal/machine-token: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode
	}

	if st := checkReadyz(); st != http.StatusOK {
		t.Fatalf("readyz with Valkey up = %d, want 200", st)
	}
	if m := checkMetrics(); !strings.Contains(m, "issuer_valkey_up 1") {
		t.Fatalf("metrics with Valkey up missing issuer_valkey_up 1:\n%s", m)
	}
	if st := callMachineMint(); st != http.StatusOK {
		t.Fatalf("machine mint with Valkey up = %d, want 200", st)
	}

	dpopKey, jkt := newDPoPBrowserKey(t)
	clientID := tokenclaims.Audience("ws-avail")
	if err := rt.SessionStore.CreateRefreshFamily(ctx, "rt-before-valkey-down", issuer.RefreshFamilyParams{
		ClientID: clientID,
		DPoPJKT:  jkt,
		Identity: issuer.RefreshIdentity{
			Subject:           "u1",
			PreferredUsername: "alice@example.com",
			UpstreamGroups:    []string{"analysts"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	mr.Close()

	if st := checkReadyz(); st != http.StatusOK {
		t.Fatalf("readyz with Valkey down = %d, want 200", st)
	}
	if st := callMachineMint(); st != http.StatusOK {
		t.Fatalf("machine mint with Valkey down = %d, want 200", st)
	}

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {"rt-before-valkey-down"},
		"client_id":     {clientID},
	}
	refReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+rt.PublicAddr+issuer.PathToken, strings.NewReader(form.Encode()))
	refReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	refReq.Header.Set("Origin", "https://acme.app.allodium.io")
	refReq.Header.Set("DPoP", makeDPoPProof(t, dpopKey, "dpop+jwt", http.MethodPost, "https://login.lakehouse.example.com"+issuer.PathToken, "jti-valkey-down", time.Now()))
	refResp, err := http.DefaultClient.Do(refReq)
	if err != nil {
		t.Fatalf("POST /oauth/token refresh: %v", err)
	}
	_ = refResp.Body.Close()
	if refResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("refresh with Valkey down = %d, want 503", refResp.StatusCode)
	}
	if refResp.Header.Get("Retry-After") == "" {
		t.Fatalf("refresh 503 missing Retry-After header")
	}
	if m := checkMetrics(); !strings.Contains(m, "issuer_valkey_up 0") {
		t.Fatalf("metrics with Valkey down missing issuer_valkey_up 0:\n%s", m)
	}

	cancel()
	deadline := time.Now().Add(time.Second)
	for checkReadyz() != http.StatusServiceUnavailable {
		if time.Now().After(deadline) {
			t.Fatal("readyz did not flip to 503 during shutdown drain")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st := callMachineMint(); st != http.StatusOK {
		t.Fatalf("machine mint during drain window = %d, want 200", st)
	}
	discReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+rt.PublicAddr+issuer.PathDiscovery, http.NoBody)
	discResp, err := http.DefaultClient.Do(discReq)
	if err != nil {
		t.Fatalf("GET discovery during drain: %v", err)
	}
	_ = discResp.Body.Close()
	if discResp.StatusCode != http.StatusOK || !discResp.Close {
		t.Fatalf("discovery during drain = (status=%d, close=%v), want (200, true)", discResp.StatusCode, discResp.Close)
	}

	if err := <-done; err != nil {
		t.Fatalf("Serve shutdown: %v", err)
	}
}

func TestReadinessFailsWhenSignerOrServiceAccountsBroken(t *testing.T) {
	tlsDir := t.TempDir()
	_, leafCert, leafKey := generateTestCAAndLeaf(t, "issuer-jwks.ns.svc.cluster.local")
	writeBytes(t, filepath.Join(tlsDir, "tls.crt"), leafCert)
	writeBytes(t, filepath.Join(tlsDir, "tls.key"), leafKey)
	reloader, err := issuer.NewCertReloader(tlsDir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}

	h := issuer.NewHealthHandler(issuer.NewReadinessCheck(failingSigner{}, reloader, issuer.DenyAllServiceAccountStore{}, nil), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathReadyz, http.NoBody))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz with failing signer = %d, want 503", rec.Code)
	}

	keyDir := t.TempDir()
	_, privPEM := generateP256PEM(t)
	writeBytes(t, filepath.Join(keyDir, signing.DefaultActiveKeyFile), privPEM)
	ring, err := signing.LoadFileKeyRing(keyDir, signing.DefaultActiveKeyFile, nil)
	if err != nil {
		t.Fatal(err)
	}

	unloadedSA := &issuer.FileServiceAccountStore{}
	h2 := issuer.NewHealthHandler(issuer.NewReadinessCheck(ring, reloader, unloadedSA, nil), nil)
	rec2 := httptest.NewRecorder()
	h2.ServeHTTP(rec2, httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathReadyz, http.NoBody))
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz with unloaded service accounts = %d, want 503", rec2.Code)
	}

	h3 := issuer.NewHealthHandler(issuer.NewReadinessCheck(ring, reloader, nil, nil), nil)
	rec3 := httptest.NewRecorder()
	h3.ServeHTTP(rec3, httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathReadyz, http.NoBody))
	if rec3.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz with nil service accounts = %d, want 503", rec3.Code)
	}
}

func TestConfigFromEnvShutdownDelay(t *testing.T) {
	base := map[string]string{
		"ISSUER_URL":              "https://login.example.com",
		"ISSUER_WORKSPACE_ORIGIN": "https://app.example.com",
	}
	env := func(extra map[string]string) func(string) string {
		return func(k string) string {
			if v, ok := extra[k]; ok {
				return v
			}
			return base[k]
		}
	}
	cfg, err := issuer.ConfigFromEnv(env(map[string]string{"ISSUER_SHUTDOWN_DELAY": "10s"}))
	if err != nil || cfg.ShutdownDelay != 10*time.Second {
		t.Fatalf("valid shutdown delay = (%v, %v), want 10s", cfg.ShutdownDelay, err)
	}
	cfg0, err := issuer.ConfigFromEnv(env(map[string]string{"ISSUER_SHUTDOWN_DELAY": "0s"}))
	if err != nil || cfg0.ShutdownDelay != 0 {
		t.Fatalf("zero shutdown delay = (%v, %v), want 0", cfg0.ShutdownDelay, err)
	}
	if _, err := issuer.ConfigFromEnv(env(map[string]string{"ISSUER_SHUTDOWN_DELAY": "-1s"})); err == nil {
		t.Fatal("negative shutdown delay accepted, want error")
	}
	if _, err := issuer.ConfigFromEnv(env(map[string]string{"ISSUER_SHUTDOWN_DELAY": "notaduration"})); err == nil {
		t.Fatal("invalid shutdown delay accepted, want error")
	}
}
