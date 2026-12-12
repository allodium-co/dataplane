package issuer_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/allodium-co/contract/tokenclaims"
	"github.com/allodium-co/dataplane/internal/issuer"
	"github.com/allodium-co/dataplane/internal/signing"
)

func generateP256PEM(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256: %v", err)
	}
	privDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal EC private: %v", err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER})
}

func generateTestCAAndLeaf(t *testing.T, dnsName string) (caPEM, leafCertPEM, leafKeyPEM []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "issuer-jwks-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER})
}

func writeBytes(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestDenyAllMappingStore(t *testing.T) {
	var store issuer.DenyAllMappingStore
	got, err := store.MapUser(t.Context(), issuer.IdentityInput{Subject: "u1", Groups: []string{"admins"}})
	if err != nil || len(got.Groups) != 0 || len(got.Roles) != 0 {
		t.Fatalf("MapUser = (%+v, %v), want empty nil", got, err)
	}
	if _, err := store.MapServiceAccount(t.Context(), "svc-dbt"); !errors.Is(err, issuer.ErrUnmappedServiceAccount) {
		t.Fatalf("MapServiceAccount err = %v, want ErrUnmappedServiceAccount", err)
	}
}

func TestSignDPoPAccessToken(t *testing.T) {
	raw, _ := generateP256PEM(t)
	signer, err := signing.NewP256Key(raw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	req := issuer.AccessTokenRequest{
		Issuer:            "https://login.lakehouse.example.com",
		Subject:           "sub-123",
		WorkspaceID:       "ws-abc123",
		PreferredUsername: "alice@example.com",
		DPoPJKT:           "thumbprint-jkt",
		Groups:            []string{"analysts"},
		Roles:             []tokenclaims.Role{tokenclaims.RoleWorkspaceViewer, tokenclaims.RoleComputeUser},
		Now:               now,
	}

	tok, err := issuer.SignDPoPAccessToken(t.Context(), signer, req)
	if err != nil {
		t.Fatalf("SignDPoPAccessToken: %v", err)
	}
	jws, err := jose.ParseSignedCompact(tok, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("ParseSignedCompact: %v", err)
	}
	payloadBytes, err := jws.Verify(signer.PublicJWK())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	var p tokenclaims.Payload
	if err := json.Unmarshal(payloadBytes, &p); err != nil {
		t.Fatalf("Unmarshal payload: %v", err)
	}
	if p.Issuer != req.Issuer || p.Subject != req.Subject || p.Audience != "dataplane-ws-abc123" {
		t.Fatalf("unexpected core claims: %+v", p)
	}
	if p.Type != tokenclaims.TokenTypeDPoP || p.Confirmation == nil || p.Confirmation.JKT != req.DPoPJKT {
		t.Fatalf("unexpected DPoP binding: %+v", p)
	}
	if p.Expiry != now.Add(issuer.DefaultAccessTokenLifetime).Unix() {
		t.Fatalf("exp = %d, want %d", p.Expiry, now.Add(issuer.DefaultAccessTokenLifetime).Unix())
	}

	if _, err := issuer.SignDPoPAccessToken(t.Context(), nil, req); err == nil {
		t.Fatal("nil signer accepted")
	}

	badReq := req
	badReq.PreferredUsername = ""
	if _, err := issuer.SignDPoPAccessToken(t.Context(), signer, badReq); err == nil {
		t.Fatal("missing preferred_username accepted")
	}

	badReq = req
	badReq.WorkspaceID = "bad-id"
	if _, err := issuer.SignDPoPAccessToken(t.Context(), signer, badReq); err == nil {
		t.Fatal("invalid workspace id accepted")
	}

	badReq = req
	badReq.Roles = []tokenclaims.Role{"not:a:role"}
	if _, err := issuer.SignDPoPAccessToken(t.Context(), signer, badReq); !errors.Is(err, tokenclaims.ErrUnknownRole) {
		t.Fatalf("unknown role err = %v, want ErrUnknownRole", err)
	}

	badReq = req
	badReq.Lifetime = -time.Second
	if _, err := issuer.SignDPoPAccessToken(t.Context(), signer, badReq); err == nil {
		t.Fatal("negative lifetime accepted")
	}
}

func TestPublicHandlerDiscoveryCORSAndSecurityHeaders(t *testing.T) {
	h := issuer.NewPublicHandler(issuer.PublicConfig{
		IssuerURL:       "https://login.lakehouse.example.com/",
		WorkspaceOrigin: "https://acme.app.allodium.io",
	})

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathDiscovery, http.NoBody)
	req.Header.Set("Origin", "https://acme.app.allodium.io")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("discovery status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://acme.app.allodium.io" {
		t.Fatalf("ACAO = %q, want workspace origin", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "false" {
		t.Fatalf("ACAC = %q, want false", got)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q, want DENY", got)
	}
	if got := rec.Header().Get("Content-Security-Policy"); got != "frame-ancestors 'none'" {
		t.Fatalf("CSP = %q, want frame-ancestors 'none'", got)
	}
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode discovery: %v", err)
	}
	if doc["issuer"] != "https://login.lakehouse.example.com" {
		t.Fatalf("discovery issuer = %v", doc["issuer"])
	}
	if _, leaked := doc["jwks_uri"]; leaked {
		t.Fatal("public discovery must not advertise jwks_uri")
	}

	jwksReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathJWKS, http.NoBody)
	jwksRec := httptest.NewRecorder()
	h.ServeHTTP(jwksRec, jwksReq)
	if jwksRec.Code != http.StatusNotFound {
		t.Fatalf("public /jwks.json status = %d, want 404", jwksRec.Code)
	}

	preflight := httptest.NewRequestWithContext(t.Context(), http.MethodOptions, issuer.PathToken, http.NoBody)
	preflight.Header.Set("Origin", "https://acme.app.allodium.io")
	preflightRec := httptest.NewRecorder()
	h.ServeHTTP(preflightRec, preflight)
	if preflightRec.Code != http.StatusNoContent {
		t.Fatalf("allowed preflight status = %d, want 204", preflightRec.Code)
	}
	if got := preflightRec.Header().Get("Access-Control-Allow-Headers"); got != "Content-Type, DPoP" {
		t.Fatalf("ACAH = %q", got)
	}

	badPreflight := httptest.NewRequestWithContext(t.Context(), http.MethodOptions, issuer.PathToken, http.NoBody)
	badPreflight.Header.Set("Origin", "https://evil.example.com")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badPreflight)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("foreign origin preflight status = %d, want 403", badRec.Code)
	}
	if got := badRec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("foreign origin got ACAO %q", got)
	}

	postDisc := httptest.NewRequestWithContext(t.Context(), http.MethodPost, issuer.PathDiscovery, http.NoBody)
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, postDisc)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST discovery status = %d, want 405", postRec.Code)
	}
}

func TestJWKSAndHealthHandlers(t *testing.T) {
	_, privPEM := generateP256PEM(t)
	dir := t.TempDir()
	writeBytes(t, filepath.Join(dir, signing.DefaultActiveKeyFile), privPEM)
	ring, err := signing.LoadFileKeyRing(dir, "", nil)
	if err != nil {
		t.Fatal(err)
	}

	jwksH := issuer.NewJWKSHandler(ring)
	rec := httptest.NewRecorder()
	jwksH.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathJWKS, http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /jwks.json status = %d, want 200", rec.Code)
	}
	if strings.Contains(rec.Body.String(), `"d"`) {
		t.Fatal("JWKS response leaked private key parameter d")
	}

	postRec := httptest.NewRecorder()
	jwksH.ServeHTTP(postRec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, issuer.PathJWKS, http.NoBody))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /jwks.json status = %d, want 405", postRec.Code)
	}

	metrics := issuer.NewMetrics(1)
	metrics.RecordKeySetChange(2, time.Unix(1700000100, 0))
	metrics.RecordReloadError()

	ready := false
	healthH := issuer.NewHealthHandler(func(context.Context) bool { return ready }, metrics)

	r1 := httptest.NewRecorder()
	healthH.ServeHTTP(r1, httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathHealthz, http.NoBody))
	if r1.Code != http.StatusOK {
		t.Fatalf("healthz = %d, want 200", r1.Code)
	}

	r2 := httptest.NewRecorder()
	healthH.ServeHTTP(r2, httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathReadyz, http.NoBody))
	if r2.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz(false) = %d, want 503", r2.Code)
	}

	ready = true
	r3 := httptest.NewRecorder()
	healthH.ServeHTTP(r3, httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathReadyz, http.NoBody))
	if r3.Code != http.StatusOK {
		t.Fatalf("readyz(true) = %d, want 200", r3.Code)
	}

	r4 := httptest.NewRecorder()
	healthH.ServeHTTP(r4, httptest.NewRequestWithContext(t.Context(), http.MethodGet, issuer.PathMetrics, http.NoBody))
	body := r4.Body.String()
	for _, want := range []string{
		"allodium_issuer_keyset_changes_total 1",
		"allodium_issuer_keyset_reload_errors_total 1",
		"allodium_issuer_keyset_keys 2",
		"allodium_issuer_keyset_last_change_timestamp_seconds 1700000100",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q in:\n%s", want, body)
		}
	}
}

func TestCertReloaderReloadsRotatedCert(t *testing.T) {
	dir := t.TempDir()
	if _, err := issuer.NewCertReloader(dir, nil); err == nil {
		t.Fatal("expected error for missing TLS files")
	}

	_, leaf1, key1 := generateTestCAAndLeaf(t, "issuer-jwks.ns.svc.cluster.local")
	writeBytes(t, filepath.Join(dir, "tls.crt"), leaf1)
	writeBytes(t, filepath.Join(dir, "tls.key"), key1)

	reloader, err := issuer.NewCertReloader(dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}
	if !reloader.Loaded() {
		t.Fatal("Loaded() = false")
	}
	c1, err := reloader.GetCertificate(nil)
	if err != nil || c1 == nil {
		t.Fatalf("GetCertificate 1: (%v, %v)", c1, err)
	}

	_, leaf2, key2 := generateTestCAAndLeaf(t, "issuer-jwks.ns.svc.cluster.local")
	writeBytes(t, filepath.Join(dir, "tls.crt"), leaf2)
	writeBytes(t, filepath.Join(dir, "tls.key"), key2)
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(filepath.Join(dir, "tls.crt"), future, future)

	c2, err := reloader.GetCertificate(nil)
	if err != nil || c2 == nil {
		t.Fatalf("GetCertificate 2: (%v, %v)", c2, err)
	}
	if bytes.Equal(c1.Certificate[0], c2.Certificate[0]) {
		t.Fatal("expected rotated certificate to be loaded")
	}

	writeBytes(t, filepath.Join(dir, "tls.crt"), []byte("corrupt"))
	future2 := future.Add(2 * time.Second)
	_ = os.Chtimes(filepath.Join(dir, "tls.crt"), future2, future2)
	c3, err := reloader.GetCertificate(nil)
	if err != nil || !bytes.Equal(c2.Certificate[0], c3.Certificate[0]) {
		t.Fatal("expected failed reload to keep last good certificate")
	}
}

func TestConfigFromEnvValidation(t *testing.T) {
	good := map[string]string{
		"ISSUER_URL":                 "https://login.lakehouse.example.com",
		"ISSUER_WORKSPACE_ORIGIN":    "http://app.localhost:8080",
		"ISSUER_KEY_RELOAD_INTERVAL": "5s",
	}
	cfg, err := issuer.ConfigFromEnv(func(k string) string { return good[k] })
	if err != nil {
		t.Fatalf("ConfigFromEnv valid: %v", err)
	}
	if cfg.ReloadInterval != 5*time.Second || cfg.PublicAddr != ":8080" || cfg.JWKSAddr != ":8443" || cfg.MappingFile != "/etc/issuer/mapping/mapping.json" {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}

	badCases := []struct {
		name string
		env  map[string]string
	}{
		{"missing issuer url", map[string]string{"ISSUER_WORKSPACE_ORIGIN": "https://app.example.com"}},
		{"http issuer url", map[string]string{"ISSUER_URL": "http://login.localhost", "ISSUER_WORKSPACE_ORIGIN": "https://app.example.com"}},
		{"issuer url with path", map[string]string{"ISSUER_URL": "https://login.example.com/a", "ISSUER_WORKSPACE_ORIGIN": "https://app.example.com"}},
		{"http non-localhost origin", map[string]string{"ISSUER_URL": "https://login.example.com", "ISSUER_WORKSPACE_ORIGIN": "http://app.example.com"}},
		{"bad reload interval", map[string]string{"ISSUER_URL": "https://login.example.com", "ISSUER_WORKSPACE_ORIGIN": "https://app.example.com", "ISSUER_KEY_RELOAD_INTERVAL": "0s"}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := issuer.ConfigFromEnv(func(k string) string { return tc.env[k] }); err == nil {
				t.Fatal("expected error, got nil")
			}
		})
	}
}

func TestRuntimeServeAndShutdown(t *testing.T) {
	keyDir := t.TempDir()
	tlsDir := t.TempDir()
	mappingFile := filepath.Join(t.TempDir(), "mapping.json")
	writeBytes(t, mappingFile, []byte(`{"groups":{"idp-analysts":"analysts"}}`))
	_, privPEM := generateP256PEM(t)
	writeBytes(t, filepath.Join(keyDir, signing.DefaultActiveKeyFile), privPEM)
	caPEM, leafCert, leafKey := generateTestCAAndLeaf(t, "localhost")
	writeBytes(t, filepath.Join(tlsDir, "tls.crt"), leafCert)
	writeBytes(t, filepath.Join(tlsDir, "tls.key"), leafKey)

	cfg := issuer.Config{
		IssuerURL:       "https://login.lakehouse.example.com",
		WorkspaceOrigin: "https://acme.app.allodium.io",
		SigningKeyDir:   keyDir,
		SigningKeyFile:  signing.DefaultActiveKeyFile,
		JWKSTLSDir:      tlsDir,
		MappingFile:     mappingFile,
		PublicAddr:      "127.0.0.1:0",
		JWKSAddr:        "127.0.0.1:0",
		HealthAddr:      "127.0.0.1:0",
		ReloadInterval:  15 * time.Millisecond,
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	rt, err := issuer.NewRuntime(ctx, cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- rt.Serve(ctx) }()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	tlsClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}}

	jwksReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+rt.JWKSAddr+issuer.PathJWKS, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tlsClient.Do(jwksReq)
	if err != nil {
		t.Fatalf("GET jwks: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("jwks status = %d, want 200", resp.StatusCode)
	}

	writeBytes(t, filepath.Join(keyDir, "broken.pub.pem"), []byte("bad"))
	deadline := time.Now().Add(2 * time.Second)
	for {
		var buf bytes.Buffer
		rt.Metrics.WritePrometheus(&buf)
		if !strings.Contains(buf.String(), "allodium_issuer_keyset_reload_errors_total 0") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("reload error metric never incremented:\n%s", buf.String())
		}
		time.Sleep(15 * time.Millisecond)
	}
	_ = os.Remove(filepath.Join(keyDir, "broken.pub.pem"))

	readyReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+rt.HealthAddr+issuer.PathReadyz, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	readyResp, err := http.DefaultClient.Do(readyReq)
	if err != nil {
		t.Fatalf("GET readyz: %v", err)
	}
	_ = readyResp.Body.Close()
	if readyResp.StatusCode != http.StatusOK {
		t.Fatalf("readyz status = %d, want 200", readyResp.StatusCode)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve returned error on shutdown: %v", err)
	}

	if code := issuer.Main(t.Context(), func(string) string { return "" }); code != 2 {
		t.Fatalf("Main with empty env = %d, want 2", code)
	}
	badStartEnv := map[string]string{
		"ISSUER_URL":              "https://login.lakehouse.example.com",
		"ISSUER_WORKSPACE_ORIGIN": "https://acme.app.allodium.io",
		"ISSUER_SIGNING_KEY_DIR":  filepath.Join(t.TempDir(), "missing"),
		"ISSUER_JWKS_TLS_DIR":     tlsDir,
		"ISSUER_MAPPING_FILE":     mappingFile,
	}
	if code := issuer.Main(t.Context(), func(k string) string { return badStartEnv[k] }); code != 1 {
		t.Fatalf("Main with missing key dir = %d, want 1", code)
	}

	mainCtx, mainCancel := context.WithCancel(t.Context())
	mainCancel()
	goodEnv := map[string]string{
		"ISSUER_URL":              "https://login.lakehouse.example.com",
		"ISSUER_WORKSPACE_ORIGIN": "https://acme.app.allodium.io",
		"ISSUER_SIGNING_KEY_DIR":  keyDir,
		"ISSUER_JWKS_TLS_DIR":     tlsDir,
		"ISSUER_MAPPING_FILE":     mappingFile,
		"ISSUER_PUBLIC_ADDR":      "127.0.0.1:0",
		"ISSUER_JWKS_ADDR":        "127.0.0.1:0",
		"ISSUER_HEALTH_ADDR":      "127.0.0.1:0",
	}
	if code := issuer.Main(mainCtx, func(k string) string { return goodEnv[k] }); code != 0 {
		t.Fatalf("Main with canceled ctx = %d, want 0", code)
	}
}
