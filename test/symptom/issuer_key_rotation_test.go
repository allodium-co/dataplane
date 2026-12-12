package symptom

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/allodium-co/contract/tokenclaims"
	authzapp "github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/jwks"
	"github.com/allodium-co/dataplane/internal/issuer"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/querylog"
	"github.com/allodium-co/dataplane/internal/signing"
)

type memReplayStore struct {
	mu   sync.Mutex
	seen map[string]struct{}
}

func newMemReplayStore() *memReplayStore {
	return &memReplayStore{seen: map[string]struct{}{}}
}

func (s *memReplayStore) Claim(_ context.Context, key, _ string, _ time.Duration, _ int) (domain.ProofClaim, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.seen[key]; ok {
		return domain.ProofClaim{Outcome: domain.ClaimReplayed}, nil
	}
	s.seen[key] = struct{}{}
	return domain.ProofClaim{Outcome: domain.ClaimFirstUse}, nil
}

type rotationClock struct {
	mu  sync.Mutex
	now time.Time
}

func newRotationClock(t time.Time) *rotationClock {
	return &rotationClock{now: t.UTC()}
}

func (c *rotationClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *rotationClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func syncSecretToKeyDir(t *testing.T, ctx context.Context, store issuer.SecretStore, ns, keyDir string) {
	t.Helper()
	rec, err := store.GetSecret(ctx, ns, issuer.DefaultSigningKeySecretName)
	if err != nil {
		t.Fatalf("get secret %s/%s: %v", ns, issuer.DefaultSigningKeySecretName, err)
	}
	entries, err := os.ReadDir(keyDir)
	if err != nil {
		t.Fatalf("readdir %s: %v", keyDir, err)
	}
	for _, e := range entries {
		if err := os.Remove(filepath.Join(keyDir, e.Name())); err != nil {
			t.Fatalf("remove %s: %v", e.Name(), err)
		}
	}
	for k, v := range rec.Data {
		if err := os.WriteFile(filepath.Join(keyDir, k), v, 0o600); err != nil {
			t.Fatalf("write %s: %v", k, err)
		}
	}
}

func createRotationRBAC(t *testing.T, ctx context.Context, k8s *k8sclient.Client, ns, roleName, saName string, rules []map[string]any) {
	t.Helper()
	roleBody, _ := json.Marshal(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "Role",
		"metadata":   map[string]any{"name": roleName, "namespace": ns},
		"rules":      rules,
	})
	if st, err := k8s.Post(ctx, "/apis/rbac.authorization.k8s.io/v1/namespaces/"+ns+"/roles", roleBody); err != nil || st != http.StatusCreated {
		t.Fatalf("create Role %s: HTTP %d, %v", roleName, st, err)
	}
	rbBody, _ := json.Marshal(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "RoleBinding",
		"metadata":   map[string]any{"name": roleName, "namespace": ns},
		"roleRef": map[string]any{
			"apiGroup": "rbac.authorization.k8s.io",
			"kind":     "Role",
			"name":     roleName,
		},
		"subjects": []map[string]any{{
			"kind":      "ServiceAccount",
			"name":      saName,
			"namespace": ns,
		}},
	})
	if st, err := k8s.Post(ctx, "/apis/rbac.authorization.k8s.io/v1/namespaces/"+ns+"/rolebindings", rbBody); err != nil || st != http.StatusCreated {
		t.Fatalf("create RoleBinding %s: HTTP %d, %v", roleName, st, err)
	}
}

func buildRotationDPoPProof(t *testing.T, browserKey *ecdsa.PrivateKey, method, rawURL, accessToken, jti string, now time.Time) string {
	t.Helper()
	pubJWK := jose.JSONWebKey{Key: &browserKey.PublicKey, Algorithm: string(jose.ES256)}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: browserKey},
		(&jose.SignerOptions{}).WithType("dpop+jwt").WithHeader(jose.HeaderKey("jwk"), pubJWK),
	)
	if err != nil {
		t.Fatalf("dpop signer: %v", err)
	}
	ath := sha256.Sum256([]byte(accessToken))
	payload, _ := json.Marshal(map[string]any{
		"htm": method,
		"htu": rawURL,
		"iat": now.Unix(),
		"jti": jti,
		"ath": base64.RawURLEncoding.EncodeToString(ath[:]),
	})
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("sign dpop proof: %v", err)
	}
	compact, err := jws.CompactSerialize()
	if err != nil {
		t.Fatalf("serialize dpop proof: %v", err)
	}
	return compact
}

func waitForIssuerState(t *testing.T, rt *issuer.Runtime, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for issuer reload state; active_kid=%s keys=%d", rt.KeyRing.KeyID(), len(rt.KeyRing.PublicJWKS().Keys))
}

func fetchMetricsBody(t *testing.T, ctx context.Context, healthAddr string) string {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+healthAddr+issuer.PathMetrics, http.NoBody)
	if err != nil {
		t.Fatalf("build GET /metrics: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read /metrics: %v", err)
	}
	return string(body)
}

func TestIssuerSigningKeyRotationAdoptsLegacyAndPreservesTokensAcrossGateway(t *testing.T) {
	const (
		issuerURL       = "https://login.lakehouse.example.com"
		workspaceOrigin = "https://acme.app.allodium.io"
		workspaceID     = "ws-rot-test"
		warehouseHost   = "wh-main.lakehouse.example.com"
		warehousePath   = "/v1/statement"
	)

	ctx := timeout(t, 45*time.Second)
	k8s := k8stest.Client(t)
	ns := k8stest.Namespace(t)

	initAPI, initCA, initToken := k8stest.ServiceAccountAccess(t, ns, "issuer-signing-key-init")
	rotAPI, rotCA, rotToken := k8stest.ServiceAccountAccess(t, ns, "issuer-signing-key-rotator")

	createRotationRBAC(t, ctx, k8s, ns, "issuer-signing-key-init", "issuer-signing-key-init", []map[string]any{
		{"apiGroups": []string{""}, "resources": []string{"secrets"}, "verbs": []string{"create"}},
		{"apiGroups": []string{""}, "resources": []string{"secrets"}, "resourceNames": []string{issuer.DefaultSigningKeySecretName}, "verbs": []string{"get", "update"}},
		{"apiGroups": []string{""}, "resources": []string{"secrets"}, "resourceNames": []string{issuer.LegacySigningKeySecretName}, "verbs": []string{"get"}},
	})
	createRotationRBAC(t, ctx, k8s, ns, "issuer-signing-key-rotator", "issuer-signing-key-rotator", []map[string]any{
		{"apiGroups": []string{""}, "resources": []string{"secrets"}, "resourceNames": []string{issuer.DefaultSigningKeySecretName}, "verbs": []string{"get", "update"}},
	})

	legacyKey, err := signing.GenerateP256Key()
	if err != nil {
		t.Fatal(err)
	}
	legacyPrivPEM, err := legacyKey.MarshalPrivatePEM()
	if err != nil {
		t.Fatal(err)
	}
	legacyBody, _ := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]any{"name": issuer.LegacySigningKeySecretName, "namespace": ns},
		"type":       "Opaque",
		"data":       map[string]string{signing.DefaultActiveKeyFile: base64.StdEncoding.EncodeToString(legacyPrivPEM)},
	})
	if st, err := k8s.Post(ctx, "/api/v1/namespaces/"+ns+"/secrets", legacyBody); err != nil || st != http.StatusCreated {
		t.Fatalf("create legacy secret: HTTP %d, %v", st, err)
	}
	unrelatedBody, _ := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]any{"name": "issuer-valkey", "namespace": ns},
		"type":       "Opaque",
		"data":       map[string]string{"password": base64.StdEncoding.EncodeToString([]byte("secret"))},
	})
	if st, err := k8s.Post(ctx, "/api/v1/namespaces/"+ns+"/secrets", unrelatedBody); err != nil || st != http.StatusCreated {
		t.Fatalf("create unrelated secret: HTTP %d, %v", st, err)
	}

	initClient, err := issuer.NewKubeSecretsClient(issuer.KubeSecretsConfig{APIServer: initAPI, CAFile: initCA, TokenFile: initToken})
	if err != nil {
		t.Fatal(err)
	}
	rotClient, err := issuer.NewKubeSecretsClient(issuer.KubeSecretsConfig{APIServer: rotAPI, CAFile: rotCA, TokenFile: rotToken})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := rotClient.GetSecret(ctx, ns, "issuer-valkey"); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("rotator read of unrelated secret = %v, want HTTP 403", err)
	}

	clk := newRotationClock(time.Now().UTC().Truncate(time.Second))
	initMgr, err := issuer.NewSigningKeyManager(initClient, issuer.SigningKeyManagerConfig{
		Namespace:   ns,
		SecretName:  issuer.DefaultSigningKeySecretName,
		AdoptSecret: issuer.LegacySigningKeySecretName,
		Now:         clk.Now,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	adoptRes, err := initMgr.Ensure(ctx)
	if err != nil {
		t.Fatalf("Ensure adopt: %v", err)
	}
	if adoptRes.Action != string(issuer.RotationStepAdopt) || adoptRes.State.ActiveKID != legacyKey.KeyID() {
		t.Fatalf("adopt result = %+v, want action=adopt active_kid=%s", adoptRes, legacyKey.KeyID())
	}

	keyDir := t.TempDir()
	syncSecretToKeyDir(t, ctx, rotClient, ns, keyDir)

	tlsDir := t.TempDir()
	caPEM, leafCertPEM, leafKeyPEM := issuerTestPrivateCA(t)
	if err := os.WriteFile(filepath.Join(tlsDir, "tls.crt"), leafCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tlsDir, "tls.key"), leafKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	mappingFile := filepath.Join(t.TempDir(), "mapping.json")
	if err := os.WriteFile(mappingFile, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	rtCtx, rtCancel := context.WithCancel(ctx)
	rt, err := issuer.NewRuntime(rtCtx, issuer.Config{
		IssuerURL:       issuerURL,
		WorkspaceOrigin: workspaceOrigin,
		SigningKeyDir:   keyDir,
		SigningKeyFile:  signing.DefaultActiveKeyFile,
		JWKSTLSDir:      tlsDir,
		MappingFile:     mappingFile,
		PublicAddr:      "127.0.0.1:0",
		JWKSAddr:        "127.0.0.1:0",
		HealthAddr:      "127.0.0.1:0",
		ReloadInterval:  20 * time.Millisecond,
	}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- rt.Serve(rtCtx) }()
	t.Cleanup(func() {
		rtCancel()
		if err := <-serveDone; err != nil {
			t.Errorf("issuer runtime shutdown: %v", err)
		}
	})

	jwksClient, err := jwks.NewPrivateCAHTTPClient(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	jwksURI := "https://" + rt.JWKSAddr + issuer.PathJWKS
	gatewayKeys, err := jwks.NewLive(jwksURI, jwksClient, clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	qlKeys, err := jwks.NewLive(jwksURI, jwksClient, clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	checker, err := authzapp.NewChecker(domain.Config{
		Issuer:        issuerURL,
		Audience:      tokenclaims.Audience(workspaceID),
		AllowedOrigin: workspaceOrigin,
		TokenAlgs:     []string{signing.AlgES256},
	}, gatewayKeys, newMemReplayStore(), clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	qlVerifier, err := querylog.NewTokenVerifier(qlKeys, issuerURL, tokenclaims.Audience(workspaceID), clk.Now)
	if err != nil {
		t.Fatal(err)
	}

	browserKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	browserJKT, err := signing.NewP256Key(browserKey)
	if err != nil {
		t.Fatal(err)
	}
	checkGateway := func(tok, jti string) domain.Decision {
		proof := buildRotationDPoPProof(t, browserKey, http.MethodPost, "https://"+warehouseHost+warehousePath, tok, jti, clk.Now())
		return checker.Check(ctx, domain.Request{
			Method:        http.MethodPost,
			Host:          warehouseHost,
			Path:          warehousePath,
			Origin:        workspaceOrigin,
			Authorization: "DPoP " + tok,
			DPoP:          proof,
		})
	}

	tokBefore, err := issuer.SignDPoPAccessToken(ctx, rt.KeyRing, issuer.AccessTokenRequest{
		Issuer:            issuerURL,
		Subject:           "user-alice",
		WorkspaceID:       workspaceID,
		PreferredUsername: "alice@acme.example",
		DPoPJKT:           browserJKT.KeyID(),
		Groups:            []string{"analysts"},
		Roles:             []tokenclaims.Role{tokenclaims.RoleComputeUser},
		Lifetime:          2 * time.Hour,
		Now:               clk.Now(),
	})
	if err != nil {
		t.Fatalf("sign pre-rotation token: %v", err)
	}
	foreignKey, err := signing.GenerateP256Key()
	if err != nil {
		t.Fatal(err)
	}
	tokForeign, err := issuer.SignDPoPAccessToken(ctx, foreignKey, issuer.AccessTokenRequest{
		Issuer:            issuerURL,
		Subject:           "user-mallory",
		WorkspaceID:       workspaceID,
		PreferredUsername: "mallory@evil.example",
		DPoPJKT:           browserJKT.KeyID(),
		Roles:             []tokenclaims.Role{tokenclaims.RoleComputeUser},
		Lifetime:          2 * time.Hour,
		Now:               clk.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}

	if dec := checkGateway(tokBefore, "jti-pre-1"); !dec.Allow {
		t.Fatalf("pre-rotation token refused by gateway: %+v", dec)
	}
	if _, err := qlVerifier.Authenticate(ctx, tokBefore); err != nil {
		t.Fatalf("pre-rotation token refused by query-log reader: %v", err)
	}
	if dec := checkGateway(tokForeign, "jti-foreign-1"); dec.Allow {
		t.Fatal("control: foreign-key token was allowed by gateway")
	}

	rotMgr, err := issuer.NewSigningKeyManager(rotClient, issuer.SigningKeyManagerConfig{
		Namespace:  ns,
		SecretName: issuer.DefaultSigningKeySecretName,
		Now:        clk.Now,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	pubRes, err := rotMgr.Publish(ctx, issuer.DefaultPublishWait)
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	k2 := pubRes.State.NextKID
	syncSecretToKeyDir(t, ctx, rotClient, ns, keyDir)
	waitForIssuerState(t, rt, func() bool {
		return len(rt.KeyRing.PublicJWKS().Keys) == 2 &&
			strings.Contains(fetchMetricsBody(t, ctx, rt.HealthAddr), `allodium_issuer_key_rotation_steps_total{step="publish"} 1`)
	})

	clk.Advance(issuer.DefaultPublishWait)
	if dec := checkGateway(tokBefore, "jti-staged-1"); !dec.Allow {
		t.Fatalf("pre-rotation token refused while next key published: %+v", dec)
	}

	swRes, err := rotMgr.Switch(ctx, issuer.DefaultRetireWait, false)
	if err != nil {
		t.Fatalf("Switch: %v", err)
	}
	if swRes.State.ActiveKID != k2 || swRes.State.PreviousKID != legacyKey.KeyID() {
		t.Fatalf("unexpected switch state: %+v", swRes.State)
	}
	syncSecretToKeyDir(t, ctx, rotClient, ns, keyDir)
	waitForIssuerState(t, rt, func() bool {
		return rt.KeyRing.KeyID() == k2 &&
			len(rt.KeyRing.PublicJWKS().Keys) == 2 &&
			strings.Contains(fetchMetricsBody(t, ctx, rt.HealthAddr), `allodium_issuer_key_rotation_steps_total{step="switch"} 1`)
	})

	tokAfter, err := issuer.SignDPoPAccessToken(ctx, rt.KeyRing, issuer.AccessTokenRequest{
		Issuer:            issuerURL,
		Subject:           "user-bob",
		WorkspaceID:       workspaceID,
		PreferredUsername: "bob@acme.example",
		DPoPJKT:           browserJKT.KeyID(),
		Groups:            []string{"analysts"},
		Roles:             []tokenclaims.Role{tokenclaims.RoleComputeUser},
		Lifetime:          2 * time.Hour,
		Now:               clk.Now(),
	})
	if err != nil {
		t.Fatalf("sign post-switch token: %v", err)
	}

	if dec := checkGateway(tokBefore, "jti-overlap-old"); !dec.Allow {
		t.Fatalf("pre-rotation token refused after switch during overlap: %+v", dec)
	}
	if dec := checkGateway(tokAfter, "jti-overlap-new"); !dec.Allow {
		t.Fatalf("post-switch token refused by gateway: %+v", dec)
	}
	if _, err := qlVerifier.Authenticate(ctx, tokBefore); err != nil {
		t.Fatalf("pre-rotation token refused by query-log reader during overlap: %v", err)
	}
	if _, err := qlVerifier.Authenticate(ctx, tokAfter); err != nil {
		t.Fatalf("post-switch token refused by query-log reader: %v", err)
	}
	if gatewayKeys.KeySetChanges() < 1 {
		t.Fatalf("gateway jwks.Source KeySetChanges = %d, want >= 1", gatewayKeys.KeySetChanges())
	}

	clk.Advance(issuer.DefaultRetireWait)
	retRes, err := rotMgr.Retire(ctx, false)
	if err != nil {
		t.Fatalf("Retire: %v", err)
	}
	if retRes.State.Phase != issuer.RotationPhaseIdle || retRes.RetiredKID != legacyKey.KeyID() {
		t.Fatalf("unexpected retire result: %+v", retRes)
	}
	syncSecretToKeyDir(t, ctx, rotClient, ns, keyDir)
	waitForIssuerState(t, rt, func() bool {
		return rt.KeyRing.KeyID() == k2 &&
			len(rt.KeyRing.PublicJWKS().Keys) == 1 &&
			strings.Contains(fetchMetricsBody(t, ctx, rt.HealthAddr), `allodium_issuer_key_rotation_steps_total{step="retire"} 1`)
	})

	clk.Advance(6 * time.Minute)
	if dec := checkGateway(tokAfter, "jti-post-new"); !dec.Allow {
		t.Fatalf("post-switch token refused after retiring old key: %+v", dec)
	}
	if dec := checkGateway(tokBefore, "jti-post-old"); dec.Allow {
		t.Fatalf("retired-key token was still accepted by gateway after retire")
	}
	if _, err := qlVerifier.Authenticate(ctx, tokAfter); err != nil {
		t.Fatalf("post-switch token refused by query-log reader after retire: %v", err)
	}
	if _, err := qlVerifier.Authenticate(ctx, tokBefore); !errors.Is(err, querylog.ErrUnauthenticated) {
		t.Fatalf("retired-key token at query-log reader = %v, want ErrUnauthenticated", err)
	}
	if dec := checkGateway(tokForeign, "jti-foreign-2"); dec.Allow {
		t.Fatal("control: foreign-key token was allowed after rotation")
	}

	metricsOut := fetchMetricsBody(t, ctx, rt.HealthAddr)
	for _, want := range []string{
		`allodium_issuer_key_rotation_steps_total{step="adopt"} 1`,
		`allodium_issuer_key_rotation_steps_total{step="publish"} 1`,
		`allodium_issuer_key_rotation_steps_total{step="switch"} 1`,
		`allodium_issuer_key_rotation_steps_total{step="retire"} 1`,
		`allodium_issuer_key_rotation_phase{phase="idle"} 1`,
		`allodium_issuer_keyset_keys 1`,
	} {
		if !strings.Contains(metricsOut, want) {
			t.Errorf("issuer /metrics missing %q:\n%s", want, metricsOut)
		}
	}
}
