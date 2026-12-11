package symptom

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/contract/tokenclaims"
	"github.com/allodium-co/dataplane/internal/app"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/jwks"
	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/issuer"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/querylog"
	"github.com/allodium-co/dataplane/internal/signing"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func signRS256Token(t *testing.T, key *rsa.PrivateKey, kid, iss, aud, sub string, now time.Time) string {
	t.Helper()
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), kid).WithType("JWT"),
	)
	if err != nil {
		t.Fatalf("create rsa signer: %v", err)
	}
	payload, err := json.Marshal(map[string]any{
		"iss":                iss,
		"sub":                sub,
		"aud":                aud,
		"preferred_username": "alice@acme.example",
		"iat":                now.Unix(),
		"exp":                now.Add(15 * time.Minute).Unix(),
		"allodium_roles":     []string{string(tokenclaims.RoleWorkspaceAdmin), string(tokenclaims.RoleComputeUser)},
	})
	if err != nil {
		t.Fatalf("marshal rsa claims: %v", err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("sign rsa jwt: %v", err)
	}
	compact, err := jws.CompactSerialize()
	if err != nil {
		t.Fatalf("serialize rsa jwt: %v", err)
	}
	return compact
}

func startForeignKeycloakJWKS(t *testing.T) (string, *rsa.PrivateKey, string) {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	const kid = "keycloak-rs256-1"
	jwksBody, err := json.Marshal(jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{{
			Key:       &rsaKey.PublicKey,
			KeyID:     kid,
			Algorithm: string(jose.RS256),
			Use:       "sig",
		}},
	})
	if err != nil {
		t.Fatalf("marshal foreign jwks: %v", err)
	}
	_, leafCertPEM, leafKeyPEM := issuerTestPrivateCA(t)
	cert, err := tls.X509KeyPair(leafCertPEM, leafKeyPEM)
	if err != nil {
		t.Fatalf("parse foreign leaf key pair: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBody)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL + "/protocol/openid-connect/certs", rsaKey, kid
}

func TestVerifiersTrustOnlyIssuerPrivateCAAndRefuseKeycloakTokens(t *testing.T) {
	const (
		issuerURL       = "https://login.lakehouse.example.com"
		workspaceOrigin = "https://acme.app.allodium.io"
		workspaceID     = "ws-issuer-only"
	)

	keyDir := t.TempDir()
	tlsDir := t.TempDir()
	mappingFile := filepath.Join(t.TempDir(), "mapping.json")
	if err := os.WriteFile(mappingFile, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	_, k1PrivPEM, _ := issuerTestKeyPEMs(t)
	_, _, k2PubPEM := issuerTestKeyPEMs(t)
	if err := os.WriteFile(filepath.Join(keyDir, signing.DefaultActiveKeyFile), k1PrivPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	caPEM, leafCertPEM, leafKeyPEM := issuerTestPrivateCA(t)
	if err := os.WriteFile(filepath.Join(tlsDir, "tls.crt"), leafCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tlsDir, "tls.key"), leafKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	var issuerLogs lockedBuffer
	issuerLogger := slog.New(slog.NewTextHandler(&issuerLogs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx := timeout(t, 20*time.Second)

	rt, err := issuer.NewRuntime(ctx, issuer.Config{
		IssuerURL:       issuerURL,
		WorkspaceOrigin: workspaceOrigin,
		SigningKeyDir:   keyDir,
		SigningKeyFile:  signing.DefaultActiveKeyFile,
		JWKSTLSDir:      tlsDir,
		MappingFile:     mappingFile,
		PublicAddr:      "127.0.0.1:0",
		JWKSAddr:        "127.0.0.1:0",
		HealthAddr:      "127.0.0.1:0",
		ReloadInterval:  25 * time.Millisecond,
	}, nil, issuerLogger)
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- rt.Serve(ctx) }()
	t.Cleanup(func() {
		if err := <-serveDone; err != nil {
			t.Errorf("issuer runtime shutdown: %v", err)
		}
	})

	foreignJWKSURI, keycloakKey, keycloakKid := startForeignKeycloakJWKS(t)

	privateClient, err := jwks.NewPrivateCAHTTPClient(caPEM)
	if err != nil {
		t.Fatalf("NewPrivateCAHTTPClient: %v", err)
	}

	foreignSrc, err := jwks.NewLive(foreignJWKSURI, privateClient, nil)
	if err != nil {
		t.Fatalf("NewLive foreign: %v", err)
	}
	if _, err := foreignSrc.KeySet(ctx); err == nil {
		t.Fatal("private-CA client accepted JWKS endpoint signed by foreign CA")
	}

	var verifierLogs lockedBuffer
	prevDefault := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&verifierLogs, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(prevDefault) })
	var clockMu sync.Mutex
	clockNow := time.Now()
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return clockNow
	}
	jwksURI := "https://" + rt.JWKSAddr + issuer.PathJWKS
	liveJWKS, err := jwks.NewLive(jwksURI, privateClient, nowFn)
	if err != nil {
		t.Fatalf("NewLive issuer: %v", err)
	}

	now := nowFn()
	issuerToken, err := issuer.SignDPoPAccessToken(ctx, rt.KeyRing, issuer.AccessTokenRequest{
		Issuer:            issuerURL,
		Subject:           "entra-oid-alice",
		WorkspaceID:       workspaceID,
		PreferredUsername: "alice@acme.example",
		DPoPJKT:           "browser-dpop-thumbprint",
		Groups:            []string{"analytics"},
		Roles:             []tokenclaims.Role{tokenclaims.RoleWorkspaceAdmin, tokenclaims.RoleComputeUser},
		Now:               now,
	})
	if err != nil {
		t.Fatalf("sign issuer token: %v", err)
	}
	audience := tokenclaims.Audience(workspaceID)
	keycloakSameIss := signRS256Token(t, keycloakKey, keycloakKid, issuerURL, audience, "entra-oid-alice", now)
	keycloakForeignIss := signRS256Token(t, keycloakKey, keycloakKid, "https://keycloak.example.com/realms/acme", audience, "entra-oid-alice", now)

	keySet, err := liveJWKS.KeySet(ctx)
	if err != nil {
		t.Fatalf("fetch issuer JWKS over private CA: %v", err)
	}
	gwCfg := domain.Config{Issuer: issuerURL, Audience: audience}.WithDefaults()
	if _, err := domain.VerifyAccessToken(issuerToken, keySet, gwCfg, now); err != nil {
		t.Fatalf("gateway VerifyAccessToken(issuerToken): %v", err)
	}
	if _, err := domain.VerifyAccessToken(keycloakSameIss, keySet, gwCfg, now); !errors.Is(err, domain.ErrUnknownKeyID) {
		t.Fatalf("gateway VerifyAccessToken(keycloakSameIss) = %v, want ErrUnknownKeyID", err)
	}
	if _, err := domain.VerifyAccessToken(keycloakForeignIss, keySet, gwCfg, now); err == nil {
		t.Fatal("gateway VerifyAccessToken accepted foreign-issuer Keycloak token")
	}

	qlVerifier, err := querylog.NewTokenVerifier(liveJWKS, issuerURL, audience, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewTokenVerifier: %v", err)
	}
	caller, err := qlVerifier.Authenticate(ctx, issuerToken)
	if err != nil {
		t.Fatalf("query-log reader Authenticate(issuerToken): %v", err)
	}
	if caller.Subject != "entra-oid-alice" || !caller.SeesAll {
		t.Fatalf("query-log caller = %+v, want entra-oid-alice SeesAll=true", caller)
	}
	for _, tok := range []string{keycloakSameIss, keycloakForeignIss} {
		if _, err := qlVerifier.Authenticate(ctx, tok); !errors.Is(err, querylog.ErrUnauthenticated) {
			t.Fatalf("query-log reader Authenticate(keycloak) = %v, want ErrUnauthenticated", err)
		}
	}

	if err := os.WriteFile(filepath.Join(keyDir, "next.pub.pem"), k2PubPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	waitForKeyCount(t, ctx, privateClient, jwksURI, 2)

	clockMu.Lock()
	clockNow = clockNow.Add(time.Minute)
	clockMu.Unlock()

	rotatedSet, err := liveJWKS.RefreshKeySet(ctx)
	if err != nil {
		t.Fatalf("RefreshKeySet after rotation: %v", err)
	}
	if len(rotatedSet.Keys) != 2 {
		t.Fatalf("rotated JWKS keys = %d, want 2", len(rotatedSet.Keys))
	}
	if liveJWKS.KeySetChanges() == 0 {
		t.Fatal("verifier KeySetChanges() = 0 after rotation, want >= 1")
	}
	var metricsBuf bytes.Buffer
	liveJWKS.WriteMetrics(&metricsBuf, "allodium_authz_jwks")
	if !strings.Contains(metricsBuf.String(), "allodium_authz_jwks_keyset_changes_total 1") {
		t.Fatalf("verifier metrics missing keyset change count:\n%s", metricsBuf.String())
	}
	if !strings.Contains(verifierLogs.String(), "level=WARN") || !strings.Contains(verifierLogs.String(), "jwks: issuer key set changed") {
		t.Fatalf("verifier logs missing WARN on keyset change:\n%s", verifierLogs.String())
	}
	if !strings.Contains(issuerLogs.String(), "level=WARN") || !strings.Contains(issuerLogs.String(), "issuer: signing key set changed") {
		t.Fatalf("issuer logs missing WARN on keyset change:\n%s", issuerLogs.String())
	}
}

type workloadDeployment struct {
	Spec struct {
		Template struct {
			Spec struct {
				InitContainers []struct {
					Name string `json:"name"`
				} `json:"initContainers"`
				Containers []struct {
					Name         string `json:"name"`
					VolumeMounts []struct {
						Name      string `json:"name"`
						MountPath string `json:"mountPath"`
						ReadOnly  bool   `json:"readOnly"`
					} `json:"volumeMounts"`
				} `json:"containers"`
				Volumes []struct {
					Name   string `json:"name"`
					Secret *struct {
						SecretName string `json:"secretName"`
						Items      []struct {
							Key  string `json:"key"`
							Path string `json:"path"`
						} `json:"items"`
					} `json:"secret"`
				} `json:"volumes"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
}

func hasReadOnlyIssuerCAMount(d workloadDeployment, containerName, mountPath string) bool {
	for _, c := range d.Spec.Template.Spec.Containers {
		if c.Name != containerName {
			continue
		}
		for _, m := range c.VolumeMounts {
			if m.Name == "issuer-jwks-ca" && m.MountPath == mountPath && m.ReadOnly {
				return true
			}
		}
	}
	return false
}

func hasIssuerCASecretVolume(d workloadDeployment, secretName, key string) bool {
	for _, v := range d.Spec.Template.Spec.Volumes {
		if v.Name != "issuer-jwks-ca" || v.Secret == nil || v.Secret.SecretName != secretName {
			continue
		}
		if len(v.Secret.Items) == 1 && v.Secret.Items[0].Key == key && v.Secret.Items[0].Path == key {
			return true
		}
	}
	return false
}

func TestComputeWorkloadsUseDirectIssuerPrivateCAWithoutMergeInit(t *testing.T) {
	const (
		issuerURL = "https://login.lakehouse.example.com"
		jwksURI   = "https://issuer-jwks.tenant-acme-issuer.svc.cluster.local:8443/jwks.json"
		audience  = "ws-acme"
		caSecret  = "issuer-jwks-ca"
		caKey     = "ca.crt"
		whID      = "wh-issuer-1"
		sparkID   = "sc-issuer-1"
	)

	store, ns := newSpecStore(t)
	k8s := k8stest.Client(t)
	ctx := timeout(t, 60*time.Second)

	spec := &clusterspec.ClusterSpec{
		Warehouses: []clusterspec.WarehouseSpec{{
			ID: whID, Name: "analytics", Profile: "small", HeapSizeGb: 1,
		}},
		SparkClusters: []clusterspec.SparkClusterSpec{
			switchCluster(sparkID, "etl"),
		},
	}
	if err := store.ApplySpec(ctx, spec); err != nil {
		t.Fatalf("ApplySpec: %v", err)
	}

	cfg := sparkSwitchConfig(ns)
	admitSpark(t, &cfg)
	cfg.TrinoImage = "trino:test"
	cfg.WarehouseVendedCredentials = true
	cfg.SparkAuthProxyImage = "envoy:test"
	cfg.TrinoInternalSecret = executor.TrinoInternalSecret{Name: "trino-internal-secret"}
	cfg.TrinoJWTIssuer = issuerURL
	cfg.TrinoJWTAudience = audience
	cfg.TrinoJWTJWKSURI = jwksURI
	cfg.TrinoJWTJWKSCASecretName = caSecret
	cfg.TrinoJWTJWKSCASecretKey = caKey
	exec := executor.NewWithClient(cfg, k8stest.Client(t), nil)
	runReconciler(t, app.NewReconciler(app.ReconcilerConfig{AgentVersion: "test"}, store, exec, nil))

	whPrefix := "trino-" + whID[:8]
	sparkPrefix := "spark-" + sparkID[:8]
	deployments := "/apis/apps/v1/namespaces/" + ns + "/deployments/"
	configMaps := "/api/v1/namespaces/" + ns + "/configmaps/"

	var whCM struct {
		Data map[string]string `json:"data"`
	}
	decodeInto(t, waitForObject(ctx, t, k8s, configMaps+whPrefix+"-config"), &whCM)
	trinoProps := properties(whCM.Data["config.properties"])
	for k, want := range map[string]string{
		"http-server.authentication.jwt.key-file":          jwksURI,
		"http-server.authentication.jwt.required-issuer":   issuerURL,
		"http-server.authentication.jwt.required-audience": audience,
		"jwk.http-client.trust-store-path":                 "/etc/trino/issuer-jwks-ca/ca.crt",
	} {
		if got := trinoProps[k]; got != want {
			t.Errorf("trino config.properties %s = %q, want %q", k, got, want)
		}
	}
	var opaData struct {
		Identity map[string]string `json:"identity"`
	}
	if err := json.Unmarshal([]byte(whCM.Data["opa-data.json"]), &opaData); err != nil {
		t.Fatalf("decode opa-data.json: %v", err)
	}
	if opaData.Identity["jwksUri"] != jwksURI || opaData.Identity["issuer"] != issuerURL || opaData.Identity["audience"] != audience || opaData.Identity["caFile"] != "/etc/trino/issuer-jwks-ca/ca.crt" {
		t.Fatalf("opa-data.json identity = %+v", opaData.Identity)
	}
	if !strings.Contains(whCM.Data["opa-policy.rego"], `"tls_use_system_certs": false`) {
		t.Fatalf("opa-policy.rego missing tls_use_system_certs: false")
	}

	var coord workloadDeployment
	decodeInto(t, waitForObject(ctx, t, k8s, deployments+whPrefix), &coord)
	if len(coord.Spec.Template.Spec.InitContainers) != 0 {
		t.Fatalf("warehouse coordinator has %d initContainers, want 0 (direct private CA mount only)", len(coord.Spec.Template.Spec.InitContainers))
	}
	if !hasIssuerCASecretVolume(coord, caSecret, caKey) {
		t.Fatalf("warehouse coordinator missing direct Secret volume issuer-jwks-ca -> %s/%s", caSecret, caKey)
	}
	if !hasReadOnlyIssuerCAMount(coord, "trino", "/etc/trino/issuer-jwks-ca") {
		t.Fatal("trino container missing read-only issuer-jwks-ca mount")
	}
	if !hasReadOnlyIssuerCAMount(coord, "opa", "/etc/trino/issuer-jwks-ca") {
		t.Fatal("opa container missing read-only issuer-jwks-ca mount")
	}

	var sparkCM struct {
		Data map[string]string `json:"data"`
	}
	decodeInto(t, waitForObject(ctx, t, k8s, configMaps+sparkPrefix+"-conf"), &sparkCM)
	envoyJSON := sparkCM.Data["envoy.json"]
	for _, want := range []string{
		jwksURI,
		issuerURL,
		"/etc/envoy/issuer-jwks-ca/ca.crt",
		"issuer-jwks.tenant-acme-issuer.svc.cluster.local",
	} {
		if !strings.Contains(envoyJSON, want) {
			t.Errorf("spark envoy.json missing %q", want)
		}
	}

	var driver workloadDeployment
	decodeInto(t, waitForObject(ctx, t, k8s, deployments+sparkPrefix), &driver)
	if len(driver.Spec.Template.Spec.InitContainers) != 0 {
		t.Fatalf("spark driver has %d initContainers, want 0 (direct private CA mount only)", len(driver.Spec.Template.Spec.InitContainers))
	}
	if !hasIssuerCASecretVolume(driver, caSecret, caKey) {
		t.Fatalf("spark driver missing direct Secret volume issuer-jwks-ca -> %s/%s", caSecret, caKey)
	}
	if !hasReadOnlyIssuerCAMount(driver, "auth-proxy", "/etc/envoy/issuer-jwks-ca") {
		t.Fatal("spark auth-proxy missing read-only issuer-jwks-ca mount")
	}
	if hasReadOnlyIssuerCAMount(driver, "spark-driver", "/etc/envoy/issuer-jwks-ca") {
		t.Fatal("spark-driver container must not mount issuer-jwks-ca")
	}
}
