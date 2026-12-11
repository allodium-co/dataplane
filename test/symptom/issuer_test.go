package symptom

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/tokenclaims"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/jwks"
	"github.com/allodium-co/dataplane/internal/issuer"
	"github.com/allodium-co/dataplane/internal/signing"
)

func issuerTestKeyPEMs(t *testing.T) (*ecdsa.PrivateKey, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	privDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	return key,
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
}

func issuerTestPrivateCA(t *testing.T) (caPEM, leafCertPEM, leafKeyPEM []byte) {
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
		Subject:      pkix.Name{CommonName: "issuer-jwks.tenant-acme-issuer.svc.cluster.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"issuer-jwks.tenant-acme-issuer.svc.cluster.local"},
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

func TestIssuerSignedTokenVerifiesThroughGatewayJWKSOverPrivateCAAndSurvivesKeyRotation(t *testing.T) {
	const (
		issuerURL       = "https://login.lakehouse.example.com"
		workspaceOrigin = "https://acme.app.allodium.io"
		workspaceID     = "ws-issuer-test"
	)

	keyDir := t.TempDir()
	tlsDir := t.TempDir()
	mappingFile := filepath.Join(t.TempDir(), "mapping.json")
	if err := os.WriteFile(mappingFile, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	_, k1PrivPEM, k1PubPEM := issuerTestKeyPEMs(t)
	_, k2PrivPEM, k2PubPEM := issuerTestKeyPEMs(t)
	foreignRaw, _, _ := issuerTestKeyPEMs(t)
	foreignSigner, err := signing.NewP256Key(foreignRaw)
	if err != nil {
		t.Fatalf("foreign signer: %v", err)
	}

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

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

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
	}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- rt.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-serveDone; err != nil {
			t.Errorf("issuer runtime shutdown: %v", err)
		}
	})

	jwksURI := "https://" + rt.JWKSAddr + issuer.PathJWKS
	untrustedClient, err := jwks.NewHTTPClient(nil)
	if err != nil {
		t.Fatalf("untrusted client: %v", err)
	}
	untrustedSrc, err := jwks.NewLive(jwksURI, untrustedClient, nil)
	if err != nil {
		t.Fatalf("untrusted source: %v", err)
	}
	if _, err := untrustedSrc.KeySet(ctx); err == nil {
		t.Fatal("gateway JWKS client without private CA succeeded against private-CA issuer; want TLS failure")
	}

	trustedClient, err := jwks.NewHTTPClient(caPEM)
	if err != nil {
		t.Fatalf("trusted client: %v", err)
	}
	liveJWKS, err := jwks.NewLive(jwksURI, trustedClient, nil)
	if err != nil {
		t.Fatalf("live jwks source: %v", err)
	}

	now := time.Now()
	verifyCfg := domain.Config{
		Issuer:    issuerURL,
		Audience:  tokenclaims.Audience(workspaceID),
		TokenAlgs: []string{signing.AlgES256},
		Leeway:    5 * time.Second,
	}
	reqTemplate := issuer.AccessTokenRequest{
		Issuer:            issuerURL,
		Subject:           "entra-oid-alice",
		WorkspaceID:       workspaceID,
		PreferredUsername: "alice@acme.example",
		DPoPJKT:           "browser-dpop-thumbprint",
		Groups:            []string{"analytics"},
		Roles:             []tokenclaims.Role{tokenclaims.RoleWorkspaceViewer, tokenclaims.RoleComputeUser},
		Now:               now,
	}

	token1, err := issuer.SignDPoPAccessToken(ctx, rt.KeyRing, reqTemplate)
	if err != nil {
		t.Fatalf("sign token1: %v", err)
	}
	keySet, err := liveJWKS.KeySet(ctx)
	if err != nil {
		t.Fatalf("fetch initial JWKS over private CA: %v", err)
	}
	verified1, err := domain.VerifyAccessToken(token1, keySet, verifyCfg, now)
	if err != nil {
		t.Fatalf("gateway VerifyAccessToken(token1) failed: %v", err)
	}
	if verified1.Subject != "entra-oid-alice" || verified1.PreferredUsername != "alice@acme.example" || !verified1.UsesCompute() || !slices.Equal(verified1.Groups, []string{"analytics"}) {
		t.Fatalf("verified token1 claims mismatch: %+v", verified1)
	}

	foreignToken, err := issuer.SignDPoPAccessToken(ctx, foreignSigner, reqTemplate)
	if err != nil {
		t.Fatalf("sign foreign token: %v", err)
	}
	if _, err := domain.VerifyAccessToken(foreignToken, keySet, verifyCfg, now); !errors.Is(err, domain.ErrUnknownKeyID) {
		t.Fatalf("foreign token err = %v, want ErrUnknownKeyID", err)
	}

	if err := os.WriteFile(filepath.Join(keyDir, "next.pub.pem"), k2PubPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	waitForKeyCount(t, ctx, trustedClient, jwksURI, 2)

	if err := os.WriteFile(filepath.Join(keyDir, signing.DefaultActiveKeyFile), k2PrivPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(keyDir, "next.pub.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "previous.pub.pem"), k1PubPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.KeyRing.Reload(); err != nil {
		t.Fatalf("reload after key switch: %v", err)
	}

	token2, err := issuer.SignDPoPAccessToken(ctx, rt.KeyRing, reqTemplate)
	if err != nil {
		t.Fatalf("sign token2 with rotated key: %v", err)
	}
	overlapSrc, err := jwks.NewLive(jwksURI, trustedClient, nil)
	if err != nil {
		t.Fatal(err)
	}
	overlapSet, err := overlapSrc.KeySet(ctx)
	if err != nil {
		t.Fatalf("fetch overlap JWKS: %v", err)
	}
	if len(overlapSet.Keys) != 2 {
		t.Fatalf("overlap JWKS has %d keys, want 2", len(overlapSet.Keys))
	}
	if _, err := domain.VerifyAccessToken(token1, overlapSet, verifyCfg, now); err != nil {
		t.Fatalf("old token1 failed during rotation overlap window: %v", err)
	}
	if _, err := domain.VerifyAccessToken(token2, overlapSet, verifyCfg, now); err != nil {
		t.Fatalf("new token2 failed during rotation overlap window: %v", err)
	}

	if err := os.Remove(filepath.Join(keyDir, "previous.pub.pem")); err != nil {
		t.Fatal(err)
	}
	waitForKeyCount(t, ctx, trustedClient, jwksURI, 1)

	postSrc, err := jwks.NewLive(jwksURI, trustedClient, nil)
	if err != nil {
		t.Fatal(err)
	}
	postSet, err := postSrc.KeySet(ctx)
	if err != nil {
		t.Fatalf("fetch post-rotation JWKS: %v", err)
	}
	if _, err := domain.VerifyAccessToken(token2, postSet, verifyCfg, now); err != nil {
		t.Fatalf("new token2 failed after retiring old key: %v", err)
	}
	if _, err := domain.VerifyAccessToken(token1, postSet, verifyCfg, now); !errors.Is(err, domain.ErrUnknownKeyID) {
		t.Fatalf("retired token1 err = %v, want ErrUnknownKeyID", err)
	}

	metricsReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+rt.HealthAddr+issuer.PathMetrics, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	metricsResp, err := http.DefaultClient.Do(metricsReq)
	if err != nil {
		t.Fatalf("GET metrics: %v", err)
	}
	metricsBody, _ := io.ReadAll(metricsResp.Body)
	_ = metricsResp.Body.Close()
	if !strings.Contains(string(metricsBody), "allodium_issuer_keyset_changes_total ") || strings.Contains(string(metricsBody), "allodium_issuer_keyset_changes_total 0") {
		t.Fatalf("expected non-zero keyset change metric, got:\n%s", string(metricsBody))
	}

	pubJWKSReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+rt.PublicAddr+issuer.PathJWKS, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	pubJWKSResp, err := http.DefaultClient.Do(pubJWKSReq)
	if err != nil {
		t.Fatalf("GET public /jwks.json: %v", err)
	}
	_ = pubJWKSResp.Body.Close()
	if pubJWKSResp.StatusCode != http.StatusNotFound {
		t.Fatalf("public listener /jwks.json status = %d, want 404", pubJWKSResp.StatusCode)
	}
}

func waitForKeyCount(t *testing.T, ctx context.Context, client *http.Client, jwksURI string, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		src, err := jwks.NewLive(jwksURI, client, nil)
		if err != nil {
			t.Fatal(err)
		}
		set, err := src.KeySet(ctx)
		if err == nil && len(set.Keys) == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d JWKS keys at %s (last count=%d, err=%v)", want, jwksURI, len(set.Keys), err)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
