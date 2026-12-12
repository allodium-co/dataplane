package symptom

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	jose "github.com/go-jose/go-jose/v4"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/allodium-co/contract/agentpbtest"
	"github.com/allodium-co/contract/tokenclaims"

	"github.com/allodium-co/dataplane/internal/app"
	"github.com/allodium-co/dataplane/internal/authz/run"
	"github.com/allodium-co/dataplane/internal/authz/valkeytls/valkeytlstest"
	"github.com/allodium-co/dataplane/internal/connector"
	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/issuer"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/reconciler"
	"github.com/allodium-co/dataplane/internal/signing"
)

const (
	saWarehouseDomain = "dp.example.com"
	saIssuerURL       = "https://login." + saWarehouseDomain
	saWorkspaceID     = "ws-sa1"
	saAudience        = "dataplane-" + saWorkspaceID
	saGatewaySA       = "gateway"
	saIssuerSA        = "issuer"
	saOtherSA         = "agent"
	saMachineAudience = "allodium-issuer-machine"
	saReplayPrefix    = "authz:dpop:"
)

type envoyCodec struct{}

func (envoyCodec) Marshal(v any) ([]byte, error) {
	m, ok := v.(proto.Message)
	if !ok {
		return nil, fmt.Errorf("envoy codec: %T is not a protobuf message", v)
	}
	return proto.Marshal(m)
}

func (envoyCodec) Unmarshal(data []byte, v any) error {
	m, ok := v.(proto.Message)
	if !ok {
		return fmt.Errorf("envoy codec: %T is not a protobuf message", v)
	}
	return proto.Unmarshal(data, m)
}

func (envoyCodec) Name() string { return "envoy-proto" }

func init() {
	encoding.RegisterCodec(envoyCodec{})
}

type saDataPlane struct {
	computeNS string
	issuerNS  string
	k8s       *k8sclient.Client
	store     *reconciler.SpecStore
	agent     *app.Reconciler
	cp        *agentpbtest.FakeControlPlane
	stream    *agentpbtest.AgentStream

	issuerRT         *issuer.Runtime
	issuerCAFile     string
	issuerCAPool     *x509.CertPool
	mappingFile      string
	accountsFile     string
	gatewayTokenFile string
	wrongSAToken     string
	wrongAudToken    string
	valkeyAddr       string
	valkeyCAFile     string
	issuerAPIServer  string
	issuerAPICAFile  string
	issuerAPIToken   string
}

func startServiceAccountDataPlane(t *testing.T, initialMapping issuer.MappingConfig, initialAccounts issuer.ServiceAccountsFile) *saDataPlane {
	t.Helper()
	store, computeNS := newSpecStore(t)
	issuerNS := k8stest.Namespace(t)
	ctx := timeout(t, 60*time.Second)

	d := &saDataPlane{
		computeNS: computeNS,
		issuerNS:  issuerNS,
		k8s:       k8stest.Client(t),
		store:     store,
		cp:        agentpbtest.NewFakeControlPlane(t),
	}

	ca := valkeytlstest.NewCA(t, "gateway-valkey-ca")
	mr := valkeytlstest.Run(t, ca)
	mr.RequireAuth(valkeyPassword)
	if err := mr.Set(saReplayPrefix+"warm", "1"); err != nil {
		t.Fatalf("mark Valkey warm: %v", err)
	}
	d.valkeyAddr, d.valkeyCAFile = mr.Addr(), ca.WriteFile(t)

	d.setupKubeIdentities(ctx, t)
	d.startIssuer(t, initialMapping, initialAccounts)

	runAgent(t, connector.New(d.cp.Addr(), "agent-1", saWorkspaceID, "", "test", false, nil, nil, store, store))
	var err error
	d.stream, err = d.cp.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	exec := executor.NewWithClient(executor.Config{
		Namespace: computeNS, GatewayDomain: saWarehouseDomain, WorkspaceID: saWorkspaceID,
	}, d.k8s, nil)
	d.agent = app.NewReconciler(app.ReconcilerConfig{AgentVersion: "test"}, d.store, exec, nil)
	runReconciler(t, d.agent)
	return d
}

func (d *saDataPlane) setupKubeIdentities(ctx context.Context, t *testing.T) {
	t.Helper()
	d.issuerAPIServer, d.issuerAPICAFile, d.issuerAPIToken = k8stest.ServiceAccountAccess(t, d.issuerNS, saIssuerSA)
	crName := "allodium-issuer-tokenreview-" + d.issuerNS
	createObject(ctx, t, d.k8s, "/apis/rbac.authorization.k8s.io/v1/clusterroles", map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
		"metadata": map[string]any{"name": crName},
		"rules": []map[string]any{{
			"apiGroups": []string{"authentication.k8s.io"}, "resources": []string{"tokenreviews"}, "verbs": []string{"create"},
		}},
	})
	createObject(ctx, t, d.k8s, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
		"metadata": map[string]any{"name": crName},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": crName},
		"subjects": []map[string]any{{"kind": "ServiceAccount", "name": saIssuerSA, "namespace": d.issuerNS}},
	})
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = d.k8s.Delete(cctx, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/"+crName)
		_ = d.k8s.Delete(cctx, "/apis/rbac.authorization.k8s.io/v1/clusterroles/"+crName)
	})

	_, _, _ = k8stest.ServiceAccountAccess(t, d.computeNS, saGatewaySA)
	_, _, _ = k8stest.ServiceAccountAccess(t, d.computeNS, saOtherSA)
	gwPodUID := createBoundPod(ctx, t, d.k8s, d.computeNS, "gateway-0", saGatewaySA)
	agentPodUID := createBoundPod(ctx, t, d.k8s, d.computeNS, "agent-0", saOtherSA)

	gwTok := k8stest.BoundServiceAccountToken(t, d.computeNS, saGatewaySA, "gateway-0", gwPodUID, saMachineAudience)
	d.gatewayTokenFile = filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(d.gatewayTokenFile, []byte(gwTok), 0o600); err != nil {
		t.Fatal(err)
	}
	d.wrongSAToken = k8stest.BoundServiceAccountToken(t, d.computeNS, saOtherSA, "agent-0", agentPodUID, saMachineAudience)
	d.wrongAudToken = k8stest.BoundServiceAccountToken(t, d.computeNS, saGatewaySA, "gateway-0", gwPodUID, "wrong-audience")
}

func createBoundPod(ctx context.Context, t *testing.T, k8s *k8sclient.Client, ns, name, sa string) string {
	t.Helper()
	createObject(ctx, t, k8s, "/api/v1/namespaces/"+ns+"/pods", map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": name},
		"spec": map[string]any{
			"serviceAccountName": sa,
			"containers":         []map[string]any{{"name": "c", "image": "pause:test"}},
		},
	})
	raw, st, err := k8s.Get(ctx, "/api/v1/namespaces/"+ns+"/pods/"+name)
	if err != nil || st != http.StatusOK {
		t.Fatalf("get pod %s/%s: HTTP %d, %v", ns, name, st, err)
	}
	var obj struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil || obj.Metadata.UID == "" {
		t.Fatalf("decode pod uid: %v", err)
	}
	return obj.Metadata.UID
}

func (d *saDataPlane) startIssuer(t *testing.T, initialMapping issuer.MappingConfig, initialAccounts issuer.ServiceAccountsFile) {
	t.Helper()
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "keys")
	tlsDir := filepath.Join(dir, "tls")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(tlsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, signing.DefaultActiveKeyFile), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	caPEM := generateLoopbackIssuerTLS(t, tlsDir)
	d.issuerCAFile = filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(d.issuerCAFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("append issuer CA failed")
	}
	d.issuerCAPool = pool

	d.mappingFile = filepath.Join(dir, "mapping.json")
	d.writeMapping(t, initialMapping)
	d.accountsFile = filepath.Join(dir, "accounts.json")
	d.writeAccounts(t, initialAccounts)

	apiURL, err := url.Parse(d.issuerAPIServer)
	if err != nil {
		t.Fatal(err)
	}
	cfg := issuer.Config{
		IssuerURL:           saIssuerURL,
		WorkspaceOrigin:     catalogOrigin,
		WorkspaceID:         saWorkspaceID,
		SigningKeyDir:       keyDir,
		SigningKeyFile:      signing.DefaultActiveKeyFile,
		JWKSTLSDir:          tlsDir,
		MappingFile:         d.mappingFile,
		ServiceAccountsFile: d.accountsFile,
		PublicAddr:          "127.0.0.1:0",
		JWKSAddr:            "127.0.0.1:0",
		HealthAddr:          "127.0.0.1:0",
		ReloadInterval:      50 * time.Millisecond,
		Machine: issuer.MachineTokenConfig{
			Audience:       saMachineAudience,
			ServiceAccount: "system:serviceaccount:" + d.computeNS + ":" + saGatewaySA,
			APIServer:      "https://" + apiURL.Host,
			APICAFile:      d.issuerAPICAFile,
			APITokenFile:   d.issuerAPIToken,
		},
	}
	rt, err := issuer.NewRuntime(context.Background(), cfg, nil, nil)
	if err != nil {
		t.Fatalf("issuer.NewRuntime: %v", err)
	}
	d.issuerRT = rt

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rt.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("issuer Serve = %v, want nil", err)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("issuer Serve did not stop within 10s")
		}
	})
	waitHealthy(t, "issuer", "http://"+rt.HealthAddr+issuer.PathReadyz, done)
}

func generateLoopbackIssuerTLS(t *testing.T, tlsDir string) []byte {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-issuer-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tlsDir, "tls.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tlsDir, "tls.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
}

func (d *saDataPlane) writeMapping(t *testing.T, m issuer.MappingConfig) {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	writeFileAtomic(t, d.mappingFile, raw)
}

func (d *saDataPlane) writeAccounts(t *testing.T, a issuer.ServiceAccountsFile) {
	t.Helper()
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	writeFileAtomic(t, d.accountsFile, raw)
}

func writeFileAtomic(t *testing.T, path string, data []byte) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func (d *saDataPlane) issuerJWKSURL() string {
	return "https://" + d.issuerRT.JWKSAddr + issuer.PathJWKS
}

func (d *saDataPlane) issuerMachineTokenURL() string {
	return "https://" + d.issuerRT.JWKSAddr + issuer.PathInternalMachineToken
}

func (d *saDataPlane) postMachineToken(t *testing.T, bearerToken string, payload any) int {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, d.issuerMachineTokenURL(), bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: d.issuerCAPool, MinVersion: tls.VersionTLS12},
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", d.issuerMachineTokenURL(), err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

type saReplica struct {
	name string
	conn *grpc.ClientConn
}

func (d *saDataPlane) startReplica(t *testing.T, name string) *saReplica {
	t.Helper()
	env := map[string]string{
		"AUTHZ_ISSUER":                   saIssuerURL,
		"AUTHZ_AUDIENCE":                 saAudience,
		"AUTHZ_ALLOWED_ORIGIN":           catalogOrigin,
		"AUTHZ_JWKS_URI":                 d.issuerJWKSURL(),
		"AUTHZ_JWKS_CA_FILE":             d.issuerCAFile,
		"AUTHZ_VALKEY_ADDR":              d.valkeyAddr,
		"AUTHZ_VALKEY_PASSWORD":          valkeyPassword,
		"AUTHZ_VALKEY_CA_FILE":           d.valkeyCAFile,
		"AUTHZ_GRPC_ADDR":                freeLocalAddr(t),
		"AUTHZ_HEALTH_ADDR":              freeLocalAddr(t),
		"AUTHZ_ACTIVITY_ADDR":            freeLocalAddr(t),
		"AUTHZ_MACHINE_WAREHOUSE_DOMAIN": saWarehouseDomain,
		"AUTHZ_MACHINE_TOKEN_ENDPOINT":   d.issuerMachineTokenURL(),
		"AUTHZ_MACHINE_SA_TOKEN_FILE":    d.gatewayTokenFile,
	}
	cfg, err := run.LoadConfig(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("replica %s: LoadConfig: %v", name, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run.Run(ctx, cfg) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("replica %s: Run = %v after cancel, want nil", name, err)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("replica %s: Run did not return within 10s", name)
		}
	})
	waitHealthy(t, name, "http://"+env["AUTHZ_HEALTH_ADDR"]+"/readyz", done)

	conn, err := grpc.NewClient(env["AUTHZ_GRPC_ADDR"], grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(envoyCodec{})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &saReplica{name: name, conn: conn}
}

func waitHealthy(t *testing.T, name, readyz string, done <-chan error) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, readyz, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		select {
		case err := <-done:
			t.Fatalf("%s: exited before ready: %v", name, err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %s never answered 200", name, readyz)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (r *saReplica) check(t *testing.T, host string, headers map[string]string) (typev3.StatusCode, map[string]string) {
	t.Helper()
	resp, err := authv3.NewAuthorizationClient(r.conn).Check(t.Context(), &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{Request: &authv3.AttributeContext_Request{
			Http: &authv3.AttributeContext_HttpRequest{Method: "POST", Host: host, Path: "/v1/statement", Headers: headers},
		}},
	})
	if err != nil {
		t.Fatalf("replica %s: Check: %v", r.name, err)
	}
	if resp.GetStatus().GetCode() != int32(codes.OK) || resp.GetOkResponse() == nil {
		return resp.GetDeniedResponse().GetStatus().GetCode(), nil
	}
	out := map[string]string{}
	for _, h := range resp.GetOkResponse().GetHeaders() {
		out[h.GetHeader().GetKey()] = h.GetHeader().GetValue()
	}
	return typev3.StatusCode_OK, out
}

func (r *saReplica) basic(t *testing.T, host, clientID, secret string) (typev3.StatusCode, map[string]string) {
	t.Helper()
	return r.check(t, host, map[string]string{
		"authorization":            "Basic " + base64.StdEncoding.EncodeToString([]byte(clientID+":"+secret)),
		"x-envoy-external-address": saClientIP,
	})
}

func (d *saDataPlane) signBrowserDPoP(t *testing.T) browser {
	t.Helper()
	b := browser{key: newP256(t)}
	thumb, err := (&jose.JSONWebKey{Key: &b.key.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := issuer.SignDPoPAccessToken(context.Background(), d.issuerRT.KeyRing, issuer.AccessTokenRequest{
		Issuer:            saIssuerURL,
		Subject:           catalogUserSub,
		WorkspaceID:       saWorkspaceID,
		PreferredUsername: "alice@example.com",
		DPoPJKT:           base64.RawURLEncoding.EncodeToString(thumb),
		Groups:            []string{"analysts"},
		Roles:             []tokenclaims.Role{tokenclaims.RoleComputeUser},
	})
	if err != nil {
		t.Fatalf("SignDPoPAccessToken: %v", err)
	}
	b.token = tok
	return b
}

func (r *saReplica) dpop(t *testing.T, b browser) typev3.StatusCode {
	t.Helper()
	ath := sha256.Sum256([]byte(b.token))
	opts := (&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt")
	proof := signJWT(t, jose.SigningKey{Algorithm: jose.ES256, Key: b.key}, opts, map[string]any{
		"jti": "proof-" + r.name + "-" + strconv.FormatInt(time.Now().UnixNano(), 36), "htm": "POST",
		"htu": "https://" + saWarehouseHost + "/v1/statement", "iat": time.Now().Unix(),
		"ath": base64.RawURLEncoding.EncodeToString(ath[:]),
	})
	code, _ := r.check(t, saWarehouseHost, map[string]string{
		"authorization": "DPoP " + b.token, "dpop": proof, "origin": catalogOrigin,
	})
	return code
}

func (d *saDataPlane) reconnect(ctx context.Context, t *testing.T) {
	t.Helper()
	d.stream.Close(status.Error(codes.Unavailable, "control plane restarting"))
	next, err := d.cp.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept reconnect: %v", err)
	}
	d.stream = next
}

func freeLocalAddr(t *testing.T) string {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}
