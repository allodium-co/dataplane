package run

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/allodium-co/contract/clusterspec"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/allodium-co/dataplane/internal/authz/activityapi"
	"github.com/allodium-co/dataplane/internal/authz/app"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/authz/machine"
)

const (
	testSpecNamespace   = "acme-compute"
	testSpecName        = "allodium"
	testWarehouseDomain = "warehouses.acme.example.com"
	testClientIP        = "203.0.113.7"
)

// writeMachineKey writes a fresh EC P-256 key as the chart's genPrivateKey
// "ecdsa" does, and returns its path.
func writeMachineKey(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})))
}

// testAccount is a valid, enabled service account with one secret slot that
// never expires, and the secret it accepts.
func testAccount(t *testing.T, clientID string) (clusterspec.ServiceAccountSpec, string) {
	t.Helper()
	secret, err := clusterspec.NewServiceAccountSecret()
	if err != nil {
		t.Fatal(err)
	}
	slot, err := clusterspec.HashServiceAccountSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	slot.NeverExpires = true
	return clusterspec.ServiceAccountSpec{ClientID: clientID, DisplayName: "ETL", Enabled: true, Secrets: []clusterspec.ServiceAccountSecret{slot}}, secret
}

// fakeClusterSpecAPI is a Kubernetes API server holding one ClusterSpec with
// accounts. It answers its GET once released is closed, holds every watch
// open until the client leaves, and records the bearer tokens it was asked
// with.
type fakeClusterSpecAPI struct {
	srv      *httptest.Server
	accounts []clusterspec.ServiceAccountSpec
	released chan struct{}
	asked    atomic.Int64
	gets     atomic.Int64

	mu      sync.Mutex
	bearers []string
}

func newFakeClusterSpecAPI(t *testing.T, accounts []clusterspec.ServiceAccountSpec) *fakeClusterSpecAPI {
	t.Helper()
	f := &fakeClusterSpecAPI{accounts: accounts, released: make(chan struct{})}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeClusterSpecAPI) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.bearers = append(f.bearers, r.Header.Get("Authorization"))
	f.mu.Unlock()
	collection := "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/" + testSpecNamespace + "/clusterspecs"
	switch {
	case r.URL.Path == collection && r.URL.Query().Get("watch") == "1":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(30 * time.Second):
		}
	case r.URL.Path == collection+"/"+testSpecName:
		f.asked.Add(1)
		select {
		case <-f.released:
		case <-r.Context().Done():
			return
		}
		f.gets.Add(1)
		obj := map[string]any{
			"metadata": map[string]any{"name": testSpecName, "resourceVersion": "7"},
			"spec":     map[string]any{"serviceAccounts": f.accounts},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(obj)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeClusterSpecAPI) seenBearers() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.bearers...)
}

// fakeTokenEndpoint is an IdP token endpoint that refuses every client, and
// records the client assertion of each request.
type fakeTokenEndpoint struct {
	srv *httptest.Server

	mu         sync.Mutex
	assertions []string
	clientIDs  []string
}

func newFakeTokenEndpoint(t *testing.T) *fakeTokenEndpoint {
	t.Helper()
	f := &fakeTokenEndpoint{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		f.assertions = append(f.assertions, r.PostForm.Get("client_assertion"))
		f.clientIDs = append(f.clientIDs, r.PostForm.Get("client_id"))
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"unauthorized_client"}`)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeTokenEndpoint) url() string {
	return f.srv.URL + "/realms/acme/protocol/openid-connect/token"
}

func (f *fakeTokenEndpoint) requests() (clientIDs, assertions []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.clientIDs...), append([]string(nil), f.assertions...)
}

// machineRunEnv is the environment of a gateway with machine access, its
// ClusterSpec on api and its token endpoint idp, every port free.
func machineRunEnv(t *testing.T, api *fakeClusterSpecAPI, idp *fakeTokenEndpoint) map[string]string {
	t.Helper()
	env := runEnv(t)
	env["AUTHZ_GRPC_ADDR"] = freeAddr(t)
	env["AUTHZ_HEALTH_ADDR"] = freeAddr(t)
	env["AUTHZ_ACTIVITY_ADDR"] = freeAddr(t)
	env["AUTHZ_MACHINE_WAREHOUSE_DOMAIN"] = testWarehouseDomain
	env["AUTHZ_MACHINE_KEY_FILE"] = writeMachineKey(t)
	env["AUTHZ_MACHINE_TOKEN_ENDPOINT"] = idp.url()
	env["AUTHZ_CLUSTER_SPEC_NAMESPACE"] = testSpecNamespace
	env["AUTHZ_CLUSTER_SPEC_NAME"] = testSpecName
	host, port, _ := net.SplitHostPort(api.srv.Listener.Addr().String())
	env["KUBERNETES_SERVICE_HOST"], env["KUBERNETES_SERVICE_PORT"] = host, port
	return env
}

// basicCheck sends Envoy's check of a statement submission to a warehouse
// host with Basic credentials, from testClientIP, and returns the status
// Envoy would answer with: 200 for an allow.
func basicCheck(t *testing.T, addr, clientID, secret string) typev3.StatusCode {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	resp, err := authv3.NewAuthorizationClient(conn).Check(t.Context(), &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{Request: &authv3.AttributeContext_Request{
			Http: &authv3.AttributeContext_HttpRequest{
				Method: "POST", Host: "wh-sales." + testWarehouseDomain, Path: "/v1/statement",
				Headers: map[string]string{
					"authorization":            "Basic " + base64.StdEncoding.EncodeToString([]byte(clientID+":"+secret)),
					"x-envoy-external-address": testClientIP,
				},
			},
		}},
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if resp.GetOkResponse() != nil {
		return typev3.StatusCode_OK
	}
	return resp.GetDeniedResponse().GetStatus().GetCode()
}

// machineStatusBody is the agent's view of GET MachinePath.
type machineStatusBody struct {
	Keys            *clusterspec.JWKS                  `json:"keys,omitempty"`
	ServiceAccounts []clusterspec.ServiceAccountStatus `json:"serviceAccounts"`
}

func getMachineStatus(t *testing.T, addr string) machineStatusBody {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+activityapi.MachinePath, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET machine status: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET machine status = %d %s, want 200", resp.StatusCode, b)
	}
	var body machineStatusBody
	if err := json.Unmarshal(b, &body); err != nil {
		t.Fatalf("decode %s: %v", b, err)
	}
	return body
}

// A gateway with machine access serves the agent its public key, reads the
// ClusterSpec's service accounts with its own token, takes a service
// account's Basic credentials on a warehouse host once it has read them,
// authenticates to the IdP as that account with an assertion the served key
// verifies, and reports the account's use. Before the read it cannot
// decide, and says so with 503 rather than refusing or allowing.
func TestRunTakesMachineCredentials(t *testing.T) {
	account, secret := testAccount(t, "svc-etl")
	api := newFakeClusterSpecAPI(t, []clusterspec.ServiceAccountSpec{account})
	idp := newFakeTokenEndpoint(t)
	env := machineRunEnv(t, api, idp)
	cfg, err := LoadConfig(getenvFrom(env))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Machine.APICAFile = writeFile(t, string(pemCert(api.srv)))
	cfg.Machine.APITokenFile = writeFile(t, testVerifierToken+"\n")
	key, err := machine.LoadSigningKey(env["AUTHZ_MACHINE_KEY_FILE"])
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg) }()

	waitReady(t, "http://"+env["AUTHZ_HEALTH_ADDR"]+"/readyz")
	status := getMachineStatus(t, env["AUTHZ_ACTIVITY_ADDR"])
	if want := key.JWKS(); status.Keys == nil || !reflect.DeepEqual(*status.Keys, want) {
		t.Fatalf("machine status keys = %+v, want %+v", status.Keys, want)
	}
	waitFor(t, "the ClusterSpec to be asked for", func() bool { return api.asked.Load() > 0 })
	if code := basicCheck(t, env["AUTHZ_GRPC_ADDR"], "svc-etl", secret); code != typev3.StatusCode_ServiceUnavailable {
		t.Fatalf("a Basic request before the service accounts are read = %v, want 503", code)
	}
	close(api.released)
	waitFor(t, "the ClusterSpec to be read", func() bool { return api.gets.Load() > 0 })
	waitFor(t, "the account's credentials to be decided", func() bool {
		return basicCheck(t, env["AUTHZ_GRPC_ADDR"], "svc-etl", secret) == typev3.StatusCode_Unauthorized
	})
	for _, b := range api.seenBearers() {
		if b != "Bearer "+testVerifierToken {
			t.Fatalf("the API server was asked with %q, want the verifier's own token", b)
		}
	}
	assertAssertedAs(t, idp, key, "svc-etl")
	status = getMachineStatus(t, env["AUTHZ_ACTIVITY_ADDR"])
	if len(status.ServiceAccounts) != 1 || status.ServiceAccounts[0].ClientID != "svc-etl" ||
		status.ServiceAccounts[0].LastUsedIP != testClientIP || status.ServiceAccounts[0].LastUsedAt.IsZero() {
		t.Fatalf("service accounts = %+v, want svc-etl used from %s", status.ServiceAccounts, testClientIP)
	}
	if code := basicCheck(t, env["AUTHZ_GRPC_ADDR"], "svc-unknown", secret); code != typev3.StatusCode_Unauthorized {
		t.Fatalf("an unknown client = %v, want 401", code)
	}
	stopRun(t, cancel, done)
}

// assertAssertedAs checks that every request idp saw was for clientID, with
// a client assertion key verifies.
func assertAssertedAs(t *testing.T, idp *fakeTokenEndpoint, key *machine.SigningKey, clientID string) {
	t.Helper()
	ids, assertions := idp.requests()
	if len(assertions) == 0 {
		t.Fatal("the token endpoint was never asked")
	}
	raw, err := json.Marshal(key.JWKS().Keys[0])
	if err != nil {
		t.Fatal(err)
	}
	var pub jose.JSONWebKey
	if err := pub.UnmarshalJSON(raw); err != nil {
		t.Fatal(err)
	}
	for i, a := range assertions {
		tok, err := jwt.ParseSigned(a, []jose.SignatureAlgorithm{jose.ES256})
		if err != nil {
			t.Fatalf("assertion %d: %v", i, err)
		}
		var claims jwt.Claims
		if err := tok.Claims(pub.Key, &claims); err != nil {
			t.Fatalf("assertion %d does not verify with the served key: %v", i, err)
		}
		if ids[i] != clientID || claims.Subject != clientID {
			t.Fatalf("request %d for %q, assertion sub %q; want %q", i, ids[i], claims.Subject, clientID)
		}
	}
}

// Without machine access the status still answers, with no keys, so the
// agent reports none; and a Basic request is refused, not undecided.
func TestRunWithoutMachineAccess(t *testing.T) {
	env := runEnv(t)
	env["AUTHZ_GRPC_ADDR"] = freeAddr(t)
	env["AUTHZ_HEALTH_ADDR"] = freeAddr(t)
	env["AUTHZ_ACTIVITY_ADDR"] = freeAddr(t)
	cfg, err := LoadConfig(getenvFrom(env))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg) }()

	waitReady(t, "http://"+env["AUTHZ_HEALTH_ADDR"]+"/readyz")
	if status := getMachineStatus(t, env["AUTHZ_ACTIVITY_ADDR"]); status.Keys != nil || status.ServiceAccounts == nil || len(status.ServiceAccounts) != 0 {
		t.Fatalf("machine status = %+v, want no keys and an empty list", status)
	}
	if code := basicCheck(t, env["AUTHZ_GRPC_ADDR"], "svc-etl", "secret"); code != typev3.StatusCode_Unauthorized {
		t.Fatalf("a Basic request without machine access = %v, want 401", code)
	}
	stopRun(t, cancel, done)
}

// fakeMachineTarget records what enableMachineAccess enables, and refuses
// with err.
type fakeMachineTarget struct {
	err     error
	enabled *app.MachineAccess
	revoked []string
}

func (f *fakeMachineTarget) EnableMachineAccess(m app.MachineAccess) error {
	if f.err != nil {
		return f.err
	}
	f.enabled = &m
	return nil
}

func (f *fakeMachineTarget) RevokeMachineClient(clientID string) {
	f.revoked = append(f.revoked, clientID)
}

// machineConfig is a Config with machine access on, its key at keyFile.
func machineConfig(keyFile string) Config {
	return Config{Machine: MachineConfig{
		WarehouseDomain: testWarehouseDomain, KeyFile: keyFile, TokenEndpoint: testMachineTokenEndpoint,
		ClusterSpecNamespace: testSpecNamespace, ClusterSpecName: testSpecName,
		APIServer: "https://10.96.0.1:443", APICAFile: "/ca.crt", APITokenFile: "/token",
	}}
}

func TestEnableMachineAccess(t *testing.T) {
	t.Run("off", func(t *testing.T) {
		target := &fakeMachineTarget{}
		m, err := enableMachineAccess(Config{}, target, nil)
		if err != nil || target.enabled != nil {
			t.Fatalf("enableMachineAccess = %v, enabled %+v; want nothing enabled", err, target.enabled)
		}
		if keys, accounts := m.MachineStatus(); keys != nil || accounts != nil {
			t.Fatalf("status = %+v, %+v; want none", keys, accounts)
		}
		m.start(t.Context())()
	})
	t.Run("on", func(t *testing.T) {
		target := &fakeMachineTarget{}
		m, err := enableMachineAccess(machineConfig(writeMachineKey(t)), target, nil)
		if err != nil {
			t.Fatal(err)
		}
		e := target.enabled
		if e == nil || e.WarehouseDomain != testWarehouseDomain || e.Credentials != m.accounts || e.Tokens == nil || e.Issuer != "" || e.Keys != nil {
			t.Fatalf("enabled %+v; want the domain, the accounts, a token source and the checker's own issuer and keys", e)
		}
		if keys, accounts := m.MachineStatus(); keys == nil || !reflect.DeepEqual(*keys, m.key.JWKS()) || accounts == nil {
			t.Fatalf("status = %+v, %+v; want the key's JWKS and an empty list", keys, accounts)
		}
	})
}

func TestEnableMachineAccessErrors(t *testing.T) {
	keyFile := writeMachineKey(t)
	tests := []struct {
		name   string
		edit   func(cfg *Config)
		target fakeMachineTarget
		want   string
	}{
		{name: "key file missing", edit: func(cfg *Config) { cfg.Machine.KeyFile = filepath.Join(t.TempDir(), "nope") }, want: "AUTHZ_MACHINE_KEY_FILE"},
		{name: "key file without a key", edit: func(cfg *Config) { cfg.Machine.KeyFile = writeFile(t, "not a key\n") }, want: "AUTHZ_MACHINE_KEY_FILE"},
		{name: "CA file missing", edit: func(cfg *Config) { cfg.JWKSCAFile = filepath.Join(t.TempDir(), "nope") }, want: "AUTHZ_JWKS_CA_FILE"},
		{name: "CA file without a certificate", edit: func(cfg *Config) { cfg.JWKSCAFile = writeFile(t, "not a certificate\n") }, want: "AUTHZ_JWKS_CA_FILE"},
		{name: "token endpoint", edit: func(cfg *Config) { cfg.Machine.TokenEndpoint = "ftp://idp/token" }, want: "AUTHZ_MACHINE_TOKEN_ENDPOINT"},
		{name: "checker refuses", edit: func(*Config) {}, target: fakeMachineTarget{err: errors.New("bad domain")}, want: "AUTHZ_MACHINE_WAREHOUSE_DOMAIN: bad domain"},
		{name: "API server", edit: func(cfg *Config) { cfg.Machine.APIServer = "http://10.96.0.1" }, want: "machine access: specwatch: APIServer"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := machineConfig(keyFile)
			tc.edit(&cfg)
			target := tc.target
			if _, err := enableMachineAccess(cfg, &target, os.ReadFile); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("enableMachineAccess err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

// The IdP client trusts the configured CA beside the system roots and uses
// no proxy from the environment.
func TestMachineIdPClient(t *testing.T) {
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	t.Cleanup(idp.Close)
	client, err := machineIdPClient(writeFile(t, string(pemCert(idp))), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	if tr, ok := client.Transport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Fatalf("transport %T uses a proxy from the environment", client.Transport)
	}
	if client.Timeout != machineTokenTimeout {
		t.Fatalf("timeout = %s, want %s", client.Timeout, machineTokenTimeout)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, idp.URL, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET the IdP through the configured CA: %v", err)
	}
	_ = resp.Body.Close()
}

// apply checks credentials against the valid accounts only, and logs how
// many it left out and why, by position and client ID but never with a salt
// or a hash.
func TestMachineAccessApply(t *testing.T) {
	good, secret := testAccount(t, "svc-etl")
	dup, _ := testAccount(t, "svc-bi")
	bad, _ := testAccount(t, "svc-broken")
	bad.Secrets[0].Salt = bad.Secrets[0].Salt[:4]
	var logs bytes.Buffer
	rev := &fakeMachineTarget{}
	m := machineAccess{accounts: machine.NewAccounts(rev.RevokeMachineClient, nil), log: slog.New(slog.NewTextHandler(&logs, nil))}

	m.apply([]clusterspec.ServiceAccountSpec{good, dup, dup, bad})

	if _, err := m.accounts.Verify(t.Context(), domain.NewClientCredentials("svc-etl", secret)); err != nil {
		t.Fatalf("the valid account was not applied: %v", err)
	}
	if _, err := m.accounts.Verify(t.Context(), domain.NewClientCredentials("svc-bi", secret)); !errors.Is(err, app.ErrCredentialRefused) {
		t.Fatalf("a repeated client ID = %v, want refused", err)
	}
	out := logs.String()
	for _, want := range []string{"level=WARN", "left_out=3", `clientId \"svc-bi\" appears 2 times`, "serviceAccounts[3]: secrets[0]: salt is 4 bytes"} {
		if !strings.Contains(out, want) {
			t.Errorf("log %q lacks %q", out, want)
		}
	}
	for _, a := range []clusterspec.ServiceAccountSpec{good, dup, bad} {
		for _, s := range a.Secrets {
			for _, b := range [][]byte{s.Salt, s.Hash} {
				if strings.Contains(out, base64.StdEncoding.EncodeToString(b)) || strings.Contains(out, hex.EncodeToString(b)) {
					t.Fatalf("log %q carries a salt or a hash", out)
				}
			}
		}
	}

	logs.Reset()
	m.apply(nil)
	if logs.Len() != 0 {
		t.Fatalf("an empty state logged %q", logs.String())
	}
	if !reflect.DeepEqual(rev.revoked, []string{"svc-etl"}) {
		t.Fatalf("revoked %v, want the removed svc-etl", rev.revoked)
	}
}
