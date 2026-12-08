package symptom

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/allodium-co/contract/agentpbtest"

	"github.com/allodium-co/dataplane/internal/app"
	"github.com/allodium-co/dataplane/internal/authz/machine"
	"github.com/allodium-co/dataplane/internal/authz/run"
	"github.com/allodium-co/dataplane/internal/authz/valkeytls/valkeytlstest"
	"github.com/allodium-co/dataplane/internal/connector"
	"github.com/allodium-co/dataplane/internal/executor"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/reconciler"
)

const (
	// saWarehouseDomain is the domain the data plane's warehouse hosts are
	// under, wh-<id>.<domain>.
	saWarehouseDomain = "dp.example.com"
	// saGatewayLabel selects the stand-in gateway pod the agent reads the
	// verifier's machine status from; nothing else in the namespace has it.
	saGatewayLabel = "sa-gateway"
	// saGatewaySA is the gateway's ServiceAccount, whose token each
	// replica watches the ClusterSpec with.
	saGatewaySA = "gateway"
	// saTokenPath is the realm's token endpoint path on the fake realm.
	saTokenPath = "/realms/acme/protocol/openid-connect/token" //nolint:gosec // a URL path, not a credential
	// saReplayPrefix is the gateway's key prefix for DPoP proofs in Valkey.
	saReplayPrefix = "authz:dpop:"
)

// envoyCodec is binary protobuf, what Envoy speaks to the verifier. The
// contract's agentpb, which this test binary links for the agent's stream,
// registers a JSON codec under gRPC's default name "proto" for the whole
// process; cmd/authz does not link it, so its ext_authz server speaks binary
// protobuf. The test asks the verifier under this codec's own name, so
// both ends use binary protobuf as Envoy and cmd/authz do.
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
	// The server looks a request's codec up by its content-subtype, so it
	// must be registered, which gRPC allows only at initialization.
	encoding.RegisterCodec(envoyCodec{})
}

// saDataPlane is a data plane under test: the agent's real connector and
// reconciler on a namespace of the test API server with a fake control
// plane on the stream, the realm, the gateway's shared Valkey and machine
// key, and what a gateway replica needs to start.
type saDataPlane struct {
	ns     string
	k8s    *k8sclient.Client
	store  *reconciler.SpecStore
	agent  *app.Reconciler
	cp     *agentpbtest.FakeControlPlane
	stream *agentpbtest.AgentStream
	realm  *saRealm

	keyFile string
	key     *machine.SigningKey
	// valkeyAddr and valkeyCAFile are the replicas' shared Valkey.
	valkeyAddr, valkeyCAFile string
	// apiServer, apiCAFile and apiTokenFile are the gateway
	// ServiceAccount's mount, which every replica shares.
	apiServer, apiCAFile, apiTokenFile string
}

func startServiceAccountDataPlane(t *testing.T) *saDataPlane {
	t.Helper()
	store, ns := newSpecStore(t)
	ctx := timeout(t, 60*time.Second)
	d := &saDataPlane{ns: ns, k8s: k8stest.Client(t), store: store, cp: agentpbtest.NewFakeControlPlane(t)}
	d.realm = newSARealm(t, d.cp)
	d.keyFile = writeSAMachineKey(t)
	key, err := machine.LoadSigningKey(d.keyFile)
	if err != nil {
		t.Fatalf("LoadSigningKey: %v", err)
	}
	d.key = key

	ca := valkeytlstest.NewCA(t, "gateway-valkey-ca")
	mr := valkeytlstest.Run(t, ca)
	mr.RequireAuth(valkeyPassword)
	// A Valkey the gateway has used for longer than a DPoP proof lives:
	// past warming, so a browser's request is decided, not answered 503.
	if err := mr.Set(saReplayPrefix+"warm", "1"); err != nil {
		t.Fatalf("mark Valkey warm: %v", err)
	}
	d.valkeyAddr, d.valkeyCAFile = mr.Addr(), ca.WriteFile(t)

	d.grantGatewayClusterSpecRead(ctx, t)
	d.apiServer, d.apiCAFile, d.apiTokenFile = k8stest.ServiceAccountAccess(t, ns, saGatewaySA)

	runAgent(t, connector.New(d.cp.Addr(), "agent-1", "ws-1", "", "test", false, nil, nil, store, store))
	d.stream, err = d.cp.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	return d
}

// grantGatewayClusterSpecRead gives the gateway's ServiceAccount what the
// chart's Role gives it: get, list and watch on the one ClusterSpec by
// name, and nothing else. The API server allows its list and watch only
// with a field selector on that name, so this also holds the watch to the
// chart's RBAC.
func (d *saDataPlane) grantGatewayClusterSpecRead(ctx context.Context, t *testing.T) {
	t.Helper()
	rbac := "/apis/rbac.authorization.k8s.io/v1/namespaces/" + d.ns
	createObject(ctx, t, d.k8s, rbac+"/roles", map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
		"metadata": map[string]any{"name": "gateway-clusterspec-reader"},
		"rules": []map[string]any{{
			"apiGroups": []string{"lakehouse.allodium.dev"}, "resources": []string{"clusterspecs"},
			"resourceNames": []string{specName}, "verbs": []string{"get", "list", "watch"},
		}},
	})
	createObject(ctx, t, d.k8s, rbac+"/rolebindings", map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": map[string]any{"name": "gateway-clusterspec-reader"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "gateway-clusterspec-reader"},
		"subjects": []map[string]any{{"kind": "ServiceAccount", "name": saGatewaySA, "namespace": d.ns}},
	})
}

// agentServes runs the agent's reconciler with its executor reading the
// gateway's machine status from r's verifier, through a gateway pod marked
// Running and Ready at 127.0.0.1, as its kubelet would once it started
// there. Only one replica can stand behind a pod: every pod is read on the
// same port.
func (d *saDataPlane) agentServes(ctx context.Context, t *testing.T, r *saReplica) {
	t.Helper()
	exec := executor.NewWithClient(executor.Config{
		Namespace: d.ns, GatewayDomain: saWarehouseDomain, WorkspaceID: "ws-1",
		GatewayPodSelector: "app=" + saGatewayLabel, GatewayActivityPort: r.activityPort(t),
	}, d.k8s, nil)
	d.agent = app.NewReconciler(app.ReconcilerConfig{AgentVersion: "test"}, d.store, exec, nil)
	runReconciler(t, d.agent)
	createObject(ctx, t, d.k8s, "/api/v1/namespaces/"+d.ns+"/pods", map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "gateway-" + r.name, "labels": map[string]string{"app": saGatewayLabel}},
		"spec":     map[string]any{"containers": []map[string]any{{"name": "envoy", "image": "envoy:test"}}},
	})
	markServing(ctx, t, d.k8s, d.ns, "gateway-"+r.name)
	d.agent.Trigger()
}

// reconnect has the control plane drop the stream and take the agent's
// next one, which starts with a report of the observed status.
func (d *saDataPlane) reconnect(ctx context.Context, t *testing.T) {
	t.Helper()
	d.stream.Close(status.Error(codes.Unavailable, "control plane restarting"))
	next, err := d.cp.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept the reconnect: %v", err)
	}
	d.stream = next
}

// saReplica is one gateway pod's verifier, run.Run as cmd/authz runs it,
// asked by Envoy over its ext_authz address.
type saReplica struct {
	name     string
	activity string
	conn     *grpc.ClientConn
}

// startReplica runs a gateway verifier with machine access, configured
// from the environment the chart gives it, until the test ends.
func (d *saDataPlane) startReplica(t *testing.T, name string) *saReplica {
	t.Helper()
	apiURL, err := url.Parse(d.apiServer)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"AUTHZ_ISSUER":                   catalogIssuer,
		"AUTHZ_AUDIENCE":                 catalogAudience,
		"AUTHZ_ALLOWED_ORIGIN":           catalogOrigin,
		"AUTHZ_JWKS_JSON":                d.realm.jwksJSON(t),
		"AUTHZ_VALKEY_ADDR":              d.valkeyAddr,
		"AUTHZ_VALKEY_PASSWORD":          valkeyPassword,
		"AUTHZ_VALKEY_CA_FILE":           d.valkeyCAFile,
		"AUTHZ_GRPC_ADDR":                freeLocalAddr(t),
		"AUTHZ_HEALTH_ADDR":              freeLocalAddr(t),
		"AUTHZ_ACTIVITY_ADDR":            freeLocalAddr(t),
		"AUTHZ_MACHINE_WAREHOUSE_DOMAIN": saWarehouseDomain,
		"AUTHZ_MACHINE_KEY_FILE":         d.keyFile,
		"AUTHZ_MACHINE_TOKEN_ENDPOINT":   d.realm.tokenURL(),
		"AUTHZ_CLUSTER_SPEC_NAMESPACE":   d.ns,
		"AUTHZ_CLUSTER_SPEC_NAME":        specName,
		"KUBERNETES_SERVICE_HOST":        apiURL.Hostname(),
		"KUBERNETES_SERVICE_PORT":        apiURL.Port(),
	}
	cfg, err := run.LoadConfig(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("replica %s: LoadConfig: %v", name, err)
	}
	// The kubelet mounts these at fixed paths; here they are files of the
	// gateway ServiceAccount's real token and the API server's CA.
	cfg.Machine.APICAFile, cfg.Machine.APITokenFile = d.apiCAFile, d.apiTokenFile

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run.Run(ctx, cfg) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("replica %s: Run = %v after its context was cancelled, want nil", name, err)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("replica %s: Run did not return within 10s of its context being cancelled", name)
		}
	})
	waitHealthy(t, name, "http://"+env["AUTHZ_HEALTH_ADDR"]+"/readyz", done)

	conn, err := grpc.NewClient(env["AUTHZ_GRPC_ADDR"], grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(envoyCodec{})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &saReplica{name: name, activity: env["AUTHZ_ACTIVITY_ADDR"], conn: conn}
}

// waitHealthy waits for a replica to report ready, failing at once if Run
// returns instead.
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
			t.Fatalf("replica %s: Run returned before it was ready: %v", name, err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("replica %s: %s never answered 200", name, readyz)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (r *saReplica) activityPort(t *testing.T) int {
	t.Helper()
	_, p, err := net.SplitHostPort(r.activity)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// check asks the replica about a statement submitted to host with headers,
// as Envoy does, and returns the status the client sees, 200 when it is
// forwarded, and the headers it is forwarded with.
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

// basic is dbt's statement with the service account's client ID and secret
// over HTTP Basic, from saClientIP as the edge proxy reports it.
func (r *saReplica) basic(t *testing.T, host, secret string) (typev3.StatusCode, map[string]string) {
	t.Helper()
	return r.check(t, host, map[string]string{
		"authorization":            "Basic " + base64.StdEncoding.EncodeToString([]byte(saClientID+":"+secret)),
		"x-envoy-external-address": saClientIP,
	})
}

// dpop is the workspace page's statement on the warehouse, with the
// browser's token and a fresh proof.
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

// saRealm is the workspace's realm at the IdP: it signs browser and
// service account tokens with the key the gateway trusts, and mints a
// service account's token with the client credentials grant only for a
// client the control plane created, authenticated by a client assertion
// that verifies with the gateway keys the control plane received from the
// agent. That is what registering the keys on the client amounts to.
type saRealm struct {
	srv *httptest.Server
	key *ecdsa.PrivateKey
	cp  *agentpbtest.FakeControlPlane

	mu      sync.Mutex
	clients map[string]bool
	// minted is every token the realm minted, in order.
	minted []string
}

func newSARealm(t *testing.T, cp *agentpbtest.FakeControlPlane) *saRealm {
	t.Helper()
	r := &saRealm{key: newP256(t), cp: cp, clients: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+saTokenPath, r.token)
	r.srv = httptest.NewServer(mux)
	t.Cleanup(r.srv.Close)
	return r
}

func (r *saRealm) tokenURL() string { return r.srv.URL + saTokenPath }

// createClient is the control plane creating the account's client in the
// realm.
func (r *saRealm) createClient(clientID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clients[clientID] = true
}

// mints is how many tokens the realm minted.
func (r *saRealm) mints() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.minted)
}

// lastToken is the token the realm last minted.
func (r *saRealm) lastToken() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n := len(r.minted); n > 0 {
		return r.minted[n-1]
	}
	return ""
}

// jwksJSON is the realm's public key set, which the gateway verifies every
// token with.
func (r *saRealm) jwksJSON(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &r.key.PublicKey, KeyID: catalogIssuerKID, Algorithm: "ES256", Use: "sig"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// registeredKeys is the gateway key set in the latest observed state the
// control plane received, which it registers on every service account's
// client.
func (r *saRealm) registeredKeys() (jose.JSONWebKeySet, error) {
	frames := r.cp.Received()
	for i := len(frames) - 1; i >= 0; i-- {
		if o := frames[i].Observed; o != nil && o.GatewayKeys != nil {
			var set jose.JSONWebKeySet
			b, err := json.Marshal(o.GatewayKeys)
			if err != nil {
				return set, err
			}
			return set, json.Unmarshal(b, &set)
		}
	}
	return jose.JSONWebKeySet{}, errors.New("no gateway keys registered")
}

// token is the realm's token endpoint for the client credentials grant
// with private_key_jwt client authentication (RFC 7523).
func (r *saRealm) token(w http.ResponseWriter, req *http.Request) {
	if err := req.ParseForm(); err != nil || req.PostForm.Get("grant_type") != "client_credentials" ||
		req.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	clientID := req.PostForm.Get("client_id")
	if err := r.authenticate(clientID, req.PostForm.Get("client_assertion")); err != nil {
		writeOAuthError(w, http.StatusUnauthorized, "unauthorized_client")
		return
	}
	token, err := r.serviceAccountToken(clientID)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	r.mu.Lock()
	r.minted = append(r.minted, token)
	r.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": 3600})
}

// authenticate accepts a client the control plane created whose assertion
// is signed with a registered key of its kid, names the client as issuer
// and subject, is for this token endpoint, and has not expired.
func (r *saRealm) authenticate(clientID, assertion string) error {
	r.mu.Lock()
	known := r.clients[clientID]
	r.mu.Unlock()
	if !known {
		return fmt.Errorf("unknown client %q", clientID)
	}
	keys, err := r.registeredKeys()
	if err != nil {
		return err
	}
	tok, err := jwt.ParseSigned(assertion, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(tok.Headers) != 1 {
		return errors.New("assertion is not one ES256 JWS")
	}
	matching := keys.Key(tok.Headers[0].KeyID)
	if len(matching) != 1 {
		return fmt.Errorf("no registered key has kid %q", tok.Headers[0].KeyID)
	}
	var claims jwt.Claims
	if err := tok.Claims(matching[0].Key, &claims); err != nil {
		return err
	}
	if claims.Issuer != clientID || claims.Subject != clientID {
		return errors.New("assertion does not name the client")
	}
	return claims.ValidateWithLeeway(jwt.Expected{AnyAudience: jwt.Audience{r.tokenURL()}, Time: time.Now()}, 0)
}

// serviceAccountToken is the access token Keycloak mints for a service
// account's client: unbound, for the data plane's audience only, naming the
// client, marked as a machine token and carrying the user Trino runs the
// query as.
func (r *saRealm) serviceAccountToken(clientID string) (string, error) {
	now := time.Now()
	claims := map[string]any{
		"iss": catalogIssuer, "sub": "4f6c1e0a-" + clientID, "aud": catalogAudience, "typ": "Bearer",
		"azp": clientID, "allodium_machine": true, "allodium_roles": []string{"compute:user"},
		"preferred_username": "service-account-" + clientID,
		"iat":                now.Unix(), "exp": now.Add(2 * time.Hour).Unix(),
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: r.key, KeyID: catalogIssuerKID}}, nil)
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return obj.CompactSerialize()
}

// signIn is a user who may run queries signing in to the workspace with a
// fresh browser key.
func (r *saRealm) signIn(t *testing.T) browser {
	t.Helper()
	b := browser{key: newP256(t)}
	thumb, err := (&jose.JSONWebKey{Key: &b.key.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	b.token = signJWT(t, jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: r.key, KeyID: catalogIssuerKID}}, nil, map[string]any{
		"iss": catalogIssuer, "sub": catalogUserSub, "aud": catalogAudience, "typ": "DPoP",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"cnf":            map[string]any{"jkt": base64.RawURLEncoding.EncodeToString(thumb)},
		"allodium_roles": []string{"compute:user"},
	})
	return b
}

func writeOAuthError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

// writeSAMachineKey writes a fresh EC P-256 key as the chart's
// genPrivateKey "ecdsa" writes the gateway's machine key Secret.
func writeSAMachineKey(t *testing.T) string {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(newP256(t))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "tls.key")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// freeLocalAddr is a loopback address with a port nothing listens on.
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
