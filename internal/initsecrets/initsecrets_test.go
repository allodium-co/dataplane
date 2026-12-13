package initsecrets

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeKubeServer struct {
	mu           sync.Mutex
	secrets      map[string]map[string]Secret
	deployments  map[string]map[string]map[string]string
	writes       int
	conflictOnce map[string]Secret
	failStatus   map[string]int
	wantToken    string
	server       *httptest.Server
	caFile       string
	tokenFile    string
}

func newFakeKubeServer(t *testing.T) *fakeKubeServer {
	t.Helper()
	f := &fakeKubeServer{
		secrets:      make(map[string]map[string]Secret),
		deployments:  make(map[string]map[string]map[string]string),
		conflictOnce: make(map[string]Secret),
		failStatus:   make(map[string]int),
		wantToken:    "test-sa-token",
	}
	f.server = httptest.NewTLSServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.server.Close)

	dir := t.TempDir()
	f.caFile = filepath.Join(dir, "ca.crt")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.server.Certificate().Raw})
	if err := os.WriteFile(f.caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	f.tokenFile = filepath.Join(dir, "token")
	if err := os.WriteFile(f.tokenFile, []byte(f.wantToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fakeKubeServer) client(t *testing.T) *Client {
	t.Helper()
	c, err := NewClient(KubeClientConfig{
		APIServer: f.server.URL,
		CAFile:    f.caFile,
		TokenFile: f.tokenFile,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

func (f *fakeKubeServer) putSecret(sec Secret) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ns := sec.Metadata.Namespace
	if f.secrets[ns] == nil {
		f.secrets[ns] = make(map[string]Secret)
	}
	f.secrets[ns][sec.Metadata.Name] = sec
}

func (f *fakeKubeServer) getSecret(ns, name string) (Secret, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sec, ok := f.secrets[ns][name]
	return sec, ok
}

func (f *fakeKubeServer) putDeployment(ns, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deployments[ns] == nil {
		f.deployments[ns] = make(map[string]map[string]string)
	}
	f.deployments[ns][name] = make(map[string]string)
}

func (f *fakeKubeServer) deploymentAnnotations(ns, name string) map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]string)
	for k, v := range f.deployments[ns][name] {
		out[k] = v
	}
	return out
}

func (f *fakeKubeServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+f.wantToken {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	if code, ok := f.failStatus[r.Method+" "+r.URL.Path]; ok {
		http.Error(w, "forced failure", code)
		return
	}

	if strings.HasPrefix(r.URL.Path, "/apis/apps/v1/namespaces/") {
		f.handleDeployment(w, r)
		return
	}
	f.handleSecret(w, r)
}

func (f *fakeKubeServer) handleSecret(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/"), "/")
	if len(parts) < 2 || parts[1] != "secrets" {
		http.NotFound(w, r)
		return
	}
	ns := parts[0]
	switch {
	case r.Method == http.MethodPost && len(parts) == 2:
		var sec Secret
		if err := json.NewDecoder(r.Body).Decode(&sec); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sec.Metadata.Namespace = ns
		key := ns + "/" + sec.Metadata.Name
		if racer, ok := f.conflictOnce[key]; ok {
			delete(f.conflictOnce, key)
			if racer.Metadata.Name != "" {
				if f.secrets[ns] == nil {
					f.secrets[ns] = make(map[string]Secret)
				}
				f.secrets[ns][racer.Metadata.Name] = racer
			}
			http.Error(w, "already exists", http.StatusConflict)
			return
		}
		if _, exists := f.secrets[ns][sec.Metadata.Name]; exists {
			http.Error(w, "already exists", http.StatusConflict)
			return
		}
		if f.secrets[ns] == nil {
			f.secrets[ns] = make(map[string]Secret)
		}
		f.secrets[ns][sec.Metadata.Name] = sec
		f.writes++
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(sec)
	case r.Method == http.MethodGet && len(parts) == 3:
		sec, ok := f.secrets[ns][parts[2]]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(sec)
	case r.Method == http.MethodPatch && len(parts) == 3:
		sec, ok := f.secrets[ns][parts[2]]
		if !ok {
			http.NotFound(w, r)
			return
		}
		var patch struct {
			Metadata struct {
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
			Data map[string]string `json:"data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if sec.Data == nil {
			sec.Data = make(map[string]string)
		}
		for k, v := range patch.Data {
			sec.Data[k] = v
		}
		if len(patch.Metadata.Annotations) > 0 {
			if sec.Metadata.Annotations == nil {
				sec.Metadata.Annotations = make(map[string]string)
			}
			for k, v := range patch.Metadata.Annotations {
				sec.Metadata.Annotations[k] = v
			}
		}
		f.secrets[ns][parts[2]] = sec
		f.writes++
		_ = json.NewEncoder(w).Encode(sec)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (f *fakeKubeServer) handleDeployment(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/apis/apps/v1/namespaces/"), "/")
	if len(parts) != 3 || parts[1] != "deployments" || r.Method != http.MethodPatch {
		http.NotFound(w, r)
		return
	}
	ns, name := parts[0], parts[2]
	ann, ok := f.deployments[ns][name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	var patch struct {
		Spec struct {
			Template struct {
				Metadata struct {
					Annotations map[string]string `json:"annotations"`
				} `json:"metadata"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	for k, v := range patch.Spec.Template.Metadata.Annotations {
		ann[k] = v
	}
	f.writes++
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{}`))
}

func TestInClusterAPIServer(t *testing.T) {
	cases := []struct {
		name    string
		env     map[string]string
		want    string
		wantErr bool
	}{
		{
			name: "ipv4",
			env:  map[string]string{"KUBERNETES_SERVICE_HOST": "10.96.0.1", "KUBERNETES_SERVICE_PORT": "443"},
			want: "https://10.96.0.1:443",
		},
		{
			name: "ipv6",
			env:  map[string]string{"KUBERNETES_SERVICE_HOST": "fd00::1", "KUBERNETES_SERVICE_PORT": "6443"},
			want: "https://[fd00::1]:6443",
		},
		{
			name:    "missing",
			env:     map[string]string{},
			wantErr: true,
		},
		{
			name:    "bad port",
			env:     map[string]string{"KUBERNETES_SERVICE_HOST": "10.96.0.1", "KUBERNETES_SERVICE_PORT": "99999"},
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := InClusterAPIServer(func(k string) string { return tc.env[k] })
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}

func TestNewClientValidation(t *testing.T) {
	srv := newFakeKubeServer(t)
	badPEM := filepath.Join(t.TempDir(), "bad.crt")
	if err := os.WriteFile(badPEM, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []KubeClientConfig{
		{APIServer: "http://example.com", CAFile: srv.caFile, TokenFile: srv.tokenFile},
		{APIServer: srv.server.URL, CAFile: srv.caFile, TokenFile: ""},
		{APIServer: srv.server.URL, CAFile: "", TokenFile: srv.tokenFile},
		{APIServer: srv.server.URL, CAFile: "/nonexistent/ca.crt", TokenFile: srv.tokenFile},
		{APIServer: srv.server.URL, CAFile: badPEM, TokenFile: srv.tokenFile},
	}
	for i, cfg := range cases {
		if _, err := NewClient(cfg); err == nil {
			t.Fatalf("case %d: expected error", i)
		}
	}
}

func TestEnsureRandomSecretLifecycle(t *testing.T) {
	srv := newFakeKubeServer(t)
	client := srv.client(t)
	ctx := context.Background()

	cfg := RandomConfig{
		Namespace:   "tenant-compute",
		SecretName:  "agent-trino-internal-secret",
		Key:         "shared-secret",
		Length:      64,
		AdoptSecret: "agent-trino-internal",
		ManagedBy:   "allodium-agent",
	}

	action, err := EnsureRandomSecret(ctx, client, cfg)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if action != "created" {
		t.Fatalf("got action %q want created", action)
	}
	sec, ok := srv.getSecret(cfg.Namespace, cfg.SecretName)
	if !ok {
		t.Fatal("secret not created")
	}
	raw, err := base64.StdEncoding.DecodeString(sec.Data[cfg.Key])
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !regexp.MustCompile(`^[A-Za-z0-9]{64}$`).Match(raw) {
		t.Fatalf("unexpected generated value %q", string(raw))
	}
	if sec.Metadata.Labels["app.kubernetes.io/managed-by"] != "allodium-agent" {
		t.Fatalf("unexpected managed-by label: %v", sec.Metadata.Labels)
	}

	writesBefore := srv.writes
	action, err = EnsureRandomSecret(ctx, client, cfg)
	if err != nil {
		t.Fatalf("keep: %v", err)
	}
	if action != "kept" {
		t.Fatalf("got action %q want kept", action)
	}
	if srv.writes != writesBefore {
		t.Fatalf("expected no writes on keep, got %d -> %d", writesBefore, srv.writes)
	}
}

func TestEnsureRandomSecretAdoptsLegacy(t *testing.T) {
	srv := newFakeKubeServer(t)
	client := srv.client(t)
	ctx := context.Background()

	legacyVal := base64.StdEncoding.EncodeToString([]byte("kept-from-install"))
	srv.putSecret(Secret{
		Metadata: SecretMetadata{Name: "gateway-mask-salt", Namespace: "tenant-compute"},
		Type:     "Opaque",
		Data:     map[string]string{"key": legacyVal, "extra": base64.StdEncoding.EncodeToString([]byte("ignored"))},
	})

	cfg := RandomConfig{
		Namespace:   "tenant-compute",
		SecretName:  "gateway-mask-salt-key",
		Key:         "key",
		Length:      64,
		AdoptSecret: "gateway-mask-salt",
	}
	action, err := EnsureRandomSecret(ctx, client, cfg)
	if err != nil {
		t.Fatalf("adopt: %v", err)
	}
	if action != "adopted" {
		t.Fatalf("got action %q want adopted", action)
	}
	sec, ok := srv.getSecret(cfg.Namespace, cfg.SecretName)
	if !ok {
		t.Fatal("target secret missing")
	}
	if sec.Data["key"] != legacyVal {
		t.Fatalf("got %q want %q", sec.Data["key"], legacyVal)
	}
	if _, hasExtra := sec.Data["extra"]; hasExtra {
		t.Fatal("unexpected extra key copied from legacy secret")
	}
}

func TestEnsureRandomSecretPatchesMissingKeyAndHandlesConflict(t *testing.T) {
	srv := newFakeKubeServer(t)
	client := srv.client(t)
	ctx := context.Background()

	srv.putSecret(Secret{
		Metadata: SecretMetadata{Name: "target", Namespace: "ns"},
		Type:     "Opaque",
		Data:     map[string]string{"other": base64.StdEncoding.EncodeToString([]byte("x"))},
	})
	cfg := RandomConfig{Namespace: "ns", SecretName: "target", Key: "key", Length: 48}
	action, err := EnsureRandomSecret(ctx, client, cfg)
	if err != nil || action != "patched" {
		t.Fatalf("patch missing key: action=%q err=%v", action, err)
	}
	sec, _ := srv.getSecret("ns", "target")
	if !hasNonEmptyKey(&sec, "key") {
		t.Fatal("patched key missing")
	}

	racerVal := base64.StdEncoding.EncodeToString([]byte("racer-secret"))
	srv.conflictOnce["ns/raced"] = Secret{
		Metadata: SecretMetadata{Name: "raced", Namespace: "ns"},
		Type:     "Opaque",
		Data:     map[string]string{"password": racerVal},
	}
	action, err = EnsureRandomSecret(ctx, client, RandomConfig{Namespace: "ns", SecretName: "raced", Key: "password", Length: 48})
	if err != nil || action != "kept" {
		t.Fatalf("conflict race: action=%q err=%v", action, err)
	}
	got, _ := srv.getSecret("ns", "raced")
	if got.Data["password"] != racerVal {
		t.Fatalf("expected racer value %q, got %q", racerVal, got.Data["password"])
	}

	srv.conflictOnce["ns/vanished"] = Secret{}
	if _, err := EnsureRandomSecret(ctx, client, RandomConfig{Namespace: "ns", SecretName: "vanished", Key: "password", Length: 48}); err == nil {
		t.Fatal("expected error when secret disappears after conflict")
	}
}

func TestEnsureRandomSecretValidationAndErrors(t *testing.T) {
	srv := newFakeKubeServer(t)
	client := srv.client(t)
	ctx := context.Background()

	badConfigs := []RandomConfig{
		{SecretName: "s", Key: "k", Length: 32},
		{Namespace: "ns", Key: "k", Length: 32},
		{Namespace: "ns", SecretName: "s", Length: 32},
		{Namespace: "ns", SecretName: "s", Key: "k", Length: 0},
		{Namespace: "ns", SecretName: "s", Key: "k", Length: 300},
		{Namespace: "ns", SecretName: "s", Key: "k", Length: 32, AdoptSecret: "s"},
	}
	for i, cfg := range badConfigs {
		if _, err := EnsureRandomSecret(ctx, client, cfg); err == nil {
			t.Fatalf("bad config %d: expected error", i)
		}
	}

	srv.failStatus["GET /api/v1/namespaces/ns/secrets/fail-get"] = http.StatusInternalServerError
	if _, err := EnsureRandomSecret(ctx, client, RandomConfig{Namespace: "ns", SecretName: "fail-get", Key: "k", Length: 16}); err == nil {
		t.Fatal("expected error on 500 GET")
	}
	srv.failStatus["POST /api/v1/namespaces/ns/secrets"] = http.StatusForbidden
	if _, err := EnsureRandomSecret(ctx, client, RandomConfig{Namespace: "ns", SecretName: "fail-post", Key: "k", Length: 16}); err == nil {
		t.Fatal("expected error on 403 POST")
	}
}

func TestEnsureTLSSecretCreateKeepAdoptAndRotate(t *testing.T) {
	srv := newFakeKubeServer(t)
	client := srv.client(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	dnsNames := []string{
		"gateway-valkey",
		"gateway-valkey.tenant-acme",
		"gateway-valkey.tenant-acme.svc",
		"gateway-valkey.tenant-acme.svc.cluster.local",
	}
	cfg := TLSConfig{
		Namespace:         "tenant-acme",
		SecretName:        "gateway-valkey-tls-cert",
		AdoptSecret:       "gateway-valkey-tls",
		CACommonName:      "gateway-valkey-ca",
		LeafCommonName:    "gateway-valkey",
		DNSNames:          dnsNames,
		ValidDays:         3650,
		RenewBeforeDays:   365,
		RestartDeployment: "gateway-valkey",
		ManagedBy:         "allodium-dataplane-compute",
		Now:               func() time.Time { return now },
	}

	action, err := EnsureTLSSecret(ctx, client, cfg)
	if err != nil || action != "created" {
		t.Fatalf("create: action=%q err=%v", action, err)
	}
	sec, ok := srv.getSecret("tenant-acme", "gateway-valkey-tls-cert")
	if !ok {
		t.Fatal("tls secret missing")
	}
	if sec.Type != "kubernetes.io/tls" {
		t.Fatalf("got type %q want kubernetes.io/tls", sec.Type)
	}
	if _, hasCAKey := sec.Data["ca.key"]; hasCAKey {
		t.Fatal("ca.key must not be stored")
	}
	verifyTLSBundle(t, sec, dnsNames, now)

	writesBefore := srv.writes
	action, err = EnsureTLSSecret(ctx, client, cfg)
	if err != nil || action != "kept" {
		t.Fatalf("keep: action=%q err=%v", action, err)
	}
	if srv.writes != writesBefore {
		t.Fatalf("expected zero writes on keep")
	}

	srv.putDeployment("tenant-acme", "gateway-valkey")
	cfgNearExpiry := cfg
	cfgNearExpiry.Now = func() time.Time { return now.AddDate(9, 6, 0) }
	oldLeaf := sec.Data[tlsLeafCertKey]
	action, err = EnsureTLSSecret(ctx, client, cfgNearExpiry)
	if err != nil || action != "rotated" {
		t.Fatalf("rotate: action=%q err=%v", action, err)
	}
	rotated, _ := srv.getSecret("tenant-acme", "gateway-valkey-tls-cert")
	if rotated.Data[tlsLeafCertKey] == oldLeaf {
		t.Fatal("expected new leaf cert on rotation")
	}
	leafPEM, _ := base64.StdEncoding.DecodeString(rotated.Data[tlsLeafCertKey])
	wantSum := sha256.Sum256(leafPEM)
	ann := srv.deploymentAnnotations("tenant-acme", "gateway-valkey")
	if ann[TLSSHA256Annotation] != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("deployment annotation %q != %q", ann[TLSSHA256Annotation], hex.EncodeToString(wantSum[:]))
	}
}

func TestEnsureTLSSecretAdoptsValidLegacyOnly(t *testing.T) {
	srv := newFakeKubeServer(t)
	client := srv.client(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	srv.putDeployment("tenant-acme", "gateway-valkey")
	srv.putSecret(Secret{
		Metadata: SecretMetadata{
			Name:        "gateway-valkey-tls",
			Namespace:   "tenant-acme",
			Annotations: map[string]string{NotAfterAnnotation: "2099-01-01T00:00:00Z"},
		},
		Type: "kubernetes.io/tls",
		Data: map[string]string{
			"ca.crt":  base64.StdEncoding.EncodeToString([]byte("live-ca")),
			"tls.crt": base64.StdEncoding.EncodeToString([]byte("live-leaf")),
			"tls.key": base64.StdEncoding.EncodeToString([]byte("live-key")),
		},
	})

	cfg := TLSConfig{
		Namespace:         "tenant-acme",
		SecretName:        "gateway-valkey-tls-cert",
		AdoptSecret:       "gateway-valkey-tls",
		CACommonName:      "gateway-valkey-ca",
		LeafCommonName:    "gateway-valkey",
		DNSNames:          []string{"gateway-valkey"},
		ValidDays:         3650,
		RenewBeforeDays:   365,
		RestartDeployment: "gateway-valkey",
		Now:               func() time.Time { return now },
	}
	action, err := EnsureTLSSecret(ctx, client, cfg)
	if err != nil || action != "adopted" {
		t.Fatalf("adopt: action=%q err=%v", action, err)
	}
	sec, _ := srv.getSecret("tenant-acme", "gateway-valkey-tls-cert")
	if sec.Metadata.Annotations[NotAfterAnnotation] != "2099-01-01T00:00:00Z" {
		t.Fatalf("expected adopted expiry, got %q", sec.Metadata.Annotations[NotAfterAnnotation])
	}
	if len(srv.deploymentAnnotations("tenant-acme", "gateway-valkey")) != 0 {
		t.Fatal("adopt must not restart deployment")
	}

	srv.putSecret(Secret{
		Metadata: SecretMetadata{
			Name:        "expired-legacy",
			Namespace:   "tenant-acme",
			Annotations: map[string]string{NotAfterAnnotation: "2020-01-01T00:00:00Z"},
		},
		Type: "kubernetes.io/tls",
		Data: map[string]string{
			"ca.crt":  base64.StdEncoding.EncodeToString([]byte("old-ca")),
			"tls.crt": base64.StdEncoding.EncodeToString([]byte("old-leaf")),
			"tls.key": base64.StdEncoding.EncodeToString([]byte("old-key")),
		},
	})
	cfgExpired := cfg
	cfgExpired.SecretName = "fresh-target"
	cfgExpired.AdoptSecret = "expired-legacy"
	action, err = EnsureTLSSecret(ctx, client, cfgExpired)
	if err != nil || action != "created" {
		t.Fatalf("expired legacy should generate fresh: action=%q err=%v", action, err)
	}
}

func TestEnsureTLSSecretValidationAndConflict(t *testing.T) {
	srv := newFakeKubeServer(t)
	client := srv.client(t)
	ctx := context.Background()

	bad := []TLSConfig{
		{SecretName: "s", CACommonName: "ca", LeafCommonName: "l", DNSNames: []string{"a"}, ValidDays: 10, RenewBeforeDays: 1},
		{Namespace: "n", CACommonName: "ca", LeafCommonName: "l", DNSNames: []string{"a"}, ValidDays: 10, RenewBeforeDays: 1},
		{Namespace: "n", SecretName: "s", LeafCommonName: "l", DNSNames: []string{"a"}, ValidDays: 10, RenewBeforeDays: 1},
		{Namespace: "n", SecretName: "s", CACommonName: "ca", LeafCommonName: "l", ValidDays: 10, RenewBeforeDays: 1},
		{Namespace: "n", SecretName: "s", CACommonName: "ca", LeafCommonName: "l", DNSNames: []string{"a"}, ValidDays: 0, RenewBeforeDays: 0},
		{Namespace: "n", SecretName: "s", CACommonName: "ca", LeafCommonName: "l", DNSNames: []string{"a"}, ValidDays: 10, RenewBeforeDays: 10},
		{Namespace: "n", SecretName: "s", AdoptSecret: "s", CACommonName: "ca", LeafCommonName: "l", DNSNames: []string{"a"}, ValidDays: 10, RenewBeforeDays: 1},
	}
	for i, cfg := range bad {
		if _, err := EnsureTLSSecret(ctx, client, cfg); err == nil {
			t.Fatalf("bad tls config %d: expected error", i)
		}
	}

	srv.conflictOnce["ns/raced-tls"] = Secret{Metadata: SecretMetadata{Name: "raced-tls", Namespace: "ns"}}
	action, err := EnsureTLSSecret(ctx, client, TLSConfig{
		Namespace:       "ns",
		SecretName:      "raced-tls",
		CACommonName:    "ca",
		LeafCommonName:  "leaf",
		DNSNames:        []string{"leaf"},
		ValidDays:       365,
		RenewBeforeDays: 30,
	})
	if err != nil || action != "kept" {
		t.Fatalf("tls conflict: action=%q err=%v", action, err)
	}
}

func TestMainCLI(t *testing.T) {
	srv := newFakeKubeServer(t)
	u, err := url.Parse(srv.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	getenv := func(k string) string {
		switch k {
		case "KUBERNETES_SERVICE_HOST":
			return host
		case "KUBERNETES_SERVICE_PORT":
			return port
		default:
			return ""
		}
	}

	var stderr bytes.Buffer
	ctx := context.Background()
	if code := Main(ctx, nil, getenv, &stderr); code != exitUsage {
		t.Fatalf("no args: got %d want %d", code, exitUsage)
	}
	if code := Main(ctx, []string{"--help"}, getenv, &stderr); code != exitOK {
		t.Fatalf("--help: got %d want %d", code, exitOK)
	}
	if code := Main(ctx, []string{"unknown"}, getenv, &stderr); code != exitUsage {
		t.Fatalf("unknown: got %d want %d", code, exitUsage)
	}
	if code := Main(ctx, []string{"random", "-h"}, getenv, &stderr); code != exitOK {
		t.Fatalf("random -h: got %d want %d", code, exitOK)
	}
	if code := Main(ctx, []string{"random", "--bad-flag"}, getenv, &stderr); code != exitUsage {
		t.Fatalf("random bad flag: got %d want %d", code, exitUsage)
	}
	if code := Main(ctx, []string{"random", "extra"}, getenv, &stderr); code != exitUsage {
		t.Fatalf("random positional: got %d want %d", code, exitUsage)
	}

	code := Main(ctx, []string{
		"random",
		"--namespace", "ns",
		"--secret", "cli-rand",
		"--key", "shared-secret",
		"--length", "32",
		"--ca-file", srv.caFile,
		"--token-file", srv.tokenFile,
	}, getenv, &stderr)
	if code != exitOK {
		t.Fatalf("cli random: got %d want 0", code)
	}

	code = Main(ctx, []string{
		"tls",
		"--namespace", "ns",
		"--secret", "cli-tls",
		"--ca-cn", "cli-ca",
		"--leaf-cn", "cli-leaf",
		"--dns-names", "cli-leaf,cli-leaf.ns.svc",
		"--ca-file", srv.caFile,
		"--token-file", srv.tokenFile,
	}, getenv, &stderr)
	if code != exitOK {
		t.Fatalf("cli tls: got %d want 0", code)
	}

	if code := Main(ctx, []string{"random", "--namespace", "ns", "--secret", "x", "--key", "k"}, func(string) string { return "" }, &stderr); code != exitFailed {
		t.Fatalf("missing env: got %d want %d", code, exitFailed)
	}
	if code := Main(ctx, []string{"random", "--namespace", "ns", "--secret", "x", "--key", "k", "--ca-file", "/missing", "--token-file", srv.tokenFile}, getenv, &stderr); code != exitFailed {
		t.Fatalf("missing ca: got %d want %d", code, exitFailed)
	}
	if code := Main(ctx, []string{"random", "--namespace", "ns", "--ca-file", srv.caFile, "--token-file", srv.tokenFile}, getenv, &stderr); code != exitFailed {
		t.Fatalf("missing secret flag: got %d want %d", code, exitFailed)
	}
}

func verifyTLSBundle(t *testing.T, sec Secret, dnsNames []string, now time.Time) {
	t.Helper()
	caPEM, err := base64.StdEncoding.DecodeString(sec.Data[tlsCACertKey])
	if err != nil {
		t.Fatalf("decode ca.crt: %v", err)
	}
	leafPEM, err := base64.StdEncoding.DecodeString(sec.Data[tlsLeafCertKey])
	if err != nil {
		t.Fatalf("decode tls.crt: %v", err)
	}
	keyPEM, err := base64.StdEncoding.DecodeString(sec.Data[tlsLeafKeyKey])
	if err != nil {
		t.Fatalf("decode tls.key: %v", err)
	}
	if _, err := tls.X509KeyPair(leafPEM, keyPEM); err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse ca.crt")
	}
	block, _ := pem.Decode(leafPEM)
	if block == nil {
		t.Fatal("failed to decode leaf PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	for _, name := range dnsNames {
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:     name,
			Roots:       roots,
			CurrentTime: now.Add(time.Hour),
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			t.Fatalf("verify %q: %v", name, err)
		}
	}
	notAfter, err := time.Parse(time.RFC3339, sec.Metadata.Annotations[NotAfterAnnotation])
	if err != nil {
		t.Fatalf("parse not-after: %v", err)
	}
	if notAfter.After(leaf.NotAfter) {
		t.Fatalf("annotation %v is after leaf NotAfter %v", notAfter, leaf.NotAfter)
	}
}
