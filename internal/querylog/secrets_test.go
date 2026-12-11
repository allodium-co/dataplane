package querylog

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

type fakeSecretServer struct {
	mu           sync.Mutex
	secrets      map[string]map[string]k8sSecret
	writes       int
	conflictOnce map[string]string
	failOn       map[string]int
	wantToken    string
	server       *httptest.Server
	caFile       string
	tokenFile    string
}

func newFakeSecretServer(t *testing.T) *fakeSecretServer {
	t.Helper()
	fs := &fakeSecretServer{
		secrets:      make(map[string]map[string]k8sSecret),
		conflictOnce: make(map[string]string),
		failOn:       make(map[string]int),
		wantToken:    "test-sa-token",
	}
	fs.server = httptest.NewTLSServer(http.HandlerFunc(fs.handle))
	t.Cleanup(fs.server.Close)

	dir := t.TempDir()
	fs.caFile = filepath.Join(dir, "ca.crt")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fs.server.Certificate().Raw})
	if err := os.WriteFile(fs.caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	fs.tokenFile = filepath.Join(dir, "token")
	if err := os.WriteFile(fs.tokenFile, []byte(fs.wantToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return fs
}

func (f *fakeSecretServer) client(t *testing.T) *SecretsClient {
	t.Helper()
	c, err := NewSecretsClient(KubeClientConfig{
		APIServer: f.server.URL,
		CAFile:    f.caFile,
		TokenFile: f.tokenFile,
	})
	if err != nil {
		t.Fatalf("NewSecretsClient: %v", err)
	}
	return c
}

func (f *fakeSecretServer) put(ns, name, password string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.secrets[ns] == nil {
		f.secrets[ns] = make(map[string]k8sSecret)
	}
	f.secrets[ns][name] = k8sSecret{
		APIVersion: "v1",
		Kind:       "Secret",
		Metadata:   k8sSecretMetadata{Name: name, Namespace: ns},
		Type:       "Opaque",
		Data: map[string]string{
			"password": base64.StdEncoding.EncodeToString([]byte(password)),
		},
	}
}

func (f *fakeSecretServer) putRaw(ns, name string, data map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.secrets[ns] == nil {
		f.secrets[ns] = make(map[string]k8sSecret)
	}
	f.secrets[ns][name] = k8sSecret{
		APIVersion: "v1",
		Kind:       "Secret",
		Metadata:   k8sSecretMetadata{Name: name, Namespace: ns},
		Type:       "Opaque",
		Data:       data,
	}
}

func (f *fakeSecretServer) password(ns, name string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sec, ok := f.secrets[ns][name]
	if !ok {
		return "", false
	}
	b, err := base64.StdEncoding.DecodeString(sec.Data["password"])
	if err != nil {
		return "", false
	}
	return string(b), true
}

func (f *fakeSecretServer) writeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.writes
}

func (f *fakeSecretServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+f.wantToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/"), "/")
	if len(parts) < 2 || parts[1] != "secrets" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	ns := parts[0]

	f.mu.Lock()
	defer f.mu.Unlock()

	switch r.Method {
	case http.MethodGet:
		if len(parts) != 3 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		name := parts[2]
		if code, ok := f.failOn["GET:"+ns+"/"+name]; ok {
			w.WriteHeader(code)
			return
		}
		sec, ok := f.secrets[ns][name]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sec)
	case http.MethodPost:
		var sec k8sSecret
		if err := json.NewDecoder(r.Body).Decode(&sec); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		key := ns + "/" + sec.Metadata.Name
		if code, ok := f.failOn["POST:"+key]; ok {
			w.WriteHeader(code)
			return
		}
		if racePW, ok := f.conflictOnce[key]; ok {
			delete(f.conflictOnce, key)
			if racePW != "" {
				if f.secrets[ns] == nil {
					f.secrets[ns] = make(map[string]k8sSecret)
				}
				f.secrets[ns][sec.Metadata.Name] = k8sSecret{
					APIVersion: "v1",
					Kind:       "Secret",
					Metadata:   k8sSecretMetadata{Name: sec.Metadata.Name, Namespace: ns},
					Type:       "Opaque",
					Data:       map[string]string{"password": base64.StdEncoding.EncodeToString([]byte(racePW))},
				}
			}
			w.WriteHeader(http.StatusConflict)
			return
		}
		if f.secrets[ns] == nil {
			f.secrets[ns] = make(map[string]k8sSecret)
		}
		if _, exists := f.secrets[ns][sec.Metadata.Name]; exists {
			w.WriteHeader(http.StatusConflict)
			return
		}
		f.secrets[ns][sec.Metadata.Name] = sec
		f.writes++
		w.WriteHeader(http.StatusCreated)
	case http.MethodPatch:
		if len(parts) != 3 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		name := parts[2]
		if code, ok := f.failOn["PATCH:"+ns+"/"+name]; ok {
			w.WriteHeader(code)
			return
		}
		var patch k8sSecret
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sec, ok := f.secrets[ns][name]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if sec.Data == nil {
			sec.Data = make(map[string]string)
		}
		for k, v := range patch.Data {
			sec.Data[k] = v
		}
		f.secrets[ns][name] = sec
		f.writes++
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func TestInClusterAPIServer(t *testing.T) {
	tests := []struct {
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
			env:  map[string]string{"KUBERNETES_SERVICE_HOST": "fd00:10:96::1", "KUBERNETES_SERVICE_PORT": "6443"},
			want: "https://[fd00:10:96::1]:6443",
		},
		{
			name:    "missing host",
			env:     map[string]string{"KUBERNETES_SERVICE_PORT": "443"},
			wantErr: true,
		},
		{
			name:    "invalid port",
			env:     map[string]string{"KUBERNETES_SERVICE_HOST": "10.96.0.1", "KUBERNETES_SERVICE_PORT": "99999"},
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := InClusterAPIServer(func(k string) string { return tc.env[k] })
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestNewSecretsClientValidation(t *testing.T) {
	dir := t.TempDir()
	badCA := filepath.Join(dir, "bad.crt")
	if err := os.WriteFile(badCA, []byte("not-a-cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	tok := filepath.Join(dir, "tok")
	if err := os.WriteFile(tok, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		cfg  KubeClientConfig
	}{
		{"plain http", KubeClientConfig{APIServer: "http://10.96.0.1:443", CAFile: badCA, TokenFile: tok}},
		{"missing token file", KubeClientConfig{APIServer: "https://10.96.0.1:443", CAFile: badCA}},
		{"missing ca file", KubeClientConfig{APIServer: "https://10.96.0.1:443", TokenFile: tok}},
		{"unreadable ca file", KubeClientConfig{APIServer: "https://10.96.0.1:443", CAFile: filepath.Join(dir, "missing"), TokenFile: tok}},
		{"invalid pem ca file", KubeClientConfig{APIServer: "https://10.96.0.1:443", CAFile: badCA, TokenFile: tok}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewSecretsClient(tc.cfg); err == nil {
				t.Fatal("expected error, got nil")
			}
		})
	}
}

func TestEnsureRoleSecretsCreatesKeepsAndMirrorsOnlyShared(t *testing.T) {
	srv := newFakeSecretServer(t)
	client := srv.client(t)

	allSecrets := []string{
		"polaris-db-password",
		"query-log-writer-password",
		"query-log-reader-password",
		"query-log-maintainer-password",
		"access-rules-verifier-password",
	}
	sharedSecrets := []string{
		"polaris-db-password",
		"query-log-writer-password",
		"access-rules-verifier-password",
	}
	cfg := RoleSecretsConfig{
		Namespace:       "tenant-a-storage",
		SecretNames:     allSecrets,
		MirrorNamespace: "tenant-a-compute",
		MirrorNames:     sharedSecrets,
	}

	res, err := EnsureRoleSecrets(t.Context(), client, cfg)
	if err != nil {
		t.Fatalf("first EnsureRoleSecrets: %v", err)
	}
	if res.Created != 5 || res.Kept != 0 || res.Mirrored != 3 || res.MirrorKept != 0 || res.MirrorSynced != 0 {
		t.Fatalf("unexpected first result: %+v", res)
	}

	alphaNum := regexp.MustCompile(`^[A-Za-z0-9]{32}$`)
	firstValues := make(map[string]string, len(allSecrets))
	seenValues := make(map[string]bool, len(allSecrets))
	for _, name := range allSecrets {
		pw, ok := srv.password("tenant-a-storage", name)
		if !ok {
			t.Fatalf("missing storage secret %s", name)
		}
		if !alphaNum.MatchString(pw) {
			t.Errorf("secret %s has unexpected password format", name)
		}
		if seenValues[pw] {
			t.Errorf("secret %s reused another secret's password", name)
		}
		seenValues[pw] = true
		firstValues[name] = pw
	}

	for _, name := range sharedSecrets {
		pw, ok := srv.password("tenant-a-compute", name)
		if !ok {
			t.Fatalf("missing mirrored compute secret %s", name)
		}
		if pw != firstValues[name] {
			t.Errorf("mirrored secret %s does not match storage secret", name)
		}
	}
	for _, storageOnly := range []string{"query-log-reader-password", "query-log-maintainer-password"} {
		if _, ok := srv.password("tenant-a-compute", storageOnly); ok {
			t.Errorf("storage-only secret %s must not be mirrored to compute", storageOnly)
		}
	}

	writesBefore := srv.writeCount()
	res2, err := EnsureRoleSecrets(t.Context(), client, cfg)
	if err != nil {
		t.Fatalf("second EnsureRoleSecrets: %v", err)
	}
	if res2.Created != 0 || res2.Kept != 5 || res2.Mirrored != 0 || res2.MirrorKept != 3 || res2.MirrorSynced != 0 {
		t.Fatalf("unexpected second result: %+v", res2)
	}
	if srv.writeCount() != writesBefore {
		t.Errorf("second run wrote %d times, want 0", srv.writeCount()-writesBefore)
	}
	for _, name := range allSecrets {
		pw, _ := srv.password("tenant-a-storage", name)
		if pw != firstValues[name] {
			t.Errorf("secret %s changed on second run", name)
		}
	}
}

func TestEnsureRoleSecretsSyncsDriftedMirrorAndHandlesConflict(t *testing.T) {
	srv := newFakeSecretServer(t)
	srv.put("storage", "polaris-db-password", "storage-value-123456789012345678")
	srv.put("compute", "polaris-db-password", "stale-compute-value-123456789012")
	srv.put("storage", "access-rules-verifier-password", "kept-verifier-value-123456789012")
	srv.conflictOnce["storage/query-log-writer-password"] = "race-winner-12345678901234567890"
	srv.conflictOnce["compute/query-log-writer-password"] = "stale-race-mirror-12345678901234"

	client := srv.client(t)
	cfg := RoleSecretsConfig{
		Namespace:       "storage",
		SecretNames:     []string{"polaris-db-password", "query-log-writer-password", "access-rules-verifier-password"},
		MirrorNamespace: "compute",
		MirrorNames:     []string{"polaris-db-password", "query-log-writer-password", "access-rules-verifier-password"},
	}

	res, err := EnsureRoleSecrets(t.Context(), client, cfg)
	if err != nil {
		t.Fatalf("EnsureRoleSecrets: %v", err)
	}
	if res.Kept != 3 || res.Mirrored != 1 || res.MirrorSynced != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if pw, _ := srv.password("compute", "polaris-db-password"); pw != "storage-value-123456789012345678" {
		t.Errorf("drifted mirror not synced")
	}
	if pw, _ := srv.password("compute", "query-log-writer-password"); pw != "race-winner-12345678901234567890" {
		t.Errorf("raced mirror not synced to storage race winner")
	}
	if pw, _ := srv.password("compute", "access-rules-verifier-password"); pw != "kept-verifier-value-123456789012" {
		t.Errorf("existing storage secret not mirrored to compute")
	}
}

func TestEnsureRoleSecretsMirrorConflictMatchingExisting(t *testing.T) {
	srv := newFakeSecretServer(t)
	srv.put("storage", "polaris-db-password", "same-value-123456789012345678901")
	srv.conflictOnce["compute/polaris-db-password"] = "same-value-123456789012345678901"

	res, err := EnsureRoleSecrets(t.Context(), srv.client(t), RoleSecretsConfig{
		Namespace:       "storage",
		SecretNames:     []string{"polaris-db-password"},
		MirrorNamespace: "compute",
		MirrorNames:     []string{"polaris-db-password"},
	})
	if err != nil {
		t.Fatalf("EnsureRoleSecrets: %v", err)
	}
	if res.Kept != 1 || res.MirrorKept != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestEnsureRoleSecretsWithoutMirror(t *testing.T) {
	srv := newFakeSecretServer(t)
	res, err := EnsureRoleSecrets(t.Context(), srv.client(t), RoleSecretsConfig{
		Namespace:   "storage",
		SecretNames: []string{"polaris-db-password", "query-log-reader-password"},
	})
	if err != nil {
		t.Fatalf("EnsureRoleSecrets: %v", err)
	}
	if res.Created != 2 || res.Mirrored != 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestEnsureRoleSecretsValidationErrors(t *testing.T) {
	srv := newFakeSecretServer(t)
	client := srv.client(t)

	cases := []struct {
		name string
		cfg  RoleSecretsConfig
	}{
		{"empty namespace", RoleSecretsConfig{SecretNames: []string{"a"}}},
		{"empty secrets", RoleSecretsConfig{Namespace: "ns"}},
		{"blank secret name", RoleSecretsConfig{Namespace: "ns", SecretNames: []string{"a", " "}}},
		{"duplicate secret name", RoleSecretsConfig{Namespace: "ns", SecretNames: []string{"a", "a"}}},
		{"mirror names without namespace", RoleSecretsConfig{Namespace: "ns", SecretNames: []string{"a"}, MirrorNames: []string{"a"}}},
		{"mirror same namespace", RoleSecretsConfig{Namespace: "ns", SecretNames: []string{"a"}, MirrorNamespace: "ns", MirrorNames: []string{"a"}}},
		{"mirror namespace without names", RoleSecretsConfig{Namespace: "ns", SecretNames: []string{"a"}, MirrorNamespace: "other"}},
		{"mirror name not in source", RoleSecretsConfig{Namespace: "ns", SecretNames: []string{"a"}, MirrorNamespace: "other", MirrorNames: []string{"b"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := EnsureRoleSecrets(t.Context(), client, tc.cfg); err == nil {
				t.Fatal("expected error, got nil")
			}
		})
	}
}

func TestEnsureRoleSecretsErrorPaths(t *testing.T) {
	t.Run("missing password key in existing secret", func(t *testing.T) {
		srv := newFakeSecretServer(t)
		srv.putRaw("storage", "polaris-db-password", map[string]string{"other": "YWJj"})
		_, err := EnsureRoleSecrets(t.Context(), srv.client(t), RoleSecretsConfig{
			Namespace:   "storage",
			SecretNames: []string{"polaris-db-password"},
		})
		if err == nil || !strings.Contains(err.Error(), `has no "password" key`) {
			t.Fatalf("got err %v, want missing password key error", err)
		}
	})

	t.Run("invalid base64 password data", func(t *testing.T) {
		srv := newFakeSecretServer(t)
		srv.putRaw("storage", "polaris-db-password", map[string]string{"password": "%%%not-b64%%%"})
		_, err := EnsureRoleSecrets(t.Context(), srv.client(t), RoleSecretsConfig{
			Namespace:   "storage",
			SecretNames: []string{"polaris-db-password"},
		})
		if err == nil || !strings.Contains(err.Error(), `invalid "password" data`) {
			t.Fatalf("got err %v, want invalid password data error", err)
		}
	})

	t.Run("forbidden on get", func(t *testing.T) {
		srv := newFakeSecretServer(t)
		srv.failOn["GET:storage/polaris-db-password"] = http.StatusForbidden
		_, err := EnsureRoleSecrets(t.Context(), srv.client(t), RoleSecretsConfig{
			Namespace:   "storage",
			SecretNames: []string{"polaris-db-password"},
		})
		if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
			t.Fatalf("got err %v, want HTTP 403", err)
		}
	})

	t.Run("forbidden on create", func(t *testing.T) {
		srv := newFakeSecretServer(t)
		srv.failOn["POST:storage/polaris-db-password"] = http.StatusForbidden
		_, err := EnsureRoleSecrets(t.Context(), srv.client(t), RoleSecretsConfig{
			Namespace:   "storage",
			SecretNames: []string{"polaris-db-password"},
		})
		if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
			t.Fatalf("got err %v, want HTTP 403", err)
		}
	})

	t.Run("conflict then disappeared", func(t *testing.T) {
		srv := newFakeSecretServer(t)
		srv.conflictOnce["storage/polaris-db-password"] = ""
		_, err := EnsureRoleSecrets(t.Context(), srv.client(t), RoleSecretsConfig{
			Namespace:   "storage",
			SecretNames: []string{"polaris-db-password"},
		})
		if err == nil || !strings.Contains(err.Error(), "disappeared after conflict") {
			t.Fatalf("got err %v, want disappeared error", err)
		}
	})

	t.Run("forbidden on mirror patch", func(t *testing.T) {
		srv := newFakeSecretServer(t)
		srv.put("storage", "polaris-db-password", "new-password-1234567890123456789")
		srv.put("compute", "polaris-db-password", "old-password-1234567890123456789")
		srv.failOn["PATCH:compute/polaris-db-password"] = http.StatusForbidden
		_, err := EnsureRoleSecrets(t.Context(), srv.client(t), RoleSecretsConfig{
			Namespace:       "storage",
			SecretNames:     []string{"polaris-db-password"},
			MirrorNamespace: "compute",
			MirrorNames:     []string{"polaris-db-password"},
		})
		if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
			t.Fatalf("got err %v, want HTTP 403", err)
		}
	})

	t.Run("empty service account token", func(t *testing.T) {
		srv := newFakeSecretServer(t)
		emptyTok := filepath.Join(t.TempDir(), "empty-token")
		if err := os.WriteFile(emptyTok, []byte("   \n"), 0o600); err != nil {
			t.Fatal(err)
		}
		client, err := NewSecretsClient(KubeClientConfig{
			APIServer: srv.server.URL,
			CAFile:    srv.caFile,
			TokenFile: emptyTok,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := EnsureRoleSecrets(t.Context(), client, RoleSecretsConfig{
			Namespace:   "storage",
			SecretNames: []string{"polaris-db-password"},
		}); err == nil || !strings.Contains(err.Error(), "token is empty") {
			t.Fatalf("got err %v, want empty token error", err)
		}
	})

	t.Run("missing service account token file", func(t *testing.T) {
		srv := newFakeSecretServer(t)
		client, err := NewSecretsClient(KubeClientConfig{
			APIServer: srv.server.URL,
			CAFile:    srv.caFile,
			TokenFile: filepath.Join(t.TempDir(), "missing"),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := EnsureRoleSecrets(t.Context(), client, RoleSecretsConfig{
			Namespace:   "storage",
			SecretNames: []string{"polaris-db-password"},
		}); err == nil {
			t.Fatal("expected error for missing token file")
		}
	})
}
