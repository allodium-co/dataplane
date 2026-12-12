package issuer

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeSecretsAPI struct {
	mu      sync.Mutex
	secrets map[string]k8sSecretObject
}

func newFakeSecretsAPI(t *testing.T) (*fakeSecretsAPI, *httptest.Server) {
	t.Helper()
	api := &fakeSecretsAPI{secrets: map[string]k8sSecretObject{}}
	srv := httptest.NewTLSServer(http.HandlerFunc(api.serve))
	t.Cleanup(srv.Close)
	return api, srv
}

func (f *fakeSecretsAPI) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer test-sa-token" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/"), "/")
	if len(parts) < 2 || parts[1] != "secrets" {
		http.NotFound(w, r)
		return
	}
	ns := parts[0]
	if len(parts) == 2 && r.Method == http.MethodPost {
		var sec k8sSecretObject
		if err := json.NewDecoder(r.Body).Decode(&sec); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		key := ns + "/" + sec.Metadata.Name
		if _, exists := f.secrets[key]; exists {
			http.Error(w, "conflict", http.StatusConflict)
			return
		}
		f.secrets[key] = sec
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(sec)
		return
	}
	if len(parts) != 3 {
		http.NotFound(w, r)
		return
	}
	key := ns + "/" + parts[2]
	switch r.Method {
	case http.MethodGet:
		sec, ok := f.secrets[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(sec)
	case http.MethodPatch:
		sec, ok := f.secrets[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		var patch struct {
			Data map[string]string `json:"data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			http.Error(w, "bad patch", http.StatusBadRequest)
			return
		}
		if sec.Data == nil {
			sec.Data = map[string]string{}
		}
		for k, v := range patch.Data {
			sec.Data[k] = v
		}
		f.secrets[key] = sec
		_ = json.NewEncoder(w).Encode(sec)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func TestEnsureServiceAccountSecretsLifecycle(t *testing.T) {
	api, srv := newFakeSecretsAPI(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("test-sa-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := NewKubeSecretsClient(KubeSecretsConfig{
		APIServer:  srv.URL,
		TokenFile:  tokenFile,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewKubeSecretsClient: %v", err)
	}
	res, err := EnsureServiceAccountSecrets(context.Background(), client, ServiceAccountInitConfig{
		Namespace:  "tenant-issuer",
		SecretName: defaultServiceAccountsSecretName,
		Desired: map[string]DesiredServiceAccount{
			"svc-dbt": {Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("first reconcile: %v", err)
	}
	if res.Created != 1 || res.Kept != 0 || res.Removed != 0 {
		t.Fatalf("first res = %+v, want {1 0 0}", res)
	}
	boot := api.secrets["tenant-issuer/"+BootstrapSecretName("svc-dbt")]
	plainBytes, err := base64.StdEncoding.DecodeString(boot.Data["secret"])
	if err != nil || !ValidServiceAccountSecret(string(plainBytes)) {
		t.Fatalf("bootstrap secret invalid: err=%v", err)
	}
	accountsRaw, err := base64.StdEncoding.DecodeString(api.secrets["tenant-issuer/issuer-service-accounts"].Data[serviceAccountsSecretDataKey])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(accountsRaw), string(plainBytes)) {
		t.Fatalf("accounts secret must never contain plaintext secret")
	}
	delete(api.secrets, "tenant-issuer/"+BootstrapSecretName("svc-dbt"))

	res2, err := EnsureServiceAccountSecrets(context.Background(), client, ServiceAccountInitConfig{
		Namespace:  "tenant-issuer",
		SecretName: defaultServiceAccountsSecretName,
		Desired: map[string]DesiredServiceAccount{
			"svc-dbt": {Enabled: false, ExpiresAt: "2027-01-01T00:00:00Z"},
		},
	})
	if err != nil {
		t.Fatalf("second reconcile: %v", err)
	}
	if res2.Created != 0 || res2.Kept != 1 || res2.Removed != 0 {
		t.Fatalf("second res = %+v, want {0 1 0}", res2)
	}
	if _, recreated := api.secrets["tenant-issuer/"+BootstrapSecretName("svc-dbt")]; recreated {
		t.Fatalf("bootstrap secret must not be recreated for existing account")
	}
	updatedRaw, _ := base64.StdEncoding.DecodeString(api.secrets["tenant-issuer/issuer-service-accounts"].Data[serviceAccountsSecretDataKey])
	compiled, err := parseServiceAccountsFile(updatedRaw)
	if err != nil {
		t.Fatalf("parse updated accounts: %v", err)
	}
	if compiled["svc-dbt"].enabled {
		t.Fatalf("expected svc-dbt enabled=false after update")
	}
	if !compiled["svc-dbt"].secrets[0].matches(string(plainBytes)) {
		t.Fatalf("existing secret hash was not preserved across update")
	}
	if compiled["svc-dbt"].expiresAt != time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) {
		t.Fatalf("unexpected expiresAt: %v", compiled["svc-dbt"].expiresAt)
	}

	res3, err := EnsureServiceAccountSecrets(context.Background(), client, ServiceAccountInitConfig{
		Namespace:  "tenant-issuer",
		SecretName: defaultServiceAccountsSecretName,
		Desired:    map[string]DesiredServiceAccount{},
	})
	if err != nil {
		t.Fatalf("removal reconcile: %v", err)
	}
	if res3.Removed != 1 {
		t.Fatalf("removal res = %+v, want Removed=1", res3)
	}

	api.secrets["tenant-issuer/"+BootstrapSecretName("svc-dbt")] = k8sSecretObject{
		APIVersion: "v1",
		Kind:       "Secret",
		Metadata:   k8sSecretMetadata{Name: BootstrapSecretName("svc-dbt"), Namespace: "tenant-issuer"},
		Data: map[string]string{
			"client_id": base64.StdEncoding.EncodeToString([]byte("svc-dbt")),
			"secret":    base64.StdEncoding.EncodeToString([]byte("stale-secret")),
		},
	}
	res4, err := EnsureServiceAccountSecrets(context.Background(), client, ServiceAccountInitConfig{
		Namespace:  "tenant-issuer",
		SecretName: defaultServiceAccountsSecretName,
		Desired: map[string]DesiredServiceAccount{
			"svc-dbt": {Enabled: true},
		},
	})
	if err != nil || res4.Created != 1 {
		t.Fatalf("re-add over stale bootstrap secret = (%+v, %v), want Created=1", res4, err)
	}
	refreshedBoot := api.secrets["tenant-issuer/"+BootstrapSecretName("svc-dbt")]
	refreshedPlain, err := base64.StdEncoding.DecodeString(refreshedBoot.Data["secret"])
	if err != nil || !ValidServiceAccountSecret(string(refreshedPlain)) {
		t.Fatalf("refreshed bootstrap secret invalid: %v", err)
	}
	refreshedAccRaw, err := base64.StdEncoding.DecodeString(api.secrets["tenant-issuer/"+defaultServiceAccountsSecretName].Data[serviceAccountsSecretDataKey])
	if err != nil {
		t.Fatal(err)
	}
	refreshedCompiled, err := parseServiceAccountsFile(refreshedAccRaw)
	if err != nil {
		t.Fatal(err)
	}
	if !refreshedCompiled["svc-dbt"].secrets[0].matches(string(refreshedPlain)) {
		t.Fatalf("re-added secret hash does not match patched bootstrap secret")
	}
}

func TestInitServiceAccountsValidationAndHelpers(t *testing.T) {
	if _, err := inClusterAPIServer(func(string) string { return "" }); err == nil {
		t.Fatal("expected error for missing KUBERNETES_SERVICE_HOST")
	}
	if _, err := inClusterAPIServer(func(k string) string {
		if k == "KUBERNETES_SERVICE_HOST" {
			return "10.96.0.1"
		}
		return "99999"
	}); err == nil {
		t.Fatal("expected error for invalid port")
	}
	addr, err := inClusterAPIServer(func(k string) string {
		if k == "KUBERNETES_SERVICE_HOST" {
			return "10.96.0.1"
		}
		return "443"
	})
	if err != nil || addr != "https://10.96.0.1:443" {
		t.Fatalf("inClusterAPIServer = (%q, %v)", addr, err)
	}
	if _, err := NewKubeSecretsClient(KubeSecretsConfig{APIServer: "http://bad", TokenFile: "/t"}); err == nil {
		t.Fatal("expected error for non-https API server")
	}
	if _, err := NewKubeSecretsClient(KubeSecretsConfig{APIServer: "https://10.0.0.1:443"}); err == nil {
		t.Fatal("expected error for missing TokenFile")
	}
	if _, err := NewKubeSecretsClient(KubeSecretsConfig{APIServer: "https://10.0.0.1:443", TokenFile: "/t"}); err == nil {
		t.Fatal("expected error for missing CAFile")
	}
	if _, err := decodeDesiredServiceAccounts(`{"bad":`); err == nil {
		t.Fatal("expected decode error")
	}
	empty, err := decodeDesiredServiceAccounts("")
	if err != nil || len(empty) != 0 {
		t.Fatalf("decode empty = (%v, %v)", empty, err)
	}
	if code := InitServiceAccountsMain(context.Background(), []string{"--bad-flag"}, func(string) string { return "" }); code != 2 {
		t.Fatalf("bad flag code = %d, want 2", code)
	}
	if code := InitServiceAccountsMain(context.Background(), []string{"--spec", "{bad"}, func(string) string { return "" }); code != 2 {
		t.Fatalf("bad spec code = %d, want 2", code)
	}
	if code := InitServiceAccountsMain(context.Background(), []string{"--namespace", "ns"}, func(string) string { return "" }); code != 1 {
		t.Fatalf("missing cluster env code = %d, want 1", code)
	}

	dir := t.TempDir()
	if _, err := newKubeHTTPClient(filepath.Join(dir, "missing.crt")); err == nil {
		t.Fatal("expected error for missing CA file")
	}
	badCA := filepath.Join(dir, "bad.crt")
	if err := os.WriteFile(badCA, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newKubeHTTPClient(badCA); err == nil {
		t.Fatal("expected error for invalid PEM CA file")
	}

	_, srv := newFakeSecretsAPI(t)
	goodCA := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(goodCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newKubeHTTPClient(goodCA); err != nil {
		t.Fatalf("valid CA file: %v", err)
	}

	tokFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokFile, []byte("test-sa-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	parsedURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"KUBERNETES_SERVICE_HOST": parsedURL.Hostname(),
		"KUBERNETES_SERVICE_PORT": parsedURL.Port(),
	}
	getenv := func(k string) string { return env[k] }
	if code := InitServiceAccountsMain(context.Background(), []string{"--namespace", "tenant-issuer", "--ca-file", badCA, "--token-file", tokFile}, getenv); code != 1 {
		t.Fatalf("bad CA code = %d, want 1", code)
	}
	if code := InitServiceAccountsMain(context.Background(), []string{"--namespace", "", "--ca-file", goodCA, "--token-file", tokFile}, getenv); code != 1 {
		t.Fatalf("empty namespace code = %d, want 1", code)
	}
	if code := InitServiceAccountsMain(context.Background(), []string{"--namespace", "tenant-issuer", "--secret", "", "--ca-file", goodCA, "--token-file", tokFile}, getenv); code != 1 {
		t.Fatalf("empty secret name code = %d, want 1", code)
	}
	if code := InitServiceAccountsMain(context.Background(), []string{"--namespace", "tenant-issuer", "--ca-file", goodCA, "--token-file", tokFile, "--spec", `{"bad-id":{"enabled":true}}`}, getenv); code != 1 {
		t.Fatalf("invalid client id code = %d, want 1", code)
	}
	if code := InitServiceAccountsMain(context.Background(), []string{"--namespace", "tenant-issuer", "--ca-file", goodCA, "--token-file", tokFile, "--spec", `{"svc-dbt":{"enabled":true,"expires_at":"not-a-date"}}`}, getenv); code != 1 {
		t.Fatalf("invalid expires_at code = %d, want 1", code)
	}
	if code := InitServiceAccountsMain(context.Background(), []string{"--namespace", "tenant-issuer", "--ca-file", goodCA, "--token-file", tokFile, "--spec", `{"svc-dbt":{"enabled":true}}`}, getenv); code != 0 {
		t.Fatalf("valid init run code = %d, want 0", code)
	}
}
