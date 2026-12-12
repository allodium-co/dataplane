package issuer

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeInitSecretStore struct {
	secrets      map[string]SecretRecord
	getErr       map[string]error
	createErr    map[string]error
	patchErr     map[string]error
	conflictOnce map[string]SecretRecord
	createCalls  int
	patchCalls   int
}

func newFakeInitSecretStore() *fakeInitSecretStore {
	return &fakeInitSecretStore{
		secrets:      map[string]SecretRecord{},
		getErr:       map[string]error{},
		createErr:    map[string]error{},
		patchErr:     map[string]error{},
		conflictOnce: map[string]SecretRecord{},
	}
}

func secretKey(ns, name string) string {
	return ns + "/" + name
}

func (f *fakeInitSecretStore) GetSecret(_ context.Context, ns, name string) (SecretRecord, error) {
	k := secretKey(ns, name)
	if err, ok := f.getErr[k]; ok {
		return SecretRecord{}, err
	}
	rec, ok := f.secrets[k]
	if !ok {
		return SecretRecord{}, ErrSecretNotFound
	}
	return cloneInitSecretRecord(rec), nil
}

func (f *fakeInitSecretStore) CreateSecret(_ context.Context, rec SecretRecord) (SecretRecord, error) {
	f.createCalls++
	k := secretKey(rec.Namespace, rec.Name)
	if err, ok := f.createErr[k]; ok {
		return SecretRecord{}, err
	}
	if winner, ok := f.conflictOnce[k]; ok {
		delete(f.conflictOnce, k)
		f.secrets[k] = cloneInitSecretRecord(winner)
		return SecretRecord{}, ErrSecretConflict
	}
	if _, exists := f.secrets[k]; exists {
		return SecretRecord{}, ErrSecretConflict
	}
	stored := cloneInitSecretRecord(rec)
	f.secrets[k] = stored
	return cloneInitSecretRecord(stored), nil
}

func (f *fakeInitSecretStore) PatchSecretData(_ context.Context, ns, name string, data map[string][]byte) error {
	f.patchCalls++
	k := secretKey(ns, name)
	if err, ok := f.patchErr[k]; ok {
		return err
	}
	rec, ok := f.secrets[k]
	if !ok {
		return ErrSecretNotFound
	}
	if rec.Data == nil {
		rec.Data = map[string][]byte{}
	}
	for dk, dv := range data {
		rec.Data[dk] = bytes.Clone(dv)
	}
	f.secrets[k] = rec
	return nil
}

func cloneInitSecretRecord(rec SecretRecord) SecretRecord {
	out := rec
	out.Labels = maps.Clone(rec.Labels)
	out.Annotations = maps.Clone(rec.Annotations)
	if rec.Data != nil {
		out.Data = make(map[string][]byte, len(rec.Data))
		for k, v := range rec.Data {
			out.Data[k] = bytes.Clone(v)
		}
	}
	return out
}

func fixedNow() time.Time {
	return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
}

func verifyTLSBundleForDNS(t *testing.T, rec SecretRecord, expectedDNS []string, at time.Time) {
	t.Helper()
	if rec.Type != tlsSecretType {
		t.Fatalf("secret type = %q, want %q", rec.Type, tlsSecretType)
	}
	pair, err := tls.X509KeyPair(rec.Data["tls.crt"], rec.Data["tls.key"])
	if err != nil {
		t.Fatalf("load tls keypair: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(rec.Data["ca.crt"]) {
		t.Fatal("ca.crt contains no PEM certificate")
	}
	for _, host := range expectedDNS {
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:     host,
			Roots:       caPool,
			CurrentTime: at,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			t.Fatalf("verify leaf for %q: %v", host, err)
		}
	}
	if bytes.Contains(rec.Data["ca.crt"], []byte("PRIVATE KEY")) {
		t.Fatal("ca.crt must not contain any private key")
	}
}

func TestEnsureTLSSecretCreatesAndMirrorsPublicCAOnly(t *testing.T) {
	store := newFakeInitSecretStore()
	cfg := TLSSecretInitConfig{
		Namespace:        "tenant-acme-issuer",
		SecretName:       DefaultJWKSTLSSecretName,
		AdoptSecret:      LegacyJWKSTLSSecretName,
		ServiceName:      DefaultJWKSServiceName,
		CACommonName:     DefaultJWKSCACommonName,
		MirrorNamespaces: []string{"tenant-acme-compute", "tenant-acme-storage"},
		CASecretName:     DefaultJWKSCASecretName,
		Now:              fixedNow,
	}

	res, err := EnsureTLSSecret(t.Context(), store, cfg)
	if err != nil {
		t.Fatalf("EnsureTLSSecret: %v", err)
	}
	if res.Action != "created" || res.Mirrored != 2 || res.MirrorKept != 0 || res.MirrorSynced != 0 {
		t.Fatalf("unexpected result: %+v", res)
	}

	src := store.secrets["tenant-acme-issuer/"+DefaultJWKSTLSSecretName]
	verifyTLSBundleForDNS(t, src, []string{
		"issuer-jwks",
		"issuer-jwks.tenant-acme-issuer",
		"issuer-jwks.tenant-acme-issuer.svc",
		"issuer-jwks.tenant-acme-issuer.svc.cluster.local",
	}, fixedNow())
	if src.Annotations[tlsNotAfterAnnotation] != fixedNow().Add(tlsCertLifetime).Format(time.RFC3339) {
		t.Fatalf("not-after annotation = %q", src.Annotations[tlsNotAfterAnnotation])
	}

	for _, ns := range cfg.MirrorNamespaces {
		mirror := store.secrets[ns+"/"+DefaultJWKSCASecretName]
		if mirror.Type != "Opaque" {
			t.Fatalf("mirror %s type = %q, want Opaque", ns, mirror.Type)
		}
		if len(mirror.Data) != 1 || !bytes.Equal(mirror.Data["ca.crt"], src.Data["ca.crt"]) {
			t.Fatalf("mirror %s data mismatch or extra keys: %v", ns, mirror.Data)
		}
		if _, hasKey := mirror.Data["tls.key"]; hasKey {
			t.Fatalf("mirror %s must never hold tls.key", ns)
		}
	}

	res2, err := EnsureTLSSecret(t.Context(), store, cfg)
	if err != nil {
		t.Fatalf("second EnsureTLSSecret: %v", err)
	}
	if res2.Action != "kept" || res2.Mirrored != 0 || res2.MirrorKept != 2 || res2.MirrorSynced != 0 {
		t.Fatalf("second run unexpected result: %+v", res2)
	}
	after := store.secrets["tenant-acme-issuer/"+DefaultJWKSTLSSecretName]
	if !bytes.Equal(after.Data["tls.crt"], src.Data["tls.crt"]) || !bytes.Equal(after.Data["tls.key"], src.Data["tls.key"]) {
		t.Fatal("existing TLS Secret was modified on second run")
	}
}

func TestEnsureTLSSecretAdoptsLegacyAndSyncsDriftedMirror(t *testing.T) {
	store := newFakeInitSecretStore()
	mat, err := generatePrivateCAAndLeaf("issuer-jwks-ca", "issuer-jwks", serviceDNSNames("issuer-jwks", "tenant-acme-issuer"), fixedNow())
	if err != nil {
		t.Fatalf("generate material: %v", err)
	}
	store.secrets["tenant-acme-issuer/"+LegacyJWKSTLSSecretName] = SecretRecord{
		Name:      LegacyJWKSTLSSecretName,
		Namespace: "tenant-acme-issuer",
		Type:      tlsSecretType,
		Data: map[string][]byte{
			"ca.crt":  mat.CACrt,
			"tls.crt": mat.TLSCrt,
			"tls.key": mat.TLSKey,
		},
	}
	store.secrets["tenant-acme-compute/"+DefaultJWKSCASecretName] = SecretRecord{
		Name:      DefaultJWKSCASecretName,
		Namespace: "tenant-acme-compute",
		Type:      "Opaque",
		Data:      map[string][]byte{"ca.crt": []byte("stale-ca")},
	}

	cfg := TLSSecretInitConfig{
		Namespace:        "tenant-acme-issuer",
		SecretName:       DefaultJWKSTLSSecretName,
		AdoptSecret:      LegacyJWKSTLSSecretName,
		ServiceName:      DefaultJWKSServiceName,
		CACommonName:     DefaultJWKSCACommonName,
		MirrorNamespaces: []string{"tenant-acme-compute", "tenant-acme-storage"},
		CASecretName:     DefaultJWKSCASecretName,
	}
	res, err := EnsureTLSSecret(t.Context(), store, cfg)
	if err != nil {
		t.Fatalf("EnsureTLSSecret adopt: %v", err)
	}
	if res.Action != "adopted" || res.Mirrored != 1 || res.MirrorSynced != 1 || res.MirrorKept != 0 {
		t.Fatalf("unexpected adopt result: %+v", res)
	}
	adopted := store.secrets["tenant-acme-issuer/"+DefaultJWKSTLSSecretName]
	if !bytes.Equal(adopted.Data["tls.crt"], mat.TLSCrt) || !bytes.Equal(adopted.Data["tls.key"], mat.TLSKey) {
		t.Fatal("adopted TLS Secret did not match legacy Secret verbatim")
	}
	if adopted.Annotations[tlsNotAfterAnnotation] != mat.NotAfter {
		t.Fatalf("derived not-after = %q, want %q", adopted.Annotations[tlsNotAfterAnnotation], mat.NotAfter)
	}
	if !bytes.Equal(store.secrets["tenant-acme-compute/"+DefaultJWKSCASecretName].Data["ca.crt"], mat.CACrt) {
		t.Fatal("drifted compute mirror was not synced")
	}
	if !bytes.Equal(store.secrets["tenant-acme-storage/"+DefaultJWKSCASecretName].Data["ca.crt"], mat.CACrt) {
		t.Fatal("missing storage mirror was not created")
	}
}

func TestEnsureTLSSecretHandlesCreateConflicts(t *testing.T) {
	store := newFakeInitSecretStore()
	mat, err := generatePrivateCAAndLeaf("issuer-jwks-ca", "issuer-jwks", serviceDNSNames("issuer-jwks", "tenant-acme-issuer"), fixedNow())
	if err != nil {
		t.Fatalf("generate material: %v", err)
	}
	store.conflictOnce["tenant-acme-issuer/"+DefaultJWKSTLSSecretName] = SecretRecord{
		Name:      DefaultJWKSTLSSecretName,
		Namespace: "tenant-acme-issuer",
		Type:      tlsSecretType,
		Data:      map[string][]byte{"ca.crt": mat.CACrt, "tls.crt": mat.TLSCrt, "tls.key": mat.TLSKey},
	}
	store.conflictOnce["tenant-acme-compute/"+DefaultJWKSCASecretName] = SecretRecord{
		Name:      DefaultJWKSCASecretName,
		Namespace: "tenant-acme-compute",
		Type:      "Opaque",
		Data:      map[string][]byte{"ca.crt": mat.CACrt},
	}
	store.conflictOnce["tenant-acme-storage/"+DefaultJWKSCASecretName] = SecretRecord{
		Name:      DefaultJWKSCASecretName,
		Namespace: "tenant-acme-storage",
		Type:      "Opaque",
		Data:      map[string][]byte{"ca.crt": []byte("stale")},
	}

	cfg := TLSSecretInitConfig{
		Namespace:        "tenant-acme-issuer",
		SecretName:       DefaultJWKSTLSSecretName,
		ServiceName:      DefaultJWKSServiceName,
		CACommonName:     DefaultJWKSCACommonName,
		MirrorNamespaces: []string{"tenant-acme-compute", "tenant-acme-storage"},
		CASecretName:     DefaultJWKSCASecretName,
	}
	res, err := EnsureTLSSecret(t.Context(), store, cfg)
	if err != nil {
		t.Fatalf("EnsureTLSSecret conflict: %v", err)
	}
	if res.Action != "kept" || res.MirrorKept != 1 || res.MirrorSynced != 1 {
		t.Fatalf("unexpected conflict result: %+v", res)
	}
	if !bytes.Equal(store.secrets["tenant-acme-storage/"+DefaultJWKSCASecretName].Data["ca.crt"], mat.CACrt) {
		t.Fatal("conflicted stale mirror was not synced")
	}
}

func TestEnsureTLSSecretValidationAndErrors(t *testing.T) {
	cases := []struct {
		name string
		cfg  TLSSecretInitConfig
	}{
		{"empty namespace", TLSSecretInitConfig{SecretName: "s", ServiceName: "svc", CACommonName: "ca"}},
		{"empty secret", TLSSecretInitConfig{Namespace: "ns", ServiceName: "svc", CACommonName: "ca"}},
		{"empty service", TLSSecretInitConfig{Namespace: "ns", SecretName: "s", CACommonName: "ca"}},
		{"empty ca cn", TLSSecretInitConfig{Namespace: "ns", SecretName: "s", ServiceName: "svc"}},
		{"missing ca secret", TLSSecretInitConfig{Namespace: "ns", SecretName: "s", ServiceName: "svc", CACommonName: "ca", MirrorNamespaces: []string{"other"}}},
		{"empty mirror ns", TLSSecretInitConfig{Namespace: "ns", SecretName: "s", ServiceName: "svc", CACommonName: "ca", MirrorNamespaces: []string{""}, CASecretName: "ca"}},
		{"same mirror ns", TLSSecretInitConfig{Namespace: "ns", SecretName: "s", ServiceName: "svc", CACommonName: "ca", MirrorNamespaces: []string{"ns"}, CASecretName: "ca"}},
		{"dup mirror ns", TLSSecretInitConfig{Namespace: "ns", SecretName: "s", ServiceName: "svc", CACommonName: "ca", MirrorNamespaces: []string{"a", "a"}, CASecretName: "ca"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := EnsureTLSSecret(t.Context(), newFakeInitSecretStore(), tc.cfg); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}

	store := newFakeInitSecretStore()
	store.secrets["ns/s"] = SecretRecord{Name: "s", Namespace: "ns", Data: map[string][]byte{"ca.crt": []byte("only-ca")}}
	if _, err := EnsureTLSSecret(t.Context(), store, TLSSecretInitConfig{Namespace: "ns", SecretName: "s", ServiceName: "svc", CACommonName: "ca"}); err == nil {
		t.Fatal("expected error for incomplete existing TLS secret")
	}

	store2 := newFakeInitSecretStore()
	store2.getErr["ns/s"] = errors.New("api down")
	if _, err := EnsureTLSSecret(t.Context(), store2, TLSSecretInitConfig{Namespace: "ns", SecretName: "s", ServiceName: "svc", CACommonName: "ca"}); err == nil {
		t.Fatal("expected error when get fails")
	}

	store3 := newFakeInitSecretStore()
	store3.createErr["ns/s"] = errors.New("forbidden")
	if _, err := EnsureTLSSecret(t.Context(), store3, TLSSecretInitConfig{Namespace: "ns", SecretName: "s", ServiceName: "svc", CACommonName: "ca"}); err == nil {
		t.Fatal("expected error when create fails")
	}
}

func TestEnsureValkeySecretsCreateKeepAdoptAndSkipPassword(t *testing.T) {
	store := newFakeInitSecretStore()
	cfg := ValkeySecretsInitConfig{
		Namespace:           "tenant-acme-issuer",
		PasswordSecretName:  DefaultValkeyPasswordSecretName,
		AdoptPasswordSecret: LegacyValkeyPasswordSecretName,
		TLSSecretName:       DefaultValkeyTLSSecretName,
		AdoptTLSSecret:      LegacyValkeyTLSSecretName,
		ServiceName:         DefaultValkeyServiceName,
		CACommonName:        DefaultValkeyCACommonName,
		Now:                 fixedNow,
	}

	res, err := EnsureValkeySecrets(t.Context(), store, cfg)
	if err != nil {
		t.Fatalf("EnsureValkeySecrets: %v", err)
	}
	if res.PasswordAction != "created" || res.TLSAction != "created" {
		t.Fatalf("unexpected result: %+v", res)
	}
	pw := store.secrets["tenant-acme-issuer/"+DefaultValkeyPasswordSecretName].Data["password"]
	if len(pw) != valkeyPasswordLength {
		t.Fatalf("password length = %d, want %d", len(pw), valkeyPasswordLength)
	}
	for _, b := range pw {
		if !strings.ContainsRune(valkeyPasswordAlphabet, rune(b)) {
			t.Fatalf("password contains non-alphanumeric char %q", b)
		}
	}
	tlsRec := store.secrets["tenant-acme-issuer/"+DefaultValkeyTLSSecretName]
	verifyTLSBundleForDNS(t, tlsRec, []string{
		"issuer-valkey",
		"issuer-valkey.tenant-acme-issuer",
		"issuer-valkey.tenant-acme-issuer.svc",
		"issuer-valkey.tenant-acme-issuer.svc.cluster.local",
	}, fixedNow())

	res2, err := EnsureValkeySecrets(t.Context(), store, cfg)
	if err != nil {
		t.Fatalf("second EnsureValkeySecrets: %v", err)
	}
	if res2.PasswordAction != "kept" || res2.TLSAction != "kept" {
		t.Fatalf("second run unexpected result: %+v", res2)
	}
	if !bytes.Equal(store.secrets["tenant-acme-issuer/"+DefaultValkeyPasswordSecretName].Data["password"], pw) {
		t.Fatal("existing Valkey password was modified")
	}

	adoptStore := newFakeInitSecretStore()
	adoptStore.secrets["tenant-acme-issuer/"+LegacyValkeyPasswordSecretName] = SecretRecord{
		Name:      LegacyValkeyPasswordSecretName,
		Namespace: "tenant-acme-issuer",
		Data:      map[string][]byte{"password": []byte("legacy-valkey-secret-value")},
	}
	res3, err := EnsureValkeySecrets(t.Context(), adoptStore, cfg)
	if err != nil {
		t.Fatalf("adopt EnsureValkeySecrets: %v", err)
	}
	if res3.PasswordAction != "adopted" || res3.TLSAction != "created" {
		t.Fatalf("unexpected adopt result: %+v", res3)
	}
	if got := string(adoptStore.secrets["tenant-acme-issuer/"+DefaultValkeyPasswordSecretName].Data["password"]); got != "legacy-valkey-secret-value" {
		t.Fatalf("adopted password = %q, want legacy-valkey-secret-value", got)
	}

	skipStore := newFakeInitSecretStore()
	skipCfg := cfg
	skipCfg.PasswordSecretName = ""
	res4, err := EnsureValkeySecrets(t.Context(), skipStore, skipCfg)
	if err != nil {
		t.Fatalf("skip password EnsureValkeySecrets: %v", err)
	}
	if res4.PasswordAction != "skipped" || res4.TLSAction != "created" {
		t.Fatalf("unexpected skip result: %+v", res4)
	}
	if _, exists := skipStore.secrets["tenant-acme-issuer/"+DefaultValkeyPasswordSecretName]; exists {
		t.Fatal("password secret must not be created when PasswordSecretName is empty")
	}
}

func TestEnsureValkeySecretsConflictAndErrors(t *testing.T) {
	if _, err := EnsureValkeySecrets(t.Context(), newFakeInitSecretStore(), ValkeySecretsInitConfig{}); err == nil {
		t.Fatal("expected error for empty namespace")
	}

	store := newFakeInitSecretStore()
	store.conflictOnce["ns/"+DefaultValkeyPasswordSecretName] = SecretRecord{
		Name:      DefaultValkeyPasswordSecretName,
		Namespace: "ns",
		Data:      map[string][]byte{"password": []byte("winner-pw")},
	}
	res, err := EnsureValkeySecrets(t.Context(), store, ValkeySecretsInitConfig{
		Namespace:          "ns",
		PasswordSecretName: DefaultValkeyPasswordSecretName,
		TLSSecretName:      DefaultValkeyTLSSecretName,
		ServiceName:        DefaultValkeyServiceName,
		CACommonName:       DefaultValkeyCACommonName,
	})
	if err != nil {
		t.Fatalf("conflict EnsureValkeySecrets: %v", err)
	}
	if res.PasswordAction != "kept" {
		t.Fatalf("password action = %q, want kept", res.PasswordAction)
	}

	badStore := newFakeInitSecretStore()
	badStore.secrets["ns/pw"] = SecretRecord{Name: "pw", Namespace: "ns", Data: map[string][]byte{}}
	if _, err := EnsureValkeySecrets(t.Context(), badStore, ValkeySecretsInitConfig{
		Namespace:          "ns",
		PasswordSecretName: "pw",
		TLSSecretName:      DefaultValkeyTLSSecretName,
		ServiceName:        DefaultValkeyServiceName,
		CACommonName:       DefaultValkeyCACommonName,
	}); err == nil {
		t.Fatal("expected error for existing password secret missing password key")
	}
}

func TestResolveNotAfterFallbacks(t *testing.T) {
	if got := resolveNotAfter(map[string]string{tlsNotAfterAnnotation: "2036-01-01T00:00:00Z"}, nil); got != "2036-01-01T00:00:00Z" {
		t.Fatalf("got %q", got)
	}
	if got := resolveNotAfter(nil, []byte("not-pem")); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
	badDER := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("corrupt")})
	if got := resolveNotAfter(nil, badDER); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
}

func TestKubeSecretsClientPatchAndCLISubcommands(t *testing.T) {
	secrets := map[string]k8sSecretObject{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/"), "/")
		if len(parts) < 2 || parts[1] != "secrets" {
			http.NotFound(w, r)
			return
		}
		ns := parts[0]
		switch r.Method {
		case http.MethodGet:
			rec, ok := secrets[ns+"/"+parts[2]]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(rec)
		case http.MethodPost:
			var rec k8sSecretObject
			if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			key := ns + "/" + rec.Metadata.Name
			if _, exists := secrets[key]; exists {
				http.Error(w, "exists", http.StatusConflict)
				return
			}
			secrets[key] = rec
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(rec)
		case http.MethodPatch:
			key := ns + "/" + parts[2]
			rec, ok := secrets[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			var patch struct {
				Data map[string]string `json:"data"`
			}
			if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if rec.Data == nil {
				rec.Data = map[string]string{}
			}
			maps.Copy(rec.Data, patch.Data)
			secrets[key] = rec
			_ = json.NewEncoder(w).Encode(rec)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	tokenFile := filepath.Join(dir, "token")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenFile, []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	envMap := map[string]string{
		"KUBERNETES_SERVICE_HOST": u.Hostname(),
		"KUBERNETES_SERVICE_PORT": u.Port(),
	}
	getenv := func(k string) string { return envMap[k] }

	var stdout, stderr bytes.Buffer
	code := RunCLIWithIO(t.Context(), []string{
		"init-jwks-tls",
		"--namespace", "tenant-acme-issuer",
		"--mirror-namespaces", "tenant-acme-compute,tenant-acme-storage",
		"--ca-file", caFile,
		"--token-file", tokenFile,
	}, getenv, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("init-jwks-tls exit = %d, stdout = %s, stderr = %s", code, stdout.String(), stderr.String())
	}

	tlsObj := secrets["tenant-acme-issuer/"+DefaultJWKSTLSSecretName]
	if tlsObj.Type != tlsSecretType {
		t.Fatalf("stored JWKS TLS type = %q, want %q", tlsObj.Type, tlsSecretType)
	}
	caRaw, err := base64.StdEncoding.DecodeString(tlsObj.Data["ca.crt"])
	if err != nil || len(caRaw) == 0 {
		t.Fatalf("decode stored ca.crt: %v", err)
	}

	secrets["tenant-acme-compute/"+DefaultJWKSCASecretName] = k8sSecretObject{
		Metadata: k8sSecretMetadata{Name: DefaultJWKSCASecretName, Namespace: "tenant-acme-compute"},
		Type:     "Opaque",
		Data:     map[string]string{"ca.crt": base64.StdEncoding.EncodeToString([]byte("drifted"))},
	}
	code = RunCLIWithIO(t.Context(), []string{
		"init-jwks-tls",
		"--namespace", "tenant-acme-issuer",
		"--mirror-namespaces", "tenant-acme-compute,tenant-acme-storage",
		"--ca-file", caFile,
		"--token-file", tokenFile,
	}, getenv, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("second init-jwks-tls exit = %d", code)
	}
	syncedRaw, _ := base64.StdEncoding.DecodeString(secrets["tenant-acme-compute/"+DefaultJWKSCASecretName].Data["ca.crt"])
	if !bytes.Equal(syncedRaw, caRaw) {
		t.Fatal("compute CA mirror was not patched back to source ca.crt")
	}

	code = RunCLIWithIO(t.Context(), []string{
		"init-valkey-secrets",
		"--namespace", "tenant-acme-issuer",
		"--password-secret", DefaultValkeyPasswordSecretName,
		"--ca-file", caFile,
		"--token-file", tokenFile,
	}, getenv, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("init-valkey-secrets exit = %d", code)
	}
	if _, ok := secrets["tenant-acme-issuer/"+DefaultValkeyPasswordSecretName]; !ok {
		t.Fatal("valkey password secret not created")
	}
	if secrets["tenant-acme-issuer/"+DefaultValkeyTLSSecretName].Type != tlsSecretType {
		t.Fatal("valkey TLS secret not created as kubernetes.io/tls")
	}

	if got := InitJWKSTLSMain(t.Context(), []string{"--bad-flag"}, getenv); got != 2 {
		t.Fatalf("bad flag exit = %d, want 2", got)
	}
	if got := InitValkeySecretsMain(t.Context(), []string{"--bad-flag"}, getenv); got != 2 {
		t.Fatalf("bad flag exit = %d, want 2", got)
	}
	if got := InitJWKSTLSMain(t.Context(), []string{"--namespace", "ns"}, func(string) string { return "" }); got != 1 {
		t.Fatalf("missing cluster env exit = %d, want 1", got)
	}
	if got := InitValkeySecretsMain(t.Context(), []string{"--namespace", "ns"}, func(string) string { return "" }); got != 1 {
		t.Fatalf("missing cluster env exit = %d, want 1", got)
	}
	if got := runInitJWKSTLSWithStore(t.Context(), newFakeInitSecretStore(), TLSSecretInitConfig{}); got != 1 {
		t.Fatalf("invalid config exit = %d, want 1", got)
	}
	if got := runInitValkeySecretsWithStore(t.Context(), newFakeInitSecretStore(), ValkeySecretsInitConfig{}); got != 1 {
		t.Fatalf("invalid config exit = %d, want 1", got)
	}
}
