package symptom

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	jose "github.com/go-jose/go-jose/v4"

	"github.com/allodium-co/contract/agentpb"
	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/issuer"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/signing"
)

const (
	saClientID        = "svc-dbt"
	saWarehouseHost   = "wh-orders." + saWarehouseDomain
	saClientIP        = "198.51.100.23"
	saRevocationBound = 5 * time.Second
)

func TestDataPlaneIssuerMintsAndEnforcesServiceAccountTokens(t *testing.T) {
	dbtSecret, dbtHash := mustMakeServiceAccountSecret(t)
	unmappedSecret, unmappedHash := mustMakeServiceAccountSecret(t)
	disabledSecret, disabledHash := mustMakeServiceAccountSecret(t)
	expiredSecret, expiredHash := mustMakeServiceAccountSecret(t)
	wrongSecret, _ := mustMakeServiceAccountSecret(t)

	initialMapping := issuer.MappingConfig{
		ServiceAccounts: map[string]issuer.ServiceAccountBinding{
			saClientID:     {Groups: []string{"analysts", "dbt-jobs"}, AllodiumRoles: []string{"compute:user"}},
			"svc-disabled": {Groups: []string{"analysts"}, AllodiumRoles: []string{"compute:user"}},
			"svc-expired":  {Groups: []string{"analysts"}, AllodiumRoles: []string{"compute:user"}},
		},
	}
	initialAccounts := issuer.ServiceAccountsFile{
		Accounts: map[string]issuer.StoredServiceAccount{
			saClientID:     {Enabled: true, Secrets: []issuer.ServiceAccountSecretHash{dbtHash}},
			"svc-unmapped": {Enabled: true, Secrets: []issuer.ServiceAccountSecretHash{unmappedHash}},
			"svc-disabled": {Enabled: false, Secrets: []issuer.ServiceAccountSecretHash{disabledHash}},
			"svc-expired":  {Enabled: true, ExpiresAt: time.Now().Add(-time.Minute).UTC().Format(time.RFC3339), Secrets: []issuer.ServiceAccountSecretHash{expiredHash}},
		},
	}

	d := startServiceAccountDataPlane(t, initialMapping, initialAccounts)
	ctx := timeout(t, 3*time.Minute)
	a, b := d.startReplica(t, "a"), d.startReplica(t, "b")

	phase(t, "mapped service account authenticates over Basic and gets exact mapped claims", func(t *testing.T) {
		for _, r := range []*saReplica{a, b} {
			code, headers := r.basic(t, saWarehouseHost, saClientID, dbtSecret)
			if code != typev3.StatusCode_OK {
				t.Fatalf("replica %s: Basic auth status = %d, want 200", r.name, code)
			}
			rawTok := strings.TrimPrefix(headers["authorization"], "Bearer ")
			if rawTok == "" || rawTok == headers["authorization"] {
				t.Fatalf("replica %s: missing Bearer token in forwarded headers", r.name)
			}
			verified, err := domain.VerifyMachineToken(rawTok, d.issuerRT.KeyRing.PublicJWKS(), domain.MachinePolicy{
				Issuer:    saIssuerURL,
				Audience:  saAudience,
				TokenAlgs: []string{signing.AlgES256},
			}, saClientID, time.Now())
			if err != nil {
				t.Fatalf("replica %s: forwarded token failed VerifyMachineToken: %v", r.name, err)
			}
			if verified.Subject != "sa:"+saClientID || verified.PreferredUsername != "service-account-"+saClientID {
				t.Fatalf("replica %s: sub=%q username=%q", r.name, verified.Subject, verified.PreferredUsername)
			}
			if !slices.Equal(verified.Groups, []string{"analysts", "dbt-jobs"}) {
				t.Fatalf("replica %s: groups = %v, want [analysts dbt-jobs]", r.name, verified.Groups)
			}
			if !slices.Equal(verified.Roles, []string{"compute:user"}) {
				t.Fatalf("replica %s: roles = %v, want [compute:user]", r.name, verified.Roles)
			}
		}
		if code, _ := a.basic(t, catalogHostName, saClientID, dbtSecret); code != typev3.StatusCode_Unauthorized {
			t.Fatalf("Basic auth on catalog host = %d, want 401", code)
		}
	})

	phase(t, "unmapped, disabled, expired, wrong-secret and realm-minted tokens are refused", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			clientID string
			secret   string
		}{
			{name: "unmapped", clientID: "svc-unmapped", secret: unmappedSecret},
			{name: "disabled", clientID: "svc-disabled", secret: disabledSecret},
			{name: "expired", clientID: "svc-expired", secret: expiredSecret},
			{name: "wrong secret", clientID: saClientID, secret: wrongSecret},
		} {
			if code, _ := a.basic(t, saWarehouseHost, tc.clientID, tc.secret); code != typev3.StatusCode_Unauthorized {
				t.Fatalf("%s: status = %d, want 401", tc.name, code)
			}
		}
		realmKey := newP256(t)
		realmTok := signJWT(t, jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: realmKey, KeyID: "realm-kid"}}, nil, map[string]any{
			"iss":                saIssuerURL,
			"sub":                "sa:" + saClientID,
			"aud":                saAudience,
			"typ":                "Bearer",
			"azp":                saClientID,
			"allodium_machine":   true,
			"preferred_username": "service-account-" + saClientID,
			"groups":             []string{"analysts"},
			"allodium_roles":     []string{"compute:user"},
			"iat":                time.Now().Unix(),
			"exp":                time.Now().Add(time.Hour).Unix(),
		})
		if _, err := domain.VerifyMachineToken(realmTok, d.issuerRT.KeyRing.PublicJWKS(), domain.MachinePolicy{
			Issuer:    saIssuerURL,
			Audience:  saAudience,
			TokenAlgs: []string{signing.AlgES256},
		}, saClientID, time.Now()); err == nil {
			t.Fatalf("realm-minted service-account token verified against data-plane issuer JWKS, want refusal")
		}
		if code, _ := a.check(t, saWarehouseHost, map[string]string{"authorization": "Bearer " + realmTok}); code != typev3.StatusCode_Unauthorized {
			t.Fatalf("realm-minted Bearer token at gateway = %d, want 401", code)
		}
	})

	phase(t, "service account pushed via ClusterSpec is ignored and no gateway keys are reported", func(t *testing.T) {
		cpSecret, err := clusterspec.NewServiceAccountSecret()
		if err != nil {
			t.Fatal(err)
		}
		slot, err := clusterspec.HashServiceAccountSecret(cpSecret)
		if err != nil {
			t.Fatal(err)
		}
		slot.NeverExpires = true
		cpAccount := clusterspec.ServiceAccountSpec{
			ClientID:    "svc-from-cp",
			DisplayName: "control plane account",
			Enabled:     true,
			Secrets:     []clusterspec.ServiceAccountSecret{slot},
		}
		desired := &clusterspec.ClusterSpec{ServiceAccounts: []clusterspec.ServiceAccountSpec{cpAccount}}
		if err := d.stream.SendDesired(desired); err != nil {
			t.Fatalf("SendDesired: %v", err)
		}
		waitForSpec(ctx, t, d.store, desired)
		if code, _ := a.basic(t, saWarehouseHost, "svc-from-cp", cpSecret); code != typev3.StatusCode_Unauthorized {
			t.Fatalf("ClusterSpec service account status = %d, want 401", code)
		}
		d.agent.Trigger()
		d.reconnect(ctx, t)
		soon, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		msg, err := d.cp.WaitFor(soon, func(m *agentpb.AgentMessage) bool {
			return m.Observed != nil
		})
		if err != nil {
			t.Fatalf("wait for observed status: %v", err)
		}
		if msg.Observed.GatewayKeys != nil {
			t.Fatalf("observed GatewayKeys = %+v, want nil", msg.Observed.GatewayKeys)
		}
		if len(msg.Observed.ServiceAccounts) != 0 {
			t.Fatalf("observed ServiceAccounts = %+v, want empty", msg.Observed.ServiceAccounts)
		}
	})

	phase(t, "issuer refuses machine-token requests without a valid gateway ServiceAccount token", func(t *testing.T) {
		payload := map[string]any{"client_id": saClientID, "client_secret": dbtSecret}
		for _, tc := range []struct {
			name  string
			token string
		}{
			{name: "missing header", token: ""},
			{name: "forged token", token: "not-a-k8s-token"},
			{name: "wrong service account", token: d.wrongSAToken},
			{name: "wrong audience", token: d.wrongAudToken},
		} {
			if st := d.postMachineToken(t, tc.token, payload); st != http.StatusUnauthorized {
				t.Fatalf("%s: POST /internal/machine-token = %d, want 401", tc.name, st)
			}
		}
	})

	phase(t, "disabling an account revokes cached tokens on every gateway replica", func(t *testing.T) {
		disabledAccounts := issuer.ServiceAccountsFile{
			Accounts: map[string]issuer.StoredServiceAccount{
				saClientID: {Enabled: false, Secrets: []issuer.ServiceAccountSecretHash{dbtHash}},
			},
		}
		sent := time.Now()
		d.writeAccounts(t, disabledAccounts)
		for _, r := range []*saReplica{a, b} {
			for {
				if code, _ := r.basic(t, saWarehouseHost, saClientID, dbtSecret); code == typev3.StatusCode_Unauthorized {
					break
				}
				if time.Since(sent) > saRevocationBound {
					t.Fatalf("replica %s still accepted disabled account after %s", r.name, saRevocationBound)
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
	})

	phase(t, "browser DPoP control on the same warehouse still succeeds", func(t *testing.T) {
		user := d.signBrowserDPoP(t)
		for _, r := range []*saReplica{a, b} {
			if code := r.dpop(t, user); code != typev3.StatusCode_OK {
				t.Fatalf("replica %s: browser DPoP = %d, want 200", r.name, code)
			}
		}
	})
}

func TestIssuerServiceAccountSecretInitAgainstEnvtest(t *testing.T) {
	ns := k8stest.Namespace(t)
	ctx := timeout(t, 60*time.Second)
	k8s := k8stest.Client(t)
	apiServer, caFile, tokenFile := k8stest.ServiceAccountAccess(t, ns, "issuer-service-accounts-init")
	rbacBase := "/apis/rbac.authorization.k8s.io/v1/namespaces/" + ns
	createObject(ctx, t, k8s, rbacBase+"/roles", map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
		"metadata": map[string]any{"name": "issuer-service-accounts-init"},
		"rules": []map[string]any{
			{"apiGroups": []string{""}, "resources": []string{"secrets"}, "verbs": []string{"create"}},
			{"apiGroups": []string{""}, "resources": []string{"secrets"}, "resourceNames": []string{"issuer-service-accounts"}, "verbs": []string{"get", "patch"}},
			{"apiGroups": []string{""}, "resources": []string{"secrets"}, "resourceNames": []string{issuer.BootstrapSecretName("svc-dbt")}, "verbs": []string{"patch"}},
		},
	})
	createObject(ctx, t, k8s, rbacBase+"/rolebindings", map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": map[string]any{"name": "issuer-service-accounts-init"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "issuer-service-accounts-init"},
		"subjects": []map[string]any{{"kind": "ServiceAccount", "name": "issuer-service-accounts-init", "namespace": ns}},
	})

	client, err := issuer.NewKubeSecretsClient(issuer.KubeSecretsConfig{
		APIServer: apiServer,
		CAFile:    caFile,
		TokenFile: tokenFile,
	})
	if err != nil {
		t.Fatalf("NewKubeSecretsClient: %v", err)
	}
	res, err := issuer.EnsureServiceAccountSecrets(ctx, client, issuer.ServiceAccountInitConfig{
		Namespace:  ns,
		SecretName: "issuer-service-accounts",
		Desired: map[string]issuer.DesiredServiceAccount{
			"svc-dbt": {Enabled: true, ExpiresAt: "2030-01-01T00:00:00Z"},
		},
	})
	if err != nil || res.Created != 1 {
		t.Fatalf("first EnsureServiceAccountSecrets = (%+v, %v), want Created=1", res, err)
	}
	bootRaw, st, err := k8s.Get(ctx, "/api/v1/namespaces/"+ns+"/secrets/"+issuer.BootstrapSecretName("svc-dbt"))
	if err != nil || st != http.StatusOK {
		t.Fatalf("get bootstrap secret: HTTP %d, %v", st, err)
	}
	var bootSec struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(bootRaw, &bootSec); err != nil {
		t.Fatal(err)
	}
	plainBytes, err := base64.StdEncoding.DecodeString(bootSec.Data["secret"])
	if err != nil || !issuer.ValidServiceAccountSecret(string(plainBytes)) {
		t.Fatalf("bootstrap secret malformed: %v", err)
	}
	if err := k8s.Delete(ctx, "/api/v1/namespaces/"+ns+"/secrets/"+issuer.BootstrapSecretName("svc-dbt")); err != nil {
		t.Fatalf("delete bootstrap secret: %v", err)
	}

	res2, err := issuer.EnsureServiceAccountSecrets(ctx, client, issuer.ServiceAccountInitConfig{
		Namespace:  ns,
		SecretName: "issuer-service-accounts",
		Desired: map[string]issuer.DesiredServiceAccount{
			"svc-dbt": {Enabled: true, ExpiresAt: "2031-01-01T00:00:00Z"},
		},
	})
	if err != nil || res2.Kept != 1 || res2.Created != 0 {
		t.Fatalf("second EnsureServiceAccountSecrets = (%+v, %v), want Kept=1", res2, err)
	}
	_, st, _ = k8s.Get(ctx, "/api/v1/namespaces/"+ns+"/secrets/"+issuer.BootstrapSecretName("svc-dbt"))
	if st != http.StatusNotFound {
		t.Fatalf("bootstrap secret recreated on second run: HTTP %d, want 404", st)
	}
	accRaw, st, err := k8s.Get(ctx, "/api/v1/namespaces/"+ns+"/secrets/issuer-service-accounts")
	if err != nil || st != http.StatusOK {
		t.Fatalf("get issuer-service-accounts: HTTP %d, %v", st, err)
	}
	if strings.Contains(string(accRaw), string(plainBytes)) {
		t.Fatalf("issuer-service-accounts contains plaintext secret")
	}

	if _, err := issuer.EnsureServiceAccountSecrets(ctx, client, issuer.ServiceAccountInitConfig{
		Namespace:  ns,
		SecretName: "issuer-service-accounts",
		Desired:    map[string]issuer.DesiredServiceAccount{},
	}); err != nil {
		t.Fatalf("remove svc-dbt: %v", err)
	}
	createObject(ctx, t, k8s, "/api/v1/namespaces/"+ns+"/secrets", map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]any{"name": issuer.BootstrapSecretName("svc-dbt")},
		"data": map[string]string{
			"client_id": base64.StdEncoding.EncodeToString([]byte("svc-dbt")),
			"secret":    base64.StdEncoding.EncodeToString([]byte("stale-leftover-secret")),
		},
	})
	res3, err := issuer.EnsureServiceAccountSecrets(ctx, client, issuer.ServiceAccountInitConfig{
		Namespace:  ns,
		SecretName: "issuer-service-accounts",
		Desired: map[string]issuer.DesiredServiceAccount{
			"svc-dbt": {Enabled: true, ExpiresAt: "2032-01-01T00:00:00Z"},
		},
	})
	if err != nil || res3.Created != 1 {
		t.Fatalf("re-add over existing bootstrap secret = (%+v, %v), want Created=1", res3, err)
	}
	bootRaw2, st, err := k8s.Get(ctx, "/api/v1/namespaces/"+ns+"/secrets/"+issuer.BootstrapSecretName("svc-dbt"))
	if err != nil || st != http.StatusOK {
		t.Fatalf("get refreshed bootstrap secret: HTTP %d, %v", st, err)
	}
	var bootSec2 struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(bootRaw2, &bootSec2); err != nil {
		t.Fatal(err)
	}
	plain2, err := base64.StdEncoding.DecodeString(bootSec2.Data["secret"])
	if err != nil || !issuer.ValidServiceAccountSecret(string(plain2)) || string(plain2) == string(plainBytes) {
		t.Fatalf("refreshed bootstrap secret invalid or unchanged: %v", err)
	}
	accRaw2, st, err := k8s.Get(ctx, "/api/v1/namespaces/"+ns+"/secrets/issuer-service-accounts")
	if err != nil || st != http.StatusOK {
		t.Fatalf("get refreshed issuer-service-accounts: HTTP %d, %v", st, err)
	}
	var accSec2 struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(accRaw2, &accSec2); err != nil {
		t.Fatal(err)
	}
	accJSON2, err := base64.StdEncoding.DecodeString(accSec2.Data["accounts.json"])
	if err != nil {
		t.Fatal(err)
	}
	accPath := filepath.Join(t.TempDir(), "accounts.json")
	if err := os.WriteFile(accPath, accJSON2, 0o600); err != nil {
		t.Fatal(err)
	}
	store2, err := issuer.LoadFileServiceAccountStore(accPath, nil)
	if err != nil {
		t.Fatalf("LoadFileServiceAccountStore: %v", err)
	}
	if err := store2.Verify(ctx, "svc-dbt", string(plain2), time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("refreshed hash did not match patched bootstrap secret: %v", err)
	}
}

func phase(t *testing.T, name string, f func(t *testing.T)) {
	t.Helper()
	if !t.Run(name, f) {
		t.FailNow()
	}
}

func mustMakeServiceAccountSecret(t *testing.T) (string, issuer.ServiceAccountSecretHash) {
	t.Helper()
	sec, err := issuer.NewServiceAccountSecret()
	if err != nil {
		t.Fatal(err)
	}
	h, err := issuer.HashServiceAccountSecret(sec)
	if err != nil {
		t.Fatal(err)
	}
	return sec, h
}
