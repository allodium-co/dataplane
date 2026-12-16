package installconfig

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/k8sclient"
)

func sampleConfig() Config {
	return Config{
		SchemaVersion:   CurrentSchemaVersion,
		Enabled:         true,
		WorkspaceID:     "ws-0123456789",
		AgentID:         "ws-0123456789",
		Domain:          "lakehouse.acme.internal",
		ToolsDomain:     "tools.acme.internal",
		WorkspaceOrigin: "https://acme.app.allodium.io",
		ControlPlane: ControlPlaneConfig{
			URL: "agent-gateway.allodium-controlplane.svc.cluster.local:443",
			TLS: true,
			CASecretRef: SecretKeyRef{
				Name: "control-plane-ca",
				Key:  "ca.crt",
			},
		},
		Namespaces: NamespacesConfig{
			Issuer:            "tenant-acme-issuer",
			Storage:           "tenant-acme-storage",
			Compute:           "tenant-acme-compute",
			IngressController: "ingress-nginx",
		},
		Storage: StorageConfig{
			ClassName:                   "standard",
			PostgresSize:                "2Gi",
			PostgresHost:                "postgres.tenant-acme-storage.svc.cluster.local",
			QueryHistoryRetentionMonths: 12,
		},
		ObjectStore: ObjectStoreConfig{
			Endpoint:            "https://s3.acme.internal",
			Region:              "us-east-1",
			Warehouse:           "s3://acme-lakehouse",
			CredentialMode:      "vended",
			CredentialsSecret:   "object-store-credentials",
			CredentialsChecksum: strings.Repeat("a", 64),
		},
		Auth: AuthConfig{
			IssuerURL:        "https://login.lakehouse.acme.internal",
			JWKSURI:          "https://issuer-jwks.tenant-acme-issuer.svc.cluster.local:8443/jwks.json",
			TokenURL:         "https://issuer-jwks.tenant-acme-issuer.svc.cluster.local:8443/oauth/token",
			Audience:         "dataplane-ws-0123456789",
			RequireAuth:      true,
			JWKSCASecretName: "issuer-jwks-ca-cert",
			JWKSCASecretKey:  "ca.crt",
		},
		Catalog: CatalogConfig{
			AdminGroup:    "lakehouse-admins",
			DropWithPurge: true,
		},
		Spark: SparkConfig{
			Enabled:               false,
			CredentialsSecret:     "spark-object-store-credentials",
			ExecutorPriorityClass: "allodium-spark-executors.tenant-acme-compute",
			ExecutorQuota: SparkExecutorQuota{
				Pods:   20,
				CPU:    "40",
				Memory: "160Gi",
			},
		},
		Issuer: IssuerConfig{
			IDPMappingConfigMap: "allodium-issuer-idp-mapping",
			IDPMappingHash:      strings.Repeat("b", 64),
			ServiceAccounts: map[string]IssuerServiceAccount{
				"svc-dbt": {Enabled: true, ExpiresAt: "2030-01-01T00:00:00Z"},
			},
			SigningKey: SigningKeyConfig{
				Rotation: SigningKeyRotation{
					Enabled:     true,
					Schedule:    "*/10 * * * *",
					MaxKeyAge:   "2160h",
					PublishWait: "20m",
					RetireWait:  "75m",
				},
			},
		},
		Gateway: GatewayConfig{
			TrustedProxyHops: 1,
			TLS: GatewayTLSConfig{
				SecretName: "dataplane-tls",
			},
		},
		Tools: ToolsConfig{
			GatewayAddress:     "ingress-nginx-controller.ingress-nginx.svc.cluster.local:443",
			GatewayCAConfigMap: "tool-gateway-ca",
		},
		QueryLog: QueryLogConfig{
			Collector: QueryLogCollectorConfig{
				ExtraExporters: map[string]any{},
				ExtraEnv:       []SecretEnvVar{},
				QueueSize:      "2Gi",
				QueueMaxBytes:  805306368,
			},
		},
		Secrets: SecretsConfig{
			PostgresAdmin:       "postgres-admin-password",
			PolarisDB:           "polaris-db-password",
			QueryLogWriter:      "query-log-writer-password",
			QueryLogReader:      "query-log-reader-password",
			QueryLogMaintainer:  "query-log-maintainer-password",
			AccessRulesVerifier: "access-rules-verifier-password",
			ImagePull: ImagePullSecretsConfig{
				Issuer:  []string{},
				Storage: []string{},
				Compute: []string{},
			},
		},
		ServiceAccounts: ServiceAccounts{
			Issuer:                    "allodium-issuer",
			IssuerKeyInit:             "allodium-issuer-key-init",
			IssuerKeyRotator:          "allodium-issuer-key-rotator",
			IssuerJWKSTLSInit:         "allodium-issuer-jwks-tls-init",
			IssuerValkeyInit:          "allodium-issuer-valkey-init",
			IssuerServiceAccountsInit: "allodium-issuer-sa-init",
			PostgresRoleSecrets:       "allodium-postgres-role-secrets",
			Agent:                     "allodium-agent",
			Gateway:                   "allodium-gateway",
			GatewayMaskSaltInit:       "allodium-gateway-mask-salt-init",
			GatewayValkeyInit:         "allodium-gateway-valkey-init",
			PolarisBootstrap:          "allodium-polaris-bootstrap",
			PolarisCredsInit:          "allodium-polaris-creds-init",
			TrinoInternalInit:         "allodium-trino-internal-init",
			TrinoWarehouse:            "allodium-trino-warehouse",
			SparkDriver:               "allodium-spark-driver",
			SparkExecutor:             "allodium-spark-executor",
		},
	}
}

func TestParseConfigMapAndToRenderValues(t *testing.T) {
	t.Parallel()
	cfg := sampleConfig()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseConfigMap(map[string]string{
		SchemaVersionKey: "1",
		HandoffReadyKey:  HandoffReadyValue,
		InstallJSONKey:   string(raw),
	})
	if err != nil {
		t.Fatalf("ParseConfigMap: %v", err)
	}
	if parsed.Domain != cfg.Domain || parsed.SchemaVersion != 1 {
		t.Fatalf("unexpected parsed config: %+v", parsed)
	}
	vals, err := parsed.ToRenderValues()
	if err != nil {
		t.Fatalf("ToRenderValues: %v", err)
	}
	installMap, ok := vals["install"].(map[string]any)
	if !ok {
		t.Fatalf("missing install map in %#v", vals)
	}
	if _, hasImages := installMap["images"]; hasImages {
		t.Fatal("install map must not carry images")
	}
	globalMap, ok := vals["global"].(map[string]any)
	if !ok {
		t.Fatalf("missing global map in %#v", vals)
	}
	if _, ok := globalMap["install"].(map[string]any); !ok {
		t.Fatalf("missing global.install map in %#v", globalMap)
	}
}

func TestParseConfigMapErrors(t *testing.T) {
	t.Parallel()
	validJSON, _ := json.Marshal(sampleConfig())
	cases := []struct {
		name string
		data map[string]string
	}{
		{name: "empty", data: nil},
		{name: "missing schema_version", data: map[string]string{InstallJSONKey: string(validJSON)}},
		{name: "invalid schema_version", data: map[string]string{SchemaVersionKey: "abc", InstallJSONKey: string(validJSON)}},
		{name: "zero schema_version", data: map[string]string{SchemaVersionKey: "0", InstallJSONKey: string(validJSON)}},
		{name: "missing install.json", data: map[string]string{SchemaVersionKey: "1"}},
		{name: "mismatched schema_version", data: map[string]string{SchemaVersionKey: "2", InstallJSONKey: string(validJSON)}},
		{name: "unknown image field", data: map[string]string{SchemaVersionKey: "1", InstallJSONKey: `{"schemaVersion":1,"images":{"issuer":"evil"}}`}},
		{name: "trailing json", data: map[string]string{SchemaVersionKey: "1", InstallJSONKey: string(validJSON) + `{}`}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := ParseConfigMap(tc.data); !errors.Is(err, ErrInvalidInstallConfig) {
				t.Fatalf("err = %v, want ErrInvalidInstallConfig", err)
			}
		})
	}
}

func TestValidateRejectsBadFields(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{name: "zero schema", mutate: func(c *Config) { c.SchemaVersion = 0 }},
		{name: "bad domain", mutate: func(c *Config) { c.Domain = "bad\ndomain" }},
		{name: "bad toolsDomain", mutate: func(c *Config) { c.ToolsDomain = "bad{{domain}}" }},
		{name: "bad namespace", mutate: func(c *Config) { c.Namespaces.Compute = "BAD_NS" }},
		{name: "bad credentialMode", mutate: func(c *Config) { c.ObjectStore.CredentialMode = "static" }},
		{name: "bad checksum", mutate: func(c *Config) { c.ObjectStore.CredentialsChecksum = "not-hex" }},
		{name: "bad secret name", mutate: func(c *Config) { c.ObjectStore.CredentialsSecret = "Bad Secret" }},
		{name: "bad idp hash", mutate: func(c *Config) { c.Issuer.IDPMappingHash = "short" }},
		{name: "bad idp configmap", mutate: func(c *Config) { c.Issuer.IDPMappingConfigMap = "BAD CM" }},
		{name: "bad jwks ca secret", mutate: func(c *Config) { c.Auth.JWKSCASecretName = "BAD CA" }},
		{name: "bad cp ca secret", mutate: func(c *Config) { c.ControlPlane.CASecretRef.Name = "BAD CP" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := sampleConfig()
			tc.mutate(&c)
			if err := c.Validate(); !errors.Is(err, ErrInvalidInstallConfig) {
				t.Fatalf("Validate() = %v, want ErrInvalidInstallConfig", err)
			}
		})
	}
}

func TestK8sReaderAndLoadFile(t *testing.T) {
	t.Parallel()
	cfg := sampleConfig()
	raw, _ := json.Marshal(cfg)

	if _, err := NewK8sReader(nil, "ns", "").ReadFacts(context.Background()); err == nil {
		t.Fatal("expected error for nil client")
	}

	statusToReturn := http.StatusOK
	bodyToReturn, _ := json.Marshal(map[string]any{
		"data": map[string]string{
			SchemaVersionKey: "1",
			HandoffReadyKey:  HandoffReadyValue,
			InstallJSONKey:   string(raw),
		},
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/api/v1/namespaces/tenant-acme-updater/configmaps/install-config" {
			http.NotFound(w, req)
			return
		}
		w.WriteHeader(statusToReturn)
		_, _ = w.Write(bodyToReturn)
	}))
	defer srv.Close()

	client := k8sclient.NewWithBaseURL(srv.URL, "tok", srv.Client())
	reader := NewK8sReader(client, "tenant-acme-updater", "")
	got, err := reader.ReadFacts(context.Background())
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got.Config.Domain != cfg.Domain {
		t.Fatalf("domain = %q, want %q", got.Config.Domain, cfg.Domain)
	}

	statusToReturn = http.StatusNotFound
	if _, err := reader.ReadFacts(context.Background()); !errors.Is(err, ErrMissingInstallConfig) {
		t.Fatalf("404 err = %v, want ErrMissingInstallConfig", err)
	}

	statusToReturn = http.StatusInternalServerError
	if _, err := reader.ReadFacts(context.Background()); err == nil {
		t.Fatal("expected error on HTTP 500")
	}

	statusToReturn = http.StatusOK
	bodyToReturn = []byte("not-json")
	if _, err := reader.ReadFacts(context.Background()); err == nil {
		t.Fatal("expected error on invalid JSON")
	}

	tmp := filepath.Join(t.TempDir(), "install.json")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFile(tmp)
	if err != nil || loaded.Domain != cfg.Domain {
		t.Fatalf("LoadFile = (%+v, %v)", loaded, err)
	}
	if _, err := LoadFile(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected error for missing file")
	}
}
