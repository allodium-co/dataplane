package bootstrap

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/executor"
)

// validEnv is the smallest env that satisfies every required var. Each test
// starts from a copy and overrides only what it's exercising.
func validEnv() map[string]string {
	return map[string]string{
		"CONTROL_PLANE_URL": "control-plane:443",
		"AGENT_ID":          "agent-1",
		"WORKSPACE_ID":      "ws-1",
		"K8S_NAMESPACE":     "tenant-ns",
	}
}

// getenvFrom returns a getenv func backed by m; a key absent from m behaves
// exactly like an unset env var (empty string).
func getenvFrom(m map[string]string) func(string) string {
	return func(key string) string { return m[key] }
}

var errReadFailed = errors.New("permission denied")

// readFileFrom returns a readFile func backed by m: path -> contents. A path
// not in m fails with errReadFailed, so tests can name an "unreadable" path
// that isn't in the map.
func readFileFrom(m map[string][]byte) func(string) ([]byte, error) {
	return func(path string) ([]byte, error) {
		data, ok := m[path]
		if !ok {
			return nil, errReadFailed
		}
		return data, nil
	}
}

func noFiles(string) ([]byte, error) {
	return nil, errReadFailed
}

func TestLoadConfig_RequiredVarMissing(t *testing.T) {
	for _, key := range []string{"CONTROL_PLANE_URL", "AGENT_ID", "WORKSPACE_ID", "K8S_NAMESPACE"} {
		t.Run(key, func(t *testing.T) {
			env := validEnv()
			delete(env, key)

			_, err := LoadConfig(getenvFrom(env), noFiles)
			if err == nil {
				t.Fatalf("LoadConfig() with %s missing: got nil error, want one naming %s", key, key)
			}
			if !strings.Contains(err.Error(), key) {
				t.Errorf("LoadConfig() error = %q, want it to name %s", err.Error(), key)
			}
		})
	}
}

func TestLoadConfig_BoolParsing(t *testing.T) {
	tests := []struct {
		name    string
		value   string // value for the bool env var under test; "" means unset
		want    bool
		wantErr bool
	}{
		{name: "unset defaults false", value: "", want: false},
		{name: "true", value: "true", want: true},
		{name: "0 is false", value: "0", want: false},
		{name: "garbage is an error", value: "not-a-bool", wantErr: true},
	}

	// Each of the three independent boolean env vars goes through the exact
	// same envBool helper; table over all three to prove none of them
	// special-cases parsing.
	for _, boolVar := range []string{"CONTROL_PLANE_TLS", "WAREHOUSE_REQUIRE_AUTH", "SPARK_REQUIRE_AUTH"} {
		for _, tt := range tests {
			t.Run(boolVar+"/"+tt.name, func(t *testing.T) {
				env := validEnv()
				if tt.value != "" {
					env[boolVar] = tt.value
				}

				cfg, err := LoadConfig(getenvFrom(env), noFiles)
				if tt.wantErr {
					if err == nil {
						t.Fatalf("LoadConfig() with %s=%q: got nil error, want one naming %s", boolVar, tt.value, boolVar)
					}
					if !strings.Contains(err.Error(), boolVar) {
						t.Errorf("LoadConfig() error = %q, want it to name %s", err.Error(), boolVar)
					}
					return
				}
				if err != nil {
					t.Fatalf("LoadConfig() with %s=%q: unexpected error %v", boolVar, tt.value, err)
				}

				got := boolField(cfg, boolVar)
				if got != tt.want {
					t.Errorf("%s = %v, want %v", boolVar, got, tt.want)
				}
			})
		}
	}
}

// boolField reads the Config/executor.Config field that boolVar maps to, so
// TestLoadConfig_BoolParsing can stay table-driven across all three vars.
func boolField(cfg Config, boolVar string) bool {
	switch boolVar {
	case "CONTROL_PLANE_TLS":
		return cfg.ControlPlaneTLS
	case "WAREHOUSE_REQUIRE_AUTH":
		return cfg.Executor.RequireWarehouseAuth
	case "SPARK_REQUIRE_AUTH":
		return cfg.Executor.RequireSparkClusterAuth
	default:
		panic(fmt.Sprintf("boolField: unknown var %s", boolVar))
	}
}

// WAREHOUSE_VENDED_CREDENTIALS defaults on and accepts exactly the two values
// the chart renders; anything else must stop the agent, naming the variable
// and what it accepts.
func TestLoadConfig_WarehouseVendedCredentials(t *testing.T) {
	tests := []struct {
		name    string
		value   string // "" means unset
		want    bool
		wantErr bool
	}{
		{name: "unset defaults true", value: "", want: true},
		{name: "true", value: "true", want: true},
		{name: "false", value: "false", want: false},
		{name: "0 is an error", value: "0", wantErr: true},
		{name: "TRUE is an error", value: "TRUE", wantErr: true},
		{name: "garbage is an error", value: "yes please", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := validEnv()
			if tt.value != "" {
				env["WAREHOUSE_VENDED_CREDENTIALS"] = tt.value
			}
			cfg, err := LoadConfig(getenvFrom(env), noFiles)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("LoadConfig() with WAREHOUSE_VENDED_CREDENTIALS=%q: got nil error", tt.value)
				}
				for _, want := range []string{"WAREHOUSE_VENDED_CREDENTIALS", `"true"`, `"false"`} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error = %q, want it to contain %s", err.Error(), want)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadConfig() unexpected error: %v", err)
			}
			if cfg.Executor.WarehouseVendedCredentials != tt.want {
				t.Errorf("Executor.WarehouseVendedCredentials = %v, want %v", cfg.Executor.WarehouseVendedCredentials, tt.want)
			}
		})
	}
}

// SPARK_ENABLED turns Spark on only on exactly "true": unset, and every other
// value, a near miss included, leaves it off rather than stopping the agent,
// so no typo can put Spark beside the rules.
func TestLoadConfig_SparkEnabled(t *testing.T) {
	tests := []struct {
		name  string
		value string // "" means unset
		want  bool
	}{
		{name: "unset is off", value: "", want: false},
		{name: "true is on", value: "true", want: true},
		{name: "false is off", value: "false", want: false},
		{name: "TRUE is off", value: "TRUE", want: false},
		{name: "1 is off", value: "1", want: false},
		{name: "padded true is off", value: " true", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := validEnv()
			if tt.value != "" {
				env["SPARK_ENABLED"] = tt.value
			}
			cfg, err := LoadConfig(getenvFrom(env), noFiles)
			if err != nil {
				t.Fatalf("LoadConfig() unexpected error: %v", err)
			}
			if cfg.Executor.SparkEnabled != tt.want {
				t.Errorf("Executor.SparkEnabled = %v, want %v", cfg.Executor.SparkEnabled, tt.want)
			}
		})
	}
}

func TestLoadConfig_SparkImagePullPolicy(t *testing.T) {
	tests := []struct {
		value   string // "" means unset
		want    string
		wantErr bool
	}{
		{value: "", want: ""},
		{value: "Always", want: "Always"},
		{value: "IfNotPresent", want: "IfNotPresent"},
		{value: "Never", want: "Never"},
		{value: "always", wantErr: true},
		{value: "Sometimes", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			env := validEnv()
			if tt.value != "" {
				env["SPARK_IMAGE_PULL_POLICY"] = tt.value
			}
			cfg, err := LoadConfig(getenvFrom(env), noFiles)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("LoadConfig() with SPARK_IMAGE_PULL_POLICY=%q: got nil error", tt.value)
				}
				if !strings.Contains(err.Error(), "SPARK_IMAGE_PULL_POLICY") {
					t.Errorf("error = %q, want it to name SPARK_IMAGE_PULL_POLICY", err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadConfig() unexpected error: %v", err)
			}
			if cfg.Executor.SparkImagePullPolicy != tt.want {
				t.Errorf("Executor.SparkImagePullPolicy = %q, want %q", cfg.Executor.SparkImagePullPolicy, tt.want)
			}
		})
	}
}

func TestLoadConfig_ToolCatalog(t *testing.T) {
	t.Run("unset offers no tools", func(t *testing.T) {
		cfg, err := LoadConfig(getenvFrom(validEnv()), noFiles)
		if err != nil {
			t.Fatalf("LoadConfig() unexpected error: %v", err)
		}
		if len(cfg.Executor.ToolCatalog.Catalog) != 0 {
			t.Errorf("ToolCatalog = %+v, want empty", cfg.Executor.ToolCatalog)
		}
	})

	t.Run("JSON is parsed", func(t *testing.T) {
		env := validEnv()
		env["TOOL_CATALOG"] = `{"storageClassName":"fast","catalog":{"marimo":{"image":"","port":2718}}}`
		cfg, err := LoadConfig(getenvFrom(env), noFiles)
		if err != nil {
			t.Fatalf("LoadConfig() unexpected error: %v", err)
		}
		got := cfg.Executor.ToolCatalog
		if got.StorageClassName != "fast" || got.Catalog["marimo"].Port != 2718 {
			t.Errorf("ToolCatalog = %+v, want the parsed catalog", got)
		}
	})

	t.Run("invalid JSON is an error naming TOOL_CATALOG", func(t *testing.T) {
		env := validEnv()
		env["TOOL_CATALOG"] = `{"catalog":`
		_, err := LoadConfig(getenvFrom(env), noFiles)
		if err == nil || !strings.Contains(err.Error(), "TOOL_CATALOG") {
			t.Fatalf("LoadConfig() err = %v, want one naming TOOL_CATALOG", err)
		}
	})
}

// IMAGE_PULL_SECRETS is a comma-separated list of Secret names, as the chart
// renders it. Unset, empty and nothing but separators all mean no pull
// secrets, which must come out as nil so the pods are rendered exactly as
// without the setting. A name the API server would refuse must stop the
// agent, naming the variable, rather than fail every pod it creates.
func TestLoadConfig_ImagePullSecrets(t *testing.T) {
	tests := []struct {
		name    string
		value   string // "" means unset
		set     bool   // set the var even when value is ""
		want    []string
		wantErr bool
	}{
		{name: "unset is none", value: ""},
		{name: "empty is none", value: "", set: true},
		{name: "only separators and blanks are none", value: " , ,"},
		{name: "one name", value: "mirror-pull", want: []string{"mirror-pull"}},
		{name: "two names in order", value: "a,b", want: []string{"a", "b"}},
		{name: "blanks trimmed, empty entries dropped", value: " a , ,b.example ,", want: []string{"a", "b.example"}},
		{name: "longest name", value: strings.Repeat("a", 253), want: []string{strings.Repeat("a", 253)}},
		{name: "too long is an error", value: strings.Repeat("a", 254), wantErr: true},
		{name: "uppercase is an error", value: "Mirror", wantErr: true},
		{name: "underscore is an error", value: "mirror_pull", wantErr: true},
		{name: "leading dash is an error", value: "-mirror", wantErr: true},
		{name: "trailing dot is an error", value: "mirror.", wantErr: true},
		{name: "one bad name among good ones is an error", value: "a,b c", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := validEnv()
			if tt.value != "" || tt.set {
				env["IMAGE_PULL_SECRETS"] = tt.value
			}
			cfg, err := LoadConfig(getenvFrom(env), noFiles)
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "IMAGE_PULL_SECRETS") {
					t.Fatalf("LoadConfig() with IMAGE_PULL_SECRETS=%q: err = %v, want one naming IMAGE_PULL_SECRETS", tt.value, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadConfig() unexpected error: %v", err)
			}
			got := cfg.Executor.ImagePullSecrets
			if !slices.Equal(got, tt.want) {
				t.Errorf("Executor.ImagePullSecrets = %q, want %q", got, tt.want)
			}
			if tt.want == nil && got != nil {
				t.Errorf("Executor.ImagePullSecrets = %#v, want nil", got)
			}
		})
	}
}

// QUERY_LOG_COLLECTOR_URL is optional, and a value that is not an absolute
// http or https URL with a host must stop the agent, naming the variable:
// warehouses would otherwise post every query event to nowhere.
func TestLoadConfig_QueryLogCollectorURL(t *testing.T) {
	tests := []struct {
		name    string
		value   string // "" means unset
		wantErr bool
	}{
		{name: "unset leaves the query log off", value: ""},
		{name: "http in-cluster URL", value: "http://allodium-query-log.compute.svc.cluster.local:4318/v1/logs"},
		{name: "https URL", value: "https://collector.example:4318"},
		{name: "no scheme is an error", value: "collector.compute.svc:4318", wantErr: true},
		{name: "relative path is an error", value: "/v1/logs", wantErr: true},
		{name: "other scheme is an error", value: "grpc://collector:4317", wantErr: true},
		{name: "no host is an error", value: "http://:4318/v1/logs", wantErr: true},
		// The URL is written into a properties file: a newline would start a
		// property of its own.
		{name: "a newline is an error", value: "http://collector:4318/v1/logs\nevil=1", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := validEnv()
			if tt.value != "" {
				env["QUERY_LOG_COLLECTOR_URL"] = tt.value
			}
			cfg, err := LoadConfig(getenvFrom(env), noFiles)
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "QUERY_LOG_COLLECTOR_URL") {
					t.Fatalf("LoadConfig() with QUERY_LOG_COLLECTOR_URL=%q: err = %v, want one naming QUERY_LOG_COLLECTOR_URL", tt.value, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadConfig() unexpected error: %v", err)
			}
			if cfg.Executor.QueryLogCollectorURL != tt.value {
				t.Errorf("Executor.QueryLogCollectorURL = %q, want %q", cfg.Executor.QueryLogCollectorURL, tt.value)
			}
		})
	}
}

// GATEWAY_QUERY_LOG_URL is optional, and a value that is not an absolute
// http or https URL with a host must stop the agent, naming the variable:
// the gateway would otherwise never route the workspace to the query log.
func TestLoadConfig_GatewayQueryLogURL(t *testing.T) {
	tests := []struct {
		name    string
		value   string // "" means unset
		wantErr bool
	}{
		{name: "unset leaves the query log out of the gateway", value: ""},
		{name: "in-cluster Service URL", value: "http://query-log-reader:8080"},
		{name: "https FQDN", value: "https://query-log-reader.compute.svc.cluster.local"},
		{name: "no scheme is an error", value: "query-log-reader:8080", wantErr: true},
		{name: "relative path is an error", value: "/api/query-log/v1/queries", wantErr: true},
		{name: "other scheme is an error", value: "grpc://query-log-reader:8080", wantErr: true},
		{name: "no host is an error", value: "http://:8080", wantErr: true},
		{name: "unparseable is an error", value: "http://query-log-reader:port", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := validEnv()
			if tt.value != "" {
				env["GATEWAY_QUERY_LOG_URL"] = tt.value
			}
			cfg, err := LoadConfig(getenvFrom(env), noFiles)
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "GATEWAY_QUERY_LOG_URL") {
					t.Fatalf("LoadConfig() with GATEWAY_QUERY_LOG_URL=%q: err = %v, want one naming GATEWAY_QUERY_LOG_URL", tt.value, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadConfig() unexpected error: %v", err)
			}
			if cfg.Executor.GatewayQueryLogURL != tt.value {
				t.Errorf("Executor.GatewayQueryLogURL = %q, want %q", cfg.Executor.GatewayQueryLogURL, tt.value)
			}
			if cfg.Executor.QueryLogCollectorURL != "" {
				t.Errorf("Executor.QueryLogCollectorURL = %q, want it untouched by GATEWAY_QUERY_LOG_URL", cfg.Executor.QueryLogCollectorURL)
			}
		})
	}
}

func TestLoadConfig_CAFile(t *testing.T) {
	t.Run("absent leaves CABundlePEM nil", func(t *testing.T) {
		env := validEnv()

		cfg, err := LoadConfig(getenvFrom(env), noFiles)
		if err != nil {
			t.Fatalf("LoadConfig() unexpected error: %v", err)
		}
		if cfg.CABundlePEM != nil {
			t.Errorf("CABundlePEM = %v, want nil", cfg.CABundlePEM)
		}
	})

	t.Run("present reads contents", func(t *testing.T) {
		env := validEnv()
		env["CONTROL_PLANE_TLS_CA_FILE"] = "/ca.pem"
		readFile := readFileFrom(map[string][]byte{"/ca.pem": []byte("PEM BYTES")})

		cfg, err := LoadConfig(getenvFrom(env), readFile)
		if err != nil {
			t.Fatalf("LoadConfig() unexpected error: %v", err)
		}
		if string(cfg.CABundlePEM) != "PEM BYTES" {
			t.Errorf("CABundlePEM = %q, want %q", cfg.CABundlePEM, "PEM BYTES")
		}
	})

	t.Run("unreadable is an error naming the path", func(t *testing.T) {
		env := validEnv()
		env["CONTROL_PLANE_TLS_CA_FILE"] = "/missing.pem"

		_, err := LoadConfig(getenvFrom(env), noFiles)
		if err == nil {
			t.Fatal("LoadConfig() with unreadable CA file: got nil error")
		}
		if !strings.Contains(err.Error(), "/missing.pem") {
			t.Errorf("LoadConfig() error = %q, want it to name the path", err.Error())
		}
		if !errors.Is(err, errReadFailed) {
			t.Errorf("LoadConfig() error = %v, want it to wrap %v", err, errReadFailed)
		}
	})
}

func TestLoadConfig_Defaults(t *testing.T) {
	cfg, err := LoadConfig(getenvFrom(validEnv()), noFiles)
	if err != nil {
		t.Fatalf("LoadConfig() unexpected error: %v", err)
	}
	if cfg.UsageBufferPath != defaultUsageBufferPath {
		t.Errorf("UsageBufferPath = %q, want default %q", cfg.UsageBufferPath, defaultUsageBufferPath)
	}
	if cfg.HealthPort != defaultHealthPort {
		t.Errorf("HealthPort = %q, want default %q", cfg.HealthPort, defaultHealthPort)
	}
}

func TestLoadConfig_HappyPath(t *testing.T) {
	env := validEnv()
	env["CONTROL_PLANE_TLS"] = "true"
	env["CONTROL_PLANE_TLS_CA_FILE"] = "/ca.pem"
	env["CONTROL_PLANE_TOKEN"] = "tok-1"
	env["AGENT_VERSION"] = "v1.2.3"
	env["USAGE_BUFFER_PATH"] = "/var/lib/agent/custom.db"
	env["BILLING_REGION"] = "eu-se-1"
	env["CLUSTER_SPEC_NAME"] = "default"
	env["HEALTH_PORT"] = "9999"

	env["SPARK_IMAGE"] = "spark:1"
	env["SPARK_SERVICE_ACCOUNT"] = "spark-sa"
	env["SPARK_EXECUTOR_SERVICE_ACCOUNT"] = "spark-executor-sa"
	env["SPARK_EXECUTOR_PRIORITY_CLASS"] = "allodium-spark-executor.tenant-a"
	env["SPARK_EXECUTOR_QUOTA_PODS"] = "20"
	env["SPARK_EXECUTOR_QUOTA_CPU"] = "40"
	env["SPARK_EXECUTOR_QUOTA_MEMORY"] = "160Gi"
	env["TRINO_IMAGE"] = "trino:1"
	env["ICEBERG_REST_URL"] = "https://rest.example"
	env["CATALOG_CREDENTIALS_SECRET"] = "polaris-catalog-credentials"
	env["CATALOG_CREDENTIALS_TRINO_KEY"] = "trino-key"
	env["CATALOG_CREDENTIALS_SPARK_KEY"] = "spark-key"
	env["ICEBERG_SCOPE"] = "scope"
	env["CATALOG_NAME"] = "catalog"
	env["S3_ENDPOINT"] = "https://s3.example"
	env["S3_CREDENTIALS_SECRET"] = "object-store-credentials"
	env["S3_CREDENTIALS_ACCESS_KEY_KEY"] = "access-key"
	env["S3_CREDENTIALS_SECRET_KEY_KEY"] = "secret-key"
	env["SPARK_S3_CREDENTIALS_SECRET"] = "spark-object-store-credentials"
	env["SPARK_S3_CREDENTIALS_ACCESS_KEY_KEY"] = "spark-access-key"
	env["SPARK_S3_CREDENTIALS_SECRET_KEY_KEY"] = "spark-secret-key"
	env["SPARK_ENABLED"] = "true"
	env["S3_REGION"] = "eu-se-1"
	env["TRINO_JWT_ISSUER"] = "issuer"
	env["TRINO_JWT_AUDIENCE"] = "audience"
	env["TRINO_JWT_JWKS"] = "{\"keys\":[]}"
	env["TRINO_JWT_JWKS_URI"] = "https://jwks.example"
	env["TRINO_JWT_JWKS_CA_SECRET_NAME"] = "cp-ca"
	env["TRINO_JWT_JWKS_CA_SECRET_KEY"] = "bundle.pem"
	env["TRINO_INTERNAL_SECRET_NAME"] = "agent-trino-internal"
	env["TRINO_INTERNAL_SECRET_KEY"] = "internal-key"
	env["WAREHOUSE_REQUIRE_AUTH"] = "true"
	env["SPARK_AUTH_PROXY_IMAGE"] = "envoy:1"
	env["SPARK_REQUIRE_AUTH"] = "true"
	env["GATEWAY_DOMAIN"] = "dp.example.com"
	env["GATEWAY_WORKSPACE_ORIGIN"] = "https://acme.app.example.com"
	env["XDS_PORT"] = "18000"
	env["GATEWAY_POD_SELECTOR"] = "app.kubernetes.io/name=allodium-gateway,app.kubernetes.io/component=gateway"
	env["GATEWAY_ACTIVITY_PORT"] = "9195"

	readFile := readFileFrom(map[string][]byte{"/ca.pem": []byte("ca-bytes")})

	cfg, err := LoadConfig(getenvFrom(env), readFile)
	if err != nil {
		t.Fatalf("LoadConfig() unexpected error: %v", err)
	}

	if cfg.ControlPlaneURL != env["CONTROL_PLANE_URL"] {
		t.Errorf("ControlPlaneURL = %q, want %q", cfg.ControlPlaneURL, env["CONTROL_PLANE_URL"])
	}
	if cfg.AgentID != env["AGENT_ID"] {
		t.Errorf("AgentID = %q, want %q", cfg.AgentID, env["AGENT_ID"])
	}
	if cfg.WorkspaceID != env["WORKSPACE_ID"] {
		t.Errorf("WorkspaceID = %q, want %q", cfg.WorkspaceID, env["WORKSPACE_ID"])
	}
	if cfg.K8sNamespace != env["K8S_NAMESPACE"] {
		t.Errorf("K8sNamespace = %q, want %q", cfg.K8sNamespace, env["K8S_NAMESPACE"])
	}
	if !cfg.ControlPlaneTLS {
		t.Error("ControlPlaneTLS = false, want true")
	}
	if string(cfg.CABundlePEM) != "ca-bytes" {
		t.Errorf("CABundlePEM = %q, want %q", cfg.CABundlePEM, "ca-bytes")
	}
	if cfg.ControlPlaneToken != env["CONTROL_PLANE_TOKEN"] {
		t.Errorf("ControlPlaneToken = %q, want %q", cfg.ControlPlaneToken, env["CONTROL_PLANE_TOKEN"])
	}
	if cfg.AgentVersion != env["AGENT_VERSION"] {
		t.Errorf("AgentVersion = %q, want %q", cfg.AgentVersion, env["AGENT_VERSION"])
	}
	if cfg.UsageBufferPath != env["USAGE_BUFFER_PATH"] {
		t.Errorf("UsageBufferPath = %q, want %q", cfg.UsageBufferPath, env["USAGE_BUFFER_PATH"])
	}
	if cfg.BillingRegion != env["BILLING_REGION"] {
		t.Errorf("BillingRegion = %q, want %q", cfg.BillingRegion, env["BILLING_REGION"])
	}
	if cfg.ClusterSpecName != env["CLUSTER_SPEC_NAME"] {
		t.Errorf("ClusterSpecName = %q, want %q", cfg.ClusterSpecName, env["CLUSTER_SPEC_NAME"])
	}
	if cfg.HealthPort != env["HEALTH_PORT"] {
		t.Errorf("HealthPort = %q, want %q", cfg.HealthPort, env["HEALTH_PORT"])
	}

	// executor.Config mapping, including the Namespace/TenantID/WorkspaceID
	// values LoadConfig carries over from K8sNamespace/WorkspaceID rather
	// than re-reading.
	if cfg.Executor.Namespace != cfg.K8sNamespace {
		t.Errorf("Executor.Namespace = %q, want %q", cfg.Executor.Namespace, cfg.K8sNamespace)
	}
	if cfg.Executor.TenantID != cfg.WorkspaceID {
		t.Errorf("Executor.TenantID = %q, want %q", cfg.Executor.TenantID, cfg.WorkspaceID)
	}
	if cfg.Executor.WorkspaceID != env["WORKSPACE_ID"] {
		t.Errorf("Executor.WorkspaceID = %q, want %q", cfg.Executor.WorkspaceID, env["WORKSPACE_ID"])
	}
	if cfg.Executor.SparkImage != env["SPARK_IMAGE"] {
		t.Errorf("Executor.SparkImage = %q, want %q", cfg.Executor.SparkImage, env["SPARK_IMAGE"])
	}
	if cfg.Executor.SparkServiceAccount != env["SPARK_SERVICE_ACCOUNT"] {
		t.Errorf("Executor.SparkServiceAccount = %q, want %q", cfg.Executor.SparkServiceAccount, env["SPARK_SERVICE_ACCOUNT"])
	}
	if cfg.Executor.SparkExecutorServiceAccount != env["SPARK_EXECUTOR_SERVICE_ACCOUNT"] {
		t.Errorf("Executor.SparkExecutorServiceAccount = %q, want %q", cfg.Executor.SparkExecutorServiceAccount, env["SPARK_EXECUTOR_SERVICE_ACCOUNT"])
	}
	if cfg.Executor.SparkExecutorPriorityClass != env["SPARK_EXECUTOR_PRIORITY_CLASS"] {
		t.Errorf("Executor.SparkExecutorPriorityClass = %q, want %q", cfg.Executor.SparkExecutorPriorityClass, env["SPARK_EXECUTOR_PRIORITY_CLASS"])
	}
	if q := cfg.Executor.SparkExecutorQuota; q.Pods != 20 || q.CPU.String() != "40" || q.Memory.String() != "160Gi" {
		t.Errorf("Executor.SparkExecutorQuota = {Pods: %d, CPU: %s, Memory: %s}, want {20, 40, 160Gi}", q.Pods, q.CPU.String(), q.Memory.String())
	}
	if cfg.Executor.TrinoImage != env["TRINO_IMAGE"] {
		t.Errorf("Executor.TrinoImage = %q, want %q", cfg.Executor.TrinoImage, env["TRINO_IMAGE"])
	}
	if cfg.Executor.IcebergRestURL != env["ICEBERG_REST_URL"] {
		t.Errorf("Executor.IcebergRestURL = %q, want %q", cfg.Executor.IcebergRestURL, env["ICEBERG_REST_URL"])
	}
	wantCatalogCreds := executor.CatalogCredentialsSecret{
		Name:     env["CATALOG_CREDENTIALS_SECRET"],
		TrinoKey: env["CATALOG_CREDENTIALS_TRINO_KEY"],
		SparkKey: env["CATALOG_CREDENTIALS_SPARK_KEY"],
	}
	if cfg.Executor.CatalogCredentialsSecret != wantCatalogCreds {
		t.Errorf("Executor.CatalogCredentialsSecret = %+v, want %+v", cfg.Executor.CatalogCredentialsSecret, wantCatalogCreds)
	}
	if cfg.Executor.IcebergScope != env["ICEBERG_SCOPE"] {
		t.Errorf("Executor.IcebergScope = %q, want %q", cfg.Executor.IcebergScope, env["ICEBERG_SCOPE"])
	}
	if cfg.Executor.CatalogName != env["CATALOG_NAME"] {
		t.Errorf("Executor.CatalogName = %q, want %q", cfg.Executor.CatalogName, env["CATALOG_NAME"])
	}
	if cfg.Executor.S3Endpoint != env["S3_ENDPOINT"] {
		t.Errorf("Executor.S3Endpoint = %q, want %q", cfg.Executor.S3Endpoint, env["S3_ENDPOINT"])
	}
	wantCreds := executor.S3CredentialsSecret{
		Name:         env["S3_CREDENTIALS_SECRET"],
		AccessKeyKey: env["S3_CREDENTIALS_ACCESS_KEY_KEY"],
		SecretKeyKey: env["S3_CREDENTIALS_SECRET_KEY_KEY"],
	}
	if cfg.Executor.S3CredentialsSecret != wantCreds {
		t.Errorf("Executor.S3CredentialsSecret = %+v, want %+v", cfg.Executor.S3CredentialsSecret, wantCreds)
	}
	wantSparkCreds := executor.S3CredentialsSecret{
		Name:         env["SPARK_S3_CREDENTIALS_SECRET"],
		AccessKeyKey: env["SPARK_S3_CREDENTIALS_ACCESS_KEY_KEY"],
		SecretKeyKey: env["SPARK_S3_CREDENTIALS_SECRET_KEY_KEY"],
	}
	if cfg.Executor.SparkS3CredentialsSecret != wantSparkCreds {
		t.Errorf("Executor.SparkS3CredentialsSecret = %+v, want %+v", cfg.Executor.SparkS3CredentialsSecret, wantSparkCreds)
	}
	if !cfg.Executor.SparkEnabled {
		t.Error("Executor.SparkEnabled = false, want true")
	}
	if cfg.Executor.S3Region != env["S3_REGION"] {
		t.Errorf("Executor.S3Region = %q, want %q", cfg.Executor.S3Region, env["S3_REGION"])
	}
	if cfg.Executor.TrinoJWTIssuer != env["TRINO_JWT_ISSUER"] {
		t.Errorf("Executor.TrinoJWTIssuer = %q, want %q", cfg.Executor.TrinoJWTIssuer, env["TRINO_JWT_ISSUER"])
	}
	if cfg.Executor.TrinoJWTAudience != env["TRINO_JWT_AUDIENCE"] {
		t.Errorf("Executor.TrinoJWTAudience = %q, want %q", cfg.Executor.TrinoJWTAudience, env["TRINO_JWT_AUDIENCE"])
	}
	if cfg.Executor.TrinoJWTJWKS != env["TRINO_JWT_JWKS"] {
		t.Errorf("Executor.TrinoJWTJWKS = %q, want %q", cfg.Executor.TrinoJWTJWKS, env["TRINO_JWT_JWKS"])
	}
	if cfg.Executor.TrinoJWTJWKSURI != env["TRINO_JWT_JWKS_URI"] {
		t.Errorf("Executor.TrinoJWTJWKSURI = %q, want %q", cfg.Executor.TrinoJWTJWKSURI, env["TRINO_JWT_JWKS_URI"])
	}
	if cfg.Executor.TrinoJWTJWKSCASecretName != env["TRINO_JWT_JWKS_CA_SECRET_NAME"] {
		t.Errorf("Executor.TrinoJWTJWKSCASecretName = %q, want %q", cfg.Executor.TrinoJWTJWKSCASecretName, env["TRINO_JWT_JWKS_CA_SECRET_NAME"])
	}
	if cfg.Executor.TrinoJWTJWKSCASecretKey != env["TRINO_JWT_JWKS_CA_SECRET_KEY"] {
		t.Errorf("Executor.TrinoJWTJWKSCASecretKey = %q, want %q", cfg.Executor.TrinoJWTJWKSCASecretKey, env["TRINO_JWT_JWKS_CA_SECRET_KEY"])
	}
	wantInternal := executor.TrinoInternalSecret{
		Name: env["TRINO_INTERNAL_SECRET_NAME"],
		Key:  env["TRINO_INTERNAL_SECRET_KEY"],
	}
	if cfg.Executor.TrinoInternalSecret != wantInternal {
		t.Errorf("Executor.TrinoInternalSecret = %+v, want %+v", cfg.Executor.TrinoInternalSecret, wantInternal)
	}
	if !cfg.Executor.RequireWarehouseAuth {
		t.Error("Executor.RequireWarehouseAuth = false, want true")
	}
	if cfg.Executor.SparkAuthProxyImage != env["SPARK_AUTH_PROXY_IMAGE"] {
		t.Errorf("Executor.SparkAuthProxyImage = %q, want %q", cfg.Executor.SparkAuthProxyImage, env["SPARK_AUTH_PROXY_IMAGE"])
	}
	if !cfg.Executor.RequireSparkClusterAuth {
		t.Error("Executor.RequireSparkClusterAuth = false, want true")
	}
	if cfg.Executor.GatewayDomain != env["GATEWAY_DOMAIN"] {
		t.Errorf("Executor.GatewayDomain = %q, want %q", cfg.Executor.GatewayDomain, env["GATEWAY_DOMAIN"])
	}
	if cfg.Executor.GatewayWorkspaceOrigin != env["GATEWAY_WORKSPACE_ORIGIN"] {
		t.Errorf("Executor.GatewayWorkspaceOrigin = %q, want %q", cfg.Executor.GatewayWorkspaceOrigin, env["GATEWAY_WORKSPACE_ORIGIN"])
	}
	if cfg.XDSPort != env["XDS_PORT"] {
		t.Errorf("XDSPort = %q, want %q", cfg.XDSPort, env["XDS_PORT"])
	}
	if cfg.Executor.GatewayPodSelector != env["GATEWAY_POD_SELECTOR"] {
		t.Errorf("Executor.GatewayPodSelector = %q, want %q", cfg.Executor.GatewayPodSelector, env["GATEWAY_POD_SELECTOR"])
	}
	if cfg.Executor.GatewayActivityPort != 9195 {
		t.Errorf("Executor.GatewayActivityPort = %d, want 9195", cfg.Executor.GatewayActivityPort)
	}
}

// gatewayEnv is validEnv with the gateway on and every setting it requires.
func gatewayEnv() map[string]string {
	env := validEnv()
	env["GATEWAY_DOMAIN"] = "dp.example.com"
	env["XDS_PORT"] = "18000"
	env["GATEWAY_POD_SELECTOR"] = "app.kubernetes.io/name=allodium-gateway"
	env["GATEWAY_ACTIVITY_PORT"] = "9195"
	return env
}

// With the gateway on, the xDS port, the gateway pod selector and the
// gateway's activity port are required.
func TestLoadConfig_GatewayRequiresXDSSettings(t *testing.T) {
	for _, key := range []string{"XDS_PORT", "GATEWAY_POD_SELECTOR", "GATEWAY_ACTIVITY_PORT"} {
		t.Run(key, func(t *testing.T) {
			env := gatewayEnv()
			delete(env, key)

			_, err := LoadConfig(getenvFrom(env), noFiles)
			if err == nil || !strings.Contains(err.Error(), key) {
				t.Errorf("LoadConfig() with the gateway on and %s missing: err = %v, want one naming %s", key, err, key)
			}
		})
	}
}

// A GATEWAY_ACTIVITY_PORT that is not a port 1-65535 fails startup naming
// the variable; the bounds themselves are accepted.
func TestLoadConfig_GatewayActivityPort(t *testing.T) {
	cases := []struct {
		value   string
		want    int
		wantErr bool
	}{
		{value: "1", want: 1},
		{value: "65535", want: 65535},
		{value: "0", wantErr: true},
		{value: "65536", wantErr: true},
		{value: "-1", wantErr: true},
		{value: "http", wantErr: true},
		{value: "9195 ", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.value, func(t *testing.T) {
			env := gatewayEnv()
			env["GATEWAY_ACTIVITY_PORT"] = tc.value
			cfg, err := LoadConfig(getenvFrom(env), noFiles)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "GATEWAY_ACTIVITY_PORT") {
					t.Errorf("LoadConfig() err = %v, want one naming GATEWAY_ACTIVITY_PORT", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadConfig() unexpected error: %v", err)
			}
			if cfg.Executor.GatewayActivityPort != tc.want {
				t.Errorf("Executor.GatewayActivityPort = %d, want %d", cfg.Executor.GatewayActivityPort, tc.want)
			}
		})
	}
}

// An unset GATEWAY_DOMAIN leaves the browser gateway off: no xDS server, and
// its settings are not required.
func TestLoadConfig_GatewayDomainUnsetMeansOff(t *testing.T) {
	cfg, err := LoadConfig(getenvFrom(validEnv()), noFiles)
	if err != nil {
		t.Fatalf("LoadConfig() unexpected error: %v", err)
	}
	if cfg.Executor.GatewayDomain != "" {
		t.Errorf("Executor.GatewayDomain = %q, want empty", cfg.Executor.GatewayDomain)
	}
}

func TestLoadConfig_ToolsDomain(t *testing.T) {
	for _, tc := range []struct {
		name, value, want string
		wantErr           bool
	}{
		{name: "unset leaves tool hosts on the gateway domain", value: "", want: ""},
		{name: "a separate registrable domain", value: "acme-tools.com", want: "acme-tools.com"},
		{name: "the gateway domain itself", value: "dp.example.com", want: "dp.example.com"},
		{name: "uppercase", value: "Acme-Tools.com", wantErr: true},
		{name: "a single label", value: "tools", wantErr: true},
		{name: "a wildcard", value: "*.acme-tools.com", wantErr: true},
		{name: "a port", value: "acme-tools.com:443", wantErr: true},
		{name: "a trailing dot", value: "acme-tools.com.", wantErr: true},
		{name: "a URL", value: "https://acme-tools.com", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := gatewayEnv()
			if tc.value != "" {
				env["TOOLS_DOMAIN"] = tc.value
			}
			cfg, err := LoadConfig(getenvFrom(env), noFiles)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "TOOLS_DOMAIN") {
					t.Errorf("LoadConfig() err = %v, want one naming TOOLS_DOMAIN", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadConfig() unexpected error: %v", err)
			}
			if cfg.Executor.ToolsDomain != tc.want {
				t.Errorf("Executor.ToolsDomain = %q, want %q", cfg.Executor.ToolsDomain, tc.want)
			}
		})
	}
}

// The Spark executor quota's three hard limits are set together or not at
// all. All unset is no quota; a value that does not parse, or only some of
// them set, must stop the agent naming the variable, since sizing executors
// against half a quota would report refusals the quota never made.
func TestLoadConfig_SparkExecutorQuota(t *testing.T) {
	full := map[string]string{
		"SPARK_EXECUTOR_QUOTA_PODS":   "8",
		"SPARK_EXECUTOR_QUOTA_CPU":    "12500m",
		"SPARK_EXECUTOR_QUOTA_MEMORY": "48Gi",
	}
	with := func(overrides map[string]string) map[string]string {
		env := maps.Clone(full)
		for k, v := range overrides {
			env[k] = v
		}
		return env
	}
	tests := []struct {
		name       string
		quota      map[string]string
		wantPods   int
		wantCPU    string
		wantMemory string
		wantErr    string // the variable the error must name
	}{
		{name: "all unset is not configured", quota: nil},
		{name: "all set", quota: full, wantPods: 8, wantCPU: "12500m", wantMemory: "48Gi"},
		{name: "zero pods is a limit", quota: with(map[string]string{"SPARK_EXECUTOR_QUOTA_PODS": "0"}), wantPods: 0, wantCPU: "12500m", wantMemory: "48Gi"},
		{name: "pods unset", quota: with(map[string]string{"SPARK_EXECUTOR_QUOTA_PODS": ""}), wantErr: "SPARK_EXECUTOR_QUOTA_PODS"},
		{name: "cpu unset", quota: with(map[string]string{"SPARK_EXECUTOR_QUOTA_CPU": ""}), wantErr: "SPARK_EXECUTOR_QUOTA_CPU"},
		{name: "memory unset", quota: with(map[string]string{"SPARK_EXECUTOR_QUOTA_MEMORY": ""}), wantErr: "SPARK_EXECUTOR_QUOTA_MEMORY"},
		{name: "pods not a number", quota: with(map[string]string{"SPARK_EXECUTOR_QUOTA_PODS": "twenty"}), wantErr: "SPARK_EXECUTOR_QUOTA_PODS"},
		{name: "negative pods", quota: with(map[string]string{"SPARK_EXECUTOR_QUOTA_PODS": "-1"}), wantErr: "SPARK_EXECUTOR_QUOTA_PODS"},
		{name: "cpu not a quantity", quota: with(map[string]string{"SPARK_EXECUTOR_QUOTA_CPU": "40 cores"}), wantErr: "SPARK_EXECUTOR_QUOTA_CPU"},
		{name: "negative cpu", quota: with(map[string]string{"SPARK_EXECUTOR_QUOTA_CPU": "-4"}), wantErr: "SPARK_EXECUTOR_QUOTA_CPU"},
		{name: "memory not a quantity", quota: with(map[string]string{"SPARK_EXECUTOR_QUOTA_MEMORY": "160 GiB"}), wantErr: "SPARK_EXECUTOR_QUOTA_MEMORY"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := validEnv()
			for k, v := range tt.quota {
				env[k] = v
			}
			cfg, err := LoadConfig(getenvFrom(env), noFiles)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("LoadConfig() error = %v, want one naming %s", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadConfig() unexpected error: %v", err)
			}
			q := cfg.Executor.SparkExecutorQuota
			if tt.quota == nil {
				if q.Pods != 0 || !q.CPU.IsZero() || !q.Memory.IsZero() {
					t.Errorf("Executor.SparkExecutorQuota = %+v, want the zero value", q)
				}
				return
			}
			if q.Pods != tt.wantPods || q.CPU.String() != tt.wantCPU || q.Memory.String() != tt.wantMemory {
				t.Errorf("Executor.SparkExecutorQuota = {%d, %s, %s}, want {%d, %s, %s}", q.Pods, q.CPU.String(), q.Memory.String(), tt.wantPods, tt.wantCPU, tt.wantMemory)
			}
		})
	}
}

// The rule bundle's URL and ServiceAccount are set together or not at all.
// Both unset is not configured; only one of them set must stop the agent
// naming the missing one, and so must a URL that is not an absolute http or
// https URL and a name that is not a ServiceAccount name, since a sidecar
// that cannot load the rules makes every warehouse refuse all queries.
func TestLoadConfig_TrinoRuleBundle(t *testing.T) {
	full := map[string]string{
		"TRINO_RULE_BUNDLE_URL":             "http://gateway-rules:9196",
		"TRINO_RULE_BUNDLE_SERVICE_ACCOUNT": "allodium-warehouse",
	}
	with := func(overrides map[string]string) map[string]string {
		env := maps.Clone(full)
		maps.Copy(env, overrides)
		return env
	}
	tests := []struct {
		name    string
		bundle  map[string]string
		want    executor.TrinoRuleBundle
		wantErr []string // what the error must name
	}{
		{name: "both unset is not configured", bundle: nil},
		{name: "both set", bundle: full, want: executor.TrinoRuleBundle{URL: "http://gateway-rules:9196", ServiceAccount: "allodium-warehouse"}},
		{name: "https url", bundle: with(map[string]string{"TRINO_RULE_BUNDLE_URL": "https://rules.example:8443"}),
			want: executor.TrinoRuleBundle{URL: "https://rules.example:8443", ServiceAccount: "allodium-warehouse"}},
		{name: "dotted service account", bundle: with(map[string]string{"TRINO_RULE_BUNDLE_SERVICE_ACCOUNT": "warehouse.allodium"}),
			want: executor.TrinoRuleBundle{URL: "http://gateway-rules:9196", ServiceAccount: "warehouse.allodium"}},
		{name: "only the service account", bundle: with(map[string]string{"TRINO_RULE_BUNDLE_URL": ""}),
			wantErr: []string{"not set: TRINO_RULE_BUNDLE_URL (", "TRINO_RULE_BUNDLE_SERVICE_ACCOUNT together"}},
		{name: "only the url", bundle: with(map[string]string{"TRINO_RULE_BUNDLE_SERVICE_ACCOUNT": ""}),
			wantErr: []string{"not set: TRINO_RULE_BUNDLE_SERVICE_ACCOUNT ("}},
		{name: "url without a scheme", bundle: with(map[string]string{"TRINO_RULE_BUNDLE_URL": "gateway-rules:9196"}), wantErr: []string{"TRINO_RULE_BUNDLE_URL"}},
		{name: "url of another scheme", bundle: with(map[string]string{"TRINO_RULE_BUNDLE_URL": "grpc://gateway-rules:9196"}), wantErr: []string{"TRINO_RULE_BUNDLE_URL"}},
		{name: "url without a host", bundle: with(map[string]string{"TRINO_RULE_BUNDLE_URL": "http:///v1"}), wantErr: []string{"TRINO_RULE_BUNDLE_URL"}},
		{name: "relative url", bundle: with(map[string]string{"TRINO_RULE_BUNDLE_URL": "/v1/rule-bundle"}), wantErr: []string{"TRINO_RULE_BUNDLE_URL"}},
		{name: "upper-case service account", bundle: with(map[string]string{"TRINO_RULE_BUNDLE_SERVICE_ACCOUNT": "Allodium_Warehouse"}),
			wantErr: []string{"TRINO_RULE_BUNDLE_SERVICE_ACCOUNT:", "not a ServiceAccount name"}},
		{name: "full service account username", bundle: with(map[string]string{"TRINO_RULE_BUNDLE_SERVICE_ACCOUNT": "system:serviceaccount:ns:allodium-warehouse"}),
			wantErr: []string{"TRINO_RULE_BUNDLE_SERVICE_ACCOUNT:"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := validEnv()
			maps.Copy(env, tt.bundle)
			cfg, err := LoadConfig(getenvFrom(env), noFiles)
			if len(tt.wantErr) > 0 {
				for _, want := range tt.wantErr {
					if err == nil || !strings.Contains(err.Error(), want) {
						t.Fatalf("LoadConfig() error = %v, want one containing %q", err, want)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadConfig() unexpected error: %v", err)
			}
			if cfg.Executor.TrinoRuleBundle != tt.want {
				t.Errorf("Executor.TrinoRuleBundle = %+v, want %+v", cfg.Executor.TrinoRuleBundle, tt.want)
			}
		})
	}
}

// An agent without a rule bundle starts, but says once, as a warning, that
// every warehouse will refuse every query and which env vars fix it; with
// one configured it says nothing.
func TestWarnRuleBundleUnset(t *testing.T) {
	tests := []struct {
		name   string
		bundle executor.TrinoRuleBundle
		want   []string // what the log must contain; nil means no log at all
	}{
		{name: "unset warns", bundle: executor.TrinoRuleBundle{},
			want: []string{"level=WARN", "refuse every query", "TRINO_RULE_BUNDLE_URL", "TRINO_RULE_BUNDLE_SERVICE_ACCOUNT"}},
		{name: "configured is quiet", bundle: executor.TrinoRuleBundle{URL: "http://gateway-rules:9196", ServiceAccount: "allodium-warehouse"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			warnRuleBundleUnset(slog.New(slog.NewTextHandler(&buf, nil)), tt.bundle)
			got := buf.String()
			if tt.want == nil {
				if got != "" {
					t.Errorf("logged %q, want nothing", got)
				}
				return
			}
			if n := strings.Count(got, "\n"); n != 1 {
				t.Errorf("logged %d lines, want one: %q", n, got)
			}
			for _, w := range tt.want {
				if !strings.Contains(got, w) {
					t.Errorf("log %q lacks %q", got, w)
				}
			}
		})
	}
}
