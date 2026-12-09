package executor

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

// refusedSizes are values neither pattern may accept: each would add a line
// to a properties file, or is not a size its reader would parse.
var refusedSizes = []string{
	"768MB\nfoo=bar",
	"768MB\r\nfoo=bar",
	"768MB\n",
	"768MB ",
	" 768MB",
	"-1GB",
	"+1GB",
	"1g; x",
	"=1g",
	"1e3MB",
	"١٢MB", // Arabic-Indic digits
	"MB",
	".5GB",
}

// TestCheckWarehouseSpecValues checks that both Trino memory sizes accept what
// the control plane seeds, an empty value (the agent's default) and a decimal,
// and refuse anything that is not an airlift data size, each error naming the
// field and quoting the value.
func TestCheckWarehouseSpecValues(t *testing.T) {
	valid := []string{"", "768MB", "1500MB", "3GB", "512MB", "1GB", "2GB", "1.5GB", "100B", "64kB", "1TB", "1PB"}
	refused := append([]string{"768mb", "1Gb", "1G", "1 GB", "1KB", "1024"}, refusedSizes...)
	fields := map[string]func(*domain.WarehouseSpec, string){
		"max_query_memory_per_node": func(w *domain.WarehouseSpec, v string) { w.MaxQueryMemoryPerNode = v },
		"heap_headroom":             func(w *domain.WarehouseSpec, v string) { w.HeapHeadroom = v },
	}
	for field, set := range fields {
		for _, v := range valid {
			t.Run(field+"/valid/"+v, func(t *testing.T) {
				var w domain.WarehouseSpec
				set(&w, v)
				if err := checkWarehouseSpecValues(w); err != nil {
					t.Errorf("%s %q refused: %v", field, v, err)
				}
			})
		}
		for _, v := range refused {
			t.Run(field+"/refused/"+v, func(t *testing.T) {
				var w domain.WarehouseSpec
				set(&w, v)
				assertRefused(t, checkWarehouseSpecValues(w), field, v)
			})
		}
	}
}

// TestCheckSparkClusterSpecValues is TestCheckWarehouseSpecValues for the
// Spark executor memory, a JVM byte string, where a bare number is MiB.
func TestCheckSparkClusterSpecValues(t *testing.T) {
	valid := []string{"", "1g", "4g", "512m", "2G", "1024", "1gb", "1GB", "64k", "1t", "1p", "100b"}
	refused := append([]string{"1.5g", "1x", "1 g", "1gbb"}, refusedSizes...)
	for _, v := range valid {
		t.Run("valid/"+v, func(t *testing.T) {
			if err := checkSparkClusterSpecValues(domain.SparkClusterSpec{ExecutorMemory: v}); err != nil {
				t.Errorf("executorMemory %q refused: %v", v, err)
			}
		})
	}
	for _, v := range refused {
		t.Run("refused/"+v, func(t *testing.T) {
			assertRefused(t, checkSparkClusterSpecValues(domain.SparkClusterSpec{ExecutorMemory: v}), "executorMemory", v)
		})
	}
}

// TestCheckSparkPackages checks that a Spark cluster's packages accept no
// list, an empty one and Maven coordinates as users write them, and refuse any
// entry that is not exactly groupId:artifactId:version: shell syntax that
// would run in the driver's start command, a JAR URL, which --packages cannot
// resolve, and an empty entry. The error names packages and quotes the
// offending entry, not the list.
func TestCheckSparkPackages(t *testing.T) {
	valid := map[string][]string{
		"nil":          nil,
		"empty list":   {},
		"iceberg":      {"org.apache.iceberg:iceberg-spark-runtime-3.5_2.12:1.5.0"},
		"delta":        {"io.delta:delta-core_2.12:3.0.0"},
		"rc version":   {"org.example:lib:2.0.0-rc1"},
		"several":      {"org.apache.iceberg:iceberg-spark-runtime-3.5_2.12:1.5.0", "io.delta:delta-core_2.12:3.0.0"},
		"single chars": {"g:a:1"},
	}
	for name, packages := range valid {
		t.Run("valid/"+name, func(t *testing.T) {
			if err := checkSparkPackages(packages); err != nil {
				t.Errorf("packages %q refused: %v", packages, err)
			}
			if err := checkSparkClusterSpecValues(domain.SparkClusterSpec{Packages: packages}); err != nil {
				t.Errorf("spark cluster with packages %q refused: %v", packages, err)
			}
		})
	}
	refused := []string{
		"a:b:1;cat /tmp/spark-conf/*",
		"a:b:1 && id",
		"a:b:$(id)",
		"a:b:`id`",
		"a:b:1\nid",
		"a:b:1\n",
		"a:b",
		"a:b:c:d",
		"a::1",
		":b:1",
		"a:b:1 ",
		"https://repo1.maven.org/x.jar",
		"",
		"-a:b:1",
	}
	for _, bad := range refused {
		t.Run("refused/"+bad, func(t *testing.T) {
			assertRefused(t, checkSparkClusterSpecValues(domain.SparkClusterSpec{Packages: []string{bad}}), "packages", bad)
		})
	}
	t.Run("refused/valid entry then a bad one", func(t *testing.T) {
		const good, bad = "io.delta:delta-core_2.12:3.0.0", "a:b:1;id"
		err := checkSparkPackages([]string{good, bad})
		assertRefused(t, err, "packages", bad)
		if strings.Contains(err.Error(), good) {
			t.Errorf("error %q names the valid entry %q, not only the refused one", err, good)
		}
	})
}

// TestPreflightWarehouse_RefusesANonSizeValue pins that a warehouse whose
// memory size would add a line to config.properties is refused before any
// k8s object is built, by an executor whose config passes every other check.
func TestPreflightWarehouse_RefusesANonSizeValue(t *testing.T) {
	e := newTestExecutor(Config{Namespace: "ns", TrinoImage: "trino:test", S3CredentialsSecret: testS3Creds, CatalogCredentialsSecret: testCatalogCreds})
	spec := func() domain.WarehouseSpec {
		return domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, MaxQueryMemoryPerNode: "1500MB", HeapHeadroom: "1GB"}
	}
	if _, err := e.preflightWarehouse(spec()); err != nil {
		t.Fatalf("control: preflight refused a valid warehouse: %v", err)
	}
	injected := "768MB\nfoo=bar"
	cases := map[string]func(*domain.WarehouseSpec){
		"max_query_memory_per_node": func(w *domain.WarehouseSpec) { w.MaxQueryMemoryPerNode = injected },
		"heap_headroom":             func(w *domain.WarehouseSpec) { w.HeapHeadroom = injected },
	}
	for field, set := range cases {
		t.Run(field, func(t *testing.T) {
			w := spec()
			set(&w)
			_, err := e.preflightWarehouse(w)
			assertRefused(t, err, field, injected)
			if !strings.HasPrefix(err.Error(), "invalid warehouse spec: ") {
				t.Errorf("error %q is not reported as an invalid warehouse spec", err)
			}
			if !errors.Is(err, domain.ErrInvalidSpec) {
				t.Errorf("error %q does not match domain.ErrInvalidSpec", err)
			}
		})
	}
}

// TestPreflightSparkCluster_RefusesANonSizeValue is the same pin for a Spark
// cluster's executor memory, which goes into spark-defaults.conf.
func TestPreflightSparkCluster_RefusesANonSizeValue(t *testing.T) {
	e := isolationTestExecutor()
	if _, err := e.preflightSparkCluster(domain.SparkClusterSpec{ID: "abc12345", ExecutorMemory: "4g"}); err != nil {
		t.Fatalf("control: preflight refused a valid spark cluster: %v", err)
	}
	injected := "1g\nspark.driver.extraJavaOptions=-Dx=y"
	_, err := e.preflightSparkCluster(domain.SparkClusterSpec{ID: "abc12345", ExecutorMemory: injected})
	assertRefused(t, err, "executorMemory", injected)
	if !strings.HasPrefix(err.Error(), "invalid spark cluster spec: ") {
		t.Errorf("error %q is not reported as an invalid spark cluster spec", err)
	}
	if !errors.Is(err, domain.ErrInvalidSpec) {
		t.Errorf("error %q does not match domain.ErrInvalidSpec", err)
	}
}

// TestPreflightSparkCluster_RefusesANonCoordinatePackage pins that a Spark
// cluster whose package would run a command in the driver's start command is
// refused before any k8s object is built.
func TestPreflightSparkCluster_RefusesANonCoordinatePackage(t *testing.T) {
	e := isolationTestExecutor()
	if _, err := e.preflightSparkCluster(domain.SparkClusterSpec{ID: "abc12345", Packages: []string{"org.example:lib:1.0"}}); err != nil {
		t.Fatalf("control: preflight refused a valid spark cluster: %v", err)
	}
	injected := "org.example:lib:1.0;cat /tmp/spark-conf/*"
	_, err := e.preflightSparkCluster(domain.SparkClusterSpec{ID: "abc12345", Packages: []string{injected}})
	assertRefused(t, err, "packages", injected)
	if !strings.HasPrefix(err.Error(), "invalid spark cluster spec: ") {
		t.Errorf("error %q is not reported as an invalid spark cluster spec", err)
	}
	if !errors.Is(err, domain.ErrInvalidSpec) {
		t.Errorf("error %q does not match domain.ErrInvalidSpec", err)
	}
}

// TestSparkClusterConfigStale_OnlyARefusedSpecIsInvalid pins that the stale
// check marks a spec refused for its own values as domain.ErrInvalidSpec, and
// nothing else it refuses: an agent config that cannot start a cluster, here
// auth required with no tenant identity, is a check that could not run, and
// the reconciler must leave a running cluster alone on it.
func TestSparkClusterConfigStale_OnlyARefusedSpecIsInvalid(t *testing.T) {
	spec := domain.SparkClusterSpec{ID: "abc12345", Packages: []string{"org.example:lib:1.0;cat /tmp/spark-conf/*"}}
	_, err := isolationTestExecutor().SparkClusterConfigStale(context.Background(), spec)
	if !errors.Is(err, domain.ErrInvalidSpec) {
		t.Errorf("refused spec: error %v does not match domain.ErrInvalidSpec", err)
	}

	authRequired := isolationTestExecutor()
	authRequired.cfg.RequireSparkClusterAuth = true
	_, err = authRequired.SparkClusterConfigStale(context.Background(), domain.SparkClusterSpec{ID: "abc12345"})
	if err == nil {
		t.Fatal("control: auth required with no tenant identity passed the check")
	}
	if errors.Is(err, domain.ErrInvalidSpec) {
		t.Errorf("agent config error %q matches domain.ErrInvalidSpec", err)
	}
}

func TestWarehouseConfigStale_OnlyARefusedSpecIsInvalid(t *testing.T) {
	cfg := Config{Namespace: "ns", TrinoImage: "trino:test", S3CredentialsSecret: testS3Creds, CatalogCredentialsSecret: testCatalogCreds}
	valid := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, MaxQueryMemoryPerNode: "1500MB", HeapHeadroom: "1GB"}
	if _, err := newWithClient(cfg, &recordingK8s{}).WarehouseConfigStale(context.Background(), valid); err != nil {
		t.Fatalf("control: the stale check of a valid warehouse failed: %v", err)
	}

	refused := valid
	refused.MaxQueryMemoryPerNode = "768MB\nfoo=bar"
	_, err := newWithClient(cfg, &recordingK8s{}).WarehouseConfigStale(context.Background(), refused)
	if !errors.Is(err, domain.ErrInvalidSpec) {
		t.Errorf("refused spec: error %v does not match domain.ErrInvalidSpec", err)
	}

	noCatalogSecret := cfg
	noCatalogSecret.CatalogCredentialsSecret = CatalogCredentialsSecret{}
	_, err = newWithClient(noCatalogSecret, &recordingK8s{}).WarehouseConfigStale(context.Background(), valid)
	if err == nil {
		t.Fatal("control: a config with no catalog credentials Secret passed the check")
	}
	if errors.Is(err, domain.ErrInvalidSpec) {
		t.Errorf("agent config error %q matches domain.ErrInvalidSpec", err)
	}
}

// assertRefused fails unless err names field and quotes value, so the
// control plane's status says which value it sent was refused.
func assertRefused(t *testing.T, err error, field, value string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s %q accepted", field, value)
	}
	if !strings.Contains(err.Error(), field) {
		t.Errorf("error %q does not name %s", err, field)
	}
	if quoted := strconv.Quote(value); !strings.Contains(err.Error(), quoted) {
		t.Errorf("error %q does not quote the value as %s", err, quoted)
	}
}
