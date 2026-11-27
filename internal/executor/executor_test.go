package executor

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/domain"
)

// newTestExecutor builds an Executor with no live k8s client — shared by the
// executor package's tests (spark cluster, tenant isolation, T2 boundary).
func newTestExecutor(cfg Config) *Executor {
	return &Executor{cfg: cfg}
}

var testS3Creds = S3CredentialsSecret{Name: "object-store-credentials", AccessKeyKey: "access-key", SecretKeyKey: "secret-key"}

// testCatalogCreds uses keys other than the defaults, so a test that finds
// them in a pod spec knows they came from the config.
var testCatalogCreds = CatalogCredentialsSecret{Name: "polaris-catalog-credentials", TrinoKey: "trino-key", SparkKey: "spark-key"}

// TestRunningWarehouseIDs covers every branch of the read path: a k8s-level
// error, a non-200 status, an unparseable body, and a mixed items list where
// entries missing the warehouse-id label or sitting at 0 readyReplicas are
// skipped and only the ready, labeled ones are returned.
func TestRunningWarehouseIDs(t *testing.T) {
	wantPath := "/apis/apps/v1/namespaces/ns/deployments?labelSelector=app=trino-warehouse,managed-by=platform-agent"

	tests := []struct {
		name string
		resp fakeGetResp
		want []string
	}{
		{"k8s error", fakeGetResp{err: errors.New("dial tcp: boom")}, nil},
		{"non-200 status", fakeGetResp{status: http.StatusInternalServerError}, nil},
		{"unparseable body", fakeGetResp{status: http.StatusOK, body: []byte("not json")}, nil},
		{
			"mixed items — missing label and zero-ready skipped",
			fakeGetResp{status: http.StatusOK, body: []byte(`{"items":[
				{"metadata":{"labels":{}},"status":{"readyReplicas":1}},
				{"metadata":{"labels":{"warehouse-id":"wh-1"}},"status":{"readyReplicas":0}},
				{"metadata":{"labels":{"warehouse-id":"wh-2"}},"status":{"readyReplicas":2}}
			]}`)},
			[]string{"wh-2"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeK8s{getDefault: tc.resp}
			e := newWithClient(Config{Namespace: "ns"}, fake)

			got := e.RunningWarehouseIDs(context.Background())
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
			if len(fake.gets) != 1 || fake.gets[0] != wantPath {
				t.Errorf("gets = %v, want exactly [%s]", fake.gets, wantPath)
			}
		})
	}
}

// TestApplyResource covers applyResource's branches: a clean POST, a 409 that
// deletes-then-retries (succeeding and failing), a >=400 non-conflict status,
// and a POST transport error.
func TestApplyResource(t *testing.T) {
	const path = "/api/v1/namespaces/ns/configmaps"
	const name = "cm-1"

	t.Run("success", func(t *testing.T) {
		t.Parallel()
		fake := &fakeK8s{postDefault: http.StatusCreated}
		e := newWithClient(Config{Namespace: "ns"}, fake)
		if err := e.applyResource(context.Background(), path, name, map[string]string{"k": "v"}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(fake.posts) != 1 || len(fake.deletes) != 0 {
			t.Errorf("posts=%v deletes=%v, want exactly one POST and no DELETE", fake.posts, fake.deletes)
		}
	})

	t.Run("409 deletes then retries and succeeds", func(t *testing.T) {
		t.Parallel()
		fake := &fakeK8s{postStatuses: []int{http.StatusConflict, http.StatusCreated}}
		e := newWithClient(Config{Namespace: "ns"}, fake)
		if err := e.applyResource(context.Background(), path, name, map[string]string{"k": "v"}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(fake.posts) != 2 {
			t.Fatalf("expected 2 POSTs (initial + retry), got %d", len(fake.posts))
		}
		if len(fake.deletes) != 1 || fake.deletes[0] != path+"/"+name {
			t.Errorf("deletes=%v, want exactly [%s]", fake.deletes, path+"/"+name)
		}
	})

	t.Run("409 then retry POST errors", func(t *testing.T) {
		t.Parallel()
		boom := errors.New("retry boom")
		fake := &fakeK8s{postSeq: []fakePostResp{
			{status: http.StatusConflict},
			{err: boom},
		}}
		e := newWithClient(Config{Namespace: "ns"}, fake)
		err := e.applyResource(context.Background(), path, name, map[string]string{"k": "v"})
		if !errors.Is(err, boom) {
			t.Errorf("expected the retried POST's error to propagate, got %v", err)
		}
		if len(fake.deletes) != 1 {
			t.Errorf("expected exactly one delete before the retry, got %v", fake.deletes)
		}
	})

	t.Run("non-conflict >=400 status", func(t *testing.T) {
		t.Parallel()
		fake := &fakeK8s{postStatuses: []int{http.StatusInternalServerError}}
		e := newWithClient(Config{Namespace: "ns"}, fake)
		err := e.applyResource(context.Background(), path, name, map[string]string{"k": "v"})
		if err == nil {
			t.Fatal("expected an error for a >=400 status")
		}
		if len(fake.deletes) != 0 {
			t.Errorf("a non-409 error must not trigger a delete, got deletes=%v", fake.deletes)
		}
	})

	t.Run("POST transport error", func(t *testing.T) {
		t.Parallel()
		boom := errors.New("transport boom")
		fake := &fakeK8s{postErr: boom}
		e := newWithClient(Config{Namespace: "ns"}, fake)
		err := e.applyResource(context.Background(), path, name, map[string]string{"k": "v"})
		if !errors.Is(err, boom) {
			t.Errorf("expected the transport error to propagate, got %v", err)
		}
	})
}

// TestWarehousePhase covers the coordinator Deployment read: k8s error, 404
// → stopped, other non-200 → error, unparseable body → error, a ready replica
// → running without reading any pod, and no ready replica → the coordinator
// pods are listed by the role label before it reads as starting. What the
// pods say is covered by TestWarehousePhase_PodHealth.
func TestWarehousePhase(t *testing.T) {
	const id = "wh-abc12345"
	depPath := "/apis/apps/v1/namespaces/ns/deployments/" + whShortName(id)
	podsPath := "/api/v1/namespaces/ns/pods?labelSelector=app=trino-warehouse,warehouse-id=" + id + ",role=coordinator"

	tests := []struct {
		name      string
		resp      fakeGetResp
		wantPhase clusterspec.Phase
		wantErr   bool
		wantGets  []string
	}{
		{"k8s error", fakeGetResp{err: errors.New("boom")}, clusterspec.PhaseError, true, []string{depPath}},
		{"not found", fakeGetResp{status: http.StatusNotFound}, clusterspec.PhaseStopped, false, []string{depPath}},
		{"other non-200", fakeGetResp{status: http.StatusInternalServerError}, clusterspec.PhaseError, true, []string{depPath}},
		{"unparseable body", fakeGetResp{status: http.StatusOK, body: []byte("not json")}, clusterspec.PhaseError, true, []string{depPath}},
		{"ready", fakeGetResp{status: http.StatusOK, body: []byte(`{"status":{"readyReplicas":1}}`)}, clusterspec.PhaseRunning, false, []string{depPath}},
		{"not yet ready", fakeGetResp{status: http.StatusOK, body: []byte(`{"status":{"readyReplicas":0}}`)}, clusterspec.PhaseStarting, false, []string{depPath, podsPath}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeK8s{
				getByPath:  map[string]fakeGetResp{podsPath: {status: http.StatusOK, body: []byte(`{"items":[]}`)}},
				getDefault: tc.resp,
			}
			e := newWithClient(Config{Namespace: "ns"}, fake)

			phase, message, err := e.WarehousePhase(context.Background(), id)
			if (err != nil) != tc.wantErr {
				t.Errorf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if phase != tc.wantPhase {
				t.Errorf("phase = %v, want %v", phase, tc.wantPhase)
			}
			if message != "" {
				t.Errorf("message = %q, want none", message)
			}
			if !slices.Equal(fake.gets, tc.wantGets) {
				t.Errorf("gets = %v, want exactly %v", fake.gets, tc.wantGets)
			}
		})
	}
}

// TestRunningSparkClusterIDs mirrors TestRunningWarehouseIDs for the Spark
// cluster read path (cluster-id label, scAppLabel/scManagedBy selector).
func TestRunningSparkClusterIDs(t *testing.T) {
	wantPath := "/apis/apps/v1/namespaces/ns/deployments?labelSelector=app=spark-cluster,managed-by=platform-agent"

	tests := []struct {
		name string
		resp fakeGetResp
		want []string
	}{
		{"k8s error", fakeGetResp{err: errors.New("boom")}, nil},
		{"non-200 status", fakeGetResp{status: http.StatusInternalServerError}, nil},
		{"unparseable body", fakeGetResp{status: http.StatusOK, body: []byte("not json")}, nil},
		{
			"mixed items — missing label and zero-ready skipped",
			fakeGetResp{status: http.StatusOK, body: []byte(`{"items":[
				{"metadata":{"labels":{}},"status":{"readyReplicas":1}},
				{"metadata":{"labels":{"cluster-id":"sc-1"}},"status":{"readyReplicas":0}},
				{"metadata":{"labels":{"cluster-id":"sc-2"}},"status":{"readyReplicas":3}}
			]}`)},
			[]string{"sc-2"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeK8s{getDefault: tc.resp}
			e := newWithClient(Config{Namespace: "ns"}, fake)

			got := e.RunningSparkClusterIDs(context.Background())
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
			if len(fake.gets) != 1 || fake.gets[0] != wantPath {
				t.Errorf("gets = %v, want exactly [%s]", fake.gets, wantPath)
			}
		})
	}
}

// TestSparkClusterPhase mirrors TestWarehousePhase for the Spark cluster
// deployment.
func TestSparkClusterPhase(t *testing.T) {
	const id = "sc-abc12345"
	wantPath := "/apis/apps/v1/namespaces/ns/deployments/" + scShortName(id)

	tests := []struct {
		name      string
		resp      fakeGetResp
		wantPhase clusterspec.Phase
		wantErr   bool
	}{
		{"k8s error", fakeGetResp{err: errors.New("boom")}, clusterspec.PhaseError, true},
		{"not found", fakeGetResp{status: http.StatusNotFound}, clusterspec.PhaseStopped, false},
		{"other non-200", fakeGetResp{status: http.StatusInternalServerError}, clusterspec.PhaseError, true},
		{"unparseable body", fakeGetResp{status: http.StatusOK, body: []byte("not json")}, clusterspec.PhaseError, true},
		{"ready", fakeGetResp{status: http.StatusOK, body: []byte(`{"status":{"readyReplicas":1}}`)}, clusterspec.PhaseRunning, false},
		{"not yet ready", fakeGetResp{status: http.StatusOK, body: []byte(`{"status":{"readyReplicas":0}}`)}, clusterspec.PhaseStarting, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeK8s{getDefault: tc.resp}
			e := newWithClient(Config{Namespace: "ns"}, fake)

			phase, err := e.SparkClusterPhase(context.Background(), id)
			if (err != nil) != tc.wantErr {
				t.Errorf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if phase != tc.wantPhase {
				t.Errorf("phase = %v, want %v", phase, tc.wantPhase)
			}
			if len(fake.gets) != 1 || fake.gets[0] != wantPath {
				t.Errorf("gets = %v, want exactly [%s]", fake.gets, wantPath)
			}
		})
	}
}

// Values the agent's own process environment carries in these tests. They must
// never show up in anything the agent sends to the API server.
const (
	agentEnvAccessKey = "agent-env-access-key-leak-0001"
	agentEnvSecretKey = "agent-env-secret-leak-0001"
	// Catalog credentials as the agent's env once carried them, set by the
	// catalog credential tests under those env vars.
	agentEnvTrinoCredential = "trino-client:catalog-cred-leak-0001" //nolint:gosec // a test marker, not a credential
	agentEnvSparkCredential = "spark-client:catalog-cred-leak-0002" //nolint:gosec // a test marker, not a credential
)

// setAgentCatalogCredentialEnv puts catalog credentials into the agent's own
// process env, under the names it used to read them from, so a test can show
// none of them reaches anything the agent sends.
func setAgentCatalogCredentialEnv(t *testing.T) {
	t.Helper()
	t.Setenv("TRINO_ICEBERG_CREDENTIAL", agentEnvTrinoCredential)
	t.Setenv("SPARK_ICEBERG_CREDENTIAL", agentEnvSparkCredential)
}

// s3KeyLiteral matches an object-store key property set to anything other
// than a ${...} reference, in Trino catalog, Spark conf or JVM option syntax.
var s3KeyLiteral = regexp.MustCompile(`(aws-access-key|aws-secret-key|access-key-id|secret-access-key|s3a\.access\.key|s3a\.secret\.key|aws\.accessKeyId|aws\.secretAccessKey)=([^$]|\$[^{]|$)`)

func assertNoS3KeyLiteral(t *testing.T, path string, body []byte) {
	t.Helper()
	for _, v := range []string{agentEnvAccessKey, agentEnvSecretKey} {
		if strings.Contains(string(body), v) {
			t.Errorf("POST %s carries the agent's own env value %q", path, v)
		}
	}
	if m := s3KeyLiteral.Find(body); m != nil {
		t.Errorf("POST %s sets an object-store key to a literal: %q", path, m)
	}
}

// assertS3SecretRefEnv checks that the named container in a posted
// Deployment reads both keys from testS3Creds.
func assertS3SecretRefEnv(t *testing.T, body []byte, container string) {
	t.Helper()
	var dep struct {
		Spec struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Name string           `json:"name"`
						Env  []map[string]any `json:"env"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(body, &dep); err != nil {
		t.Fatal(err)
	}
	want := []map[string]any{
		{"name": "AWS_ACCESS_KEY_ID", "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "object-store-credentials", "key": "access-key"}}},
		{"name": "AWS_SECRET_ACCESS_KEY", "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "object-store-credentials", "key": "secret-key"}}},
	}
	for _, c := range dep.Spec.Template.Spec.Containers {
		if c.Name != container {
			continue
		}
		for _, w := range want {
			if !slices.ContainsFunc(c.Env, func(e map[string]any) bool { return reflect.DeepEqual(e, w) }) {
				t.Errorf("container %s env lacks %v; got %v", container, w, c.Env)
			}
		}
		return
	}
	t.Errorf("no container %q in deployment", container)
}

func TestS3CredentialEnv_DefaultKeys(t *testing.T) {
	cases := []struct {
		name    string
		ref     S3CredentialsSecret
		wantAK  string
		wantSK  string
		wantSec string
	}{
		{"explicit keys", S3CredentialsSecret{Name: "s3", AccessKeyKey: "ak", SecretKeyKey: "sk"}, "ak", "sk", "s3"},
		{"default keys", S3CredentialsSecret{Name: "s3"}, "access-key", "secret-key", "s3"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestExecutor(Config{S3CredentialsSecret: tc.ref}).s3CredentialEnv()
			want := []map[string]any{
				secretKeyEnv("AWS_ACCESS_KEY_ID", tc.wantSec, tc.wantAK),
				secretKeyEnv("AWS_SECRET_ACCESS_KEY", tc.wantSec, tc.wantSK),
			}
			if !reflect.DeepEqual(env, want) {
				t.Errorf("env = %v, want %v", env, want)
			}
		})
	}
}

// TestEnsureRunning_S3CredentialsSecretRequired pins that neither engine
// starts without the Secret name, and that nothing reaches the API server.
func TestEnsureRunning_S3CredentialsSecretRequired(t *testing.T) {
	cfg := testCfg()
	cfg.S3CredentialsSecret = S3CredentialsSecret{}
	cases := map[string]func(e *Executor) error{
		"warehouse": func(e *Executor) error {
			return e.EnsureWarehouseRunning(context.Background(), domain.WarehouseSpec{ID: "wh-1", Name: "w", Profile: "s", HeapSizeGb: 2})
		},
		"spark cluster": func(e *Executor) error {
			return e.EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-1"})
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			fake := &recordingK8s{}
			err := run(newWithClient(cfg, fake))
			if err == nil || !strings.Contains(err.Error(), "S3_CREDENTIALS_SECRET") {
				t.Fatalf("want error naming S3_CREDENTIALS_SECRET, got %v", err)
			}
			if len(fake.posts)+len(fake.deletes)+len(fake.patches)+len(fake.gets) != 0 {
				t.Errorf("rejected config made k8s calls: %+v", fake)
			}
		})
	}
}

// TestEnsureRunning_CatalogCredentialsSecretRequired pins that neither engine
// starts, and a warehouse never reads as stale, without the catalog
// credentials Secret's name, and that nothing reaches the API server.
func TestEnsureRunning_CatalogCredentialsSecretRequired(t *testing.T) {
	cfg := testCfg()
	cfg.CatalogCredentialsSecret = CatalogCredentialsSecret{}
	spec := domain.WarehouseSpec{ID: "wh-1", Name: "w", Profile: "s", HeapSizeGb: 2}
	cases := map[string]func(e *Executor) error{
		"warehouse": func(e *Executor) error { return e.EnsureWarehouseRunning(context.Background(), spec) },
		"staleness check": func(e *Executor) error {
			_, err := e.WarehouseConfigStale(context.Background(), spec)
			return err
		},
		"spark cluster": func(e *Executor) error {
			return e.EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-1"})
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			fake := &recordingK8s{}
			err := run(newWithClient(cfg, fake))
			if err == nil || !strings.Contains(err.Error(), "CATALOG_CREDENTIALS_SECRET") {
				t.Fatalf("want error naming CATALOG_CREDENTIALS_SECRET, got %v", err)
			}
			if len(fake.posts)+len(fake.deletes)+len(fake.patches)+len(fake.gets) != 0 {
				t.Errorf("rejected config made k8s calls: %+v", fake)
			}
		})
	}
}

func TestCatalogCredentialEnv_DefaultKeys(t *testing.T) {
	cases := []struct {
		name                 string
		ref                  CatalogCredentialsSecret
		wantTrino, wantSpark string
	}{
		{"explicit keys", CatalogCredentialsSecret{Name: "cat", TrinoKey: "tk", SparkKey: "sk"}, "tk", "sk"},
		{"default keys", CatalogCredentialsSecret{Name: "cat"}, "trino-credential", "spark-credential"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestExecutor(Config{CatalogCredentialsSecret: tc.ref})
			if got, want := e.trinoCatalogCredentialEnvVar(), secretKeyEnv("TRINO_CATALOG_CREDENTIAL", "cat", tc.wantTrino); !reflect.DeepEqual(got, want) {
				t.Errorf("trino env = %v, want %v", got, want)
			}
			if got, want := e.sparkCatalogCredentialEnvVar(), secretKeyEnv("SPARK_CATALOG_CREDENTIAL", "cat", tc.wantSpark); !reflect.DeepEqual(got, want) {
				t.Errorf("spark env = %v, want %v", got, want)
			}
		})
	}
}

// catalogCredentialLiteral matches a catalog credential property set to
// anything other than a ${...} reference, in Trino catalog or Spark conf
// syntax.
var catalogCredentialLiteral = regexp.MustCompile(`\.credential=([^$]|\$[^{]|$)`)

// postedName is the metadata.name of a posted object.
func postedName(t *testing.T, body []byte) string {
	t.Helper()
	var obj struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(body, &obj); err != nil {
		t.Fatal(err)
	}
	return obj.Metadata.Name
}

// assertNoCatalogCredential checks that a posted object carries no catalog
// credential from the agent's own env, in plain text or in the base64 Secret
// data uses, sets no credential property to a literal, and is not the
// catalog credentials Secret: the agent references it and never writes it.
func assertNoCatalogCredential(t *testing.T, path string, body []byte) {
	t.Helper()
	if postedName(t, body) == testCatalogCreds.Name {
		t.Errorf("POST %s writes the catalog credentials Secret", path)
	}
	for _, v := range []string{agentEnvTrinoCredential, agentEnvSparkCredential} {
		if strings.Contains(string(body), v) || strings.Contains(string(body), base64.StdEncoding.EncodeToString([]byte(v))) {
			t.Errorf("POST %s carries the catalog credential %q", path, v)
		}
	}
	if m := catalogCredentialLiteral.Find(body); m != nil {
		t.Errorf("POST %s sets a catalog credential to a literal: %q", path, m)
	}
}

type podContainer struct {
	Name string           `json:"name"`
	Args []string         `json:"args"`
	Env  []map[string]any `json:"env"`
}

// deploymentContainers decodes the pod template containers of a posted
// Deployment.
func deploymentContainers(t *testing.T, body []byte) []podContainer {
	t.Helper()
	var dep struct {
		Spec struct {
			Template struct {
				Spec struct {
					Containers []podContainer `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(body, &dep); err != nil {
		t.Fatal(err)
	}
	return dep.Spec.Template.Spec.Containers
}

// assertOnlyCatalogCredentialRef checks that a container references exactly
// one key of testCatalogCreds, as envVar, or none when envVar is empty.
func assertOnlyCatalogCredentialRef(t *testing.T, c podContainer, envVar, key string) {
	t.Helper()
	var got, want []map[string]any
	for _, e := range c.Env {
		vf, _ := e["valueFrom"].(map[string]any)
		ref, _ := vf["secretKeyRef"].(map[string]any)
		if ref["name"] == testCatalogCreds.Name {
			got = append(got, e)
		}
	}
	if envVar != "" {
		want = []map[string]any{{"name": envVar, "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": testCatalogCreds.Name, "key": key}}}}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("container %s references the catalog credentials Secret as %v, want %v", c.Name, got, want)
	}
}
