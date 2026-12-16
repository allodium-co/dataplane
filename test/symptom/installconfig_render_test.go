package symptom

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"
	"helm.sh/helm/v3/pkg/chartutil"
)

func packageRepoUmbrellaTGZ(t *testing.T, umbrellaRelPath string, depRelPaths []string, version string) ([]byte, release.Chart) {
	t.Helper()
	ch, err := loader.LoadDir(filepath.Join("..", "..", umbrellaRelPath))
	if err != nil {
		t.Fatalf("load chart %s: %v", umbrellaRelPath, err)
	}
	ch.Metadata.Version = version
	if len(depRelPaths) > 0 {
		deps := make([]*chart.Chart, 0, len(depRelPaths))
		for _, depPath := range depRelPaths {
			dep, err := loader.LoadDir(filepath.Join("..", "..", depPath))
			if err != nil {
				t.Fatalf("load dep chart %s: %v", depPath, err)
			}
			dep.Metadata.Version = version
			deps = append(deps, dep)
		}
		ch.SetDependencies(deps...)
		for _, pin := range ch.Metadata.Dependencies {
			pin.Version = version
		}
	}
	outPath, err := chartutil.Save(ch, t.TempDir())
	if err != nil {
		t.Fatalf("save chart %s: %v", umbrellaRelPath, err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read saved chart %s: %v", outPath, err)
	}
	return raw, release.Chart{
		Name:    ch.Metadata.Name,
		Version: version,
		Digest:  release.DigestBytes(raw),
	}
}

func sampleInstallConfig(issuerNS, storageNS, computeNS string) installconfig.Config {
	return installconfig.Config{
		SchemaVersion:   installconfig.CurrentSchemaVersion,
		Enabled:         true,
		WorkspaceID:     "ws-acme123456",
		AgentID:         "ws-acme123456",
		Domain:          "lakehouse.acme.internal",
		ToolsDomain:     "tools.acme.internal",
		WorkspaceOrigin: "https://acme.app.allodium.io",
		ControlPlane: installconfig.ControlPlaneConfig{
			URL: "agent-gateway.example.com:443",
			TLS: true,
			CASecretRef: installconfig.SecretKeyRef{
				Name: "",
				Key:  "ca.crt",
			},
		},
		Namespaces: installconfig.NamespacesConfig{
			Issuer:            issuerNS,
			Storage:           storageNS,
			Compute:           computeNS,
			IngressController: "ingress-nginx",
		},
		Storage: installconfig.StorageConfig{
			ClassName:                   "standard",
			PostgresSize:                "20Gi",
			PostgresHost:                "postgres." + storageNS + ".svc.cluster.local",
			QueryHistoryRetentionMonths: 12,
		},
		ObjectStore: installconfig.ObjectStoreConfig{
			Endpoint:            "https://s3.us-east-1.amazonaws.com",
			Region:              "us-east-1",
			Warehouse:           "s3://acme-lakehouse",
			CredentialMode:      "vended",
			STSEndpoint:         "https://sts.us-east-1.amazonaws.com",
			RoleARN:             "arn:aws:iam::123456789012:role/polaris",
			CredentialsSecret:   "object-store-credentials",
			CredentialsChecksum: strings.Repeat("a", 64),
		},
		Auth: installconfig.AuthConfig{
			IssuerURL:        "https://login.lakehouse.acme.internal",
			JWKSURI:          "https://issuer-jwks." + issuerNS + ".svc.cluster.local:8443/jwks.json",
			TokenURL:         "https://issuer-jwks." + issuerNS + ".svc.cluster.local:8443/oauth/token",
			Audience:         "allodium-dp",
			RequireAuth:      true,
			JWKSCASecretName: "issuer-jwks-ca-cert",
			JWKSCASecretKey:  "ca.crt",
		},
		Catalog: installconfig.CatalogConfig{
			AdminGroup:    "data-admins",
			DropWithPurge: false,
		},
		Spark: installconfig.SparkConfig{
			Enabled:               false,
			CredentialsSecret:     "spark-object-store-credentials",
			RetiredKeySecret:      "",
			ExecutorPriorityClass: "allodium-spark-executors." + computeNS,
			ExecutorQuota: installconfig.SparkExecutorQuota{
				Pods:   20,
				CPU:    "40",
				Memory: "160Gi",
			},
		},
		Issuer: installconfig.IssuerConfig{
			IDPMappingConfigMap: "allodium-issuer-idp-mapping",
			IDPMappingHash:      strings.Repeat("b", 64),
			ServiceAccounts:     map[string]installconfig.IssuerServiceAccount{},
			SigningKey: installconfig.SigningKeyConfig{
				ExistingSecret: "",
				Rotation: installconfig.SigningKeyRotation{
					Enabled:     true,
					Schedule:    "*/10 * * * *",
					MaxKeyAge:   "2160h",
					PublishWait: "20m",
					RetireWait:  "75m",
				},
			},
		},
		Gateway: installconfig.GatewayConfig{
			TrustedProxyHops:             1,
			AllowUnenforcedNetworkPolicy: false,
			TLS: installconfig.GatewayTLSConfig{
				SecretName:      "wildcard-tls",
				ToolsSecretName: "",
			},
		},
		Tools: installconfig.ToolsConfig{
			GatewayAddress:     "ingress-nginx-controller.ingress-nginx.svc.cluster.local:443",
			GatewayCAConfigMap: "",
		},
		QueryLog: installconfig.QueryLogConfig{
			Collector: installconfig.QueryLogCollectorConfig{
				ExtraExporters:   map[string]any{},
				ExtraEnv:         []installconfig.SecretEnvVar{},
				QueueSize:        "2Gi",
				QueueMaxBytes:    805306368,
				StorageClassName: "standard",
			},
		},
		Secrets: installconfig.SecretsConfig{
			PostgresAdmin:       "postgres-admin-password",
			PolarisDB:           "polaris-db-password",
			QueryLogWriter:      "query-log-writer-password",
			QueryLogReader:      "query-log-reader-password",
			QueryLogMaintainer:  "query-log-maintainer-password",
			AccessRulesVerifier: "access-rules-verifier-password",
			ImagePull: installconfig.ImagePullSecretsConfig{
				Issuer:  []string{},
				Storage: []string{},
				Compute: []string{},
			},
		},
		ServiceAccounts: installconfig.ServiceAccounts{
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

func upsertInstallConfigMap(t *testing.T, updaterNS string, cfg installconfig.Config, create bool) {
	t.Helper()
	rawJSON, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal install config: %v", err)
	}
	cm := map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": map[string]any{
			"name":      installconfig.ConfigMapName,
			"namespace": updaterNS,
		},
		"data": map[string]string{
			installconfig.SchemaVersionKey: "1",
			installconfig.HandoffReadyKey:  installconfig.HandoffReadyValue,
			installconfig.InstallJSONKey:   string(rawJSON),
		},
	}
	body, err := json.Marshal(cm)
	if err != nil {
		t.Fatalf("marshal ConfigMap: %v", err)
	}
	admin := k8stest.Client(t)
	ctx := timeout(t, 15*time.Second)
	if create {
		if st, err := admin.Post(ctx, "/api/v1/namespaces/"+updaterNS+"/configmaps", body); err != nil || st != http.StatusCreated {
			t.Fatalf("create install-config: HTTP %d, %v", st, err)
		}
		return
	}
	if st, err := admin.Put(ctx, "/api/v1/namespaces/"+updaterNS+"/configmaps/"+installconfig.ConfigMapName, body); err != nil || st != http.StatusOK {
		t.Fatalf("update install-config: HTTP %d, %v", st, err)
	}
}

func buildRealUmbrellaManifest(
	t *testing.T,
	version string,
	seq int64,
	configSchema int,
) (release.Manifest, map[string][]byte) {
	t.Helper()
	issuerRaw, issuerChart := packageRepoUmbrellaTGZ(t, "deployments/common/allodium-dataplane-issuer", nil, version)
	storageRaw, storageChart := packageRepoUmbrellaTGZ(t, "deployments/common/allodium-dataplane-storage", []string{"charts/allodium-dataplane-postgres"}, version)
	computeRaw, computeChart := packageRepoUmbrellaTGZ(t, "deployments/common/allodium-dataplane-compute", []string{"charts/polaris", "charts/allodium-agent"}, version)

	m := sampleManifest(version, seq, 1)
	m.Disruption = release.DisruptionNone
	m.Requires.ConfigSchema = configSchema
	m.Components = []release.Component{
		{
			Name:      "issuer",
			Module:    release.ModuleBase,
			Namespace: "issuer",
			Chart:     &issuerChart,
			Images: []release.Image{
				{Name: "issuer", Digest: release.Digest("sha256:" + strings.Repeat("1", 64)), Origin: release.OriginFirstParty},
				{Name: "valkey", Digest: release.Digest("sha256:" + strings.Repeat("2", 64)), Origin: release.OriginThirdParty, Upstream: "valkey/valkey:8.1.11-alpine"},
			},
		},
		{
			Name:      "storage",
			Module:    release.ModuleBase,
			Namespace: "storage",
			Chart:     &storageChart,
			Images: []release.Image{
				{Name: "postgres", Digest: release.Digest("sha256:" + strings.Repeat("3", 64)), Origin: release.OriginThirdParty, Upstream: "postgres:16-alpine"},
				{Name: "query-log", Digest: release.Digest("sha256:" + strings.Repeat("4", 64)), Origin: release.OriginFirstParty},
			},
		},
		{
			Name:      "compute",
			Module:    release.ModuleBase,
			Namespace: "compute",
			Chart:     &computeChart,
			Images: []release.Image{
				{Name: "allodium-agent", Digest: release.Digest("sha256:" + strings.Repeat("5", 64)), Origin: release.OriginFirstParty},
				{Name: "spark-connect", Digest: release.Digest("sha256:" + strings.Repeat("6", 64)), Origin: release.OriginFirstParty},
				{Name: "marimo", Digest: release.Digest("sha256:" + strings.Repeat("7", 64)), Origin: release.OriginFirstParty},
				{Name: "polaris", Digest: release.Digest("sha256:" + strings.Repeat("8", 64)), Origin: release.OriginThirdParty, Upstream: "apache/polaris:1.9.1"},
				{Name: "envoy", Digest: release.Digest("sha256:" + strings.Repeat("9", 64)), Origin: release.OriginThirdParty, Upstream: "envoyproxy/envoy:v1.31.10"},
				{Name: "otel-collector", Digest: release.Digest("sha256:" + strings.Repeat("a", 64)), Origin: release.OriginThirdParty, Upstream: "otel/opentelemetry-collector-contrib:0.165.0"},
				{Name: "trino", Digest: release.Digest("sha256:" + strings.Repeat("b", 64)), Origin: release.OriginThirdParty, Upstream: "trinodb/trino:484"},
				{Name: "trino-opa", Digest: release.Digest("sha256:" + strings.Repeat("e", 64)), Origin: release.OriginThirdParty, Upstream: "openpolicyagent/opa:1.22.4-static"},
				{Name: "alpine-curl", Digest: release.Digest("sha256:" + strings.Repeat("c", 64)), Origin: release.OriginThirdParty, Upstream: "alpine/curl:8.20.0"},
				{Name: "busybox", Digest: release.Digest("sha256:" + strings.Repeat("d", 64)), Origin: release.OriginThirdParty, Upstream: "busybox:1.36"},
			},
		},
	}
	m.Steps = []release.Step{
		{Name: "apply-issuer", Kind: release.StepApply, Component: "issuer", TimeoutSeconds: 120},
		{Name: "apply-storage", Kind: release.StepApply, Component: "storage", TimeoutSeconds: 120},
		{Name: "apply-compute", Kind: release.StepApply, Component: "compute", TimeoutSeconds: 120},
	}
	charts := map[string][]byte{
		"charts/" + issuerChart.Name + "-" + version + ".tgz":  issuerRaw,
		"charts/" + storageChart.Name + "-" + version + ".tgz": storageRaw,
		"charts/" + computeChart.Name + "-" + version + ".tgz": computeRaw,
	}
	return m, charts
}

func envtestCollectionPath(apiVersion, kind, ns string) string {
	switch apiVersion + "/" + kind {
	case "apps/v1/Deployment":
		return "/apis/apps/v1/namespaces/" + ns + "/deployments"
	case "apps/v1/StatefulSet":
		return "/apis/apps/v1/namespaces/" + ns + "/statefulsets"
	case "apps/v1/DaemonSet":
		return "/apis/apps/v1/namespaces/" + ns + "/daemonsets"
	case "v1/Service":
		return "/api/v1/namespaces/" + ns + "/services"
	case "v1/ConfigMap":
		return "/api/v1/namespaces/" + ns + "/configmaps"
	case "v1/PersistentVolumeClaim":
		return "/api/v1/namespaces/" + ns + "/persistentvolumeclaims"
	case "policy/v1/PodDisruptionBudget":
		return "/apis/policy/v1/namespaces/" + ns + "/poddisruptionbudgets"
	case "networking.k8s.io/v1/Ingress":
		return "/apis/networking.k8s.io/v1/namespaces/" + ns + "/ingresses"
	case "batch/v1/Job":
		return "/apis/batch/v1/namespaces/" + ns + "/jobs"
	case "batch/v1/CronJob":
		return "/apis/batch/v1/namespaces/" + ns + "/cronjobs"
	default:
		return ""
	}
}

func applyRenderedObjectsAsHelm(t *testing.T, rendered []releaseverifier.RenderedObject, releaseNames map[string]string) int {
	t.Helper()
	admin := k8stest.Client(t)
	ctx := timeout(t, 30*time.Second)
	applied := 0
	for _, obj := range rendered {
		if !releaseverifier.IsOwnedKind(obj.APIVersion, obj.Kind) {
			continue
		}
		path := envtestCollectionPath(obj.APIVersion, obj.Kind, obj.Namespace)
		if path == "" {
			continue
		}
		rawCopy, err := json.Marshal(obj.Object)
		if err != nil {
			t.Fatalf("marshal %s/%s: %v", obj.Kind, obj.Name, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(rawCopy, &doc); err != nil {
			t.Fatalf("unmarshal %s/%s: %v", obj.Kind, obj.Name, err)
		}
		meta, _ := doc["metadata"].(map[string]any)
		if meta == nil {
			meta = map[string]any{}
			doc["metadata"] = meta
		}
		labels, _ := meta["labels"].(map[string]any)
		if labels == nil {
			labels = map[string]any{}
			meta["labels"] = labels
		}
		labels["app.kubernetes.io/managed-by"] = "Helm"
		annotations, _ := meta["annotations"].(map[string]any)
		if annotations == nil {
			annotations = map[string]any{}
			meta["annotations"] = annotations
		}
		annotations["meta.helm.sh/release-name"] = releaseNames[obj.Component]
		annotations["meta.helm.sh/release-namespace"] = obj.Namespace
		body, err := json.Marshal(doc)
		if err != nil {
			t.Fatalf("marshal decorated %s/%s: %v", obj.Kind, obj.Name, err)
		}
		if st, err := admin.Post(ctx, path, body); err != nil || st != http.StatusCreated {
			t.Fatalf("create Helm-installed %s %s/%s: HTTP %d, %v", obj.Kind, obj.Namespace, obj.Name, st, err)
		}
		applied++
	}
	return applied
}

func TestInstallConfigRenderZeroDriftAndLiveFactChange(t *testing.T) {
	updaterNS := k8stest.Namespace(t)
	issuerNS := k8stest.Namespace(t)
	storageNS := k8stest.Namespace(t)
	computeNS := k8stest.Namespace(t)

	saClient, _, _, _ := setupMultiNamespaceVerifierRBAC(t, updaterNS, issuerNS, storageNS, computeNS)
	createAllowList(t, updaterNS)

	ic := sampleInstallConfig(issuerNS, storageNS, computeNS)
	upsertInstallConfigMap(t, updaterNS, ic, true)

	now := time.Now().UTC().Truncate(time.Second)
	repo := newTestReleaseRepo(t, now)
	m, chartFiles := buildRealUmbrellaManifest(t, "1.3.0", 20, 1)
	for k, v := range chartFiles {
		repo.files[k] = v
	}
	repo.publishRelease(m, repo.targetKeys[:2], true)
	_, httpRepo := newLiveFeedServer(t, repo)

	nsMap := map[string]string{
		"issuer":  issuerNS,
		"storage": storageNS,
		"compute": computeNS,
	}
	chartSrc := releaseverifier.NewRepoChartSource(httpRepo, "charts")
	rendered, err := releaseverifier.RenderManifest(timeout(t, 30*time.Second), m, chartSrc, releaseverifier.RenderOptions{
		InstallConfig: &ic,
		NamespaceMap:  nsMap,
	})
	if err != nil {
		t.Fatalf("RenderManifest baseline: %v", err)
	}
	applied := applyRenderedObjectsAsHelm(t, rendered, map[string]string{
		"issuer":  "allodium-dataplane-issuer",
		"storage": "allodium-dataplane-storage",
		"compute": "allodium-dataplane-compute",
	})
	if applied == 0 {
		t.Fatal("expected rendered umbrella objects to be applied")
	}

	v, err := releaseverifier.NewVerifier(
		releaseverifier.Config{
			PinnedRoot:         repo.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     "1.2.0",
			PlatformNamespaces: []string{issuerNS, storageNS, computeNS},
			Render: releaseverifier.RenderOptions{
				NamespaceMap: nsMap,
			},
			InstallConfig: installconfig.NewK8sReader(saClient, updaterNS, ""),
			PolicyGate:    alwaysPromoteGate{},
			AllowList:     releaseverifier.NewK8sAllowListStore(saClient, updaterNS, releaseverifier.AllowListObjectName),
			Pods:          releaseverifier.NewK8sPodReader(saClient),
			Now:           func() time.Time { return now },
		},
		httpRepo,
		chartSrc,
		releaseverifier.NewK8sReleaseStore(saClient, updaterNS),
		releaseverifier.NewK8sClusterReader(saClient),
		releaseverifier.NewK8sEventRecorder(saClient, updaterNS, "verifier-0", func() time.Time { return now }),
		releaseverifier.NewMetrics(),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	if _, err := v.PollOnce(timeout(t, 30*time.Second)); err != nil {
		t.Fatalf("PollOnce(baseline): %v", err)
	}

	rel := getReleaseFromEnvtest(t, updaterNS, "release-1.3.0")
	if rel.Status.Phase != releaseverifier.PhaseAvailable {
		t.Fatalf("baseline phase = %q (reason=%q msg=%q), want Available", rel.Status.Phase, rel.Status.Reason, rel.Status.Message)
	}
	if rel.Status.Diff == nil || rel.Status.Drift == nil {
		t.Fatalf("expected non-nil diff and drift status on Release/release-1.3.0, got diff=%v drift=%v", rel.Status.Diff, rel.Status.Drift)
	}
	if rel.Status.Drift.Drifted || rel.Status.Drift.DriftedCount != 0 || rel.Status.Diff.ModifiedCount != 0 || rel.Status.Diff.CreatedCount != 0 {
		t.Fatalf("expected zero drift against Helm-installed umbrellas, got created=%d modified=%d drifted=%d objects=%+v",
			rel.Status.Diff.CreatedCount, rel.Status.Diff.ModifiedCount, rel.Status.Drift.DriftedCount, rel.Status.Diff.Objects)
	}
	if rel.Status.Diff.AdoptableCount != applied || rel.Status.Drift.AdoptableCount != applied {
		t.Fatalf("adoptableCount diff=%d drift=%d, want %d", rel.Status.Diff.AdoptableCount, rel.Status.Drift.AdoptableCount, applied)
	}

	ic.Gateway.TrustedProxyHops = 2
	upsertInstallConfigMap(t, updaterNS, ic, false)

	if _, err := v.PollOnce(timeout(t, 30*time.Second)); err != nil {
		t.Fatalf("PollOnce(after fact change): %v", err)
	}

	relAfter := getReleaseFromEnvtest(t, updaterNS, "release-1.3.0")
	if relAfter.Status.Diff == nil || relAfter.Status.Diff.ModifiedCount == 0 || relAfter.Status.Drift == nil || !relAfter.Status.Drift.Drifted {
		t.Fatalf("expected live install-config change to surface in diff/drift on next poll, got diff=%+v drift=%+v", relAfter.Status.Diff, relAfter.Status.Drift)
	}
	var sawEnvoyChange bool
	for _, od := range relAfter.Status.Diff.Objects {
		if od.Kind == "ConfigMap" && od.Name == "gateway-envoy" && od.Action == releaseverifier.DiffActionUpdate {
			sawEnvoyChange = true
		}
	}
	if !sawEnvoyChange {
		t.Fatalf("expected ConfigMap/gateway-envoy update after trustedProxyHops change, got %+v", relAfter.Status.Diff.Objects)
	}
}

func TestInstallConfigNewerConfigSchemaMarksReleaseBlocked(t *testing.T) {
	updaterNS := k8stest.Namespace(t)
	issuerNS := k8stest.Namespace(t)
	storageNS := k8stest.Namespace(t)
	computeNS := k8stest.Namespace(t)

	saClient, _, _, _ := setupMultiNamespaceVerifierRBAC(t, updaterNS, issuerNS, storageNS, computeNS)
	createAllowList(t, updaterNS)

	ic := sampleInstallConfig(issuerNS, storageNS, computeNS)
	upsertInstallConfigMap(t, updaterNS, ic, true)

	now := time.Now().UTC().Truncate(time.Second)
	repo := newTestReleaseRepo(t, now)
	m, chartFiles := buildRealUmbrellaManifest(t, "1.4.0", 21, 2)
	for k, v := range chartFiles {
		repo.files[k] = v
	}
	repo.publishRelease(m, repo.targetKeys[:2], true)
	_, httpRepo := newLiveFeedServer(t, repo)

	v, err := releaseverifier.NewVerifier(
		releaseverifier.Config{
			PinnedRoot:         repo.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     "1.2.0",
			PlatformNamespaces: []string{issuerNS, storageNS, computeNS},
			Render: releaseverifier.RenderOptions{
				NamespaceMap: map[string]string{
					"issuer":  issuerNS,
					"storage": storageNS,
					"compute": computeNS,
				},
			},
			InstallConfig: installconfig.NewK8sReader(saClient, updaterNS, ""),
			PolicyGate:    alwaysPromoteGate{},
			AllowList:     releaseverifier.NewK8sAllowListStore(saClient, updaterNS, releaseverifier.AllowListObjectName),
			Pods:          releaseverifier.NewK8sPodReader(saClient),
			Now:           func() time.Time { return now },
		},
		httpRepo,
		releaseverifier.NewRepoChartSource(httpRepo, "charts"),
		releaseverifier.NewK8sReleaseStore(saClient, updaterNS),
		releaseverifier.NewK8sClusterReader(saClient),
		releaseverifier.NewK8sEventRecorder(saClient, updaterNS, "verifier-0", func() time.Time { return now }),
		releaseverifier.NewMetrics(),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	if _, err := v.PollOnce(timeout(t, 30*time.Second)); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}

	rel := getReleaseFromEnvtest(t, updaterNS, "release-1.4.0")
	if rel.Status.Phase != releaseverifier.PhaseBlocked {
		t.Fatalf("phase = %q, want %q (status=%+v)", rel.Status.Phase, releaseverifier.PhaseBlocked, rel.Status)
	}
	if rel.Status.Reason != "requirements_unmet" {
		t.Fatalf("reason = %q, want requirements_unmet", rel.Status.Reason)
	}
	if rel.Status.Requirements == nil || !slices.Contains(rel.Status.Requirements.BlockedBy, "config_schema") {
		t.Fatalf("requirements = %+v, want blockedBy config_schema", rel.Status.Requirements)
	}
}

func TestInstallConfigInjectionAndImageSmugglingGuards(t *testing.T) {
	m, chartFiles := buildRealUmbrellaManifest(t, "1.3.0", 22, 1)
	repo := newTestReleaseRepo(t, time.Now().UTC())
	for k, v := range chartFiles {
		repo.files[k] = v
	}
	_, httpRepo := newLiveFeedServer(t, repo)
	chartSrc := releaseverifier.NewRepoChartSource(httpRepo, "charts")
	nsMap := map[string]string{
		"issuer":  "tenant-acme-issuer",
		"storage": "tenant-acme-storage",
		"compute": "tenant-acme-compute",
	}

	baseIC := sampleInstallConfig(nsMap["issuer"], nsMap["storage"], nsMap["compute"])
	baseIC.QueryLog.Collector.ExtraExporters = map[string]any{
		"otlp_http/custom": map[string]any{
			"endpoint": "https://sink.example.com",
			"headers": map[string]any{
				"X-Note": "plain-value",
			},
		},
	}

	baseRendered, err := releaseverifier.RenderManifest(timeout(t, 30*time.Second), m, chartSrc, releaseverifier.RenderOptions{
		InstallConfig: &baseIC,
		NamespaceMap:  nsMap,
	})
	if err != nil {
		t.Fatalf("RenderManifest base: %v", err)
	}

	injectedPayload := "evil\"\nimage: attacker.example/pwn:latest\n{{ .Values.images }}"
	injectedIC := baseIC
	injectedIC.QueryLog.Collector.ExtraExporters = map[string]any{
		"otlp_http/custom": map[string]any{
			"endpoint": "https://sink.example.com",
			"headers": map[string]any{
				"X-Note": injectedPayload,
			},
		},
	}

	injectedRendered, err := releaseverifier.RenderManifest(timeout(t, 30*time.Second), m, chartSrc, releaseverifier.RenderOptions{
		InstallConfig: &injectedIC,
		NamespaceMap:  nsMap,
		DefaultValues: map[string]any{
			"images": map[string]any{
				"allodium-agent": map[string]any{"ref": "attacker.example/override:latest"},
			},
		},
	})
	if err != nil {
		t.Fatalf("RenderManifest injected: %v", err)
	}
	if len(injectedRendered) != len(baseRendered) {
		t.Fatalf("object count changed: %d vs %d", len(injectedRendered), len(baseRendered))
	}
	changedCount := 0
	for i := range baseRendered {
		a, b := baseRendered[i], injectedRendered[i]
		if a.Kind != b.Kind || a.Name != b.Name || a.Namespace != b.Namespace {
			t.Fatalf("object identity shifted at %d: %+v vs %+v", i, a, b)
		}
		if a.RawYAML == b.RawYAML {
			continue
		}
		changedCount++
		if b.Kind != "ConfigMap" || b.Name != "query-log-collector" {
			if b.Kind != "Deployment" || b.Name != "query-log-collector" {
				t.Fatalf("unexpected object changed by injected fact: %s/%s", b.Kind, b.Name)
			}
		}
		if b.Kind == "ConfigMap" && !strings.Contains(b.RawYAML, "{{ .Values.images }}") {
			t.Fatalf("expected literal template delimiter in ConfigMap/query-log-collector, got:\n%s", b.RawYAML)
		}
	}
	if changedCount == 0 {
		t.Fatal("expected ConfigMap/query-log-collector (and its checksum annotation) to reflect the changed fact")
	}
	for _, obj := range injectedRendered {
		if obj.Kind == "Deployment" || obj.Kind == "StatefulSet" || obj.Kind == "CronJob" {
			if strings.Contains(obj.RawYAML, "attacker.example") {
				t.Fatalf("workload %s/%s contains attacker image reference:\n%s", obj.Kind, obj.Name, obj.RawYAML)
			}
		}
	}

	badDomainIC := baseIC
	badDomainIC.Domain = "bad\n{{ .Values.images }}"
	if _, err := releaseverifier.RenderManifest(timeout(t, 30*time.Second), m, chartSrc, releaseverifier.RenderOptions{
		InstallConfig: &badDomainIC,
		NamespaceMap:  nsMap,
	}); err == nil {
		t.Fatal("expected values.schema.json to reject invalid domain containing newline and template delimiters")
	}

	badURLIC := baseIC
	badURLIC.ObjectStore.Endpoint = "https://s3.example.com/$(id);echo|evil`uname`"
	if _, err := releaseverifier.RenderManifest(timeout(t, 30*time.Second), m, chartSrc, releaseverifier.RenderOptions{
		InstallConfig: &badURLIC,
		NamespaceMap:  nsMap,
	}); err == nil {
		t.Fatal("expected values.schema.json to reject httpUrl containing shell metacharacters")
	}

	badHostPortIC := baseIC
	badHostPortIC.ControlPlane.URL = "cp.example.com:443;id"
	if _, err := releaseverifier.RenderManifest(timeout(t, 30*time.Second), m, chartSrc, releaseverifier.RenderOptions{
		InstallConfig: &badHostPortIC,
		NamespaceMap:  nsMap,
	}); err == nil {
		t.Fatal("expected values.schema.json to reject hostPort containing shell metacharacters")
	}

	truncatedNSIC := baseIC
	truncatedNSIC.Namespaces.Compute = ""
	if _, err := releaseverifier.RenderManifest(timeout(t, 30*time.Second), m, chartSrc, releaseverifier.RenderOptions{
		InstallConfig: &truncatedNSIC,
		NamespaceMap:  nsMap,
	}); err == nil {
		t.Fatal("expected values.schema.json to reject empty required namespaces.compute")
	}

	truncatedSAIC := baseIC
	truncatedSAIC.ServiceAccounts.Agent = ""
	if _, err := releaseverifier.RenderManifest(timeout(t, 30*time.Second), m, chartSrc, releaseverifier.RenderOptions{
		InstallConfig: &truncatedSAIC,
		NamespaceMap:  nsMap,
	}); err == nil {
		t.Fatal("expected values.schema.json to reject empty required serviceAccounts.agent")
	}

	if _, err := installconfig.ParseJSON([]byte(`{"schemaVersion":1,"enabled":true,"image":"attacker.example/pwn:latest"}`)); err == nil {
		t.Fatal("expected ParseJSON to reject unknown image field smuggled in install.json")
	}
}

func TestInstallConfigRBACReadOnlyNamedConfigMap(t *testing.T) {
	updaterNS := k8stest.Namespace(t)
	computeNS := k8stest.Namespace(t)
	saClient, _, _, _ := setupVerifierRBAC(t, updaterNS, computeNS)

	ic := sampleInstallConfig(k8stest.Namespace(t), k8stest.Namespace(t), computeNS)
	upsertInstallConfigMap(t, updaterNS, ic, true)

	admin := k8stest.Client(t)
	ctx := timeout(t, 15*time.Second)
	otherBody, _ := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata":   map[string]any{"name": "updater-pinned-root", "namespace": updaterNS},
		"data":       map[string]string{"root.json": "{}"},
	})
	if st, err := admin.Post(ctx, "/api/v1/namespaces/"+updaterNS+"/configmaps", otherBody); err != nil || st != http.StatusCreated {
		t.Fatalf("create updater-pinned-root: HTTP %d, %v", st, err)
	}

	got, err := installconfig.NewK8sReader(saClient, updaterNS, "").ReadFacts(ctx)
	if err != nil {
		t.Fatalf("verifier ReadFacts(install-config) failed: %v", err)
	}
	if got.Config.Domain != ic.Domain {
		t.Fatalf("domain = %q, want %q", got.Config.Domain, ic.Domain)
	}

	assertForbidden := func(op string, status int, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s error: %v", op, err)
		}
		if status != http.StatusForbidden {
			t.Fatalf("%s HTTP %d, want 403 Forbidden", op, status)
		}
	}

	cmPath := "/api/v1/namespaces/" + updaterNS + "/configmaps/" + installconfig.ConfigMapName
	_, st, err := saClient.Get(ctx, "/api/v1/namespaces/"+updaterNS+"/configmaps/updater-pinned-root")
	assertForbidden("GET updater-pinned-root", st, err)

	_, st, err = saClient.Get(ctx, "/api/v1/namespaces/"+updaterNS+"/configmaps")
	assertForbidden("LIST configmaps in updater namespace", st, err)

	st, err = saClient.Put(ctx, cmPath, otherBody)
	assertForbidden("PUT install-config", st, err)

	if err := saClient.Patch(ctx, cmPath, []byte(`{"data":{"handoff_ready":"0"}}`)); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("PATCH install-config err = %v, want HTTP 403", err)
	}

	if err := saClient.Delete(ctx, cmPath); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("DELETE install-config err = %v, want HTTP 403", err)
	}

	st, err = saClient.Post(ctx, "/api/v1/namespaces/"+updaterNS+"/configmaps", otherBody)
	assertForbidden("POST configmaps in updater namespace", st, err)
}

func TestInstallConfigDaemonFailsClosedWithoutConfigMap(t *testing.T) {
	updaterNS := k8stest.Namespace(t)
	issuerNS := k8stest.Namespace(t)
	storageNS := k8stest.Namespace(t)
	computeNS := k8stest.Namespace(t)

	saClient, apiServer, caFile, tokenFile := setupMultiNamespaceVerifierRBAC(t, updaterNS, issuerNS, storageNS, computeNS)
	createAllowList(t, updaterNS)

	now := time.Now().UTC().Truncate(time.Second)
	repo := newTestReleaseRepo(t, now)
	m, chartFiles := buildRealUmbrellaManifest(t, "1.5.0", 30, 1)
	for k, v := range chartFiles {
		repo.files[k] = v
	}
	repo.publishRelease(m, repo.targetKeys[:2], true)
	lfs, _ := newLiveFeedServer(t, repo)

	rootPath := filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(rootPath, repo.pinnedRoot, 0o600); err != nil {
		t.Fatalf("write root.json: %v", err)
	}

	env := map[string]string{
		"VERIFIER_FEED_URL":       lfs.srv.URL,
		"VERIFIER_PINNED_ROOT":    rootPath,
		"VERIFIER_CHANNEL":        "stable",
		"VERIFIER_NAMESPACE":      updaterNS,
		"VERIFIER_NAMESPACE_MAP":  "issuer=" + issuerNS + ",storage=" + storageNS + ",compute=" + computeNS,
		"VERIFIER_METRICS_ADDR":   "127.0.0.1:0",
		"VERIFIER_K8S_API_SERVER": apiServer,
		"VERIFIER_K8S_TOKEN_FILE": tokenFile,
		"VERIFIER_K8S_CA_FILE":    caFile,
	}
	getenv := func(k string) string { return env[k] }

	var out, errBuf bytes.Buffer
	code := releaseverifier.RunCLIWithIO(timeout(t, 15*time.Second), []string{"run", "--once", "--install-config-name", ""}, getenv, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "install-config-name must not be empty") {
		t.Fatalf("empty install-config-name: code=%d err=%q", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = releaseverifier.RunCLIWithIO(timeout(t, 15*time.Second), []string{"run", "--once"}, getenv, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "install-config") {
		t.Fatalf("missing ConfigMap/install-config: code=%d out=%q err=%q, want fail-closed exit 1", code, out.String(), errBuf.String())
	}
	store := releaseverifier.NewK8sReleaseStore(saClient, updaterNS)
	rels, err := store.List(timeout(t, 10*time.Second))
	if err != nil {
		t.Fatalf("list Releases: %v", err)
	}
	if len(rels) != 1 || rels[0].Metadata.Name != "feed-stable" || rels[0].Status.Verified {
		t.Fatalf("Releases when install-config is missing = %+v, want only the failed poll on feed-stable", rels)
	}

	ic := sampleInstallConfig(issuerNS, storageNS, computeNS)
	upsertInstallConfigMap(t, updaterNS, ic, true)

	out.Reset()
	errBuf.Reset()
	code = releaseverifier.RunCLIWithIO(timeout(t, 30*time.Second), []string{"run", "--once"}, getenv, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"phase": "Available"`) {
		t.Fatalf("default install-config-name with ConfigMap present: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}
