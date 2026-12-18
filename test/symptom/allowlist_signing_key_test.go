package symptom

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func TestPromotedReleaseNeverTrustsValkeyWithTheIssuerSigningKey(t *testing.T) {
	updaterNS := k8stest.Namespace(t)
	issuerNS := k8stest.Namespace(t)
	storageNS := k8stest.Namespace(t)
	computeNS := k8stest.Namespace(t)
	saClient, _, _, _ := setupMultiNamespaceVerifierRBAC(t, updaterNS, issuerNS, storageNS, computeNS)
	waitImageAllowListCRDReady(t, updaterNS)

	digestOf := func(char string) string { return "sha256:" + strings.Repeat(char, 64) }
	runningIssuer, nextIssuer, valkey := digestOf("a"), digestOf("b"), digestOf("c")
	trino, opa, spark, envoy := digestOf("1"), digestOf("2"), digestOf("3"), digestOf("4")

	createAllowList(t, updaterNS)
	createEnvtestPod(t, issuerNS, "issuer-0", "issuer", "issuer", "ghcr.io/allodium-co/dataplane/issuer@"+runningIssuer)

	now := time.Now().UTC().Truncate(time.Second)
	repo := newTestReleaseRepo(t, now)
	issuerRaw, issuerChart := buildSimpleConfigMapChartTGZ(t, "allodium-dataplane-issuer", "1.2.0", "issuer-cfg")
	computeRaw, computeChart := buildSimpleConfigMapChartTGZ(t, "allodium-dataplane-compute", "1.2.0", "compute-cfg")
	repo.files["charts/allodium-dataplane-issuer-1.2.0.tgz"] = issuerRaw
	repo.files["charts/allodium-dataplane-compute-1.2.0.tgz"] = computeRaw

	manifest := sampleManifest("1.2.0", 10, 1)
	manifest.Disruption = release.DisruptionNone
	manifest.Components = []release.Component{
		{
			Name: "issuer", Module: release.ModuleBase, Namespace: "issuer", Chart: &issuerChart,
			Images: []release.Image{
				{Name: "issuer", Digest: release.Digest(nextIssuer), Origin: release.OriginFirstParty},
				{Name: "valkey", Digest: release.Digest(valkey), Origin: release.OriginThirdParty},
			},
		},
		{
			Name: "compute", Module: release.ModuleBase, Namespace: "compute", Chart: &computeChart,
			Images: []release.Image{
				{Name: "trino", Digest: release.Digest(trino), Origin: release.OriginThirdParty},
				{Name: "trino-opa", Digest: release.Digest(opa), Origin: release.OriginThirdParty},
				{Name: "spark-connect", Digest: release.Digest(spark), Origin: release.OriginFirstParty},
				{Name: "envoy", Digest: release.Digest(envoy), Origin: release.OriginThirdParty},
			},
		},
	}
	repo.publishRelease(manifest, repo.targetKeys[:2], true)

	_, httpRepo := newLiveFeedServer(t, repo)
	v, err := releaseverifier.NewVerifier(
		releaseverifier.Config{
			PinnedRoot:         repo.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     "1.1.0",
			PlatformNamespaces: []string{issuerNS, storageNS, computeNS},
			Render: releaseverifier.RenderOptions{NamespaceMap: map[string]string{
				"issuer":  issuerNS,
				"storage": storageNS,
				"compute": computeNS,
			}},
			PolicyGate: alwaysPromoteGate{},
			AllowList:  releaseverifier.NewK8sAllowListStore(saClient, updaterNS, releaseverifier.AllowListObjectName),
			Pods:       releaseverifier.NewK8sPodReader(saClient),
			Now:        func() time.Time { return now },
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
	if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if rel := getReleaseFromEnvtest(t, updaterNS, "release-1.2.0"); rel.Status.Gate == nil || !rel.Status.Gate.Promoted {
		t.Fatalf("release-1.2.0 = %+v, want promoted", rel.Status)
	}

	components := getEnvtestImageAllowListSpec(t, updaterNS, releaseverifier.AllowListObjectName).Verified
	signingKeyHolders := releaseverifier.AllowListKey(issuerNS, "issuer")
	if slices.Contains(components[signingKeyHolders], valkey) {
		t.Errorf("allowlist[%s] = %v trusts the Valkey digest %s with the signing key", signingKeyHolders, components[signingKeyHolders], valkey)
	}
	for key, digests := range components {
		if slices.Contains(digests, valkey) {
			t.Errorf("allowlist[%s] = %v lists the Valkey digest, though no Valkey pod ran", key, digests)
		}
	}
	if slices.Contains(components[signingKeyHolders], runningIssuer) {
		t.Errorf("allowlist[%s] = %v lists the running issuer %s, which no signed release lists", signingKeyHolders, components[signingKeyHolders], runningIssuer)
	}
	for podComponent, want := range map[string][]string{
		"trino-coordinator": {trino, opa},
		"driver":            {spark, envoy},
	} {
		key := releaseverifier.AllowListKey(computeNS, podComponent)
		if !slices.Equal(components[key], want) {
			t.Errorf("allowlist[%s] = %v, want %v", key, components[key], want)
		}
	}
}
