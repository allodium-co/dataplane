package symptom

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func allowListSpecJSON(t *testing.T, ns string) string {
	t.Helper()
	path := "/apis/" + releaseverifier.APIVersion + "/namespaces/" + ns + "/" + releaseverifier.ImageAllowListResource + "/" + releaseverifier.AllowListObjectName
	raw, st, err := k8stest.Client(t).Get(timeout(t, 15*time.Second), path)
	if err != nil || st != http.StatusOK {
		t.Fatalf("GET ImageAllowList %s: HTTP %d, %v", ns, st, err)
	}
	var obj struct {
		Spec json.RawMessage `json:"spec"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("decode ImageAllowList %s: %v", ns, err)
	}
	return string(obj.Spec)
}

func wantNowhereOnTheList(t *testing.T, ns, what, digest string) {
	t.Helper()
	if spec := allowListSpecJSON(t, ns); strings.Contains(spec, digest) {
		t.Errorf("the allow-list holds %s %s: %s", what, digest, spec)
	}
}

func TestADigestNoSignedReleaseListsNeverJoinsTheAllowList(t *testing.T) {
	updaterNS := k8stest.Namespace(t)
	issuerNS := k8stest.Namespace(t)
	storageNS := k8stest.Namespace(t)
	computeNS := k8stest.Namespace(t)
	saClient, _, _, _ := setupMultiNamespaceVerifierRBAC(t, updaterNS, issuerNS, storageNS, computeNS)
	waitImageAllowListCRDReady(t, updaterNS)

	digestOf := func(char string) string { return "sha256:" + strings.Repeat(char, 64) }
	selfLabelled, planted, released := digestOf("d"), digestOf("e"), digestOf("1")

	createEnvtestImageAllowList(t, updaterNS, releaseverifier.AllowListObjectName, releaseverifier.ImageAllowListSpec{
		Verified: map[string][]string{releaseverifier.AllowListKey(issuerNS, "issuer"): {planted}},
	})
	createEnvtestPod(t, issuerNS, "calls-itself-the-issuer", "issuer", "main", "example.com/anything@"+selfLabelled)
	createEnvtestPod(t, computeNS, "calls-itself-a-warehouse", "trino-coordinator", "main", "example.com/anything@"+selfLabelled)

	now := time.Now().UTC().Truncate(time.Second)
	repo := newTestReleaseRepo(t, now)
	computeRaw, computeChart := buildSimpleConfigMapChartTGZ(t, "allodium-dataplane-compute", "1.2.0", "compute-cfg")
	repo.files["charts/allodium-dataplane-compute-1.2.0.tgz"] = computeRaw
	manifest := sampleManifest("1.2.0", 10, 1)
	manifest.Disruption = release.DisruptionNone
	manifest.Components = []release.Component{{
		Name: "compute", Module: release.ModuleBase, Namespace: "compute", Chart: &computeChart,
		Images: []release.Image{{Name: "trino", Digest: release.Digest(released), Origin: release.OriginThirdParty}},
	}}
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
	for range 2 {
		if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
			t.Fatalf("PollOnce: %v", err)
		}
	}

	warehouses := releaseverifier.AllowListKey(computeNS, "trino-coordinator")
	if listed := getEnvtestImageAllowListSpec(t, updaterNS, releaseverifier.AllowListObjectName).Verified[warehouses]; !slices.Equal(listed, []string{released}) {
		t.Fatalf("control: allowlist[%s] = %v, want the promoted release's %s", warehouses, listed, released)
	}
	wantNowhereOnTheList(t, updaterNS, "the image of pods that only label themselves as the platform", selfLabelled)
	wantNowhereOnTheList(t, updaterNS, "a digest that no listed release backs", planted)
}

func TestRevokedReleaseLeavesTheAllowListWhileAHeldInstalledOneStays(t *testing.T) {
	installed, revoked := feedEntry{"1.2.5", 10}, feedEntry{"1.2.6", 11}
	h := newInstalledReleaseHarness(t, installed.version, withoutSoaks(releaseverifier.UpdatePolicyPatchAuto, installed.version, ""), installed)
	h.publishImage(revoked, versionRuleImage("2"))
	h.recordApplied(installed)
	createEnvtestPod(t, h.computeNS, "warehouse-on-the-revoked-image", "trino-coordinator", "trino", "trinodb/trino@"+h.images[revoked.version])

	h.pollAt(versionRuleStart)
	assertGate(t, h.release("release-1.2.6"), true)
	h.assertAllowList(h.images[installed.version], h.images[revoked.version])

	h.revoke(revoked)
	for range 2 {
		h.pollAt(versionRuleStart)
		h.assertAllowList(h.images[installed.version])
		wantNowhereOnTheList(t, h.updaterNS, "the image of the revoked release", h.images[revoked.version])
	}

	h.feed.mu.Lock()
	h.feed.repo.hold(h.digests[installed.version])
	h.feed.mu.Unlock()
	for range 2 {
		h.pollAt(versionRuleStart)
		h.assertAllowList(h.images[installed.version])
	}
}
