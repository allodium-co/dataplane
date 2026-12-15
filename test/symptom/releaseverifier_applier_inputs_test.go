package symptom

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	applierInputsVersion = "1.3.0"
	applierInputsRelease = "release-1.3.0"
	applierInputsFeed    = "feed-stable"
)

type applierInputsHarness struct {
	t         *testing.T
	updaterNS string
	issuerNS  string
	storageNS string
	computeNS string
	saClient  *k8sclient.Client
	repo      *testReleaseRepo
	httpRepo  releasetrust.Repository
	ic        installconfig.Config
	rendered  []releaseverifier.RenderedObject
	now       time.Time
}

func newApplierInputsHarness(t *testing.T) *applierInputsHarness {
	t.Helper()
	h := &applierInputsHarness{
		t:         t,
		updaterNS: k8stest.Namespace(t),
		issuerNS:  k8stest.Namespace(t),
		storageNS: k8stest.Namespace(t),
		computeNS: k8stest.Namespace(t),
		now:       time.Now().UTC().Truncate(time.Second),
	}
	h.saClient, _, _, _ = setupMultiNamespaceVerifierRBAC(t, h.updaterNS, h.issuerNS, h.storageNS, h.computeNS)
	createEnvtestImageAllowList(t, h.updaterNS, releaseverifier.AllowListObjectName, releaseverifier.ImageAllowListSpec{})
	h.ic = sampleInstallConfig(h.issuerNS, h.storageNS, h.computeNS)
	upsertInstallConfigMap(t, h.updaterNS, h.ic, true)

	h.repo = newTestReleaseRepo(t, h.now)
	m, chartFiles := buildRealUmbrellaManifest(t, applierInputsVersion, 20, 1)
	compute := &m.Components[slices.IndexFunc(m.Components, func(c release.Component) bool { return c.Name == "compute" })]
	compute.Images = append(compute.Images, release.Image{
		Name:     "polaris-admin-tool",
		Digest:   release.Digest("sha256:" + strings.Repeat("e", 64)),
		Origin:   release.OriginThirdParty,
		Upstream: "apache/polaris-admin-tool:1.9.1",
	})
	for path, raw := range chartFiles {
		h.repo.files[path] = raw
	}
	h.repo.publishRelease(m, h.repo.targetKeys[:2], true)
	_, h.httpRepo = newLiveFeedServer(t, h.repo)

	rendered, err := releaseverifier.RenderManifest(timeout(t, 30*time.Second), m, h.charts(), releaseverifier.RenderOptions{
		InstallConfig: &h.ic,
		NamespaceMap:  h.namespaceMap(),
	})
	if err != nil {
		t.Fatalf("RenderManifest: %v", err)
	}
	h.rendered = rendered
	return h
}

func (h *applierInputsHarness) charts() releaseverifier.ChartSource {
	return releaseverifier.NewRepoChartSource(h.httpRepo, "charts")
}

func (h *applierInputsHarness) namespaceMap() map[string]string {
	return map[string]string{"issuer": h.issuerNS, "storage": h.storageNS, "compute": h.computeNS}
}

func (h *applierInputsHarness) verifier(runningVersion, pinnedVersion string, gate releaseverifier.PolicyGate) *releaseverifier.Verifier {
	h.t.Helper()
	clock := func() time.Time { return h.now }
	v, err := releaseverifier.NewVerifier(
		releaseverifier.Config{
			PinnedRoot:         h.repo.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     runningVersion,
			ReleaseVersion:     pinnedVersion,
			PlatformNamespaces: []string{h.issuerNS, h.storageNS, h.computeNS},
			Render:             releaseverifier.RenderOptions{NamespaceMap: h.namespaceMap()},
			InstallConfig:      installconfig.NewK8sReader(h.saClient, h.updaterNS, ""),
			PolicyGate:         gate,
			AllowList:          releaseverifier.NewK8sAllowListStore(h.saClient, h.updaterNS, releaseverifier.AllowListObjectName),
			Pods:               releaseverifier.NewK8sPodReader(h.saClient),
			Now:                clock,
		},
		h.httpRepo,
		h.charts(),
		releaseverifier.NewK8sReleaseStore(h.saClient, h.updaterNS),
		releaseverifier.NewK8sClusterReader(h.saClient),
		releaseverifier.NewK8sEventRecorder(h.saClient, h.updaterNS, "verifier-0", clock),
		releaseverifier.NewMetrics(),
	)
	if err != nil {
		h.t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

func (h *applierInputsHarness) poll(v *releaseverifier.Verifier) {
	h.t.Helper()
	if _, err := v.PollOnce(timeout(h.t, 30*time.Second)); err != nil {
		h.t.Fatalf("PollOnce: %v", err)
	}
}

func (h *applierInputsHarness) assertPollFailed(wantCause string, since, lastSuccess time.Time) {
	h.t.Helper()
	path := "/apis/" + releaseverifier.APIVersion + "/namespaces/" + h.updaterNS + "/releases/" + applierInputsFeed
	raw, st, err := k8stest.Client(h.t).Get(timeout(h.t, 15*time.Second), path)
	if err != nil || st != http.StatusOK {
		h.t.Fatalf("failed poll left no trace on %s: HTTP %d, %v", applierInputsFeed, st, err)
	}
	var feed struct {
		Status struct {
			Phase         string `json:"phase"`
			Stale         bool   `json:"stale"`
			LastSuccessAt string `json:"lastSuccessAt"`
			Conditions    []struct {
				Type               string `json:"type"`
				Status             string `json:"status"`
				Reason             string `json:"reason"`
				Message            string `json:"message"`
				LastTransitionTime string `json:"lastTransitionTime"`
			} `json:"conditions"`
		} `json:"status"`
	}
	if err := json.Unmarshal(raw, &feed); err != nil {
		h.t.Fatalf("decode %s: %v", applierInputsFeed, err)
	}
	if feed.Status.Phase != "Stale" || !feed.Status.Stale {
		h.t.Errorf("feed phase=%q stale=%v, want Stale", feed.Status.Phase, feed.Status.Stale)
	}
	if want := lastSuccess.Format(time.RFC3339); feed.Status.LastSuccessAt != want {
		h.t.Errorf("lastSuccessAt = %q, want previous good poll %q", feed.Status.LastSuccessAt, want)
	}
	if len(feed.Status.Conditions) != 1 {
		h.t.Fatalf("conditions = %+v, want PollSucceeded only", feed.Status.Conditions)
	}
	cond := feed.Status.Conditions[0]
	if cond.Type != "PollSucceeded" || cond.Status != "False" || cond.Reason != "poll_failed" || !strings.Contains(cond.Message, wantCause) {
		h.t.Errorf("condition = %+v, want PollSucceeded=False poll_failed naming %q", cond, wantCause)
	}
	if want := since.Format(time.RFC3339); cond.LastTransitionTime != want {
		h.t.Errorf("lastTransitionTime = %q, want first failure %q", cond.LastTransitionTime, want)
	}
}

func TestFailedPollIsVisibleUntilInstallConfigIsRepaired(t *testing.T) {
	h := newApplierInputsHarness(t)
	v := h.verifier("1.2.0", "", alwaysPromoteGate{})
	admin := k8stest.Client(t)
	cmPath := "/api/v1/namespaces/" + h.updaterNS + "/configmaps/" + installconfig.ConfigMapName

	h.poll(v)
	goodPoll := h.now
	assertReleaseNotFound(t, h.updaterNS, applierInputsFeed)

	if err := admin.Delete(timeout(t, 15*time.Second), cmPath); err != nil {
		t.Fatalf("delete install-config: %v", err)
	}
	h.now = goodPoll.Add(5 * time.Minute)
	firstFailure := h.now
	if _, err := v.PollOnce(timeout(t, 30*time.Second)); err == nil {
		t.Fatal("poll without install-config must fail")
	}
	h.assertPollFailed("ConfigMap not found", firstFailure, goodPoll)
	if !hasNamespaceEvent(t, h.updaterNS, "Warning", "PollFailed", applierInputsFeed) {
		t.Error("no Warning/PollFailed event on the feed object")
	}

	upsertInstallConfigMap(t, h.updaterNS, h.ic, true)
	if err := admin.Patch(timeout(t, 15*time.Second), cmPath, []byte(`{"data":{"install.json":"{garbled"}}`)); err != nil {
		t.Fatalf("garble install-config: %v", err)
	}
	h.now = goodPoll.Add(10 * time.Minute)
	if _, err := v.PollOnce(timeout(t, 30*time.Second)); err == nil {
		t.Fatal("poll with garbled install-config must fail")
	}
	h.assertPollFailed("invalid character", firstFailure, goodPoll)

	verified := getReleaseFromEnvtest(t, h.updaterNS, applierInputsRelease)
	if !verified.Status.Verified || verified.Status.LastCheckedAt != goodPoll.Format(time.RFC3339) {
		t.Errorf("verified release changed by failed polls: verified=%v lastCheckedAt=%q", verified.Status.Verified, verified.Status.LastCheckedAt)
	}

	upsertInstallConfigMap(t, h.updaterNS, h.ic, false)
	h.now = goodPoll.Add(15 * time.Minute)
	h.poll(v)
	assertReleaseNotFound(t, h.updaterNS, applierInputsFeed)
	recovered := getReleaseFromEnvtest(t, h.updaterNS, applierInputsRelease)
	if want := h.now.Format(time.RFC3339); recovered.Status.LastCheckedAt != want {
		t.Errorf("lastCheckedAt = %q after recovery, want %q", recovered.Status.LastCheckedAt, want)
	}
}

func (h *applierInputsHarness) installWithFinishedJobsRemoved() {
	h.t.Helper()
	var lasting []releaseverifier.RenderedObject
	for _, obj := range h.rendered {
		if obj.Kind != "Job" {
			lasting = append(lasting, obj)
		}
	}
	if len(lasting) == len(h.rendered) {
		h.t.Fatal("umbrellas render no Job, so this cannot show that a finished Job is not drift")
	}
	applyRenderedObjectsAsHelm(h.t, lasting, map[string]string{
		"issuer":  "allodium-dataplane-issuer",
		"storage": "allodium-dataplane-storage",
		"compute": "allodium-dataplane-compute",
	})
}

func (h *applierInputsHarness) firstOfKind(kind string) releaseverifier.RenderedObject {
	h.t.Helper()
	i := slices.IndexFunc(h.rendered, func(obj releaseverifier.RenderedObject) bool { return obj.Kind == kind })
	if i < 0 {
		h.t.Fatalf("umbrellas render no %s", kind)
	}
	return h.rendered[i]
}

func TestDeletedObjectOfRunningReleaseIsDrift(t *testing.T) {
	h := newApplierInputsHarness(t)
	h.installWithFinishedJobsRemoved()
	running := h.verifier("v"+applierInputsVersion, applierInputsVersion, alwaysPromoteGate{})

	h.poll(running)
	untouched := getReleaseFromEnvtest(t, h.updaterNS, applierInputsRelease).Status
	if untouched.Diff == nil || untouched.Drift == nil {
		t.Fatalf("running release was not compared: %+v", untouched)
	}
	if untouched.Diff.CreatedCount != 0 || untouched.Drift.Drifted {
		t.Fatalf("untouched install: created=%d drift=%+v, want neither", untouched.Diff.CreatedCount, untouched.Drift)
	}

	deleted := []releaseverifier.RenderedObject{h.firstOfKind("Deployment"), h.firstOfKind("ConfigMap")}
	var want []string
	for _, obj := range deleted {
		path := envtestCollectionPath(obj.APIVersion, obj.Kind, obj.Namespace) + "/" + obj.Name
		if err := k8stest.Client(t).Delete(timeout(t, 15*time.Second), path); err != nil {
			t.Fatalf("delete %s: %v", path, err)
		}
		want = append(want, obj.Kind+"/"+obj.Name)
	}
	slices.Sort(want)

	h.poll(running)
	drift := getReleaseFromEnvtest(t, h.updaterNS, applierInputsRelease).Status.Drift
	if !drift.Drifted || drift.DriftedCount != len(deleted) {
		t.Errorf("drift after deletion = %+v, want %d drifted objects", drift, len(deleted))
	}
	if got := objectsWith(drift.Objects, releaseverifier.DiffActionCreate, releaseverifier.AdoptionDrifted); !slices.Equal(got, want) {
		t.Errorf("drift names %v, want deleted %v", got, want)
	}

	h.poll(h.verifier("1.2.0", "", alwaysPromoteGate{}))
	upgrade := getReleaseFromEnvtest(t, h.updaterNS, applierInputsRelease).Status
	if upgrade.Drift.Drifted {
		t.Errorf("objects a newer release adds reported as drift: %+v", upgrade.Drift)
	}
	if got := objectsWith(upgrade.Diff.Objects, releaseverifier.DiffActionCreate, releaseverifier.AdoptionNew); !containsAll(got, want) {
		t.Errorf("newer release creates %v, want at least %v", got, want)
	}
}

func objectsWith(objects []releaseverifier.ObjectDiff, action releaseverifier.DiffAction, adoption releaseverifier.AdoptionState) []string {
	var names []string
	for _, od := range objects {
		if od.Action == action && od.Adoption == adoption {
			names = append(names, od.Kind+"/"+od.Name)
		}
	}
	slices.Sort(names)
	return names
}

func containsAll(got, want []string) bool {
	return !slices.ContainsFunc(want, func(name string) bool { return !slices.Contains(got, name) })
}

type admissionWorkload struct {
	Spec struct {
		Template    admissionPodTemplate `json:"template"`
		JobTemplate struct {
			Spec struct {
				Template admissionPodTemplate `json:"template"`
			} `json:"spec"`
		} `json:"jobTemplate"`
	} `json:"spec"`
}

type admissionPodTemplate struct {
	Metadata struct {
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		Containers     []admissionContainer `json:"containers"`
		InitContainers []admissionContainer `json:"initContainers"`
	} `json:"spec"`
}

type admissionContainer struct {
	Image string `json:"image"`
}

func (h *applierInputsHarness) digestsAdmissionLooksUp() map[string][]string {
	h.t.Helper()
	lookups := make(map[string][]string)
	for _, obj := range h.rendered {
		if !slices.Contains([]string{"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}, obj.Kind) {
			continue
		}
		raw, err := json.Marshal(obj.Object)
		if err != nil {
			h.t.Fatalf("marshal %s/%s: %v", obj.Kind, obj.Name, err)
		}
		var workload admissionWorkload
		if err := json.Unmarshal(raw, &workload); err != nil {
			h.t.Fatalf("decode %s/%s: %v", obj.Kind, obj.Name, err)
		}
		template := workload.Spec.Template
		if obj.Kind == "CronJob" {
			template = workload.Spec.JobTemplate.Spec.Template
		}
		key := obj.Namespace + "__" + releaseverifier.PodComponent(template.Metadata.Labels)
		for _, c := range slices.Concat(template.Spec.Containers, template.Spec.InitContainers) {
			_, digest, pinned := strings.Cut(c.Image, "@")
			if !pinned {
				h.t.Fatalf("%s/%s runs unpinned image %q", obj.Kind, obj.Name, c.Image)
			}
			lookups[key] = append(lookups[key], digest)
		}
	}
	return lookups
}

func TestPromotedReleaseImagesAreListedWhereAdmissionLooks(t *testing.T) {
	h := newApplierInputsHarness(t)
	lookups := h.digestsAdmissionLooksUp()
	for _, key := range []string{h.computeNS + "__gateway", h.storageNS + "__postgres"} {
		if len(lookups[key]) == 0 {
			t.Fatalf("umbrellas render no workload for %s, only %v", key, lookups)
		}
	}

	h.poll(h.verifier("1.2.0", "", releaseverifier.U1PolicyGate{}))
	if rel := getReleaseFromEnvtest(t, h.updaterNS, applierInputsRelease); !rel.Status.Verified || rel.Status.Gate.Promoted {
		t.Fatalf("control needs a verified, unpromoted release, got %+v", rel.Status)
	}
	if listed := getAllowListSpec(t, h.updaterNS).Components; len(listed) != 0 {
		t.Errorf("unpromoted release added digests: %v", listed)
	}

	h.poll(h.verifier("1.2.0", "", alwaysPromoteGate{}))
	listed := getAllowListSpec(t, h.updaterNS).Components
	for key, digests := range lookups {
		for _, digest := range digests {
			if !slices.Contains(listed[key], digest) {
				t.Errorf("admission would refuse %s under %s, allow-list has %v", digest, key, listed[key])
			}
		}
	}
	if digest := "sha256:" + strings.Repeat("9", 64); !slices.Contains(listed[h.computeNS+"__compute"], digest) {
		t.Errorf("manifest component key lost %s: %v", digest, listed)
	}
}
