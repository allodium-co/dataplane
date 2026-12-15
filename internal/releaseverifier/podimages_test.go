package releaseverifier

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
)

func containerList(images ...string) []any {
	out := make([]any, 0, len(images))
	for _, image := range images {
		out = append(out, map[string]any{"name": "c", "image": image})
	}
	return out
}

func podTemplate(labels map[string]any, spec map[string]any) map[string]any {
	return map[string]any{"metadata": map[string]any{"labels": labels}, "spec": spec}
}

func renderedWorkload(apiVersion, kind, ns string, spec map[string]any) RenderedObject {
	return RenderedObject{APIVersion: apiVersion, Kind: kind, Namespace: ns, Name: "w", Object: map[string]any{"spec": spec}}
}

func TestRenderedPodTemplate(t *testing.T) {
	t.Parallel()
	template := podTemplate(
		map[string]any{"app.kubernetes.io/component": "gateway", "app.kubernetes.io/name": "ignored"},
		map[string]any{
			"ephemeralContainers": containerList("d"),
			"initContainers":      containerList("c", ""),
			"containers":          containerList("a", "b"),
		},
	)
	want := PodTemplate{Namespace: "dp", Component: "gateway", Images: []string{"a", "b", "c", "d"}}

	for _, gvk := range [][2]string{{"apps/v1", "Deployment"}, {"apps/v1", "StatefulSet"}, {"apps/v1", "DaemonSet"}, {"batch/v1", "Job"}} {
		got, ok := RenderedPodTemplate(renderedWorkload(gvk[0], gvk[1], "dp", map[string]any{"template": template}))
		if !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v %v, want %+v", gvk[1], got, ok, want)
		}
	}
	cron := renderedWorkload("batch/v1", "CronJob", "dp", map[string]any{"jobTemplate": map[string]any{"spec": map[string]any{"template": template}}})
	if got, ok := RenderedPodTemplate(cron); !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("CronJob: got %+v %v, want %+v", got, ok, want)
	}

	unlabelled := renderedWorkload("apps/v1", "Deployment", "dp", map[string]any{"template": map[string]any{}})
	if got, ok := RenderedPodTemplate(unlabelled); !ok || got.Component != "default" || len(got.Images) != 0 {
		t.Errorf("unlabelled: got %+v %v, want component default without images", got, ok)
	}
	for _, obj := range []RenderedObject{
		renderedWorkload("v1", "ConfigMap", "dp", map[string]any{"template": template}),
		renderedWorkload("extensions/v1beta1", "Deployment", "dp", map[string]any{"template": template}),
		renderedWorkload("apps/v1", "Deployment", "dp", map[string]any{}),
	} {
		if got, ok := RenderedPodTemplate(obj); ok {
			t.Errorf("%s %s: got %+v, want no pod template", obj.APIVersion, obj.Kind, got)
		}
	}
}

func TestManifestDigests(t *testing.T) {
	t.Parallel()
	m := sampleManifest("1.0.0", 1, nil)
	m.Components = append(m.Components, release.Component{Images: []release.Image{
		{Digest: release.Digest(testDigest("2"))},
		{Digest: "not-a-digest"},
	}})
	want := map[string]bool{testDigest("1"): true, testDigest("2"): true}
	if got := ManifestDigests(m); !maps.Equal(got, want) {
		t.Errorf("ManifestDigests = %v, want %v", got, want)
	}
}

func TestPromotionListsRenderedPodDigests(t *testing.T) {
	t.Parallel()
	listed, unlisted := testDigest("1"), testDigest("f")
	rendered := []RenderedObject{
		renderedWorkload("apps/v1", "Deployment", "tenant-compute", map[string]any{"template": podTemplate(
			map[string]any{"app.kubernetes.io/component": "gateway"},
			map[string]any{"containers": containerList("r/a@"+listed, "r/x@"+unlisted, "r/tagged:1")},
		)}),
		renderedWorkload("v1", "Service", "tenant-compute", map[string]any{}),
	}
	satisfied := PolicyGateDecision{SoakSatisfied: true, Approved: true, Cosigned: true}
	manifestKey, podKey := "tenant-compute__agent", "tenant-compute__gateway"

	for name, tc := range map[string]struct {
		decision PolicyGateDecision
		reqsMet  bool
		wantKeys []string
	}{
		"promoted":           {satisfied, true, []string{manifestKey, podKey}},
		"not promoted":       {PolicyGateDecision{}, true, nil},
		"requirements unmet": {satisfied, false, nil},
	} {
		v := &Verifier{cfg: Config{Render: RenderOptions{NamespaceMap: testNamespaceMap()}}}
		allow := map[string][]string{}
		err := v.mergeVerifiedAllowDigests(context.Background(), allow, verifiedReleasePromotion{
			manifest: sampleManifest("1.0.0", 1, nil), rendered: rendered, now: time.Now(),
			decision: tc.decision, decisionReady: true, reqsMet: tc.reqsMet, reqsChecked: true,
		})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := slices.Sorted(maps.Keys(allow)); !slices.Equal(got, tc.wantKeys) {
			t.Errorf("%s: keys = %v, want %v", name, got, tc.wantKeys)
		}
		for key, digests := range allow {
			if !slices.Equal(digests, []string{listed}) {
				t.Errorf("%s: %s = %v, want only the manifest-listed digest", name, key, digests)
			}
		}
	}
}
