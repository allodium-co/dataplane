package symptom

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const notOnTheAllowList = "not in the release verifier allow-list"

var (
	listedDigest   = "sha256:" + strings.Repeat("1", 64)
	delistedDigest = "sha256:" + strings.Repeat("2", 64)
)

type enforcedImageList struct {
	cluster
	ns string
}

func webPod(name, digest string) map[string]any {
	return map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{
			"name":       name,
			"labels":     map[string]string{"app.kubernetes.io/component": "web"},
			"finalizers": []string{"example.com/cleanup"},
		},
		"spec": map[string]any{"containers": []any{map[string]string{"name": "main", "image": "example.com/web@" + digest}}},
	}
}

func enforceImageList(t *testing.T, runningBefore ...map[string]any) enforcedImageList {
	t.Helper()
	paramNS := k8stest.Namespace(t)
	waitImageAllowListCRDReady(t, paramNS)
	e := enforcedImageList{cluster: cluster{t: t, admin: k8stest.Client(t)}, ns: k8stest.Namespace(t)}
	createEnvtestImageAllowList(t, paramNS, releaseverifier.AllowListObjectName, releaseverifier.ImageAllowListSpec{
		Verified: map[string][]string{releaseverifier.AllowListKey(e.ns, "web"): {listedDigest}},
	})
	for _, pod := range runningBefore {
		e.create(podResource.collection(e.ns), pod)
		t.Cleanup(func() { e.releaseLate(pod["metadata"].(map[string]any)["name"].(string)) })
	}

	name := "allodium-updater-image-digests." + e.ns
	policy := renderModuleTemplate(t, "updater-image-digests-policy.yaml", nil)
	policy["metadata"] = map[string]any{"name": name}
	binding := map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
		"metadata": map[string]any{"name": name},
		"spec": map[string]any{
			"policyName":        name,
			"validationActions": []string{"Deny"},
			"paramRef": map[string]any{
				"name": releaseverifier.AllowListObjectName, "namespace": paramNS, "parameterNotFoundAction": "Deny",
			},
			"matchResources": map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": e.ns}}},
		},
	}
	for collection, object := range map[string]map[string]any{"validatingadmissionpolicies": policy, "validatingadmissionpolicybindings": binding} {
		e.create(admissionPath+collection, object)
		t.Cleanup(func() { e.removeLate(admissionPath + collection + "/" + name) })
	}
	eventually(t, "the image policy refusing "+delistedDigest, func(ctx context.Context) bool {
		return refusedByTheList(e.tryDryRunCreate(ctx, webPod("probe", delistedDigest)))
	})
	return e
}

func (e enforcedImageList) releaseLate(name string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, _, _ = e.admin.JSONPatch(ctx, podResource.item(e.ns, name), []byte(`[{"op":"remove","path":"/metadata/finalizers"}]`), "symptom")
}

func refusedByTheList(answer string, status int) bool {
	return status >= http.StatusBadRequest && strings.Contains(answer, notOnTheAllowList)
}

func (e enforcedImageList) tryDryRunCreate(ctx context.Context, pod map[string]any) (string, int) {
	e.t.Helper()
	raw, err := json.Marshal(pod)
	if err != nil {
		e.t.Fatal(err)
	}
	body, st, err := e.admin.PostWithResponse(ctx, podResource.collection(e.ns)+"?dryRun=All", raw)
	if err != nil {
		return err.Error(), 0
	}
	return string(body), st
}

func (e enforcedImageList) tryPatch(path, jsonPatch string) (string, int) {
	e.t.Helper()
	body, st, err := e.admin.JSONPatch(timeout(e.t, 15*time.Second), path, []byte(jsonPatch), "symptom")
	if err != nil {
		return err.Error(), 0
	}
	return string(body), st
}

func (e enforcedImageList) wantAdmitted(what string, answer string, status int) {
	e.t.Helper()
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		e.t.Errorf("%s: HTTP %d, want it admitted: %s", what, status, answer)
	}
}

func (e enforcedImageList) wantRefused(what string, answer string, status int) {
	e.t.Helper()
	if !refusedByTheList(answer, status) {
		e.t.Errorf("%s: HTTP %d, want it refused with %q: %s", what, status, notOnTheAllowList, answer)
	}
}

func TestAPodWhoseImageLeftTheAllowListCanStillBeCleanedUp(t *testing.T) {
	e := enforceImageList(t, webPod("delisted", delistedDigest))
	delisted := podResource.item(e.ns, "delisted")

	answer, status := e.tryPatch(delisted, `[{"op":"add","path":"/metadata/labels/example.com~1drained","value":"true"}]`)
	e.wantAdmitted("relabelling the pod", answer, status)

	if err := e.admin.Delete(timeout(t, 15*time.Second), delisted); err != nil {
		t.Fatalf("delete %s: %v", delisted, err)
	}
	answer, status = e.tryPatch(delisted, `[{"op":"remove","path":"/metadata/finalizers"}]`)
	e.wantAdmitted("removing the finalizer of the deleted pod", answer, status)
	if _, found := e.find(podResource, e.ns, "delisted"); found {
		t.Errorf("the pod %s is still there after its finalizer was removed", delisted)
	}
}

func TestTheImagePolicyStillRefusesWhatTheListDoesNotHold(t *testing.T) {
	e := enforceImageList(t, webPod("listed", listedDigest))

	debug := `[{"op":"add","path":"/spec/ephemeralContainers","value":[{"name":"debug","image":"example.com/debug@` + delistedDigest + `"}]}]`
	answer, status := e.tryPatch(podResource.item(e.ns, "listed")+"/ephemeralcontainers", debug)
	e.wantRefused("adding a debug container with an unlisted image", answer, status)

	answer, status = e.tryDryRunCreate(timeout(t, 15*time.Second), webPod("new-delisted", delistedDigest))
	e.wantRefused("creating a pod with an unlisted image", answer, status)

	elsewhere := webPod("listed-for-another-component", listedDigest)
	elsewhere["metadata"].(map[string]any)["labels"] = map[string]string{"app.kubernetes.io/component": "other"}
	answer, status = e.tryDryRunCreate(timeout(t, 15*time.Second), elsewhere)
	e.wantRefused("creating a pod with an image listed for another component", answer, status)

	answer, status = e.tryDryRunCreate(timeout(t, 15*time.Second), webPod("new-listed", listedDigest))
	e.wantAdmitted("creating a pod with an image listed for its component", answer, status)
}
