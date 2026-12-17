package symptom

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/k8stest"
)

const (
	onlyThePinnedUpdaterImage = "Pods in the updater namespace may run only the Terraform-pinned updater image digest."
	updaterRepository         = "ghcr.io/allodium-co/dataplane/release-verifier"
)

var (
	pinnedUpdaterDigest = "sha256:" + strings.Repeat("a", 64)
	nextUpdaterDigest   = "sha256:" + strings.Repeat("b", 64)
	foreignDigest       = "sha256:" + strings.Repeat("c", 64)
)

func updaterModuleBlock(t *testing.T, header string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "terraform", "modules", "data-plane", "updater.tf"))
	if err != nil {
		t.Fatal(err)
	}
	return extractHCLBlock(t, string(raw), header)
}

type sealedNamespace struct {
	cluster
	ns         string
	policyName string
}

func (s sealedNamespace) renderPolicy(digest string) map[string]any {
	s.t.Helper()
	return renderModuleTemplate(s.t, "updater-self-digest-policy.yaml.tftpl", map[string]string{
		"updater_namespace":    s.ns,
		"updater_image_digest": digest,
	})
}

func sealUpdaterNamespace(t *testing.T) sealedNamespace {
	t.Helper()
	actions := extractHCLStringList(updaterModuleBlock(t, `resource "kubernetes_manifest" "updater_self_digest_policy_binding"`), "validationActions")
	if !slices.Contains(actions, "Deny") {
		t.Fatalf("updater.tf binds the self-digest policy with %v, want Deny", actions)
	}
	ns := k8stest.Namespace(t)
	s := sealedNamespace{cluster: cluster{t: t, admin: k8stest.Client(t)}, ns: ns, policyName: "allodium-updater-self-digest." + ns}
	for collection, object := range map[string]map[string]any{
		"validatingadmissionpolicies": s.renderPolicy(pinnedUpdaterDigest),
		"validatingadmissionpolicybindings": {
			"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
			"metadata": map[string]any{"name": s.policyName},
			"spec": map[string]any{
				"policyName":        s.policyName,
				"validationActions": actions,
				"matchResources":    map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": ns}}},
			},
		},
	} {
		s.create(admissionPath+collection, object)
		t.Cleanup(func() { s.removeLate(admissionPath + collection + "/" + s.policyName) })
	}
	s.waitUntilOnlyAdmits(pinnedUpdaterDigest, foreignDigest)
	return s
}

func updaterPod(name string, images ...string) map[string]any {
	containers := []any{map[string]string{"name": "main", "image": images[0]}}
	spec := map[string]any{"containers": containers}
	if len(images) > 1 {
		spec["initContainers"] = []any{map[string]string{"name": "init", "image": images[1]}}
	}
	return map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": name}, "spec": spec}
}

func pinnedTo(digest string) string {
	return updaterRepository + "@" + digest
}

func (s sealedNamespace) tryCreate(ctx context.Context, ns, query string, pod map[string]any) (string, int) {
	s.t.Helper()
	raw, err := json.Marshal(pod)
	if err != nil {
		s.t.Fatal(err)
	}
	body, st, err := s.admin.PostWithResponse(ctx, podResource.collection(ns)+query, raw)
	if err != nil {
		return err.Error(), 0
	}
	return string(body), st
}

func refusedByTheSeal(answer string, status int) bool {
	return status >= http.StatusBadRequest && strings.Contains(answer, onlyThePinnedUpdaterImage)
}

func (s sealedNamespace) waitUntilOnlyAdmits(admitted, refused string) {
	s.t.Helper()
	eventually(s.t, "the policy that admits only "+admitted, func(ctx context.Context) bool {
		_, st := s.tryCreate(ctx, s.ns, "?dryRun=All", updaterPod("probe", pinnedTo(admitted)))
		return st == http.StatusCreated && refusedByTheSeal(s.tryCreate(ctx, s.ns, "?dryRun=All", updaterPod("probe", pinnedTo(refused))))
	})
}

func (s sealedNamespace) wantRefusedPod(pod map[string]any) {
	s.t.Helper()
	if answer, st := s.tryCreate(timeout(s.t, 15*time.Second), s.ns, "", pod); !refusedByTheSeal(answer, st) {
		s.t.Errorf("create %v: HTTP %d, want it refused with %q: %s", pod["spec"], st, onlyThePinnedUpdaterImage, answer)
	}
}

func (s sealedNamespace) patchPod(path, operation, pointer string, value any) (string, int) {
	s.t.Helper()
	raw, err := json.Marshal([]any{map[string]any{"op": operation, "path": pointer, "value": value}})
	if err != nil {
		s.t.Fatal(err)
	}
	body, st, err := s.admin.JSONPatch(timeout(s.t, 15*time.Second), path, raw, "symptom")
	if err != nil && st == 0 {
		s.t.Fatal(err)
	}
	return string(body), st
}

func (s sealedNamespace) debugContainer(pod, image string) (string, int) {
	s.t.Helper()
	return s.patchPod(podResource.item(s.ns, pod)+"/ephemeralcontainers", "add", "/spec/ephemeralContainers", []any{map[string]string{"name": "debug", "image": image}})
}

func (s sealedNamespace) startPod(name, digest string) {
	s.t.Helper()
	s.create(podResource.collection(s.ns), updaterPod(name, pinnedTo(digest)))
	s.create(podResource.item(s.ns, name)+"/binding", map[string]any{
		"apiVersion": "v1", "kind": "Binding", "metadata": map[string]any{"name": name},
		"target": map[string]string{"kind": "Node", "name": "worker"},
	})
	s.reportPhase(name, "Running")
}

func (s sealedNamespace) reportPhase(name, phase string) {
	s.t.Helper()
	s.patch(podResource.item(s.ns, name)+"/status", `{"status":{"phase":"`+phase+`"}}`)
}

func TestTheUpdaterPodRestartsInItsSealedNamespace(t *testing.T) {
	t.Parallel()
	s := sealUpdaterNamespace(t)
	for range 2 {
		s.create(podResource.collection(s.ns), updaterPod("release-verifier", pinnedTo(pinnedUpdaterDigest), pinnedTo(pinnedUpdaterDigest)))
		s.remove(podResource.item(s.ns, "release-verifier"))
		if _, found := s.find(podResource, s.ns, "release-verifier"); found {
			t.Fatal("the deleted pod is still there")
		}
	}
}

func TestNoOtherImageRunsInTheUpdaterNamespace(t *testing.T) {
	t.Parallel()
	s := sealUpdaterNamespace(t)
	for name, pod := range map[string]map[string]any{
		"another digest":                         updaterPod("other", pinnedTo(foreignDigest)),
		"a tag only":                             updaterPod("other", updaterRepository+":1.0.0"),
		"an init container with another digest":  updaterPod("other", pinnedTo(pinnedUpdaterDigest), pinnedTo(foreignDigest)),
		"a main container with another digest":   updaterPod("other", pinnedTo(foreignDigest), pinnedTo(pinnedUpdaterDigest)),
		"the pinned digest only in the tag part": updaterPod("other", updaterRepository+":"+strings.ReplaceAll(pinnedUpdaterDigest, ":", "-")),
	} {
		t.Run(name, func(t *testing.T) {
			s := s
			s.t = t
			s.wantRefusedPod(pod)
		})
	}

	s.startPod("release-verifier", pinnedUpdaterDigest)
	if answer, st := s.debugContainer("release-verifier", pinnedTo(foreignDigest)); !refusedByTheSeal(answer, st) {
		t.Errorf("a debug container with another digest: HTTP %d, want it refused: %s", st, answer)
	}
	if answer, st := s.patchPod(podResource.item(s.ns, "release-verifier"), "replace", "/spec/containers/0/image", pinnedTo(foreignDigest)); !refusedByTheSeal(answer, st) {
		t.Errorf("another digest in a running pod: HTTP %d, want it refused: %s", st, answer)
	}
	if answer, st := s.debugContainer("release-verifier", pinnedTo(pinnedUpdaterDigest)); st != http.StatusOK {
		t.Errorf("a debug container with the pinned digest: HTTP %d, want it admitted: %s", st, answer)
	}
}

func TestAnImageChangeReplacesTheUpdaterPod(t *testing.T) {
	t.Parallel()
	s := sealUpdaterNamespace(t)
	s.startPod("old", pinnedUpdaterDigest)

	next, err := json.Marshal(s.renderPolicy(nextUpdaterDigest))
	if err != nil {
		t.Fatal(err)
	}
	s.patch(admissionPath+"validatingadmissionpolicies/"+s.policyName, string(next))
	s.waitUntilOnlyAdmits(nextUpdaterDigest, pinnedUpdaterDigest)

	s.wantRefusedPod(updaterPod("old-again", pinnedTo(pinnedUpdaterDigest)))
	s.reportPhase("old", "Running")
	s.remove(podResource.item(s.ns, "old"))
	if s.get(podResource, s.ns, "old").Metadata.DeletionTimestamp == "" {
		t.Error("the old pod is not shutting down")
	}
	s.reportPhase("old", "Succeeded")
	s.remove(podResource.item(s.ns, "old") + "?gracePeriodSeconds=0")
	if _, found := s.find(podResource, s.ns, "old"); found {
		t.Error("the old pod is still there after its node stopped it")
	}
	s.startPod("new", nextUpdaterDigest)
}

func TestTheSealStaysInTheUpdaterNamespace(t *testing.T) {
	t.Parallel()
	s := sealUpdaterNamespace(t)
	s.wantRefusedPod(updaterPod("other", pinnedTo(foreignDigest)))
	s.create(podResource.collection(k8stest.Namespace(t)), updaterPod("other", updaterRepository+":1.0.0"))
}

func TestTheVerifierRollsOnlyAfterThePolicyNamesItsImage(t *testing.T) {
	t.Parallel()
	_, dependencies, found := strings.Cut(updaterModuleBlock(t, `resource "kubernetes_deployment" "updater"`), "depends_on = [")
	if !found {
		t.Fatal("the release-verifier Deployment has no depends_on")
	}
	for _, resource := range []string{"kubernetes_manifest.updater_self_digest_policy,", "kubernetes_manifest.updater_self_digest_policy_binding,"} {
		if !strings.Contains(dependencies, resource) {
			t.Errorf("the release-verifier Deployment does not wait for %s", strings.TrimSuffix(resource, ","))
		}
	}
}
