package symptom

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

var podResource = kubeResource{"Pod", "/api/v1", "pods"}

type clusterMutation struct {
	group      string
	resource   kubeResource
	operations []string
	expression string
}

func (h *applierHarness) installMutation(mutation clusterMutation) (remove func()) {
	h.t.Helper()
	name := "symptom-mutation." + h.computeNS
	for collection, object := range map[string]map[string]any{
		"mutatingadmissionpolicies": {"kind": "MutatingAdmissionPolicy", "spec": map[string]any{
			"failurePolicy":      "Fail",
			"reinvocationPolicy": "Never",
			"matchConstraints": map[string]any{"resourceRules": []any{map[string]any{
				"apiGroups": []string{mutation.group}, "apiVersions": []string{"v1"}, "resources": []string{mutation.resource.plural}, "operations": mutation.operations,
			}}},
			"mutations": []any{map[string]any{"patchType": "ApplyConfiguration", "applyConfiguration": map[string]any{"expression": mutation.expression}}},
		}},
		"mutatingadmissionpolicybindings": {"kind": "MutatingAdmissionPolicyBinding", "spec": map[string]any{
			"policyName":     name,
			"matchResources": map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": h.computeNS}}},
		}},
	} {
		object["apiVersion"] = "admissionregistration.k8s.io/v1"
		object["metadata"] = map[string]any{"name": name}
		h.create(admissionPath+collection, object)
		h.t.Cleanup(func() { h.removeLate(admissionPath + collection + "/" + name) })
	}
	return func() {
		h.remove(admissionPath + "mutatingadmissionpolicybindings/" + name)
		h.remove(admissionPath + "mutatingadmissionpolicies/" + name)
	}
}

func (c cluster) removeLate(path string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = c.admin.Delete(ctx, path)
}

func eventually(t *testing.T, what string, check func(ctx context.Context) bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); !check(timeout(t, 5*time.Second)); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s never happened", what)
		}
	}
}

func (h *applierHarness) waitUntilUpdatesCarry(resource kubeResource, name, marker string, want bool) {
	h.t.Helper()
	eventually(h.t, "a change of the cluster policy on "+resource.plural, func(ctx context.Context) bool {
		body, st, err := h.admin.JSONPatchDryRun(ctx, resource.item(h.computeNS, name), []byte("[]"), "symptom")
		return err == nil && st == http.StatusOK && strings.Contains(string(body), marker) == want
	})
}

func (h *applierHarness) waitUntilUpdatesSucceed(resource kubeResource, name string, want bool) {
	h.t.Helper()
	eventually(h.t, "a change of what the cluster policy breaks on "+resource.plural, func(ctx context.Context) bool {
		_, st, err := h.admin.JSONPatchDryRun(ctx, resource.item(h.computeNS, name), []byte("[]"), "symptom")
		return err == nil && (st == http.StatusOK) == want
	})
}

func (h *applierHarness) waitUntilNewDeploymentsCarry(marker string, want bool) {
	h.t.Helper()
	labels := map[string]string{"app": "probe"}
	probe, err := json.Marshal(map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "probe"},
		"spec": map[string]any{
			"selector": map[string]any{"matchLabels": labels},
			"template": map[string]any{
				"metadata": map[string]any{"labels": labels},
				"spec":     map[string]any{"containers": []any{map[string]string{"name": "main", "image": appImage(appDigest)}}},
			},
		},
	})
	if err != nil {
		h.t.Fatal(err)
	}
	eventually(h.t, "a change in the injection of "+marker, func(ctx context.Context) bool {
		body, st, err := h.admin.PostWithResponse(ctx, deploymentResource.collection(h.computeNS)+"?dryRun=All", probe)
		return err == nil && st == http.StatusCreated && strings.Contains(string(body), marker) == want
	})
}

func (h *applierHarness) interruptAtNetworkPolicies() (resume func()) {
	h.t.Helper()
	name := "symptom-interruption." + h.computeNS
	h.installFence(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy", "metadata": map[string]any{"name": name},
		"spec": map[string]any{
			"failurePolicy": "Fail",
			"matchConstraints": map[string]any{"resourceRules": []any{map[string]any{
				"apiGroups": []string{"networking.k8s.io"}, "apiVersions": []string{"v1"}, "resources": []string{netpolResource.plural}, "operations": []string{"UPDATE"},
			}}},
			"matchConditions": []any{map[string]string{
				"name": "applier", "expression": "request.userInfo.username == 'system:serviceaccount:" + h.updaterNS + ":" + applierServiceAccount + "'",
			}},
			"validations": []any{map[string]string{"expression": "has(request.dryRun) && request.dryRun", "message": "interrupted"}},
		},
	}, name, map[string]any{})
	waitUntilWritable := func(want bool) {
		h.t.Helper()
		eventually(h.t, "a change of the applier's access to NetworkPolicies", func(ctx context.Context) bool {
			err := h.applierClient.Patch(ctx, netpolResource.item(h.computeNS, "web"), []byte("{}"))
			return (err == nil) == want
		})
	}
	waitUntilWritable(false)
	return func() {
		h.t.Helper()
		h.remove(admissionPath + "validatingadmissionpolicybindings/" + name)
		h.remove(admissionPath + "validatingadmissionpolicies/" + name)
		waitUntilWritable(true)
	}
}

func (h *applierHarness) setPlatformRules(rules []releaseverifier.PolicyRule, question accessQuestion, allowed bool) {
	h.t.Helper()
	raw, err := json.Marshal(map[string]any{"rules": rules})
	if err != nil {
		h.t.Fatal(err)
	}
	h.patch("/apis/rbac.authorization.k8s.io/v1/namespaces/"+h.computeNS+"/roles/release-applier-platform", string(raw))
	eventually(h.t, "a change of the applier's right to "+question.Verb+" "+question.Resource, func(context.Context) bool {
		return mayAccess(h.t, h.applierClient, question) == allowed
	})
}

func (h *applierHarness) setPodListing(allowed bool) {
	h.t.Helper()
	rules := releaseapplier.PlatformNamespaceRBACRules()
	if !allowed {
		rules = slices.DeleteFunc(rules, func(rule releaseverifier.PolicyRule) bool { return slices.Contains(rule.Resources, podResource.plural) })
	}
	h.setPlatformRules(rules, accessQuestion{Namespace: h.computeNS, Verb: "list", Resource: podResource.plural}, allowed)
}

func TestAnAdoptionThatMayNotWriteOneObjectWritesNone(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.installWithHelm(h.offer("1.0.0", 1, installable), installedRevision)
	installed, before := h.installedObjects(), h.platform()
	h.setNetworkPolicyPatching(false)
	status := h.wantRefused(releaseapplier.ReasonWriteRefused)
	if !strings.Contains(status.Message, "NetworkPolicy "+h.computeNS+"/web") || status.Operation != nil {
		t.Errorf("message = %q operation = %+v", status.Message, status.Operation)
	}
	h.wantPlatform(before)
	h.setNetworkPolicyPatching(true)
	h.wantTakenOver(h.wantApplied("1.0.0"))
	h.wantNothingRestarted(installed)
}
