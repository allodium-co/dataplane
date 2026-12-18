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

const (
	onlyTheVerifierChangesTheList = "Only the release verifier may change an ImageAllowList's spec."
	theListIsCreatedEmpty         = "An ImageAllowList is created with an empty spec."
	fencedComponent               = "compute__agent"
)

type allowListFence struct {
	*applierHarness
	verifier *releaseverifier.K8sAllowListStore
}

func newAllowListFence(t *testing.T) *allowListFence {
	t.Helper()
	h := &applierHarness{cluster: cluster{t: t, admin: k8stest.Client(t)}, updaterNS: k8stest.Namespace(t)}
	h.verifierClient, h.apiServer, h.caFile, h.tokenFile = setupMultiNamespaceVerifierRBAC(t, h.updaterNS)
	waitImageAllowListCRDReady(t, h.updaterNS)
	f := &allowListFence{
		applierHarness: h,
		verifier:       releaseverifier.NewK8sAllowListStore(h.verifierClient, h.updaterNS, releaseverifier.AllowListObjectName),
	}
	f.install()
	return f
}

func (f *allowListFence) name() string {
	return "allodium-updater-allowlist-fence." + f.updaterNS
}

func (f *allowListFence) verifierUsername() string {
	return "system:serviceaccount:" + f.updaterNS + ":" + verifierServiceAccount
}

func (f *allowListFence) collection() string {
	return "/apis/" + releaseverifier.APIVersion + "/namespaces/" + f.updaterNS + "/" + releaseverifier.ImageAllowListResource
}

func (f *allowListFence) path() string {
	return f.collection() + "/" + releaseverifier.AllowListObjectName
}

func (f *allowListFence) allowList(spec releaseverifier.ImageAllowListSpec) releaseverifier.ImageAllowList {
	return releaseverifier.ImageAllowList{
		APIVersion: releaseverifier.APIVersion,
		Kind:       releaseverifier.ImageAllowListKind,
		Metadata:   releaseverifier.ObjectMeta{Name: releaseverifier.AllowListObjectName, Namespace: f.updaterNS},
		Spec:       spec,
	}
}

func (f *allowListFence) install() {
	f.t.Helper()
	f.installFenceIn([]string{f.updaterNS}, renderModuleTemplate(f.t, "updater-allowlist-fence-policy.yaml.tftpl", map[string]string{
		"policy_name":       f.name(),
		"verifier_username": f.verifierUsername(),
	}), f.name(), map[string]any{})
	probe, err := json.Marshal(f.allowList(verifiedDigest("e")))
	if err != nil {
		f.t.Fatal(err)
	}
	eventually(f.t, "the refusal of an ImageAllowList created with digests", func(ctx context.Context) bool {
		body, st, err := f.admin.PostWithResponse(ctx, f.collection()+"?dryRun=All", probe)
		return err == nil && st >= http.StatusBadRequest && strings.Contains(string(body), theListIsCreatedEmpty)
	})
}

func verifiedDigest(hex string) releaseverifier.ImageAllowListSpec {
	digest := "sha256:" + strings.Repeat(hex, 64)
	return releaseverifier.ImageAllowListSpec{
		Verified: map[string][]string{fencedComponent: {digest}},
	}
}

func (f *allowListFence) raw() map[string]any {
	f.t.Helper()
	body, st, err := f.admin.Get(timeout(f.t, 15*time.Second), f.path())
	if err != nil || st != http.StatusOK {
		f.t.Fatalf("read the ImageAllowList: HTTP %d, %v: %s", st, err, body)
	}
	var list map[string]any
	if err := json.Unmarshal(body, &list); err != nil {
		f.t.Fatal(err)
	}
	return list
}

func (f *allowListFence) labels() map[string]string {
	f.t.Helper()
	body, err := json.Marshal(f.raw())
	if err != nil {
		f.t.Fatal(err)
	}
	var list struct {
		Metadata struct {
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		f.t.Fatal(err)
	}
	return list.Metadata.Labels
}

func (f *allowListFence) withSpec(spec any) map[string]any {
	f.t.Helper()
	list := f.raw()
	list["spec"] = spec
	return list
}

func (f *allowListFence) created(administrator apiUser) {
	f.t.Helper()
	administrator.wantFenced(theListIsCreatedEmpty, http.MethodPost, f.collection(), jsonType, f.allowList(verifiedDigest("e")))
	if st, answer := administrator.send(timeout(f.t, 15*time.Second), http.MethodPost, f.collection(), jsonType, f.allowList(releaseverifier.ImageAllowListSpec{})); st != http.StatusCreated {
		f.t.Fatalf("create the empty ImageAllowList: HTTP %d, want 201: %s", st, answer)
	}
}

func (f *allowListFence) filledByTheVerifier(administrator apiUser) {
	f.t.Helper()
	f.created(administrator)
	if err := f.verifier.Update(timeout(f.t, 15*time.Second), verifiedDigest("a")); err != nil {
		f.t.Fatalf("the verifier's update of the ImageAllowList: %v", err)
	}
	requireSameJSON(f.t, "the verifier's spec", verifiedDigest("a"), getAllowListSpec(f.t, f.updaterNS))
}

func TestOnlyTheVerifierChangesTheImageAllowList(t *testing.T) {
	t.Parallel()
	f := newAllowListFence(t)
	administrator := f.administrator()
	f.filledByTheVerifier(administrator)
	before := f.raw()["spec"]

	administrator.wantFenced(onlyTheVerifierChangesTheList, http.MethodPut, f.path(), jsonType, f.withSpec(map[string]any{}))
	administrator.wantFenced(onlyTheVerifierChangesTheList, http.MethodPatch, f.path(), mergePatchType, map[string]any{
		"spec": map[string]any{"verified": nil},
	})
	administrator.wantFenced(onlyTheVerifierChangesTheList, http.MethodPatch, f.path(), mergePatchType, map[string]any{
		"spec": map[string]any{"extra": []string{"sha256:" + strings.Repeat("b", 64)}},
	})
	requireSameJSON(t, "the ImageAllowList's spec", before, f.raw()["spec"])

	administrator.wantAllowed(http.MethodPatch, f.path(), mergePatchType, map[string]any{
		"metadata": map[string]any{
			"labels":      map[string]string{"team": "platform"},
			"annotations": map[string]string{"note": "checked by hand"},
		},
	})
	if labels := f.labels(); labels["team"] != "platform" {
		t.Errorf("labels = %v, want the administrator's label", labels)
	}

	if err := f.verifier.Update(timeout(t, 15*time.Second), verifiedDigest("c")); err != nil {
		t.Fatalf("the verifier's second update of the ImageAllowList: %v", err)
	}
	requireSameJSON(t, "the verifier's new spec", verifiedDigest("c"), getAllowListSpec(t, f.updaterNS))
}

func TestAnAdministratorEditsTheImageAllowListOnlyAsTheVerifier(t *testing.T) {
	t.Parallel()
	f := newAllowListFence(t)
	administrator := f.administrator()
	f.filledByTheVerifier(administrator)

	administrator.as(f.verifierUsername()).wantAllowed(http.MethodPatch, f.path(), mergePatchType, map[string]any{
		"spec": map[string]any{"extra": []string{"sha256:" + strings.Repeat("d", 64)}},
	})
	if extra := getAllowListSpec(t, f.updaterNS).Extra; len(extra) != 1 {
		t.Errorf("extra = %v, want the digest the administrator added as the verifier", extra)
	}
}

func TestTheImageAllowListIsDeletedOnlyWithItsNamespace(t *testing.T) {
	t.Parallel()
	f := newAllowListFence(t)
	administrator := f.administrator()
	f.created(administrator)
	for _, path := range []string{f.path(), f.collection()} {
		administrator.wantFenced(deletedOnlyWithItsSpace, http.MethodDelete, path, jsonType, map[string]any{})
	}
	getAllowListSpec(t, f.updaterNS)

	f.remove("/api/v1/namespaces/" + f.updaterNS)
	administrator.eventuallyAllowed("the deletion of the ImageAllowList in a terminating namespace", http.MethodDelete, f.path())
	if _, st, err := f.admin.Get(timeout(t, 15*time.Second), f.path()); err != nil || st != http.StatusNotFound {
		t.Errorf("read the deleted ImageAllowList: HTTP %d, %v, want 404", st, err)
	}
}
