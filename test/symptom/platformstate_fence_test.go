package symptom

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	onlyTheApplierWrites    = "Only the release applier may create a PlatformState or write its status."
	deletedOnlyWithItsSpace = "It is deleted only together with its namespace."
	jsonType                = "application/json"
	mergePatchType          = "application/merge-patch+json"
	verifierServiceAccount  = "release-verifier"
	administratorAccount    = "cluster-administrator"
	clusterRoleBindings     = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"
)

type apiUser struct {
	t       *testing.T
	name    string
	baseURL string
	token   string
	actAs   string
	client  *http.Client
}

func (h *applierHarness) user(serviceAccount string) apiUser {
	h.t.Helper()
	ca, err := os.ReadFile(h.caFile)
	if err != nil {
		h.t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		h.t.Fatal("the API server's CA file holds no certificate")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	h.t.Cleanup(transport.CloseIdleConnections)
	return apiUser{
		t:       h.t,
		name:    serviceAccount,
		baseURL: h.apiServer,
		token:   k8stest.BoundServiceAccountToken(h.t, h.updaterNS, serviceAccount, "", "", ""),
		client:  &http.Client{Transport: transport, Timeout: 15 * time.Second},
	}
}

func (u apiUser) as(username string) apiUser {
	u.actAs = username
	u.name += " acting as " + username
	return u
}

func (u apiUser) send(ctx context.Context, method, path, contentType string, body any) (int, string) {
	u.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		u.t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.baseURL+path, strings.NewReader(string(raw)))
	if err != nil {
		u.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+u.token)
	req.Header.Set("Content-Type", contentType)
	if u.actAs != "" {
		req.Header.Set("Impersonate-User", u.actAs)
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	answer, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err.Error()
	}
	return resp.StatusCode, string(answer)
}

func (u apiUser) wantAllowed(method, path, contentType string, body any) {
	u.t.Helper()
	if st, answer := u.send(timeout(u.t, 15*time.Second), method, path, contentType, body); st != http.StatusOK {
		u.t.Fatalf("%s %s by %s: HTTP %d, want 200: %s", method, path, u.name, st, answer)
	}
}

func (u apiUser) wantFenced(message, method, path, contentType string, body any) {
	u.t.Helper()
	if st, answer := u.send(timeout(u.t, 15*time.Second), method, path, contentType, body); st < http.StatusBadRequest || !strings.Contains(answer, message) {
		u.t.Errorf("%s %s by %s: HTTP %d, want it refused with %q: %s", method, path, u.name, st, message, answer)
	}
}

func (u apiUser) eventuallyAllowed(what, method, path string) {
	u.t.Helper()
	eventually(u.t, what, func(ctx context.Context) bool {
		st, _ := u.send(ctx, method, path, jsonType, map[string]any{})
		return st == http.StatusOK
	})
}

func (h *applierHarness) verifierWithFullStateAccess() apiUser {
	h.t.Helper()
	applyRoleAndBindingForSubject(h.t, h.updaterNS, "full-state-access", h.updaterNS, verifierServiceAccount, []releaseverifier.PolicyRule{{
		APIGroups: []string{releaseverifier.APIGroup},
		Resources: []string{releaseapplier.PlatformStateResource, releaseapplier.PlatformStateResource + "/status"},
		Verbs:     []string{"get", "list", "create", "update", "patch", "delete", "deletecollection"},
	}})
	verifier := h.user(verifierServiceAccount)
	eventually(h.t, "the verifier's RBAC on PlatformStates", func(ctx context.Context) bool {
		st, _ := verifier.send(ctx, http.MethodPatch, h.statePath()+"?dryRun=All", mergePatchType, map[string]any{})
		return st == http.StatusOK || st == http.StatusNotFound
	})
	return verifier
}

func (h *applierHarness) administrator() apiUser {
	h.t.Helper()
	k8stest.ServiceAccountAccess(h.t, h.updaterNS, administratorAccount)
	binding := administratorAccount + "." + h.updaterNS
	h.create(clusterRoleBindings, map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "ClusterRoleBinding",
		"metadata":   map[string]any{"name": binding},
		"roleRef":    map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
		"subjects":   []any{map[string]any{"kind": "ServiceAccount", "name": administratorAccount, "namespace": h.updaterNS}},
	})
	h.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = h.admin.Delete(ctx, clusterRoleBindings+"/"+binding)
	})
	administrator := h.user(administratorAccount)
	administrator.eventuallyAllowed("the administrator's cluster-admin rights", http.MethodGet, clusterRoleBindings+"/"+binding)
	return administrator
}

func (h *applierHarness) stateCollection() string {
	return strings.TrimSuffix(h.statePath(), "/"+releaseapplier.PlatformStateObjectName)
}

func (h *applierHarness) stateFence() string {
	return "allodium-updater-state-fence." + h.updaterNS
}

func (h *applierHarness) applierUsername() string {
	return "system:serviceaccount:" + h.updaterNS + ":" + applierServiceAccount
}

func (h *applierHarness) installStateFence() {
	h.t.Helper()
	h.installFenceIn([]string{h.updaterNS}, renderModuleTemplate(h.t, "updater-state-fence-policy.yaml.tftpl", map[string]string{
		"policy_name":      h.stateFence(),
		"applier_username": h.applierUsername(),
	}), h.stateFence(), map[string]any{})
	probe, err := json.Marshal(map[string]any{
		"apiVersion": releaseverifier.APIVersion,
		"kind":       releaseapplier.PlatformStateKind,
		"metadata":   map[string]any{"name": releaseapplier.PlatformStateObjectName},
	})
	if err != nil {
		h.t.Fatal(err)
	}
	eventually(h.t, "the refusal of a PlatformState an administrator creates", func(ctx context.Context) bool {
		body, st, err := h.admin.PostWithResponse(ctx, h.stateCollection()+"?dryRun=All", probe)
		return err == nil && st >= http.StatusBadRequest && strings.Contains(string(body), onlyTheApplierWrites)
	})
}

func (h *applierHarness) rawState() map[string]any {
	h.t.Helper()
	body, st, err := h.admin.Get(timeout(h.t, 15*time.Second), h.statePath())
	if err != nil || st != http.StatusOK {
		h.t.Fatalf("read the PlatformState: HTTP %d, %v: %s", st, err, body)
	}
	var state map[string]any
	if err := json.Unmarshal(body, &state); err != nil {
		h.t.Fatal(err)
	}
	return state
}

func (h *applierHarness) stateUID() string {
	h.t.Helper()
	return h.get(kubeResource{releaseapplier.PlatformStateKind, "/apis/" + releaseverifier.APIVersion, releaseapplier.PlatformStateResource}, h.updaterNS, releaseapplier.PlatformStateObjectName).Metadata.UID
}

func (h *applierHarness) stateWithStatus(status any) map[string]any {
	h.t.Helper()
	state := h.rawState()
	state["status"] = status
	return state
}

func (h *applierHarness) wantStatusWritesFenced(users ...apiUser) {
	h.t.Helper()
	emptied := map[string]any{"phase": "Idle"}
	before := h.rawState()
	for _, user := range users {
		user.wantFenced(onlyTheApplierWrites, http.MethodPut, h.statePath()+"/status", jsonType, h.stateWithStatus(emptied))
		user.wantFenced(onlyTheApplierWrites, http.MethodPatch, h.statePath()+"/status", mergePatchType, map[string]any{"status": map[string]any{"floors": nil, "feedRecords": nil}})
	}
	requireSameJSON(h.t, "the PlatformState", before, h.rawState())
}

func installedUnderTheStateFence(t *testing.T) *applierHarness {
	t.Helper()
	h := newApplierHarness(t)
	h.installStateFence()
	h.offer("1.0.0", 1)
	h.wantApplied("1.0.0")
	return h
}

func TestTheApplierWorksWhileItsRecordIsFenced(t *testing.T) {
	t.Parallel()
	h := installedUnderTheStateFence(t)
	h.changeDomain("moved.acme.internal")
	h.wantApplied("1.0.0")
	h.wantLiveDomain("moved.acme.internal")
}

func TestOnlyTheApplierWritesItsRecord(t *testing.T) {
	t.Parallel()
	h := installedUnderTheStateFence(t)
	h.wantStatusWritesFenced(h.verifierWithFullStateAccess(), h.administrator())
}

func TestTheApplierRecordIsNotDeletedWhileItsNamespaceStays(t *testing.T) {
	t.Parallel()
	h := installedUnderTheStateFence(t)
	administrator := h.administrator()
	uid := h.stateUID()
	for _, path := range []string{h.statePath(), h.stateCollection()} {
		administrator.wantFenced(deletedOnlyWithItsSpace, http.MethodDelete, path, jsonType, map[string]any{})
	}
	if got := h.stateUID(); got != uid {
		t.Errorf("the PlatformState's UID = %s, want %s kept", got, uid)
	}
	administrator.wantAllowed(http.MethodPatch, h.statePath(), mergePatchType, map[string]any{
		"metadata": map[string]any{"annotations": map[string]string{releaseapplier.RetryAnnotation: "1"}},
	})
	if state, _ := h.findState(); state.Metadata.Annotations[releaseapplier.RetryAnnotation] != "1" {
		t.Errorf("annotations = %v, want the retry annotation set", state.Metadata.Annotations)
	}
}

func TestTheApplierRecordIsDeletedWithItsNamespace(t *testing.T) {
	t.Parallel()
	h := installedUnderTheStateFence(t)
	administrator := h.administrator()
	administrator.wantFenced(deletedOnlyWithItsSpace, http.MethodDelete, h.statePath(), jsonType, map[string]any{})
	h.remove("/api/v1/namespaces/" + h.updaterNS)
	administrator.eventuallyAllowed("the deletion of the PlatformState in a terminating namespace", http.MethodDelete, h.statePath())
	if _, found := h.findState(); found {
		t.Error("the PlatformState still exists")
	}
}

func TestAnAdministratorRestoresTheRecordAsTheApplier(t *testing.T) {
	t.Parallel()
	h := installedUnderTheStateFence(t)
	administrator, verifier := h.administrator(), h.verifierWithFullStateAccess()
	asApplier := administrator.as(h.applierUsername())
	backup := h.rawState()["status"]

	asApplier.wantAllowed(http.MethodPatch, h.statePath()+"/status", mergePatchType, map[string]any{"status": map[string]any{"feedRecords": nil}})
	h.wantRefused(releaseapplier.ReasonTrustRecordUnreadable)
	h.resetFloorForPinnedRoot()
	h.wantRefused(releaseapplier.ReasonTrustRecordUnreadable)

	h.wantStatusWritesFenced(administrator, verifier)
	asApplier.wantAllowed(http.MethodPut, h.statePath()+"/status", jsonType, h.stateWithStatus(backup))
	requireSameJSON(t, "the restored status", backup, h.rawState()["status"])
	h.wantStatusWritesFenced(administrator, verifier)
	h.offer("1.0.1", 2)
	h.wantApplied("1.0.1")
}

func TestAnAdministratorStartsTheRecordOverAsTheApplier(t *testing.T) {
	t.Parallel()
	h := installedUnderTheStateFence(t)
	h.offer("1.0.1", 2)
	if status := h.wantApplied("1.0.1"); status.PreviousApplied == nil {
		t.Fatal("the applier does not remember the release before 1.0.1")
	}
	administrator := h.administrator()
	uid := h.stateUID()
	onlyIdle := map[string]any{"phase": "Idle"}
	administrator.as(h.applierUsername()).wantAllowed(http.MethodPut, h.statePath()+"/status", jsonType, h.stateWithStatus(onlyIdle))
	requireSameJSON(t, "the emptied status", onlyIdle, h.rawState()["status"])
	h.wantStatusWritesFenced(administrator)

	h.restart(installing("1.0.1"))
	status := h.wantApplied("1.0.1")
	if status.PreviousApplied != nil {
		t.Errorf("previousApplied = %+v, want the record to start over", status.PreviousApplied)
	}
	if len(status.Floors) == 0 || len(status.FeedRecords) == 0 {
		t.Errorf("floors = %+v feedRecords = %+v, want both recorded again", status.Floors, status.FeedRecords)
	}
	if got := h.stateUID(); got != uid {
		t.Errorf("the PlatformState's UID = %s, want %s kept", got, uid)
	}
	administrator.wantFenced(deletedOnlyWithItsSpace, http.MethodDelete, h.statePath(), jsonType, map[string]any{})
	h.wantStatusWritesFenced(administrator)
}

func TestTheRecordOfAnAdoptedInstallStartsOverOnlyWithTheSettingsThatRun(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.installStateFence()
	h.installWithHelm(h.offer("1.0.0", 1, installable), installedRevision)
	h.wantApplied("1.0.0")
	running := h.facts.Domain
	administrator := h.administrator()
	administrator.as(h.applierUsername()).wantAllowed(http.MethodPut, h.statePath()+"/status", jsonType, h.stateWithStatus(map[string]any{"phase": "Idle"}))

	h.changeDomain("moved.acme.internal")
	if status := h.wantRefused(releaseapplier.ReasonNotAdoptable); status.Applied != nil {
		t.Errorf("applied = %+v, want nothing recorded yet", status.Applied)
	}
	h.wantLiveDomain(running)
	h.changeDomain(running)
	h.wantApplied("1.0.0")
	h.changeDomain("moved.acme.internal")
	h.wantApplied("1.0.0")
	h.wantLiveDomain("moved.acme.internal")
}
