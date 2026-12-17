package symptom

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func applyRoleAndBindingForSubject(t *testing.T, targetNS, roleName, saNS, saName string, rules []releaseverifier.PolicyRule) {
	t.Helper()
	k8s := k8stest.Client(t)
	ctx := timeout(t, 15*time.Second)

	roleBody, err := json.Marshal(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "Role",
		"metadata":   map[string]any{"name": roleName, "namespace": targetNS},
		"rules":      rules,
	})
	if err != nil {
		t.Fatalf("marshal Role %s: %v", roleName, err)
	}
	if st, err := k8s.Post(ctx, "/apis/rbac.authorization.k8s.io/v1/namespaces/"+targetNS+"/roles", roleBody); err != nil || st != http.StatusCreated {
		t.Fatalf("create Role %s/%s: HTTP %d, %v", targetNS, roleName, st, err)
	}

	rbBody, err := json.Marshal(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "RoleBinding",
		"metadata":   map[string]any{"name": roleName, "namespace": targetNS},
		"roleRef": map[string]any{
			"apiGroup": "rbac.authorization.k8s.io",
			"kind":     "Role",
			"name":     roleName,
		},
		"subjects": []map[string]any{{
			"kind":      "ServiceAccount",
			"name":      saName,
			"namespace": saNS,
		}},
	})
	if err != nil {
		t.Fatalf("marshal RoleBinding %s: %v", roleName, err)
	}
	if st, err := k8s.Post(ctx, "/apis/rbac.authorization.k8s.io/v1/namespaces/"+targetNS+"/rolebindings", rbBody); err != nil || st != http.StatusCreated {
		t.Fatalf("create RoleBinding %s/%s: HTTP %d, %v", targetNS, roleName, st, err)
	}
}

func waitApprovalCRDReady(t *testing.T, client *k8sclient.Client, updaterNS string) {
	t.Helper()
	path := "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/" + updaterNS + "/releaseapprovals"
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, st, err := client.Get(timeout(t, 5*time.Second), path)
		if err == nil && st == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("wait ReleaseApproval CRD ready at %s: HTTP %d, %v", path, st, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func writeEnvtestKubeconfig(t *testing.T, apiServer, caFile, tokenFile string) string {
	t.Helper()
	caBytes, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatalf("read CA file: %v", err)
	}
	tokenBytes, err := os.ReadFile(tokenFile)
	if err != nil {
		t.Fatalf("read token file: %v", err)
	}
	content := strings.Join([]string{
		"apiVersion: v1",
		"kind: Config",
		"current-context: envtest-admin",
		"clusters:",
		"  - name: envtest",
		"    cluster:",
		"      server: " + apiServer,
		"      certificate-authority-data: " + base64.StdEncoding.EncodeToString(caBytes),
		"contexts:",
		"  - name: envtest-admin",
		"    context:",
		"      cluster: envtest",
		"      user: approval-admin",
		"users:",
		"  - name: approval-admin",
		"    user:",
		"      token: " + strings.TrimSpace(string(tokenBytes)),
		"",
	}, "\n")
	f, err := os.CreateTemp(t.TempDir(), "kubeconfig-*")
	if err != nil {
		t.Fatalf("create kubeconfig: %v", err)
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		t.Fatalf("write kubeconfig: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close kubeconfig: %v", err)
	}
	return f.Name()
}

func getReleaseApprovalFromEnvtest(t *testing.T, updaterNS, name string) releaseverifier.ReleaseApproval {
	t.Helper()
	admin := k8stest.Client(t)
	path := "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/" + updaterNS + "/releaseapprovals/" + name
	raw, st, err := admin.Get(timeout(t, 15*time.Second), path)
	if err != nil || st != http.StatusOK {
		t.Fatalf("GET %s: HTTP %d, %v (%s)", path, st, err, string(raw))
	}
	var approval releaseverifier.ReleaseApproval
	if err := json.Unmarshal(raw, &approval); err != nil {
		t.Fatalf("unmarshal ReleaseApproval %s: %v", name, err)
	}
	return approval
}

func doJSONRequestWithBody(t *testing.T, client *http.Client, method, endpoint, token, contentType string, payload []byte) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(timeout(t, 15*time.Second), method, endpoint, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("new %s %s request: %v", method, endpoint, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", contentType)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func assertApprovalImmutabilityAndSchema(t *testing.T, updaterNS string, existing releaseverifier.ReleaseApproval) {
	t.Helper()
	admin := k8stest.Client(t)
	ctx := timeout(t, 15*time.Second)

	mutatorServer, mutatorCA, mutatorTokenFile := k8stest.ServiceAccountAccess(t, updaterNS, "approval-mutator")
	applyRoleAndBindingForSubject(t, updaterNS, "approval-mutator", updaterNS, "approval-mutator", []releaseverifier.PolicyRule{
		{
			APIGroups: []string{releaseverifier.APIGroup},
			Resources: []string{releaseverifier.ReleaseApprovalResource},
			Verbs:     []string{"get", "list", "create", "update", "patch", "delete"},
		},
	})
	mutatorHTTP, mutatorToken := newTokenHTTPClient(t, mutatorCA, mutatorTokenFile)

	collectionPath := "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/" + updaterNS + "/releaseapprovals"
	itemPath := collectionPath + "/" + existing.Metadata.Name
	altDigest := "sha256:" + strings.Repeat("f", 64)

	mutations := []struct {
		name  string
		spec  releaseverifier.ReleaseApprovalSpec
		patch string
	}{
		{
			name: "mutate spec.digest",
			spec: releaseverifier.ReleaseApprovalSpec{
				Version:  existing.Spec.Version,
				Digest:   altDigest,
				SkipSoak: existing.Spec.SkipSoak,
				Reason:   existing.Spec.Reason,

				PinnedRootFingerprint: existing.Spec.PinnedRootFingerprint,
			},
			patch: `{"spec":{"digest":"` + altDigest + `"}}`,
		},
		{
			name: "mutate spec.version",
			spec: releaseverifier.ReleaseApprovalSpec{
				Version:  "9.9.9",
				Digest:   existing.Spec.Digest,
				SkipSoak: existing.Spec.SkipSoak,
				Reason:   existing.Spec.Reason,

				PinnedRootFingerprint: existing.Spec.PinnedRootFingerprint,
			},
			patch: `{"spec":{"version":"9.9.9"}}`,
		},
		{
			name: "mutate spec.skipSoak",
			spec: releaseverifier.ReleaseApprovalSpec{
				Version:  existing.Spec.Version,
				Digest:   existing.Spec.Digest,
				SkipSoak: !existing.Spec.SkipSoak,
				Reason:   existing.Spec.Reason,

				PinnedRootFingerprint: existing.Spec.PinnedRootFingerprint,
			},
			patch: `{"spec":{"skipSoak":true}}`,
		},
		{
			name: "mutate spec.reason",
			spec: releaseverifier.ReleaseApprovalSpec{
				Version:  existing.Spec.Version,
				Digest:   existing.Spec.Digest,
				SkipSoak: existing.Spec.SkipSoak,
				Reason:   "tampered reason",

				PinnedRootFingerprint: existing.Spec.PinnedRootFingerprint,
			},
			patch: `{"spec":{"reason":"tampered reason"}}`,
		},
		{
			name: "mutate spec.pinnedRootFingerprint",
			spec: releaseverifier.ReleaseApprovalSpec{
				Version:  existing.Spec.Version,
				Digest:   existing.Spec.Digest,
				SkipSoak: existing.Spec.SkipSoak,
				Reason:   existing.Spec.Reason,

				PinnedRootFingerprint: altDigest,
			},
			patch: `{"spec":{"pinnedRootFingerprint":"` + altDigest + `"}}`,
		},
	}

	for _, m := range mutations {
		updated := existing
		updated.Spec = m.spec
		rawPut, err := json.Marshal(updated)
		if err != nil {
			t.Fatalf("marshal %s: %v", m.name, err)
		}
		if st, err := admin.Put(ctx, itemPath, rawPut); err != nil || st != http.StatusUnprocessableEntity {
			t.Errorf("admin PUT (%s) = HTTP %d, err %v; want 422", m.name, st, err)
		}
		if err := admin.Patch(ctx, itemPath, []byte(m.patch)); err == nil || !strings.Contains(err.Error(), "422") {
			t.Errorf("admin PATCH (%s) = %v; want 422 error", m.name, err)
		}

		putStatus, putBody := doJSONRequestWithBody(t, mutatorHTTP, http.MethodPut, mutatorServer+itemPath, mutatorToken, "application/json", rawPut)
		if putStatus != http.StatusUnprocessableEntity || !strings.Contains(strings.ToLower(putBody), "immutable") {
			t.Errorf("PUT (%s) = HTTP %d body=%q; want 422 containing immutable", m.name, putStatus, putBody)
		}
		patchStatus, patchBody := doJSONRequestWithBody(t, mutatorHTTP, http.MethodPatch, mutatorServer+itemPath, mutatorToken, "application/merge-patch+json", []byte(m.patch))
		if patchStatus != http.StatusUnprocessableEntity || !strings.Contains(strings.ToLower(patchBody), "immutable") {
			t.Errorf("PATCH (%s) = HTTP %d body=%q; want 422 containing immutable", m.name, patchStatus, patchBody)
		}
	}

	badDigestBody, err := json.Marshal(releaseverifier.ReleaseApproval{
		APIVersion: releaseverifier.APIVersion,
		Kind:       releaseverifier.ReleaseApprovalKind,
		Metadata:   releaseverifier.ObjectMeta{Name: "approval-bad-digest", Namespace: updaterNS},
		Spec:       releaseverifier.ReleaseApprovalSpec{Version: "1.2.0", Digest: "sha256:bad", PinnedRootFingerprint: existing.Spec.PinnedRootFingerprint},
	})
	if err != nil {
		t.Fatalf("marshal bad digest approval: %v", err)
	}
	if st, err := admin.Post(ctx, collectionPath, badDigestBody); err != nil || st != http.StatusUnprocessableEntity {
		t.Errorf("admin POST invalid digest = HTTP %d, err %v; want 422", st, err)
	}
	badStatus, badBody := doJSONRequestWithBody(t, mutatorHTTP, http.MethodPost, mutatorServer+collectionPath, mutatorToken, "application/json", badDigestBody)
	if badStatus != http.StatusUnprocessableEntity {
		t.Errorf("POST invalid digest = HTTP %d body=%q; want 422", badStatus, badBody)
	}
}

func assertReadOnlyApprovalRBAC(t *testing.T, label string, client *k8sclient.Client, updaterNS string, existing releaseverifier.ReleaseApproval) {
	t.Helper()
	ctx := timeout(t, 15*time.Second)
	collectionPath := "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/" + updaterNS + "/releaseapprovals"
	itemPath := collectionPath + "/" + existing.Metadata.Name

	if _, st, err := client.Get(ctx, itemPath); err != nil || st != http.StatusOK {
		t.Errorf("%s GET %s = HTTP %d, err %v; want 200", label, itemPath, st, err)
	}
	if _, st, err := client.Get(ctx, collectionPath); err != nil || st != http.StatusOK {
		t.Errorf("%s LIST %s = HTTP %d, err %v; want 200", label, collectionPath, st, err)
	}

	forgedBody, err := json.Marshal(releaseverifier.ReleaseApproval{
		APIVersion: releaseverifier.APIVersion,
		Kind:       releaseverifier.ReleaseApprovalKind,
		Metadata:   releaseverifier.ObjectMeta{Name: "approval-forged-" + label, Namespace: updaterNS},
		Spec:       releaseverifier.ReleaseApprovalSpec{Version: "1.2.0", Digest: existing.Spec.Digest, SkipSoak: true, PinnedRootFingerprint: existing.Spec.PinnedRootFingerprint},
	})
	if err != nil {
		t.Fatalf("marshal forged approval: %v", err)
	}
	if st, err := client.Post(ctx, collectionPath, forgedBody); err != nil || st != http.StatusForbidden {
		t.Errorf("%s POST ReleaseApproval = HTTP %d, err %v; want 403", label, st, err)
	}

	putPayload := existing
	putPayload.Spec.Reason = "forged"
	rawPut, err := json.Marshal(putPayload)
	if err != nil {
		t.Fatalf("marshal put approval: %v", err)
	}
	if st, err := client.Put(ctx, itemPath, rawPut); err != nil || st != http.StatusForbidden {
		t.Errorf("%s PUT ReleaseApproval = HTTP %d, err %v; want 403", label, st, err)
	}
	if err := client.Patch(ctx, itemPath, []byte(`{"spec":{"reason":"forged"}}`)); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("%s PATCH ReleaseApproval = %v; want 403 error", label, err)
	}
	if err := client.Delete(ctx, itemPath); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("%s DELETE ReleaseApproval = %v; want 403 error", label, err)
	}
}

func extractHCLBlock(t *testing.T, src, header string) string {
	t.Helper()
	idx := strings.Index(src, header)
	if idx < 0 {
		t.Fatalf("updater.tf missing %s", header)
	}
	openIdx := strings.Index(src[idx:], "{")
	if openIdx < 0 {
		t.Fatalf("updater.tf %s missing opening brace", header)
	}
	start := idx + openIdx + 1
	depth := 1
	for i := start; i < len(src); i++ {
		switch src[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return src[start:i]
			}
		}
	}
	t.Fatalf("updater.tf %s has unclosed brace", header)
	return ""
}

func extractHCLRuleBlocks(roleBody string) []string {
	var blocks []string
	re := regexp.MustCompile(`rule\s*\{`)
	offset := 0
	for {
		loc := re.FindStringIndex(roleBody[offset:])
		if loc == nil {
			break
		}
		start := offset + loc[1]
		depth := 1
		end := start
		for end < len(roleBody) && depth > 0 {
			switch roleBody[end] {
			case '{':
				depth++
			case '}':
				depth--
			}
			end++
		}
		if depth == 0 {
			blocks = append(blocks, roleBody[start:end-1])
		}
		offset = end
	}
	return blocks
}

func extractHCLStringList(block, attr string) []string {
	re := regexp.MustCompile(`(?s)\b` + regexp.QuoteMeta(attr) + `\s*=\s*\[(.*?)\]`)
	m := re.FindStringSubmatch(block)
	if len(m) < 2 {
		return nil
	}
	itemRe := regexp.MustCompile(`"([^"]*)"`)
	matches := itemRe.FindAllStringSubmatch(m[1], -1)
	out := make([]string, 0, len(matches))
	for _, match := range matches {
		out = append(out, match[1])
	}
	return out
}

func assertTerraformUpdaterApprovalRBAC(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "terraform", "modules", "data-plane", "updater.tf"))
	if err != nil {
		t.Fatalf("read updater.tf: %v", err)
	}
	tf := string(raw)
	forbiddenVerbs := []string{"create", "update", "patch", "delete", "deletecollection", "*"}
	wantVerbs := []string{"get", "list", "watch"}

	roles := []struct {
		header        string
		wantRuleCount int
	}{
		{header: `resource "kubernetes_role" "updater_own"`, wantRuleCount: 5},
		{header: `resource "kubernetes_role" "updater_applier_approvals"`, wantRuleCount: 1},
	}

	for _, role := range roles {
		body := extractHCLBlock(t, tf, role.header)
		ruleBlocks := extractHCLRuleBlocks(body)
		if len(ruleBlocks) != role.wantRuleCount {
			t.Errorf("%s has %d rule blocks, want %d", role.header, len(ruleBlocks), role.wantRuleCount)
		}
		foundApprovalRule := false
		for _, rb := range ruleBlocks {
			groups := extractHCLStringList(rb, "api_groups")
			resources := extractHCLStringList(rb, "resources")
			verbs := extractHCLStringList(rb, "verbs")
			if slices.Contains(resources, "releaseapprovals") || slices.Contains(resources, "*") {
				foundApprovalRule = true
				if !slices.Equal(groups, []string{releaseverifier.APIGroup}) ||
					!slices.Equal(resources, []string{releaseverifier.ReleaseApprovalResource}) ||
					!slices.Equal(verbs, wantVerbs) {
					t.Errorf("%s releaseapprovals rule = (groups=%v resources=%v verbs=%v), want (%v %v %v)",
						role.header, groups, resources, verbs,
						[]string{releaseverifier.APIGroup}, []string{releaseverifier.ReleaseApprovalResource}, wantVerbs)
				}
				for _, v := range verbs {
					if slices.Contains(forbiddenVerbs, v) {
						t.Errorf("%s releaseapprovals rule contains forbidden verb %q", role.header, v)
					}
				}
			}
		}
		if !foundApprovalRule {
			t.Errorf("%s missing releaseapprovals rule", role.header)
		}
	}
}

func TestReleaseApprovalCLIBindsDigestAndEnforcesImmutabilityAndRBAC(t *testing.T) {
	updaterNS := k8stest.Namespace(t)
	computeNS := k8stest.Namespace(t)
	verifierClient, verifierServer, verifierCA, verifierToken := setupVerifierRBAC(t, updaterNS, computeNS)
	waitApprovalCRDReady(t, k8stest.Client(t), updaterNS)

	verifiedAt := time.Now().UTC().Add(-1 * time.Hour).Truncate(time.Second)
	repo := newTestReleaseRepo(t, verifiedAt)
	chartRaw, chartMeta := buildVerifierChartTGZ(t)
	repo.files["charts/allodium-dataplane-compute-1.2.0.tgz"] = chartRaw
	repo.publishRelease(verifierManifest("1.2.0", 10, chartMeta), repo.targetKeys[:2], true)

	_, httpRepo := newLiveFeedServer(t, repo)
	v, err := releaseverifier.NewVerifier(
		releaseverifier.Config{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.1.0",
			Render:         releaseverifier.RenderOptions{NamespaceMap: fullNamespaceMap(computeNS)},
			Now:            func() time.Time { return verifiedAt },
		},
		httpRepo,
		releaseverifier.NewRepoChartSource(httpRepo, "charts"),
		releaseverifier.NewK8sReleaseStore(verifierClient, updaterNS),
		releaseverifier.NewK8sClusterReader(verifierClient),
		releaseverifier.NewK8sEventRecorder(verifierClient, updaterNS, "verifier-0", func() time.Time { return verifiedAt }),
		releaseverifier.NewMetrics(),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if _, err := v.PollOnce(timeout(t, 15*time.Second)); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}

	rel := getReleaseFromEnvtest(t, updaterNS, "release-1.2.0")
	if !rel.Status.Verified || rel.Status.Digest == "" {
		t.Fatalf("verified release status = %+v", rel.Status)
	}

	adminServer, adminCA, adminToken := k8stest.ServiceAccountAccess(t, updaterNS, "approval-admin")
	applyRoleAndBindingForSubject(t, updaterNS, "approval-admin", updaterNS, "approval-admin", []releaseverifier.PolicyRule{
		{
			APIGroups: []string{releaseverifier.APIGroup},
			Resources: []string{releaseverifier.ReleaseResource},
			Verbs:     []string{"get"},
		},
		{
			APIGroups: []string{releaseverifier.APIGroup},
			Resources: []string{releaseverifier.ReleaseApprovalResource},
			Verbs:     []string{"get", "list", "create"},
		},
	})
	kubeconfigPath := writeEnvtestKubeconfig(t, adminServer, adminCA, adminToken)
	noEnv := func(string) string { return "" }

	var out, errBuf bytes.Buffer
	code := releaseverifier.RunCLIWithIO(timeout(t, 15*time.Second), []string{
		"approve", "1.2.0",
		"--kubeconfig", kubeconfigPath,
		"--namespace", updaterNS,
		"--reason", "approved for rollout",
	}, noEnv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("CLI approve code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), rel.Status.Digest) {
		t.Errorf("CLI approve stdout missing digest %q: %q", rel.Status.Digest, out.String())
	}
	if !strings.Contains(out.String(), "soakRemaining=70h") && !strings.Contains(out.String(), "soakRemaining=71h") {
		t.Errorf("CLI approve stdout missing ~71h soak remaining: %q", out.String())
	}

	approval := getReleaseApprovalFromEnvtest(t, updaterNS, "approval-1.2.0")
	if approval.Spec.Version != "1.2.0" ||
		approval.Spec.Digest != rel.Status.Digest ||
		approval.Spec.SkipSoak ||
		approval.Spec.Reason != "approved for rollout" {
		t.Fatalf("approval-1.2.0 spec = %+v, want version=1.2.0 digest=%s skipSoak=false reason=%q",
			approval.Spec, rel.Status.Digest, "approved for rollout")
	}

	out.Reset()
	errBuf.Reset()
	code = releaseverifier.RunCLIWithIO(timeout(t, 15*time.Second), []string{
		"approve", "1.2.0",
		"--skip-soak",
		"--kubeconfig", kubeconfigPath,
		"--namespace", updaterNS,
	}, noEnv, &out, &errBuf)
	if code != 0 {
		t.Fatalf("CLI approve --skip-soak code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "(skipped)") || !strings.Contains(out.String(), rel.Status.Digest) {
		t.Errorf("CLI approve --skip-soak stdout = %q, want (skipped) and digest %q", out.String(), rel.Status.Digest)
	}

	skipApproval := getReleaseApprovalFromEnvtest(t, updaterNS, "approval-1.2.0-skip-soak")
	if skipApproval.Spec.Version != "1.2.0" || skipApproval.Spec.Digest != rel.Status.Digest || !skipApproval.Spec.SkipSoak {
		t.Fatalf("approval-1.2.0-skip-soak spec = %+v, want version=1.2.0 digest=%s skipSoak=true",
			skipApproval.Spec, rel.Status.Digest)
	}

	assertApprovalImmutabilityAndSchema(t, updaterNS, approval)

	applierServer, applierCA, applierToken := k8stest.ServiceAccountAccess(t, updaterNS, "release-applier")
	applyRoleAndBindingForSubject(t, updaterNS, "release-applier-updater", updaterNS, "release-applier", releaseapplier.UpdaterNamespaceRBACRules())
	applierClient, err := k8sclient.NewFromFiles(applierServer, applierToken, applierCA)
	if err != nil {
		t.Fatalf("applier k8sclient.NewFromFiles: %v", err)
	}

	assertReadOnlyApprovalRBAC(t, "release-verifier", verifierClient, updaterNS, approval)
	assertReadOnlyApprovalRBAC(t, "release-applier", applierClient, updaterNS, approval)

	out.Reset()
	errBuf.Reset()
	code = releaseverifier.RunCLIWithIO(timeout(t, 15*time.Second), []string{
		"status",
		"--namespace", updaterNS,
		"--k8s-api-server", verifierServer,
		"--k8s-token-file", verifierToken,
		"--k8s-ca-file", verifierCA,
	}, noEnv, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "release-1.2.0") {
		t.Fatalf("control CLI status as release-verifier code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	assertTerraformUpdaterApprovalRBAC(t)
}
