package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/domain"
)

const (
	toolNamespace = "compute"
	toolSID       = "abcdefghijklmnopqrstuvwxyz"
	toolOtherSID  = "zyxwvutsrqponmlkjihgfedcba"
	toolOwner     = "user-1"
	toolImage     = "ghcr.io/example/marimo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	toolPodsPath     = "/api/v1/namespaces/compute/pods"
	toolServicesPath = "/api/v1/namespaces/compute/services"
	toolPVCsPath     = "/api/v1/namespaces/compute/persistentvolumeclaims"
)

func testToolCatalog() domain.ToolCatalog {
	return domain.ToolCatalog{Catalog: map[string]domain.ToolEntry{
		"marimo": {
			Image: toolImage, Port: 2718, HealthPath: "/health", OriginFlag: "--allow-origins",
			TrustedProxies: domain.ToolTrustedProxies{Env: "FORWARDED_ALLOW_IPS", Value: "*"},
			WorkDir:        "/home/user/work", RunAsUser: 1000, ReadOnlyRootFilesystem: true, Storage: "5Gi",
			Sizes: map[string]domain.ToolSize{"small": {Requests: domain.ToolResources{CPU: "250m", Memory: "512Mi"}}},
		},
		"jupyter": {Sizes: map[string]domain.ToolSize{"small": {}}},
	}}
}

func validToolSpec() domain.ToolSessionSpec {
	return domain.ToolSessionSpec{ID: toolSID, OwnerSub: toolOwner, Tool: "marimo", Size: "small", DesiredPhase: clusterspec.PhaseRunning}
}

func toolCfg() Config {
	return Config{Namespace: toolNamespace, GatewayDomain: "dp.example.com", ToolCatalog: testToolCatalog()}
}

func toolVolume() string { return domain.ToolVolumeName("marimo", toolOwner) }

func toolVolumePodsPath() string {
	return toolPodsPath + "?labelSelector=app=tool-session,managed-by=platform-agent,tool-volume=" + toolVolume()
}

// toolPodsJSON is a pod list with one pod per session ID, each labelled as
// the executor labels them.
func toolPodsJSON(ids ...string) []byte {
	items := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		items = append(items, map[string]any{"metadata": map[string]any{
			"name":   "t-" + id,
			"labels": map[string]string{"app": "tool-session", "managed-by": "platform-agent", "tool-session-id": id, "tool": "marimo"},
		}})
	}
	b, _ := json.Marshal(map[string]any{"items": items})
	return b
}

// startFake answers a start the way a namespace with no pods on the volume
// and the given volume status does.
func startFake(pvcStatus int) *fakeK8s {
	return &fakeK8s{
		getByPath: map[string]fakeGetResp{
			toolVolumePodsPath():              {body: toolPodsJSON(), status: http.StatusOK},
			toolPVCsPath + "/" + toolVolume(): {status: pvcStatus},
		},
		postDefault: http.StatusCreated,
	}
}

func TestToolSessionPhase(t *testing.T) {
	podJSON := func(phase, reason, ready string, terminating bool) []byte {
		meta := map[string]any{"name": "t-" + toolSID}
		if terminating {
			meta["deletionTimestamp"] = "2026-11-26T10:00:00Z"
		}
		b, _ := json.Marshal(map[string]any{"metadata": meta, "status": map[string]any{
			"phase": phase, "reason": reason,
			"conditions": []map[string]string{{"type": "Ready", "status": ready}},
		}})
		return b
	}
	errBoom := errors.New("connection refused")
	readyPod := fakeGetResp{status: http.StatusOK, body: podJSON("Running", "", "True", false)}
	cases := []struct {
		name      string
		resp      fakeGetResp
		svc       *fakeGetResp // nil: the Service exists
		want      clusterspec.Phase
		wantMsg   string
		wantInErr string
	}{
		{name: "a ready pod without its Service is an error", resp: readyPod, svc: &fakeGetResp{status: http.StatusNotFound},
			want: clusterspec.PhaseError, wantMsg: "the session's Service is missing"},
		{name: "an unready pod without its Service is an error", resp: fakeGetResp{status: http.StatusOK, body: podJSON("Pending", "", "False", false)},
			svc: &fakeGetResp{status: http.StatusNotFound}, want: clusterspec.PhaseError, wantMsg: "the session's Service is missing"},
		{name: "a Service GET error", resp: readyPod, svc: &fakeGetResp{err: errBoom}, want: clusterspec.PhaseError, wantInErr: "connection refused"},
		{name: "a Service GET non-200", resp: readyPod, svc: &fakeGetResp{status: http.StatusForbidden}, want: clusterspec.PhaseError, wantInErr: "service t-" + toolSID + ": HTTP 403"},
		{name: "no pod is stopped", resp: fakeGetResp{status: http.StatusNotFound}, want: clusterspec.PhaseStopped},
		{name: "a ready pod is running", resp: fakeGetResp{status: http.StatusOK, body: podJSON("Running", "", "True", false)}, want: clusterspec.PhaseRunning},
		{name: "an unready pod is starting", resp: fakeGetResp{status: http.StatusOK, body: podJSON("Running", "", "False", false)}, want: clusterspec.PhaseStarting},
		{name: "a pending pod is starting", resp: fakeGetResp{status: http.StatusOK, body: podJSON("Pending", "", "False", false)}, want: clusterspec.PhaseStarting},
		{name: "a terminating pod is not running", resp: fakeGetResp{status: http.StatusOK, body: podJSON("Running", "", "True", true)}, want: clusterspec.PhaseStarting},
		{name: "an evicted pod is an error", resp: fakeGetResp{status: http.StatusOK, body: podJSON("Failed", "Evicted", "False", false)},
			want: clusterspec.PhaseError, wantMsg: "the pod ended (Failed/Evicted)"},
		{name: "a completed pod is an error", resp: fakeGetResp{status: http.StatusOK, body: podJSON("Succeeded", "", "False", false)},
			want: clusterspec.PhaseError, wantMsg: "the pod ended (Succeeded)"},
		{name: "a GET error", resp: fakeGetResp{err: errBoom}, want: clusterspec.PhaseError, wantInErr: "connection refused"},
		{name: "a GET non-200", resp: fakeGetResp{status: http.StatusForbidden}, want: clusterspec.PhaseError, wantInErr: "HTTP 403"},
		{name: "an undecodable pod", resp: fakeGetResp{status: http.StatusOK, body: []byte("{")}, want: clusterspec.PhaseError, wantInErr: "decode"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := fakeGetResp{status: http.StatusOK}
			if tc.svc != nil {
				svc = *tc.svc
			}
			f := &fakeK8s{getByPath: map[string]fakeGetResp{
				toolPodsPath + "/t-" + toolSID:     tc.resp,
				toolServicesPath + "/t-" + toolSID: svc,
			}}
			got, msg, err := newWithClient(toolCfg(), f).ToolSessionPhase(context.Background(), toolSID)
			if tc.wantInErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantInErr) {
					t.Fatalf("err = %v, want one containing %q", err, tc.wantInErr)
				}
			} else if err != nil {
				t.Fatalf("ToolSessionPhase: %v", err)
			}
			if got != tc.want || msg != tc.wantMsg {
				t.Errorf("ToolSessionPhase = %q, %q; want %q, %q", got, msg, tc.want, tc.wantMsg)
			}
		})
	}
}

func TestToolSessionPhase_InvalidIDMakesNoCall(t *testing.T) {
	f := &fakeK8s{}
	if _, _, err := newWithClient(toolCfg(), f).ToolSessionPhase(context.Background(), "../secrets/x"); err == nil {
		t.Fatal("expected an invalid ID error")
	}
	if len(f.gets) != 0 {
		t.Errorf("gets = %v, want none", f.gets)
	}
}

func TestEnsureToolSessionRunning_CreatesVolumePodAndService(t *testing.T) {
	f := startFake(http.StatusNotFound)
	if err := newWithClient(toolCfg(), f).EnsureToolSessionRunning(context.Background(), validToolSpec()); err != nil {
		t.Fatalf("EnsureToolSessionRunning: %v", err)
	}
	if want := []string{toolPVCsPath, toolPodsPath, toolServicesPath}; !reflect.DeepEqual(f.posts, want) {
		t.Errorf("posts = %v, want %v", f.posts, want)
	}
	if len(f.deletes) != 0 {
		t.Errorf("deletes = %v, want none", f.deletes)
	}
	var claim, pod, svc map[string]any
	for i, v := range []*map[string]any{&claim, &pod, &svc} {
		if err := json.Unmarshal(f.postBodies[i], v); err != nil {
			t.Fatalf("decode POST %d: %v", i, err)
		}
	}
	s, tool := validToolSpec(), mustResolve(t, validToolSpec())
	for name, pair := range map[string][2]any{
		"claim":   {claim, roundTripJSON(t, domain.RenderToolVolumeClaim(s, tool, toolNamespace))},
		"pod":     {pod, roundTripJSON(t, domain.RenderToolPod(s, tool, domain.ToolPodContext{Namespace: toolNamespace, GatewayDomain: "dp.example.com", ToolsDomain: "dp.example.com"}))},
		"service": {svc, roundTripJSON(t, domain.RenderToolService(s, tool, toolNamespace))},
	} {
		if !reflect.DeepEqual(pair[0], pair[1]) {
			t.Errorf("%s body = %v\nwant the domain render %v", name, pair[0], pair[1])
		}
	}
}

func mustResolve(t *testing.T, s domain.ToolSessionSpec) domain.ResolvedTool {
	t.Helper()
	r, err := testToolCatalog().Resolve(s)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	return r
}

// toolIdentityCfg is toolCfg with an identity on the marimo tool, the
// kernel settings it needs, and the agent settings its kernel signs in
// with.
func toolIdentityCfg() Config {
	cfg := toolCfg()
	cfg.WorkspaceID = "ws-1"
	cfg.TrinoJWTIssuer = "https://login.dp.example.com"
	cfg.TrinoJWTAudience = "dataplane-ws-1"
	cfg.TrinoJWTJWKSCASecretName = "issuer-jwks-ca"
	cfg.ToolCatalog.Kernel = domain.ToolKernel{TokenURL: "https://issuer-jwks.tenant-acme-issuer.svc.cluster.local:8443/oauth/token"}
	e := cfg.ToolCatalog.Catalog["marimo"]
	e.Identity = &domain.ToolIdentity{Command: []string{"identity"}, Port: 8091, SignerPort: 8092, ActivityPort: 8093, RunAsUser: 1001}
	cfg.ToolCatalog.Catalog["marimo"] = e
	return cfg
}

// A tool with an identity gets a pod with its identity container, rendered
// from the agent's workspace, issuer and audience, and a Service that
// exposes the identity's port.
func TestEnsureToolSessionRunning_Identity(t *testing.T) {
	cfg := toolIdentityCfg()
	cfg.ToolsDomain = "dp-tools.example.net"
	f := startFake(http.StatusOK)
	if err := newWithClient(cfg, f).EnsureToolSessionRunning(context.Background(), validToolSpec()); err != nil {
		t.Fatalf("EnsureToolSessionRunning: %v", err)
	}
	if want := []string{toolPodsPath, toolServicesPath}; !reflect.DeepEqual(f.posts, want) {
		t.Fatalf("posts = %v, want %v", f.posts, want)
	}
	s := validToolSpec()
	tool, err := cfg.ToolCatalog.Resolve(s)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	podCtx := domain.ToolPodContext{
		Namespace: toolNamespace, GatewayDomain: "dp.example.com", ToolsDomain: "dp-tools.example.net",
		WorkspaceID: "ws-1", Issuer: "https://login.dp.example.com", Audience: "dataplane-ws-1",
		IssuerCASecretName: "issuer-jwks-ca", IssuerCASecretKey: "ca.crt",
	}
	var pod, svc map[string]any
	for i, v := range []*map[string]any{&pod, &svc} {
		if err := json.Unmarshal(f.postBodies[i], v); err != nil {
			t.Fatalf("decode POST %d: %v", i, err)
		}
	}
	if want := roundTripJSON(t, domain.RenderToolPod(s, tool, podCtx)); !reflect.DeepEqual(pod, want) {
		t.Errorf("pod body = %v\nwant the domain render %v", pod, want)
	}
	if want := roundTripJSON(t, domain.RenderToolService(s, tool, toolNamespace)); !reflect.DeepEqual(svc, want) {
		t.Errorf("service body = %v\nwant the domain render %v", svc, want)
	}
	containers, _ := pod["spec"].(map[string]any)["containers"].([]any)
	if len(containers) != 2 {
		t.Errorf("pod has %d containers, want the tool and its identity", len(containers))
	}
	if !strings.Contains(string(f.postBodies[0]), `"dataplane-kernel-ws-1"`) {
		t.Errorf("pod does not name the workspace's kernel client: %s", f.postBodies[0])
	}
}

// A tool with an identity is refused, before any Kubernetes call, while the
// agent lacks a setting its kernel signs in with. A tool without one needs
// none of them (toolCfg sets none).
func TestEnsureToolSessionRunning_IdentityNeedsAgentSettings(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{name: "no workspace", mutate: func(c *Config) { c.WorkspaceID = "" }, wantErr: "needs WORKSPACE_ID set"},
		{name: "no issuer", mutate: func(c *Config) { c.TrinoJWTIssuer = "" }, wantErr: "needs TRINO_JWT_ISSUER set"},
		{name: "no audience", mutate: func(c *Config) { c.TrinoJWTAudience = "" }, wantErr: "needs TRINO_JWT_AUDIENCE set"},
		{
			name:    "none of them",
			mutate:  func(c *Config) { c.WorkspaceID, c.TrinoJWTIssuer, c.TrinoJWTAudience = "", "", "" },
			wantErr: `tool "marimo" signs its kernel in, which needs WORKSPACE_ID, TRINO_JWT_ISSUER, TRINO_JWT_AUDIENCE set on the agent`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := toolIdentityCfg()
			tc.mutate(&cfg)
			f := &fakeK8s{}
			err := newWithClient(cfg, f).EnsureToolSessionRunning(context.Background(), validToolSpec())
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want one containing %q", err, tc.wantErr)
			}
			if len(f.gets)+len(f.posts) != 0 {
				t.Errorf("gets = %v, posts = %v; want no Kubernetes call", f.gets, f.posts)
			}
		})
	}
}

// A broken identity in the catalog is refused by Resolve, so the session
// gets an error and nothing is created.
func TestEnsureToolSessionRunning_BrokenIdentityCreatesNothing(t *testing.T) {
	cfg := toolIdentityCfg()
	e := cfg.ToolCatalog.Catalog["marimo"]
	e.Identity.RunAsUser = e.RunAsUser
	f := &fakeK8s{}
	err := newWithClient(cfg, f).EnsureToolSessionRunning(context.Background(), validToolSpec())
	if err == nil || !strings.Contains(err.Error(), "identity: runAsUser") {
		t.Fatalf("err = %v, want the identity's runAsUser refused", err)
	}
	if len(f.gets)+len(f.posts) != 0 {
		t.Errorf("gets = %v, posts = %v; want no Kubernetes call", f.gets, f.posts)
	}
}

func roundTripJSON(t *testing.T, v any) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return out
}

// The user's volume is kept across sessions: an existing one is reused, and
// one created concurrently is accepted, never deleted and re-created.
func TestEnsureToolSessionRunning_ReusesTheVolume(t *testing.T) {
	t.Run("an existing volume is not posted", func(t *testing.T) {
		f := startFake(http.StatusOK)
		if err := newWithClient(toolCfg(), f).EnsureToolSessionRunning(context.Background(), validToolSpec()); err != nil {
			t.Fatalf("EnsureToolSessionRunning: %v", err)
		}
		if want := []string{toolPodsPath, toolServicesPath}; !reflect.DeepEqual(f.posts, want) {
			t.Errorf("posts = %v, want %v", f.posts, want)
		}
	})
	t.Run("a volume created concurrently is accepted", func(t *testing.T) {
		f := startFake(http.StatusNotFound)
		f.postSeq = []fakePostResp{{status: http.StatusConflict}}
		if err := newWithClient(toolCfg(), f).EnsureToolSessionRunning(context.Background(), validToolSpec()); err != nil {
			t.Fatalf("EnsureToolSessionRunning: %v", err)
		}
		for _, d := range f.deletes {
			if strings.Contains(d, "persistentvolumeclaims") {
				t.Errorf("deleted a volume: %s", d)
			}
		}
		if want := []string{toolPVCsPath, toolPodsPath, toolServicesPath}; !reflect.DeepEqual(f.posts, want) {
			t.Errorf("posts = %v, want %v", f.posts, want)
		}
	})
}

// The same session's own pod does not hold the volume against it.
func TestEnsureToolSessionRunning_OwnPodOnTheVolumeIsFine(t *testing.T) {
	f := startFake(http.StatusOK)
	f.getByPath[toolVolumePodsPath()] = fakeGetResp{body: toolPodsJSON(toolSID), status: http.StatusOK}
	if err := newWithClient(toolCfg(), f).EnsureToolSessionRunning(context.Background(), validToolSpec()); err != nil {
		t.Fatalf("EnsureToolSessionRunning: %v", err)
	}
}

func TestEnsureToolSessionRunning_Errors(t *testing.T) {
	errBoom := errors.New("connection refused")
	cases := []struct {
		name      string
		setup     func(*fakeK8s)
		wantInErr string
		wantPosts []string
	}{
		{
			name: "another session holds the volume",
			setup: func(f *fakeK8s) {
				f.getByPath[toolVolumePodsPath()] = fakeGetResp{body: toolPodsJSON(toolOtherSID), status: http.StatusOK}
			},
			wantInErr: "in use by tool session " + toolOtherSID,
		},
		{
			name:      "the volume's pods cannot be listed",
			setup:     func(f *fakeK8s) { f.getByPath[toolVolumePodsPath()] = fakeGetResp{err: errBoom} },
			wantInErr: "connection refused",
		},
		{
			name:      "the volume's pods list is refused",
			setup:     func(f *fakeK8s) { f.getByPath[toolVolumePodsPath()] = fakeGetResp{status: http.StatusForbidden} },
			wantInErr: "HTTP 403",
		},
		{
			name: "the volume's pods list is undecodable",
			setup: func(f *fakeK8s) {
				f.getByPath[toolVolumePodsPath()] = fakeGetResp{body: []byte("{"), status: http.StatusOK}
			},
			wantInErr: "decode tool session pods",
		},
		{
			name:      "the volume cannot be read",
			setup:     func(f *fakeK8s) { f.getByPath[toolPVCsPath+"/"+toolVolume()] = fakeGetResp{err: errBoom} },
			wantInErr: "volume: GET",
		},
		{
			name: "the volume read is refused",
			setup: func(f *fakeK8s) {
				f.getByPath[toolPVCsPath+"/"+toolVolume()] = fakeGetResp{status: http.StatusInternalServerError}
			},
			wantInErr: "HTTP 500",
		},
		{
			name:      "the volume create is refused",
			setup:     func(f *fakeK8s) { f.postSeq = []fakePostResp{{status: http.StatusForbidden}} },
			wantInErr: "volume: POST",
			wantPosts: []string{toolPVCsPath},
		},
		{
			name:      "the volume create fails",
			setup:     func(f *fakeK8s) { f.postSeq = []fakePostResp{{err: errBoom}} },
			wantInErr: "volume: connection refused",
			wantPosts: []string{toolPVCsPath},
		},
		{
			name: "the pod create fails",
			setup: func(f *fakeK8s) {
				f.postSeq = []fakePostResp{{status: http.StatusCreated}, {status: http.StatusForbidden}}
			},
			wantInErr: "pod: POST",
			wantPosts: []string{toolPVCsPath, toolPodsPath},
		},
		{
			name: "the service create fails",
			setup: func(f *fakeK8s) {
				f.postSeq = []fakePostResp{{status: http.StatusCreated}, {status: http.StatusCreated}, {status: http.StatusForbidden}}
			},
			wantInErr: "service: POST",
			wantPosts: []string{toolPVCsPath, toolPodsPath, toolServicesPath},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := startFake(http.StatusNotFound)
			tc.setup(f)
			err := newWithClient(toolCfg(), f).EnsureToolSessionRunning(context.Background(), validToolSpec())
			if err == nil || !strings.Contains(err.Error(), tc.wantInErr) {
				t.Fatalf("err = %v, want one containing %q", err, tc.wantInErr)
			}
			if !reflect.DeepEqual(f.posts, tc.wantPosts) {
				t.Errorf("posts = %v, want %v", f.posts, tc.wantPosts)
			}
		})
	}
}

func TestEnsureToolSessionStopped(t *testing.T) {
	f := &fakeK8s{}
	if err := newWithClient(toolCfg(), f).EnsureToolSessionStopped(context.Background(), toolSID); err != nil {
		t.Fatalf("EnsureToolSessionStopped: %v", err)
	}
	want := []string{toolServicesPath + "/t-" + toolSID, toolPodsPath + "/t-" + toolSID}
	if !reflect.DeepEqual(f.deletes, want) {
		t.Errorf("deletes = %v, want the Service then the pod %v", f.deletes, want)
	}
	if len(f.posts)+len(f.patches) != 0 {
		t.Errorf("posts = %v, patches = %v; want none", f.posts, f.patches)
	}
}

func TestEnsureToolSessionStopped_Errors(t *testing.T) {
	errBoom := errors.New("DELETE returned 403")
	svc, pod := toolServicesPath+"/t-"+toolSID, toolPodsPath+"/t-"+toolSID
	cases := []struct {
		name        string
		id          string
		deleteErrs  map[string]error
		wantInErr   string
		wantDeletes []string
	}{
		// The pod stays when its Service could not be deleted, so the next
		// pass still finds the session by its pod and retries.
		{name: "a failed Service delete keeps the pod", id: toolSID, deleteErrs: map[string]error{svc: errBoom}, wantInErr: "service:", wantDeletes: []string{svc}},
		{name: "a failed pod delete", id: toolSID, deleteErrs: map[string]error{pod: errBoom}, wantInErr: "pod:", wantDeletes: []string{svc, pod}},
		{name: "an invalid ID makes no call", id: "../secrets/x", wantInErr: "invalid tool session ID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeK8s{deleteErrByPath: tc.deleteErrs}
			err := newWithClient(toolCfg(), f).EnsureToolSessionStopped(context.Background(), tc.id)
			if err == nil || !strings.Contains(err.Error(), tc.wantInErr) {
				t.Fatalf("err = %v, want one containing %q", err, tc.wantInErr)
			}
			if !reflect.DeepEqual(f.deletes, tc.wantDeletes) {
				t.Errorf("deletes = %v, want %v", f.deletes, tc.wantDeletes)
			}
		})
	}
}

func TestToolSessionIDs(t *testing.T) {
	listPath := toolPodsPath + "?labelSelector=app=tool-session,managed-by=platform-agent"
	unlabelled, _ := json.Marshal(map[string]any{"items": []map[string]any{{"metadata": map[string]any{"name": "stray"}}}})
	cases := []struct {
		name string
		resp fakeGetResp
		want []string
	}{
		{name: "every tool pod, ready or not", resp: fakeGetResp{body: toolPodsJSON(toolSID, toolOtherSID), status: http.StatusOK}, want: []string{toolSID, toolOtherSID}},
		{name: "a pod without a session label is ignored", resp: fakeGetResp{body: unlabelled, status: http.StatusOK}},
		{name: "a failed list is none", resp: fakeGetResp{status: http.StatusForbidden}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeK8s{getByPath: map[string]fakeGetResp{listPath: tc.resp}}
			got := newWithClient(toolCfg(), f).ToolSessionIDs(context.Background())
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ToolSessionIDs = %v, want %v", got, tc.want)
			}
		})
	}
}

// Tool sessions never touch NetworkPolicies: the tool pods' policy is static
// in the compute umbrella, and the agent's Role has no networkpolicies
// access. Nor do they ever delete a volume.
func TestToolSession_NoNetworkPolicyOrVolumeDeletes(t *testing.T) {
	f := startFake(http.StatusNotFound)
	e := newWithClient(toolCfg(), f)
	if err := e.EnsureToolSessionRunning(context.Background(), validToolSpec()); err != nil {
		t.Fatalf("EnsureToolSessionRunning: %v", err)
	}
	if err := e.EnsureToolSessionStopped(context.Background(), toolSID); err != nil {
		t.Fatalf("EnsureToolSessionStopped: %v", err)
	}
	for _, p := range append(append(append([]string{}, f.gets...), f.posts...), f.deletes...) {
		if strings.Contains(p, "networkpolicies") {
			t.Errorf("unexpected NetworkPolicy call: %s", p)
		}
	}
	for _, d := range f.deletes {
		if strings.Contains(d, "persistentvolumeclaims") {
			t.Errorf("deleted a volume: %s", d)
		}
	}
}
