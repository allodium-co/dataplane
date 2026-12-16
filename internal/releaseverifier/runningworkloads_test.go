package releaseverifier

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
)

func TestChartVersion(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"app-1.2.3":                                "1.2.3",
		"allodium-agent-0.12.0":                    "0.12.0",
		"allodium-agent-2-1.2.3":                   "1.2.3",
		"allodium-dataplane-postgres-1.2.3-rc.1":   "1.2.3-rc.1",
		"allodium-dataplane-postgres-1.2.3-rc-2.4": "1.2.3-rc-2.4",
		"":              "",
		"app":           "",
		"app-1.2":       "",
		"app-01.2.3":    "",
		"app-1.2.3_abc": "",
		"1.2.3":         "",
	}
	for label, want := range cases {
		t.Run(label, func(t *testing.T) {
			t.Parallel()
			got, shown := ChartVersion(label)
			if shown != (want != "") || (shown && got != want) {
				t.Errorf("ChartVersion = %q, %t, want %q", got, shown, want)
			}
		})
	}
}

type stubWorkloads struct {
	items []Workload
	err   error
}

func (s stubWorkloads) ListWorkloads(context.Context, string) ([]Workload, error) {
	return s.items, s.err
}

func ownedWorkload(version, origin string) Workload {
	workload := Workload{Labels: map[string]string{OwnerLabelKey: OwnerLabelValue}, Annotations: map[string]string{}}
	if version != "" {
		workload.Labels[ChartLabel] = "app-" + version
	}
	if origin != "" {
		workload.Annotations[OriginAnnotation] = origin
	}
	return workload
}

func workloadsOf(versions ...string) stubWorkloads {
	var stub stubWorkloads
	for _, version := range versions {
		stub.items = append(stub.items, ownedWorkload(version, ""))
	}
	return stub
}

func TestTheRecordCountsOnlyWhenWhatRunsShowsIt(t *testing.T) {
	t.Parallel()
	pinnedRoot := []byte("root")
	recorded, other := testDigest("a"), testDigest("b")
	listedUnder := func(root, digest string) AllowListStore {
		return newMemAllowListStore(ImageAllowListSpec{VerifiedReleases: map[string]VerifiedRelease{digest: {PinnedRootFingerprint: root}}})
	}
	listed := listedUnder(pinnedRootFingerprint(pinnedRoot), recorded)
	foreign := ownedWorkload("1.1.0", other)
	foreign.Labels[OwnerLabelKey] = "someone"
	for name, tc := range map[string]struct {
		workloads WorkloadReader
		digest    string
		list      AllowListStore
		confirmed bool
	}{
		"only it runs": {workloads: workloadsOf("1.0.0", "1.0.0"), confirmed: true},
		"only it runs, beside one without a version": {workloads: workloadsOf("1.0.0", ""), confirmed: true},
		"only it runs, with the origin of another":   {workloads: stubWorkloads{items: []Workload{ownedWorkload("1.0.0", other)}}, confirmed: true},
		"a workload of someone else does not count":  {workloads: stubWorkloads{items: []Workload{ownedWorkload("1.0.0", ""), foreign}}, confirmed: true},
		"only a workload of someone else shows it":   {workloads: stubWorkloads{items: []Workload{{Labels: map[string]string{ChartLabel: "app-1.0.0"}}}}, list: listed},
		"another runs":                                    {workloads: workloadsOf("1.1.0"), list: listed},
		"another runs beside it":                          {workloads: workloadsOf("1.0.0", "1.1.0"), list: listed},
		"nothing shows a version":                         {workloads: workloadsOf(""), list: listed},
		"nothing runs":                                    {workloads: stubWorkloads{}, list: listed},
		"halfway an update from it":                       {workloads: stubWorkloads{items: []Workload{ownedWorkload("1.0.0", ""), ownedWorkload("1.1.0", recorded)}}, confirmed: true},
		"halfway an update from another":                  {workloads: stubWorkloads{items: []Workload{ownedWorkload("1.0.0", ""), ownedWorkload("1.1.0", other)}}, list: listed},
		"halfway, with two origins":                       {workloads: stubWorkloads{items: []Workload{ownedWorkload("1.0.0", recorded), ownedWorkload("1.1.0", other)}}, list: listed},
		"halfway, with a malformed digest":                {workloads: stubWorkloads{items: []Workload{ownedWorkload("1.0.0", ""), ownedWorkload("1.1.0", "recorded")}}, digest: "recorded"},
		"every workload updated from it, still listed":    {workloads: stubWorkloads{items: []Workload{ownedWorkload("1.1.0", recorded)}}, list: listed, confirmed: true},
		"every workload updated from it, not listed":      {workloads: stubWorkloads{items: []Workload{ownedWorkload("1.1.0", recorded)}}, list: listedUnder(pinnedRootFingerprint(pinnedRoot), other)},
		"every workload updated from it, under a root":    {workloads: stubWorkloads{items: []Workload{ownedWorkload("1.1.0", recorded)}}, list: listedUnder(testDigest("9"), recorded)},
		"every workload updated from it, without a list":  {workloads: stubWorkloads{items: []Workload{ownedWorkload("1.1.0", recorded)}}},
		"every workload updated from it, list unreadable": {workloads: stubWorkloads{items: []Workload{ownedWorkload("1.1.0", recorded)}}, list: &memAllowListStore{getErr: errors.New("HTTP 500")}},
		"workloads unreadable":                            {workloads: stubWorkloads{items: workloadsOf("1.0.0").items, err: errors.New("HTTP 403")}, list: listed},
		"no reader":                                       {list: listed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			digest := recorded
			if tc.digest != "" {
				digest = tc.digest
			}
			v := &Verifier{metrics: NewMetrics(), cfg: Config{
				PinnedRoot: pinnedRoot, RunningVersion: "0.9.0", Render: RenderOptions{NamespaceMap: testNamespaceMap()},
				Workloads: tc.workloads, AllowList: tc.list,
				Installed: stubInstalledRelease{installed: InstalledRelease{Version: "1.0.0", Sequence: 1, Digest: release.Digest(digest)}, found: true},
			}}
			v.resolveInstall(t.Context())
			if _, known := v.install.Known(); known != tc.confirmed || v.install.Fresh() || (v.status.applied != nil) != tc.confirmed || !v.status.everRead {
				t.Errorf("install = %+v status = %+v, want it confirmed: %t", v.install, v.status, tc.confirmed)
			}
		})
	}
}

func TestK8sWorkloadReader(t *testing.T) {
	t.Parallel()
	const deployments = "/apis/apps/v1/namespaces/compute/deployments"
	const statefulSets = "/apis/apps/v1/namespaces/compute/statefulsets"
	item := func(version string) string {
		return `{"items":[{"metadata":{"labels":{"helm.sh/chart":"app-` + version + `"},"annotations":{"allodium.io/updated-from":"x"}}}]}`
	}
	cases := map[string]struct {
		bodies map[string]string
		want   []string
		fails  string
	}{
		"both kinds":             {bodies: map[string]string{deployments: item("1.0.0"), statefulSets: item("1.1.0")}, want: []string{"app-1.0.0", "app-1.1.0"}},
		"StatefulSets forbidden": {bodies: map[string]string{deployments: item("1.0.0")}, fails: "list statefulsets in compute: HTTP 403"},
		"Deployments garbled":    {bodies: map[string]string{deployments: "{", statefulSets: item("1.1.0")}, fails: "list deployments in compute"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, served := tc.bodies[r.URL.Path]
				if !served {
					w.WriteHeader(http.StatusForbidden)
				}
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()
			workloads, err := NewK8sWorkloadReader(newTestK8sClient(srv)).ListWorkloads(t.Context(), "compute")
			if tc.fails != "" {
				if err == nil || !strings.Contains(err.Error(), tc.fails) {
					t.Errorf("err = %v, want %q", err, tc.fails)
				}
				return
			}
			var shown []string
			for _, workload := range workloads {
				shown = append(shown, workload.Labels[ChartLabel])
				if workload.Annotations[OriginAnnotation] != "x" {
					t.Errorf("annotations = %v", workload.Annotations)
				}
			}
			if err != nil || !slices.Equal(shown, tc.want) {
				t.Errorf("workloads = %v, %v, want %v", shown, err, tc.want)
			}
		})
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	reader := NewK8sWorkloadReader(newTestK8sClient(srv))
	srv.Close()
	if _, err := reader.ListWorkloads(t.Context(), "compute"); err == nil {
		t.Error("an unreachable API server is not reported")
	}
}

func TestEveryPlatformNamespaceIsReadOnce(t *testing.T) {
	t.Parallel()
	got := distinctNamespaces(map[string]string{NamespaceRoleIssuer: "b", NamespaceRoleStorage: "a", NamespaceRoleCompute: " b "})
	if !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("namespaces = %v", got)
	}
}
