package releaseverifier

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
)

type stubInstalledRelease struct {
	installed InstalledRelease
	found     bool
	err       error
}

func (s stubInstalledRelease) InstalledRelease(context.Context) (InstalledRelease, bool, error) {
	return s.installed, s.found, s.err
}

func TestK8sInstalledReleaseReader(t *testing.T) {
	t.Parallel()
	applied := InstalledRelease{Version: "1.4.2", Sequence: 8, Digest: release.Digest(testDigest("a"))}
	cases := map[string]struct {
		status  int
		body    string
		want    InstalledRelease
		found   bool
		wantErr bool

		forbidden bool
	}{
		"applied":         {status: http.StatusOK, body: `{"status":{"applied":{"version":"1.4.2","sequence":8,"digest":"` + testDigest("a") + `"}}}`, want: applied, found: true},
		"nothing applied": {status: http.StatusOK, body: `{"status":{"phase":"Idle"}}`},
		"no state":        {status: http.StatusNotFound},
		"not readable":    {status: http.StatusForbidden, wantErr: true, forbidden: true},
		"server error":    {status: http.StatusInternalServerError, wantErr: true},
		"garbage":         {status: http.StatusOK, body: "{", wantErr: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/apis/lakehouse.allodium.dev/v1alpha1/namespaces/allodium-updater/platformstates/platform" {
					t.Errorf("path = %s", r.URL.Path)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			got, found, err := NewK8sInstalledReleaseReader(newTestK8sClient(srv), "allodium-updater").InstalledRelease(context.Background())
			if got != tc.want || found != tc.found || (err != nil) != tc.wantErr {
				t.Errorf("InstalledRelease = (%+v, %v, %v), want (%+v, %v, error %v)", got, found, err, tc.want, tc.found, tc.wantErr)
			}
			if errors.Is(err, ErrInstalledReleaseForbidden) != tc.forbidden {
				t.Errorf("err = %v, want forbidden: %v", err, tc.forbidden)
			}
		})
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	reader := NewK8sInstalledReleaseReader(newTestK8sClient(srv), "allodium-updater")
	srv.Close()
	if _, _, err := reader.InstalledRelease(context.Background()); err == nil {
		t.Error("an unreachable API server is not reported")
	}
}

func TestInstalledReleaseStaysInTheAllowList(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	installed := twoMinorTestManifest("1.4.2", 8, 0, "a")
	type setup struct {
		feed   *testFeedRepo
		cfg    *Config
		reader *stubInstalledRelease
	}
	cases := map[string]struct {
		arrange func(s setup)
		want    bool
	}{
		"verified": {func(setup) {}, true},
		"unresolved pod": {func(s setup) {
			s.cfg.Pods = &memPodReader{pods: map[string][]PodSummary{"tenant-compute": {{
				Namespace: "tenant-compute", Name: "pending", Phase: "Pending",
				Containers: []PodContainerSummary{{Kind: "containers", Name: "tool", Image: "example.com/tool:latest"}},
			}}}}
		}, true},
		"not installed":        {func(s setup) { s.reader.found = false }, false},
		"unreadable":           {func(s setup) { s.reader.err = errors.New("unreachable") }, false},
		"held":                 {func(s setup) { s.feed.writeHold(s.reader.installed.Digest, "halt") }, false},
		"another digest":       {func(s setup) { s.reader.installed.Digest = release.Digest(testDigest("f")) }, false},
		"no version":           {func(s setup) { s.reader.installed.Version = "" }, false},
		"another release runs": {func(s setup) { s.cfg.Workloads = workloadsOf("1.4.1") }, false},
		"facts missing":        {func(s setup) { s.cfg.InstallConfig = &memInstallConfigReader{err: errors.New("missing")} }, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			feed := newTestFeedRepo(t, now)
			digest := feed.publish(installed, true, feed.targetKeys[:2]).Digest()
			feed.publish(twoMinorTestManifest("1.5.0", 9, 0, "d"), true, feed.targetKeys[:2])
			reader := &stubInstalledRelease{installed: InstalledRelease{Version: "1.4.2", Sequence: 8, Digest: digest}, found: true}
			allowList := newMemAllowListStore(ImageAllowListSpec{})
			cfg := Config{
				PinnedRoot:         feed.pinnedRoot,
				Channel:            release.ChannelStable,
				RunningVersion:     "1.4.2",
				PolicyGate:         U1PolicyGate{},
				PlatformNamespaces: []string{"tenant-compute"},
				Render:             RenderOptions{NamespaceMap: testNamespaceMap()},
				AllowList:          allowList,
				Pods:               &memPodReader{},
				Workloads:          workloadsOf("1.4.2"),
				Now:                func() time.Time { return now },
			}
			tc.arrange(setup{feed: feed, cfg: &cfg, reader: reader})
			cfg.Installed = reader
			v, err := NewVerifier(cfg, feed.fsRepo(), nil, newMemReleaseStore(), nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = v.PollOnce(context.Background())
			spec, _, _ := allowList.Get(context.Background())
			listed := false
			for _, digests := range spec.Components {
				listed = listed || slices.Contains(digests, testDigest("a"))
				if slices.Contains(digests, testDigest("d")) {
					t.Errorf("the unpromoted release is listed: %v", spec.Components)
				}
			}
			if listed != tc.want {
				t.Errorf("components = %v, want the installed image listed: %v", spec.Components, tc.want)
			}
		})
	}
}
