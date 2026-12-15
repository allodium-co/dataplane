package releaseverifier

import (
	"context"
	"encoding/pem"
	"flag"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
)

func TestReleaseNeedsApproval(t *testing.T) {
	t.Parallel()
	migration := func(class release.MigrationClass) release.Manifest {
		return release.Manifest{Migrations: []release.Migration{{ID: "0001-a", Class: class}}}
	}
	cases := []struct {
		policy       UpdatePolicy
		plain        bool
		irreversible bool
	}{
		{UpdatePolicyManual, false, true},
		{UpdatePolicyApprove, true, true},
		{UpdatePolicySecurityAuto, false, true},
		{UpdatePolicyAuto, false, true},
		{"unknown", true, true},
	}
	installed := &InstalledRelease{Version: "1.0.0", Sequence: 1}
	for _, tc := range cases {
		t.Run(string(tc.policy), func(t *testing.T) {
			t.Parallel()
			for _, current := range []*InstalledRelease{nil, installed} {
				if got := ReleaseNeedsApproval(tc.policy, current, migration(release.MigrationExpand)); got != tc.plain {
					t.Errorf("reversible = %t, want %t", got, tc.plain)
				}
				if got := ReleaseNeedsApproval(tc.policy, current, migration(release.MigrationIrreversible)); got != tc.irreversible {
					t.Errorf("irreversible = %t, want %t", got, tc.irreversible)
				}
			}
		})
	}
}

func TestEvaluateRequirements(t *testing.T) {
	t.Parallel()
	running := Config{RunningUpdater: 1, CurrentConfigSchema: 1, CurrentSequence: 5}
	if got := EvaluateRequirements(release.Requirements{Updater: 1, ConfigSchema: 1, UpgradeFromSequence: 5}, running); !got.Met {
		t.Errorf("met requirements = %+v", got)
	}
	for name, req := range map[string]release.Requirements{
		"updater":  {Updater: 2},
		"config":   {Updater: 1, ConfigSchema: 2},
		"sequence": {Updater: 1, UpgradeFromSequence: 6},
	} {
		if got := EvaluateRequirements(req, running); got.Met || len(got.BlockedBy) == 0 {
			t.Errorf("%s = %+v, want unmet", name, got)
		}
	}
}

func TestCommonFlagsOpen(t *testing.T) {
	t.Parallel()
	feed := newTestFeedRepo(t, time.Now())
	dir := t.TempDir()
	feed.writeToDir(dir)
	root := filepath.Join(dir, "metadata", "1.root.json")
	token := filepath.Join(dir, "metadata", "timestamp.json")
	apiServer := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(apiServer.Close)
	kubeconfig := filepath.Join(dir, "kubeconfig")
	writeTestKubeconfig(t, kubeconfig, apiServer.URL, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: apiServer.Certificate().Raw}), "ctx", "token")
	base := []string{
		"--feed-dir", dir, "--pinned-root", root, "--min-sequence", "7", "--channel", "beta",
		"--namespace-map", "issuer=i,storage=s,compute=c", "--image-registry", "registry.example", "--kubeconfig", kubeconfig,
	}
	open := func(extra ...string) (CommonInputs, error) {
		var common CommonFlags
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		common.Bind(fs, func(string) string { return "" })
		if err := fs.Parse(append(append([]string{}, base...), extra...)); err != nil {
			t.Fatal(err)
		}
		return common.Open("updater")
	}
	got, err := open()
	if err != nil {
		t.Fatal(err)
	}
	if got.Repo == nil || got.Charts == nil || got.Client == nil || string(got.PinnedRoot) != string(feed.pinnedRoot) ||
		got.MinSequence != 7 || got.Channel != release.ChannelBeta || got.Render.ImageRegistry != "registry.example" {
		t.Errorf("inputs = %+v", got)
	}
	for name, extra := range map[string][]string{
		"feed":          {"--pinned-root", ""},
		"namespace map": {"--namespace-map", "issuer=i,storage=s,compute=updater"},
		"charts":        {"--chart-base-url", "not a url"},
		"kubernetes":    {"--kubeconfig", token},
	} {
		if _, err := open(extra...); err == nil {
			t.Errorf("%s: an invalid input was accepted", name)
		}
	}
}

func TestStartHealthServer(t *testing.T) {
	t.Parallel()
	var lc net.ListenConfig
	listener, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	if _, err := StartHealthServer(t.Context(), addr, nil); err == nil {
		t.Error("an occupied address was accepted")
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	stop, err := StartHealthServer(t.Context(), addr, func() bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{"/healthz": http.StatusOK, "/readyz": http.StatusServiceUnavailable, "/metrics": http.StatusNotFound} {
		if got := probe(t.Context(), addr+path); got != want {
			t.Errorf("%s = %d, want %d", path, got, want)
		}
	}
	stop()
	if got := probe(t.Context(), addr+"/healthz"); got != 0 {
		t.Errorf("after stop = %d, want no answer", got)
	}
}

func probe(ctx context.Context, target string) int {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+strings.TrimPrefix(target, "http://"), nil)
	if err != nil {
		return 0
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode
}
