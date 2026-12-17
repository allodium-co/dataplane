package releaseapplier

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func writeTestFile(t *testing.T, path string, data []byte) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func testCACertificate(t *testing.T) []byte {
	t.Helper()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

func newCLIHarness(t *testing.T) (*harness, map[string]string) {
	t.Helper()
	h := newHarness(t)
	h.clock.now = time.Now()
	h.feed = newSignedFeed(t, h.clock.Now(), "required")
	h.cfg.PinnedRoot = h.feed.pinnedRoot
	dir := t.TempDir()
	return h, map[string]string{
		"VERIFIER_PINNED_ROOT":     writeTestFile(t, filepath.Join(dir, "pinned.json"), h.feed.pinnedRoot),
		"VERIFIER_K8S_TOKEN_FILE":  writeTestFile(t, filepath.Join(dir, "token"), []byte("updater-token")),
		"VERIFIER_K8S_CA_FILE":     writeTestFile(t, filepath.Join(dir, "ca.crt"), testCACertificate(t)),
		"VERIFIER_NAMESPACE":       updaterNamespace,
		"VERIFIER_NAMESPACE_MAP":   "issuer=tenant-issuer,storage=tenant-storage,compute=" + computeNamespace,
		"VERIFIER_UPDATE_POLICY":   "auto",
		"VERIFIER_RELEASE_VERSION": "1.0.0",
		"VERIFIER_K8S_API_SERVER":  h.api.listen(t),
		"APPLIER_POD_NAME":         "applier-0",
		"APPLIER_WATCH_PERIOD":     "1ms",
		"APPLIER_METRICS_ADDR":     "127.0.0.1:0",
		"FEED_DIR":                 dir,
	}
}

func runCLI(ctx context.Context, env map[string]string, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	args = append([]string{"--feed-dir", env["FEED_DIR"]}, args...)
	code := RunCLIWithIO(ctx, args, func(name string) string { return env[name] }, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestCLIOnce(t *testing.T) {
	t.Parallel()
	h, env := newCLIHarness(t)
	code, out, errOut := runCLI(t.Context(), env, "--once")
	var state PlatformState
	if err := json.Unmarshal([]byte(out), &state); err != nil || code != 0 || state.Status.Phase != PhaseIdle {
		t.Fatalf("code = %d, stdout = %q, stderr = %q, want an Idle PlatformState", code, out, errOut)
	}
	if state.Status.Lock == nil || state.Status.Lock.Holder != "applier-0" {
		t.Errorf("lock = %+v, want the pod name", state.Status.Lock)
	}
	if h.status().Lock != nil {
		t.Error("the lock was not released")
	}

	h.api.drop(factsPath)
	if code, out, _ = runCLI(t.Context(), env, "--once"); code != 0 || !strings.Contains(out, ReasonInstallConfigInvalid) {
		t.Errorf("a Blocked run: code = %d, stdout = %q", code, out)
	}

	h.api.fail(http.MethodGet, statePath, http.StatusInternalServerError)
	if code, out, errOut = runCLI(t.Context(), env, "--once"); code != 1 || out != "" || !strings.Contains(errOut, "injected failure") {
		t.Errorf("a failing run: code = %d, stdout = %q, stderr = %q", code, out, errOut)
	}
}

func TestAutomaticRollbackIsOnUnlessTurnedOff(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		variable string
		args     []string
		want     bool
	}{
		"by default":          {want: true},
		"by the environment":  {variable: "false"},
		"by the flag":         {args: []string{"--automatic-rollback=false"}},
		"the flag goes first": {variable: "false", args: []string{"--automatic-rollback"}, want: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			flags, err := parseFlags(tc.args, func(variable string) string {
				if variable == "APPLIER_AUTOMATIC_ROLLBACK" {
					return tc.variable
				}
				return ""
			}, io.Discard)
			if err != nil || flags.automaticRollback != tc.want {
				t.Errorf("automatic rollback = %t, %v, want %t", flags.automaticRollback, err, tc.want)
			}
		})
	}
	_, env := newCLIHarness(t)
	env["APPLIER_AUTOMATIC_ROLLBACK"] = "false"
	flags, err := parseFlags([]string{"--feed-dir", env["FEED_DIR"]}, func(name string) string { return env[name] }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if applier, err := buildApplier(flags); err != nil || !applier.cfg.DisableAutomaticRollback {
		t.Errorf("buildApplier = %v, want automatic rollback turned off", err)
	}
}

func TestCLIAppliesAReleaseFromTheFeed(t *testing.T) {
	t.Parallel()
	h, env := newCLIHarness(t)
	h.publish("1.0.0", 1)
	dir := env["FEED_DIR"]
	for name, data := range h.feed.files {
		writeTestFile(t, filepath.Join(dir, filepath.FromSlash(name)), data)
	}
	for _, raw := range h.charts {
		writeTestFile(t, filepath.Join(dir, "charts", "app-1.0.0.tgz"), raw)
	}
	code, out, errOut := runCLI(t.Context(), env, "--once", "--chart-dir", filepath.Join(dir, "charts"))
	if code != 0 || h.status().Applied == nil {
		t.Fatalf("code = %d, stdout = %q, stderr = %q, want 1.0.0 applied", code, out, errOut)
	}
}

func TestCLIServesUntilCancelled(t *testing.T) {
	t.Parallel()
	_, env := newCLIHarness(t)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	if code, _, errOut := runCLI(ctx, env); code != 0 {
		t.Errorf("code = %d, stderr = %q, want a clean shutdown", code, errOut)
	}
	env["APPLIER_METRICS_ADDR"] = "not-an-address"
	if code, _, _ := runCLI(t.Context(), env); code != 1 {
		t.Errorf("an unusable metrics address: code = %d, want 1", code)
	}
}

func TestCLIRefusesBadInput(t *testing.T) {
	t.Parallel()
	_, env := newCLIHarness(t)
	cases := []struct {
		name    string
		env     map[string]string
		args    []string
		code    int
		message string
	}{
		{"unknown flag", nil, []string{"--force"}, 2, "force"},
		{"positional argument", nil, []string{"now"}, 2, "now"},
		{"bad floor", map[string]string{"VERIFIER_MIN_SEQUENCE": "1O0"}, nil, 2, "VERIFIER_MIN_SEQUENCE"},
		{"bad boolean", map[string]string{"APPLIER_ALLOW_UNENFORCED_SIGSUM": "maybe"}, nil, 2, "APPLIER_ALLOW_UNENFORCED_SIGSUM"},
		{"bad reset root", map[string]string{ResetFloorVariable: "sha256:short"}, nil, 1, "sha256:short"},
		{"bad max age", map[string]string{"APPLIER_RELEASE_MAX_AGE": "soon"}, nil, 2, "APPLIER_RELEASE_MAX_AGE"},
		{"bad watch period", map[string]string{"APPLIER_WATCH_PERIOD": "later"}, nil, 2, "APPLIER_WATCH_PERIOD"},
		{"no watch period", map[string]string{"APPLIER_WATCH_PERIOD": "0s"}, nil, 1, "must be positive"},
		{"bad policy", map[string]string{"VERIFIER_UPDATE_POLICY": "always"}, nil, 1, "always"},
		{"empty namespace", nil, []string{"--namespace", " "}, 1, "namespace"},
		{"no root", map[string]string{"VERIFIER_PINNED_ROOT": ""}, nil, 1, "pinned-root"},
		{"updater namespace mapped", map[string]string{"VERIFIER_NAMESPACE": computeNamespace}, nil, 1, "namespace"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			merged := make(map[string]string, len(env))
			for _, source := range []map[string]string{env, tc.env} {
				for key, value := range source {
					merged[key] = value
				}
			}
			code, _, errOut := runCLI(t.Context(), merged, append([]string{"--once"}, tc.args...)...)
			if code != tc.code || !strings.Contains(errOut, tc.message) {
				t.Errorf("code = %d, stderr = %q, want %d and %q", code, errOut, tc.code, tc.message)
			}
		})
	}
}

func TestFlagsComeFromTheEnvironment(t *testing.T) {
	t.Parallel()
	env := map[string]string{
		"VERIFIER_NAMESPACE":              "ns",
		"VERIFIER_RELEASE_VERSION":        "1.2.3",
		"VERIFIER_INSTALL_CONFIG_NAME":    "facts",
		"VERIFIER_ALLOWLIST_NAME":         "images",
		"APPLIER_INTERVAL":                "45s",
		"APPLIER_RELEASE_MAX_AGE":         "1h",
		"APPLIER_WATCH_PERIOD":            "90s",
		"APPLIER_ALLOW_UNENFORCED_SIGSUM": "true",
		"APPLIER_RESET_FLOOR_FOR_ROOT":    "sha256:from-env",
	}
	var stderr bytes.Buffer
	got, err := parseFlags([]string{"--release-version", "2.0.0"}, func(name string) string { return env[name] }, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if got.namespace != "ns" || got.releaseVersion != "2.0.0" || got.installConfigName != "facts" || got.allowListName != "images" ||
		got.interval != 45*time.Second || got.releaseMaxAge != time.Hour || got.watchPeriod != 90*time.Second || !got.allowUnenforcedSigsum || got.resetFloorForRoot != "sha256:from-env" {
		t.Errorf("flags = %+v", got)
	}
	defaults, err := parseFlags(nil, func(string) string { return "" }, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if defaults.allowUnenforcedSigsum || defaults.resetFloorForRoot != "" || defaults.updatePolicy != string(releaseverifier.UpdatePolicyManual) ||
		defaults.releaseMaxAge != DefaultReleaseMaxAge || defaults.interval != DefaultInterval || defaults.watchPeriod != 5*time.Minute {
		t.Errorf("defaults = %+v", defaults)
	}
}

func TestResolveHolder(t *testing.T) {
	t.Parallel()
	host := func() (string, error) { return "node-1", nil }
	broken := func() (string, error) { return "", errors.New("no host name") }
	if got, err := resolveHolder(" pod-0 ", broken); got != "pod-0" || err != nil {
		t.Errorf("configured = %q, %v", got, err)
	}
	if got, err := resolveHolder("", host); got != "node-1" || err != nil {
		t.Errorf("host name = %q, %v", got, err)
	}
	if _, err := resolveHolder("", broken); err == nil {
		t.Error("a missing host name was accepted")
	}
}
