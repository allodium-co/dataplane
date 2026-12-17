package installwait

import (
	"bytes"
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func stateServer(t *testing.T, status int, body string) (map[string]string, func() []string) {
	t.Helper()
	var requests []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	ca, token := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "token")
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	for path, data := range map[string][]byte{ca: certificate, token: []byte("wait-token")} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := map[string]string{
		"VERIFIER_NAMESPACE":      "tenant-updater",
		"VERIFIER_K8S_API_SERVER": srv.URL,
		"VERIFIER_K8S_CA_FILE":    ca,
		"VERIFIER_K8S_TOKEN_FILE": token,
		"AWAIT_TIMEOUT":           "100ms",
		"AWAIT_INTERVAL":          "10ms",
		"AWAIT_SETTLE":            "20ms",
	}
	return env, func() []string {
		srv.Close()
		return requests
	}
}

func runCLI(ctx context.Context, env map[string]string, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := RunCLIWithIO(ctx, args, func(name string) string { return env[name] }, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestCLIVerdicts(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		status int
		body   string
		code   int
		out    string
		errOut string
	}{
		"applied": {http.StatusOK, `{"status":{"phase":"Idle","applied":{"version":"1.2.3"}}}`, 0, "Idle\ninstalled: release 1.2.3\n", ""},
		"blocked": {http.StatusOK, `{"status":{"phase":"Blocked","reason":"NoFeed","message":"down"}}`, 0, "Blocked (NoFeed): down\nnot installed, unchanged for ", ""},
		"absent":  {http.StatusNotFound, `{}`, 0, "timed out after 100ms", ""},
		"refused": {http.StatusForbidden, `{"message":"no right"}`, 1, "no right", ErrStateNeverRead.Error()},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env, requests := stateServer(t, tc.status, tc.body)
			code, out, errOut := runCLI(t.Context(), env)
			if code != tc.code || !strings.Contains(out, tc.out) || !strings.Contains(errOut, tc.errOut) {
				t.Errorf("code = %d, stdout = %q, stderr = %q", code, out, errOut)
			}
			for _, request := range requests() {
				if request != "GET /apis/lakehouse.allodium.dev/v1alpha1/namespaces/tenant-updater/platformstates/platform" {
					t.Errorf("sent %s", request)
				}
			}
		})
	}
}

func TestCLIStopsWhenCancelled(t *testing.T) {
	t.Parallel()
	env, _ := stateServer(t, http.StatusNotFound, `{}`)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	if code, _, errOut := runCLI(ctx, env, "--timeout", "1m", "--interval", "1m"); code != 1 || !strings.Contains(errOut, "stopped before") {
		t.Errorf("code = %d, stderr = %q, want 1", code, errOut)
	}
}

func TestCLIRefusesBadInput(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		env     map[string]string
		args    []string
		code    int
		message string
	}{
		"unknown flag":        {nil, []string{"--force"}, 2, "force"},
		"positional argument": {nil, []string{"now"}, 2, "now"},
		"help":                {nil, []string{"--help"}, 2, "settle"},
		"bad timeout":         {map[string]string{"AWAIT_TIMEOUT": "soon"}, nil, 2, "AWAIT_TIMEOUT"},
		"bad interval":        {map[string]string{"AWAIT_INTERVAL": "5"}, nil, 2, "AWAIT_INTERVAL"},
		"bad settle":          {map[string]string{"AWAIT_SETTLE": "long"}, nil, 2, "AWAIT_SETTLE"},
		"no timeout":          {map[string]string{"AWAIT_TIMEOUT": "0s"}, nil, 2, "timeout 0s must be positive"},
		"negative interval":   {nil, []string{"--interval", "-1s"}, 2, "interval -1s must be positive"},
		"no settle time":      {nil, []string{"--settle", "0s"}, 2, "settle 0s must be positive"},
		"empty namespace":     {nil, []string{"--namespace", " "}, 2, "namespace"},
		"no credentials":      {map[string]string{"VERIFIER_K8S_API_SERVER": "https://127.0.0.1:1"}, nil, 1, "token"},
		"outside a cluster":   {nil, nil, 1, "token"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if code, _, errOut := runCLI(t.Context(), tc.env, tc.args...); code != tc.code || !strings.Contains(errOut, tc.message) {
				t.Errorf("code = %d, stderr = %q, want %d and %q", code, errOut, tc.code, tc.message)
			}
		})
	}
}

func TestFlagsComeFromTheEnvironment(t *testing.T) {
	t.Parallel()
	defaults, err := parseFlags(nil, func(string) string { return "" }, io.Discard)
	if want := (cliFlags{namespace: "allodium-updater", timeout: 25 * time.Minute, interval: 5 * time.Second, settle: 2 * time.Minute}); err != nil || defaults != want {
		t.Errorf("defaults = %+v, %v, want %+v", defaults, err, want)
	}
	env := map[string]string{"VERIFIER_NAMESPACE": "ns", "AWAIT_TIMEOUT": "1m", "AWAIT_INTERVAL": "2s", "AWAIT_SETTLE": "3s"}
	got, err := parseFlags([]string{"--settle", "4s"}, func(name string) string { return env[name] }, io.Discard)
	if want := (cliFlags{namespace: "ns", timeout: time.Minute, interval: 2 * time.Second, settle: 4 * time.Second}); err != nil || got != want {
		t.Errorf("flags = %+v, %v, want %+v", got, err, want)
	}
}
