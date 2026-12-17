package symptom

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const awaitInstallAccount = "await-install"

type installWait struct {
	t      *testing.T
	cmd    *exec.Cmd
	output string
	ended  chan struct{}
}

func installWaitRules(t *testing.T) []releaseverifier.PolicyRule {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "terraform", "modules", "data-plane", "files", "updater-rbac.json"))
	if err != nil {
		t.Fatal(err)
	}
	var roles map[string][]releaseverifier.PolicyRule
	if err := json.Unmarshal(raw, &roles); err != nil {
		t.Fatal(err)
	}
	if len(roles["install_wait"]) == 0 {
		t.Fatal("the module grants the install wait nothing")
	}
	return roles["install_wait"]
}

func (h *applierHarness) awaitInstall(binary string, rules []releaseverifier.PolicyRule, settings ...string) *installWait {
	h.t.Helper()
	apiServer, caFile, tokenFile := k8stest.ServiceAccountAccess(h.t, h.updaterNS, awaitInstallAccount)
	if len(rules) > 0 {
		applyRoleAndBindingForSubject(h.t, h.updaterNS, awaitInstallAccount, h.updaterNS, awaitInstallAccount, rules)
	}
	output, err := os.Create(filepath.Join(h.t.TempDir(), "output"))
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = output.Close() }()
	w := &installWait{t: h.t, cmd: exec.CommandContext(h.t.Context(), binary, "await-install"), output: output.Name(), ended: make(chan struct{})}
	w.cmd.Env = append([]string{
		"VERIFIER_NAMESPACE=" + h.updaterNS,
		"VERIFIER_K8S_API_SERVER=" + apiServer,
		"VERIFIER_K8S_CA_FILE=" + caFile,
		"VERIFIER_K8S_TOKEN_FILE=" + tokenFile,
		"AWAIT_INTERVAL=50ms",
	}, settings...)
	w.cmd.Stdout, w.cmd.Stderr = output, output
	if err := w.cmd.Start(); err != nil {
		h.t.Fatal(err)
	}
	go func() {
		_ = w.cmd.Wait()
		close(w.ended)
	}()
	return w
}

func (w *installWait) printed() string {
	w.t.Helper()
	raw, err := os.ReadFile(w.output)
	if err != nil {
		w.t.Fatal(err)
	}
	return string(raw)
}

func (w *installWait) eventuallyPrints(line string) {
	w.t.Helper()
	eventually(w.t, "the line "+line, func(context.Context) bool { return strings.Contains(w.printed(), line) })
}

func (w *installWait) wantExit(code int, lastLine ...string) {
	w.t.Helper()
	select {
	case <-w.ended:
	case <-time.After(30 * time.Second):
		w.t.Fatalf("still waiting, output:\n%s", w.printed())
	}
	lines := strings.Split(strings.TrimSpace(w.printed()), "\n")
	if got := w.cmd.ProcessState.ExitCode(); got != code {
		w.t.Errorf("exit code = %d, want %d, output:\n%s", got, code, w.printed())
	}
	for _, part := range lastLine {
		if !strings.Contains(lines[len(lines)-1], part) {
			w.t.Errorf("last line = %q, want it to say %q", lines[len(lines)-1], part)
		}
	}
}

func TestWhoeverInstallsThePlatformLearnsHowItEnded(t *testing.T) {
	t.Parallel()
	binary := buildUpdaterBinary(t)
	rules := installWaitRules(t)

	t.Run("a release is installed", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t)
		wait := h.awaitInstall(binary, rules)
		wait.eventuallyPrints("has not reported a state yet")
		h.offer("1.0.0", 1)
		h.wantApplied("1.0.0")
		wait.wantExit(0, "installed: release 1.0.0")
	})

	t.Run("the applier refuses to install", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t)
		h.offer("1.0.0", 1)
		h.remove(h.factsPath())
		refused := h.wantRefused(releaseapplier.ReasonInstallConfigInvalid)
		wait := h.awaitInstall(binary, rules, "AWAIT_SETTLE=300ms")
		wait.wantExit(0, "not installed", "Blocked ("+refused.Reason+")", strings.Join(strings.Fields(refused.Message), " "))
	})

	t.Run("the state cannot be read", func(t *testing.T) {
		t.Parallel()
		h := newApplierHarness(t)
		h.awaitInstall(binary, nil, "AWAIT_TIMEOUT=500ms").wantExit(1, "could not be read")
	})
}
