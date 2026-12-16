package symptom

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
)

type applierProcess struct {
	cmd     *exec.Cmd
	address string
	output  *bytes.Buffer
}

func buildUpdaterBinary(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "release-verifier")
	build := exec.CommandContext(timeout(t, 90*time.Second), "go", "build", "-o", binary, "./cmd/release-verifier")
	build.Dir = filepath.Join("..", "..")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, output)
	}
	return binary
}

func freeAddress(t *testing.T) string {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	return listener.Addr().String()
}

func (h *applierHarness) startProcess(binary, pinnedRoot, podName string) *applierProcess {
	h.t.Helper()
	p := &applierProcess{cmd: exec.CommandContext(h.t.Context(), binary, "apply"), address: freeAddress(h.t), output: &bytes.Buffer{}}
	p.cmd.Env = []string{
		"VERIFIER_FEED_URL=" + h.feed.srv.URL,
		"VERIFIER_PINNED_ROOT=" + pinnedRoot,
		"VERIFIER_NAMESPACE=" + h.updaterNS,
		"VERIFIER_NAMESPACE_MAP=issuer=" + h.issuerNS + ",storage=" + h.storageNS + ",compute=" + h.computeNS,
		"VERIFIER_UPDATE_POLICY=auto",
		"VERIFIER_RELEASE_VERSION=1.0.0",
		"VERIFIER_K8S_API_SERVER=" + h.apiServer,
		"VERIFIER_K8S_CA_FILE=" + h.caFile,
		"VERIFIER_K8S_TOKEN_FILE=" + h.tokenFile,
		"APPLIER_POD_NAME=" + podName,
		"APPLIER_METRICS_ADDR=" + p.address,
		"APPLIER_INTERVAL=100ms",
		"APPLIER_WATCH_PERIOD=1ms",
	}
	p.cmd.Stdout = p.output
	p.cmd.Stderr = p.output
	if err := p.cmd.Start(); err != nil {
		h.t.Fatalf("start applier: %v", err)
	}
	h.t.Cleanup(func() {
		if p.cmd.ProcessState == nil {
			p.kill()
		}
	})
	return p
}

func (p *applierProcess) kill() {
	_ = p.cmd.Process.Signal(syscall.SIGKILL)
	_ = p.cmd.Wait()
}

func (p *applierProcess) hasReconciled(ctx context.Context) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+p.address+"/readyz", nil)
	if err != nil {
		return false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (h *applierHarness) waitStatus(ctx context.Context, what string, p *applierProcess, reached func(releaseapplier.PlatformStatus) bool) {
	h.t.Helper()
	var last releaseapplier.PlatformStatus
	for ctx.Err() == nil {
		if state, found := h.findState(); found {
			if last = state.Status; reached(last) {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	p.kill()
	h.t.Fatalf("%s was not reached, status = %+v, applier output:\n%s", what, last, p.output)
}

func TestApplierResumesAfterBeingKilledMidRelease(t *testing.T) {
	t.Parallel()
	binary := buildUpdaterBinary(t)
	h := newApplierHarness(t)
	pinnedRoot := filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(pinnedRoot, h.repo.pinnedRoot, 0o600); err != nil {
		t.Fatal(err)
	}
	h.offer("1.0.0", 1, func(r *testRelease) {
		r.manifest.Steps = slices.DeleteFunc(r.manifest.Steps, func(step release.Step) bool { return step.Kind == release.StepWait })
	})
	h.kubelet.setMigrateFate("")

	h.withKubelet(func(ctx context.Context) {
		first := h.startProcess(binary, pinnedRoot, "release-applier-a")
		h.waitStatus(ctx, "the migrate step", first, func(releaseapplier.PlatformStatus) bool {
			_, running := h.find(jobResource, h.computeNS, "migrate")
			return running
		})
		time.Sleep(200 * time.Millisecond)
		first.kill()
		prepare := h.get(jobResource, h.computeNS, "prepare").Metadata.UID
		migrate := h.get(jobResource, h.computeNS, "migrate").Metadata.UID

		state, _ := h.findState()
		before := h.platform()
		second := h.startProcess(binary, pinnedRoot, "release-applier-b")
		h.waitStatus(ctx, "a reconcile of the second holder", second, func(releaseapplier.PlatformStatus) bool { return second.hasReconciled(ctx) })
		time.Sleep(500 * time.Millisecond)
		second.kill()
		after, _ := h.findState()
		if after.Metadata.ResourceVersion != state.Metadata.ResourceVersion || after.Status.Lock == nil || after.Status.Lock.Holder != "release-applier-a" {
			t.Errorf("a second holder wrote the state while the lock is held: %+v", after.Status.Lock)
		}
		h.wantPlatform(before)

		h.kubelet.setMigrateFate("Complete")
		restarted := h.startProcess(binary, pinnedRoot, "release-applier-a")
		h.waitStatus(ctx, "release 1.0.0", restarted, func(status releaseapplier.PlatformStatus) bool {
			return status.Phase == releaseapplier.PhaseIdle && status.Applied != nil && status.Applied.Version == "1.0.0"
		})
		restarted.kill()
		if got := h.get(jobResource, h.computeNS, "prepare").Metadata.UID; got != prepare {
			t.Error("the finished prepare Job was re-created")
		}
		if got := h.get(jobResource, h.computeNS, "migrate").Metadata.UID; got != migrate {
			t.Error("the running migrate Job was re-created")
		}
	})
}
