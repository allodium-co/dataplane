package devrelease

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	tenant         = "acme"
	kubeContext    = "kind-test"
	updaterNS      = "tenant-acme-updater"
	computeNS      = "tenant-acme-compute"
	issuerNS       = "tenant-acme-issuer"
	platformState  = "platformstates.lakehouse.allodium.dev/platform"
	devRecord      = "configmap/dev-release"
	installConfig  = "configmap/install-config"
	pinnedRoot     = "configmap/updater-pinned-root"
	agentWorkload  = "deployment/agent"
	callerAdmins   = "caller-admins"
	tenantAdmins   = "tenant-admins"
	installed      = "0.0.0-dev.7"
	published      = "0.0.0-dev.9"
	stackRoot      = `{"signed":{"_type":"root","stack":"this"}}`
	oldRoot        = `{"signed":{"_type":"root","stack":"old"}}`
	terraformState = "terraform/harness/e2e-local/terraform.tfstate.d/acme/terraform.tfstate"

	clusterKubectlStub = `#!/usr/bin/env bash
ns=none out="" args=()
while [ $# -gt 0 ]; do
  case "$1" in
    --context | -f) shift 2 ;;
    -n) ns="$2"; shift 2 ;;
    -o) out="$2"; shift 2 ;;
    --*) shift ;;
    *) args+=("$1"); shift ;;
  esac
done
set -- "${args[@]}"
[ ! -f "$FAKE/kubectl-is-broken" ] || { echo "error: no route to host" >&2; exit 1; }
case "$1 $2" in
  "get crd")
    case "$out" in
      name) [ -f "$FAKE/no-crds" ] || echo "customresourcedefinition/$3" ;;
      *) echo 999999 ;;
    esac ;;
  "get endpoints") echo 10.0.0.1 ;;
  "get jobs") cat "$FAKE/cluster/$ns/jobs" 2>/dev/null || echo '{"items":[]}' ;;
  "get "*) cat "$FAKE/cluster/$ns/$2${3:+/$3}" 2>/dev/null || true ;;
  "apply "*) cat >"$FAKE/applied" ;;
esac
`
)

type object = map[string]any

type checkout struct {
	t   *testing.T
	dir string
	env []string
}

func newCheckout(t *testing.T, scripts ...string) *checkout {
	t.Helper()
	c := &checkout{t: t, dir: t.TempDir()}
	for _, name := range scripts {
		script, err := os.ReadFile(filepath.Join("..", "..", "scripts", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		c.write(filepath.Join("scripts", name), string(script))
	}
	c.stub("kubectl", clusterKubectlStub)
	c.env = append(os.Environ(),
		"PATH="+filepath.Join(c.dir, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"),
		"FAKE="+c.dir, "XDG_STATE_HOME="+filepath.Join(c.dir, "state"),
		"TENANT="+tenant, "KUBE_CONTEXT="+kubeContext)
	return c
}

func (c *checkout) write(path, content string) {
	c.t.Helper()
	writeFile(c.t, filepath.Join(c.dir, path), content, 0o600)
}

func (c *checkout) stub(name, script string) {
	c.t.Helper()
	writeFile(c.t, filepath.Join(c.dir, "bin", name), script, 0o700)
}

func (c *checkout) inCluster(namespace, name string, content object) {
	c.t.Helper()
	raw, err := json.Marshal(content)
	if err != nil {
		c.t.Fatalf("encode %s: %v", name, err)
	}
	c.write(filepath.Join("cluster", namespace, name), string(raw))
}

func (c *checkout) notInCluster(namespace, name string) {
	c.t.Helper()
	c.remove(filepath.Join("cluster", namespace, name))
}

func (c *checkout) remove(path string) {
	c.t.Helper()
	if err := os.Remove(filepath.Join(c.dir, path)); err != nil {
		c.t.Fatalf("remove %s: %v", path, err)
	}
}

func (c *checkout) read(path string) string {
	c.t.Helper()
	raw, err := os.ReadFile(filepath.Join(c.dir, path))
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if err != nil {
		c.t.Fatalf("read %s: %v", path, err)
	}
	return string(raw)
}

func (c *checkout) run(script string, args ...string) (string, error) {
	c.t.Helper()
	cmd := exec.CommandContext(c.t.Context(), "bash", append([]string{filepath.Join(c.dir, "scripts", script)}, args...)...) //nolint:gosec // G204: runs a copy of this repository script
	cmd.Env = c.env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func wantMentions(t *testing.T, out string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if !strings.Contains(out, text) {
			t.Errorf("the output does not mention %q:\n%s", text, out)
		}
	}
}

func applied(version string, sequence int, root string) object {
	return object{"version": version, "sequence": sequence, "rootFingerprint": root}
}
