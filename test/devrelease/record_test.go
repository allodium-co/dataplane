package devrelease

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	imageRegistry = "charts.localhost:5001/allodium/images"
	headCommit    = "1a2b3c4d5e6f1a2b3c4d5e6f1a2b3c4d5e6f1a2b"
	headTag       = "1a2b3c4"

	curlStub = `#!/usr/bin/env bash
tag="${!###*/}"
if [ -f "$REGISTRY_TAGS/$tag" ]; then
  printf 'HTTP/1.1 200 OK\r\nDocker-Content-Digest: %s\r\n\r\n' "$(cat "$REGISTRY_TAGS/$tag")"
else
  printf 'HTTP/1.1 404 Not Found\r\n\r\n'
fi
`
	mkcertStub = `#!/usr/bin/env bash
echo /unused
`
	kubectlStub = `#!/usr/bin/env bash
case " $* " in
  *" apply "*) cat >"$APPLIED" ;;
  *" get "*)
    checked=before
    if [ -f "$APPLIED" ]; then checked=after; fi
    echo "{\"status\":{\"version\":\"0.0.0-dev.7\",\"sequence\":7,\"verified\":true,\"phase\":\"Available\",\"lastCheckedAt\":\"$checked\"}}" ;;
esac
`
)

func digest(char string) string { return "sha256:" + strings.Repeat(char, 64) }

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("create directory of %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil { //nolint:gosec // G703: every path is inside the test temp dir
		t.Fatalf("write %s: %v", path, err)
	}
}

func recordedAfterAwait(t *testing.T, registryTags map[string]string, sourceTag, deployedAgentDigest string) map[string]string {
	t.Helper()
	checkout := t.TempDir()
	for _, name := range []string{"dev-release.sh", "local-images.sh"} {
		script, err := os.ReadFile(filepath.Join("..", "..", "scripts", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		writeFile(t, filepath.Join(checkout, "scripts", name), string(script), 0o600)
	}
	for name, stub := range map[string]string{"curl": curlStub, "mkcert": mkcertStub, "kubectl": kubectlStub} {
		writeFile(t, filepath.Join(checkout, "bin", name), stub, 0o700)
	}
	for tag, served := range registryTags {
		writeFile(t, filepath.Join(checkout, "tags", tag), served, 0o600)
	}
	images := fmt.Sprintf(`{"allodium-agent":"%s/allodium-agent@%s"}`, imageRegistry, deployedAgentDigest)
	writeFile(t, filepath.Join(checkout, ".local-charts", "dev-release.env"), strings.Join([]string{
		"TENANT=acme", "KUBE_CONTEXT=kind-test", "VERSION=0.0.0-dev.7", "SEQUENCE=7",
		"SOURCE_COMMIT=" + headCommit, "SOURCE_TAG=" + sourceTag, "IMAGES='" + images + "'", "",
	}, "\n"), 0o600)

	applied := filepath.Join(checkout, "applied.json")
	cmd := exec.CommandContext(t.Context(), "bash", filepath.Join(checkout, "scripts", "dev-release.sh"), "await") //nolint:gosec // G204: runs a copy of this repository script
	cmd.Env = append(os.Environ(),
		"PATH="+filepath.Join(checkout, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"),
		"XDG_STATE_HOME="+checkout, "TENANT=acme", "KUBE_CONTEXT=kind-test", "DEV_RELEASE_TIMEOUT=10",
		"REGISTRY_TAGS="+filepath.Join(checkout, "tags"), "APPLIED="+applied)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("dev-release.sh await: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(applied)
	if err != nil {
		t.Fatalf("read the applied ConfigMap: %v", err)
	}
	var configMap struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(raw, &configMap); err != nil {
		t.Fatalf("decode the applied ConfigMap: %v", err)
	}
	if configMap.Data["images"] != images {
		t.Errorf("images = %s, want %s", configMap.Data["images"], images)
	}
	return configMap.Data
}

func TestDevReleaseRecordsASourceOnlyForTheAgentBuiltFromIt(t *testing.T) {
	head, other := digest("a"), digest("b")
	tests := []struct {
		name          string
		registryTags  map[string]string
		sourceTag     string
		deployedAgent string
		wantTag       string
		wantCommit    string
	}{
		{"agent built at the tag", map[string]string{headTag: head}, headTag, head, headTag, headCommit},
		{"overridden agent", map[string]string{headTag: head, "0ld0ld0": other}, headTag, other, "", ""},
		{"overridden agent, nothing built at the tag", nil, headTag, other, "", ""},
		{"agent built from a dirty tree", map[string]string{headTag + "-dirty": head}, headTag + "-dirty", head, headTag + "-dirty", ""},
		{"agent built from another checkout", map[string]string{"9f8e7d6": other}, "9f8e7d6", other, "9f8e7d6", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := recordedAfterAwait(t, tt.registryTags, tt.sourceTag, tt.deployedAgent)
			for key, want := range map[string]string{"sourceTag": tt.wantTag, "sourceCommit": tt.wantCommit} {
				got, present := data[key]
				if !present || got != want {
					t.Errorf("%s = %q (present: %t), want %q", key, got, present, want)
				}
			}
		})
	}
}
