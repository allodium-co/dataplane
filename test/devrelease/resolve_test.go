package devrelease

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolvingAnImageMissingFromTheRegistryFails(t *testing.T) {
	served := digest("a")
	bin, tags := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(bin, "curl"), curlStub, 0o700)
	writeFile(t, filepath.Join(bin, "mkcert"), mkcertStub, 0o700)
	writeFile(t, filepath.Join(tags, headTag), served, 0o600)
	writeFile(t, filepath.Join(tags, served), served, 0o600)

	agent := imageRegistry + "/allodium-agent"
	tests := []struct {
		name string
		ref  string
		want string
	}{
		{"tag in the registry", agent + ":" + headTag, agent + "@" + served},
		{"digest in the registry", agent + "@" + served, agent + "@" + served},
		{"digest of another registry", "ghcr.io/example/agent@" + digest("b"), "ghcr.io/example/agent@" + digest("b")},
		{"missing tag", agent + ":9f8e7d6", ""},
		{"missing digest", agent + "@" + digest("b"), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stderr strings.Builder
			cmd := exec.CommandContext(t.Context(), "bash", filepath.Join("..", "..", "scripts", "local-images.sh"), "resolve", tt.ref) //nolint:gosec // G204: runs this repository script
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "REGISTRY_TAGS="+tags)
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if got := strings.TrimSpace(string(out)); got != tt.want {
				t.Errorf("resolved to %q, want %q", got, tt.want)
			}
			if tt.want != "" && err != nil {
				t.Errorf("resolve failed: %v\n%s", err, stderr.String())
			}
			if tt.want == "" && (err == nil || !strings.Contains(stderr.String(), "is not in the local image registry")) {
				t.Errorf("error = %v, want the missing image named:\n%s", err, stderr.String())
			}
		})
	}
}
