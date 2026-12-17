package devrelease

import (
	"encoding/json"
	"fmt"
	"os"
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

func (c *checkout) publishedRelease(sourceTag, images string) {
	c.t.Helper()
	c.write(".local-charts/dev-release.env", strings.Join([]string{
		"TENANT=" + tenant, "KUBE_CONTEXT=" + kubeContext, "VERSION=" + installed, "SEQUENCE=7", "DIGEST=" + digest("d"),
		"SOURCE_COMMIT=" + headCommit, "SOURCE_TAG=" + sourceTag, "IMAGES='" + images + "'", "",
	}, "\n"))
}

func newPublishedCheckout(t *testing.T, sourceTag, agentDigest string) (c *checkout, images string) {
	t.Helper()
	c = newCheckout(t, "dev-release.sh", "local-images.sh")
	c.stub("curl", curlStub)
	c.stub("mkcert", mkcertStub)
	c.env = append(c.env, "REGISTRY_TAGS="+filepath.Join(c.dir, "tags"))
	images = fmt.Sprintf(`{"allodium-agent":"%s/allodium-agent@%s"}`, imageRegistry, agentDigest)
	c.publishedRelease(sourceTag, images)
	return c, images
}

func recordedSource(t *testing.T, registryTags map[string]string, sourceTag, deployedAgentDigest string) map[string]string {
	t.Helper()
	c, images := newPublishedCheckout(t, sourceTag, deployedAgentDigest)
	for tag, served := range registryTags {
		c.write(filepath.Join("tags", tag), served)
	}
	c.inCluster(updaterNS, platformState, object{"status": object{"applied": applied(installed, 7, "")}})
	if out, err := c.run("dev-release.sh", "record"); err != nil {
		t.Fatalf("dev-release.sh record: %v\n%s", err, out)
	}
	var configMap struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal([]byte(c.read("applied")), &configMap); err != nil {
		t.Fatalf("decode the applied ConfigMap: %v", err)
	}
	for key, want := range map[string]string{"images": images, "version": installed, "sequence": "7"} {
		if configMap.Data[key] != want {
			t.Errorf("%s = %s, want %s", key, configMap.Data[key], want)
		}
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
			data := recordedSource(t, tt.registryTags, tt.sourceTag, tt.deployedAgent)
			for key, want := range map[string]string{"sourceTag": tt.wantTag, "sourceCommit": tt.wantCommit} {
				got, present := data[key]
				if !present || got != want {
					t.Errorf("%s = %q (present: %t), want %q", key, got, present, want)
				}
			}
		})
	}
}

func TestDevReleaseRecordsOnlyWhatIsInstalled(t *testing.T) {
	tests := []struct {
		name   string
		images string
		state  object
		want   string
	}{
		{"nothing is installed", `{}`, object{"status": object{"phase": "Failed"}}, "is not the release that tenant acme runs"},
		{"another version is installed", `{}`, object{"status": object{"applied": applied("0.0.0-dev.6", 6, "")}}, "is not the release"},
		{"another sequence is installed", `{}`, object{"status": object{"applied": applied(installed, 6, "")}}, "is not the release"},
		{"the release was only served again", "", object{"status": object{"applied": applied(installed, 7, "")}}, "was only served, not published"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := newPublishedCheckout(t, headTag, digest("a"))
			c.publishedRelease(headTag, tt.images)
			c.inCluster(updaterNS, platformState, tt.state)
			out, err := c.run("dev-release.sh", "record")
			if err == nil {
				t.Fatalf("dev-release.sh record succeeded:\n%s", out)
			}
			wantMentions(t, out, tt.want)
			if c.read("applied") != "" {
				t.Errorf("it wrote %s", c.read("applied"))
			}
		})
	}
}
