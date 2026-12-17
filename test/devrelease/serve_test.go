package devrelease

import (
	"strings"
	"testing"
)

const (
	goStub = `#!/usr/bin/env bash
while [ "$1" != -o ]; do shift; done
cat >"$2" <<'END'
#!/usr/bin/env bash
[ ! -f "$FAKE/feed-is-broken" ] || { echo "bad signature" >&2; exit 1; }
echo "Verified repository: root v1, targets v2, snapshot v2, timestamp v2"
echo "  0.0.0-dev.70 seq=70 digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 sigsum= status=OK"
echo "  0.0.0-dev.7 seq=7 digest=sha256:1111111111111111111111111111111111111111111111111111111111111111 sigsum= status=OK"
END
chmod +x "$2"
`
	podmanStub = `#!/usr/bin/env bash
case "$*" in
  *State.Running*) echo true ;;
  *.Mounts*) echo "$XDG_STATE_HOME/allodium/dev-feed" ;;
  *IPAddress*) echo 10.0.0.9 ;;
  exec*) cat "$XDG_STATE_HOME/allodium/dev-feed/kind-test/acme/metadata/timestamp.json" ;;
esac
`
	stackRootFile = "state/allodium/dev-release/kind-test/repo/metadata/1.root.json"
	feedTimestamp = "state/allodium/dev-feed/kind-test/acme/metadata/timestamp.json"
)

func TestServingAReleaseTheFeedAlreadyOffers(t *testing.T) {
	tests := []struct {
		name    string
		version string
		change  func(c *checkout)
		want    string
		fails   bool
	}{
		{"it is there", installed, func(*checkout) {}, "Serving dev release " + installed, false},
		{"it is not", "0.0.0-dev.8", func(*checkout) {}, "does not offer 0.0.0-dev.8", true},
		{"the feed does not verify", installed, func(c *checkout) { c.write("feed-is-broken", "") }, "does not verify under", true},
		{"there is no feed", installed, func(c *checkout) { c.remove(feedTimestamp) }, "there is no feed for tenant acme", true},
		{"there is no root", installed, func(c *checkout) { c.remove(stackRootFile) }, "there is no dev root", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newCheckout(t, "dev-release.sh")
			c.stub("go", goStub)
			c.stub("podman", podmanStub)
			c.write(stackRootFile, stackRoot)
			c.write(feedTimestamp, "{}")
			tt.change(c)
			c.env = append(c.env, "VERSION="+tt.version)
			out, err := c.run("dev-release.sh", "serve")
			if (err != nil) != tt.fails {
				t.Fatalf("dev-release.sh serve: %v, want a failure: %t\n%s", err, tt.fails, out)
			}
			wantMentions(t, out, tt.want)
			release := c.read(".local-charts/dev-release.env")
			if tt.fails && release != "" {
				t.Errorf("a release it cannot serve was written down:\n%s", release)
			}
			if !tt.fails && !strings.Contains(release, "VERSION="+installed+"\nSEQUENCE=7\nDIGEST="+digest("1")+"\n") {
				t.Errorf("the written release is not %s:\n%s", installed, release)
			}
		})
	}
}
