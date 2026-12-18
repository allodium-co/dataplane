package releaseverifier

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/allodium-co/contract/release"
)

func TestTheModulePinsTheIssuerRepositoryUnderTheRegistryTheVerifierRendersFrom(t *testing.T) {
	path := filepath.Join("..", "..", "terraform", "modules", "data-plane", "updater_applier_fence.tf")
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*first_party_image_registry\s*=\s*var\.updater_image_registry != "" \? var\.updater_image_registry : "([^"]+)"\s*$`).FindSubmatch(src)
	if m == nil {
		t.Fatalf("%s: no first_party_image_registry that falls back to a literal registry", path)
	}
	if got := string(m[1]); got != defaultFirstPartyRegistry {
		t.Errorf("%s falls back to %q, but the verifier renders first-party images from %q", path, got, defaultFirstPartyRegistry)
	}
	repo := regexp.MustCompile(`(?m)^\s*issuer_image_repository\s*=\s*"\$\{local\.first_party_image_registry\}/issuer"\s*$`)
	if !repo.Match(src) {
		t.Errorf("%s: issuer_image_repository is not <first_party_image_registry>/issuer", path)
	}
	images := BuildManifestImages(release.Manifest{Components: []release.Component{{
		Name:   "issuer",
		Images: []release.Image{{Name: "issuer", Digest: release.Digest("sha256:" + strings.Repeat("1", 64)), Origin: release.OriginFirstParty}},
	}}}, "")
	issuer, ok := images["issuer"].(map[string]any)
	if !ok || issuer["repository"] != defaultFirstPartyRegistry+"/issuer" {
		t.Errorf("the verifier renders the issuer from %v, want %s/issuer", images["issuer"], defaultFirstPartyRegistry)
	}
}
