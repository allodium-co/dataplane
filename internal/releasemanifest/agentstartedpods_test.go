package releasemanifest

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func TestAgentStartedPodImagesAreNamesAManifestCanCarry(t *testing.T) {
	const digest = "@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	refs := make([]string, 0, len(firstPartyImages)+len(thirdPartyImages))
	for _, name := range firstPartyImages {
		refs = append(refs, DefaultFirstPartyRegistry+"/"+name+digest)
	}
	for repository := range thirdPartyImages {
		refs = append(refs, repository+digest)
	}
	var manifestNames []string
	for _, ref := range refs {
		named, err := ClassifyImage(ref, DefaultFirstPartyRegistry)
		if err != nil {
			t.Fatalf("ClassifyImage(%s): %v", ref, err)
		}
		manifestNames = append(manifestNames, named.Name)
	}
	for podComponent, imageNames := range releaseverifier.AgentStartedPodImages {
		for _, name := range imageNames {
			if !slices.Contains(manifestNames, name) {
				t.Errorf("%s pods list image %q, but a manifest only carries %v", podComponent, name, manifestNames)
			}
		}
	}
}

func TestAgentStartedPrivilegedPodsKeepTheirTerraformComponentNames(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "terraform", "modules", "data-plane", "rbac.tf"))
	if err != nil {
		t.Fatalf("read rbac.tf: %v", err)
	}
	_, table, found := strings.Cut(string(raw), "privileged_service_accounts = merge(")
	if !found {
		t.Fatal("rbac.tf missing the privileged_service_accounts table")
	}
	var components []string
	for _, m := range regexp.MustCompile(`(?m)^\s*component\s*=\s*"([^"]+)"`).FindAllStringSubmatch(table, -1) {
		components = append(components, m[1])
	}
	for _, podComponent := range []string{"trino-coordinator", "driver"} {
		if !slices.Contains(components, podComponent) {
			t.Errorf("rbac.tf privileged components = %v, missing %q", components, podComponent)
		}
		if _, listed := releaseverifier.AgentStartedPodImages[podComponent]; !listed {
			t.Errorf("AgentStartedPodImages has no images for privileged component %q", podComponent)
		}
	}
}
