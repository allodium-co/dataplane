package releasecli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"github.com/allodium-co/dataplane/internal/releasetrust"
)

func TestLoadSigningRootTakesTheEnvironmentFromTheNewestFullySignedRoot(t *testing.T) {
	rotateTo := func(env releasetrust.RootEnvironment, signatures int) func(*testing.T, *stagingFixture) {
		return func(t *testing.T, f *stagingFixture) {
			t.Helper()
			if _, err := RotateRoot(RootRotateOptions{
				RepoDir: f.repoDir, Environment: env, Now: f.now,
				Signers: openSignersFromSpecs(t, f.opener, f.rootSpecs[:signatures]),
			}); err != nil {
				t.Fatalf("RotateRoot: %v", err)
			}
		}
	}
	tests := []struct {
		name   string
		change func(*testing.T, *stagingFixture)
		want   releasetrust.RootEnvironment
	}{
		{"first root only", func(*testing.T, *stagingFixture) {}, releasetrust.RootEnvironmentDev},
		{"rotation below the threshold", rotateTo(releasetrust.RootEnvironmentStaging, 1), releasetrust.RootEnvironmentDev},
		{"rotation at the threshold", rotateTo(releasetrust.RootEnvironmentStaging, 2), releasetrust.RootEnvironmentStaging},
		{"first root altered after signing", func(t *testing.T, f *stagingFixture) {
			editLatestRoot(t, f.repoDir, func(root *metadata.RootType) {
				root.UnrecognizedFields[releasetrust.RootEnvironmentExtensionKey] = string(releasetrust.RootEnvironmentStaging)
			})
		}, releasetrust.RootEnvironmentProduction},
		{"first root missing", func(t *testing.T, f *stagingFixture) {
			rotateTo(releasetrust.RootEnvironmentStaging, 2)(t, f)
			if err := os.Remove(filepath.Join(metadataDir(f.repoDir), "1.root.json")); err != nil {
				t.Fatalf("remove first root: %v", err)
			}
		}, releasetrust.RootEnvironmentProduction},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newSoftwareKeyFixture(t)
			initRepoMarkedWith(t, f, releasetrust.RootEnvironmentDev)
			tt.change(t, f)

			root, err := loadSigningRoot(f.repoDir)
			if err != nil {
				t.Fatalf("loadSigningRoot: %v", err)
			}
			if root.trustedEnvironment != tt.want {
				t.Errorf("trusted environment = %s, want %s", root.trustedEnvironment, tt.want)
			}
		})
	}
}
