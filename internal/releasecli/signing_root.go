package releasecli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"

	"github.com/allodium-co/dataplane/internal/releasetrust"
)

type signingRoot struct {
	*metadata.RootType
	trustedEnvironment releasetrust.RootEnvironment
}

func selfDescribedRoot(root *metadata.RootType) signingRoot {
	return signingRoot{RootType: root, trustedEnvironment: releasetrust.RootEnvironmentOf(root)}
}

func loadSigningRoot(repoDir string) (signingRoot, error) {
	latest, err := loadLatestRoot(repoDir)
	if err != nil {
		return signingRoot{}, err
	}
	return signingRoot{
		RootType:           &latest.Signed,
		trustedEnvironment: releasetrust.RootEnvironmentOf(newestTrustedRoot(repoDir)),
	}, nil
}

func newestTrustedRoot(repoDir string) *metadata.RootType {
	first, err := readRootVersion(repoDir, 1)
	if err != nil {
		return nil
	}
	chain, err := trustedmetadata.New(first)
	if err != nil {
		return nil
	}
	for {
		next, err := readRootVersion(repoDir, chain.Root.Signed.Version+1)
		if err != nil {
			return &chain.Root.Signed
		}
		if _, err := chain.UpdateRoot(next); err != nil {
			return &chain.Root.Signed
		}
	}
}

func readRootVersion(repoDir string, version int64) ([]byte, error) {
	return os.ReadFile(filepath.Join(metadataDir(repoDir), fmt.Sprintf("%d.root.json", version)))
}
