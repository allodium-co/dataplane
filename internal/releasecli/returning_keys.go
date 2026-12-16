package releasecli

import (
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
)

type rootKey struct {
	id       string
	material string
}

func refuseReturningKeysInNextRoot(repoDir string, next *metadata.Metadata[metadata.RootType]) error {
	earlier, err := loadEveryRoot(repoDir)
	if err != nil {
		return err
	}
	return refuseReturningKeys(earlier, next)
}

func loadRootChainWithoutReturningKeys(repoDir, pinnedPath string, now time.Time) (*trustedmetadata.TrustedMetadata, error) {
	chain, err := loadAndWalkRootChain(repoDir, pinnedPath, now)
	if err != nil {
		return nil, err
	}
	if err := refuseReturningKeysInRepo(repoDir); err != nil {
		return nil, err
	}
	return chain, nil
}

func refuseReturningKeysInRepo(repoDir string) error {
	roots, err := loadEveryRoot(repoDir)
	if err != nil {
		return err
	}
	for i, root := range roots {
		if err := refuseReturningKeys(roots[:i], root); err != nil {
			return err
		}
	}
	return nil
}

func loadEveryRoot(repoDir string) ([]*metadata.Metadata[metadata.RootType], error) {
	const firstVersion = int64(1)
	latest := max(firstVersion, latestMetadataVersion(repoDir, metadata.ROOT))
	var roots []*metadata.Metadata[metadata.RootType]
	for version := firstVersion; version <= latest; version++ {
		root, err := loadRootVersion(repoDir, version)
		if err != nil {
			return nil, fmt.Errorf("check for returning keys: load root version %d: %w", version, err)
		}
		roots = append(roots, root)
	}
	return roots, nil
}

func refuseReturningKeys(earlierFromFirst []*metadata.Metadata[metadata.RootType], root *metadata.Metadata[metadata.RootType]) error {
	for _, role := range []string{metadata.TIMESTAMP, metadata.SNAPSHOT} {
		if err := refuseReturningRoleKeys(earlierFromFirst, root, role); err != nil {
			return err
		}
	}
	return nil
}

func refuseReturningRoleKeys(earlierFromFirst []*metadata.Metadata[metadata.RootType], root *metadata.Metadata[metadata.RootType], role string) error {
	droppedBy, err := droppedRoleKeys(earlierFromFirst, role)
	if err != nil {
		return err
	}
	current, err := rootRoleKeys(&root.Signed, role)
	if err != nil {
		return err
	}
	for _, key := range current {
		if dropVersion, dropped := droppedBy[key.material]; dropped {
			return fmt.Errorf("%w: %s key %s in root version %d was dropped by root version %d", ErrReturningKey, role, key.id, root.Signed.Version, dropVersion)
		}
	}
	return nil
}

func droppedRoleKeys(rootsFromFirst []*metadata.Metadata[metadata.RootType], role string) (map[string]int64, error) {
	droppedBy := make(map[string]int64)
	var previous []rootKey
	for _, root := range rootsFromFirst {
		current, err := rootRoleKeys(&root.Signed, role)
		if err != nil {
			return nil, err
		}
		for _, old := range previous {
			if !slices.ContainsFunc(current, func(key rootKey) bool { return key.material == old.material }) {
				droppedBy[old.material] = root.Signed.Version
			}
		}
		previous = current
	}
	return droppedBy, nil
}

func rootRoleKeys(root *metadata.RootType, roleName string) ([]rootKey, error) {
	keyIDs := root.Roles[roleName].KeyIDs
	keys := make([]rootKey, 0, len(keyIDs))
	for _, id := range keyIDs {
		material, err := publicKeyMaterial(root.Keys[id])
		if err != nil {
			return nil, fmt.Errorf("check for returning keys: root version %d: %s key %s: %w", root.Version, roleName, id, err)
		}
		keys = append(keys, rootKey{id: id, material: material})
	}
	return keys, nil
}

func publicKeyMaterial(key *metadata.Key) (string, error) {
	if key == nil {
		return "", errors.New("listed for the role but missing from the root's keys")
	}
	public, err := key.ToPublicKey()
	if err != nil {
		return "", fmt.Errorf("parse public key: %w", err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	return string(der), err
}
