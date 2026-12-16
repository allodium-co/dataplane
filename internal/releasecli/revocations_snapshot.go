package releasecli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"

	"github.com/allodium-co/contract/release"
)

const (
	RevocationsMetaKey = "revocations.json"

	revocationsPublishHint = "The list reaches installs only after `allodium-release sign snapshot` and then `allodium-release sign timestamp`.\n"
)

type revocationsFile struct {
	envelope RevocationEnvelope
	raw      []byte
}

func (f revocationsFile) version() int64 {
	return f.envelope.Signed.Version
}

func versionedRevocationsPath(repoDir string, version int64) string {
	return filepath.Join(metadataDir(repoDir), fmt.Sprintf("%d.%s", version, RevocationsMetaKey))
}

func readRevocationsFile(repoDir string) (revocationsFile, error) {
	raw, err := os.ReadFile(revocationsPath(repoDir))
	if errors.Is(err, os.ErrNotExist) {
		return revocationsFile{}, fmt.Errorf("%w: revocations.json is missing", ErrInvalidRevocation)
	}
	if err != nil {
		return revocationsFile{}, err
	}
	envelope, err := ParseRevocationEnvelope(raw)
	if err != nil {
		return revocationsFile{}, err
	}
	return revocationsFile{envelope: envelope, raw: raw}, nil
}

func readValidRevocationsFile(repoDir string, root *metadata.RootType, now time.Time) (revocationsFile, error) {
	list, err := readRevocationsFile(repoDir)
	if err != nil {
		return revocationsFile{}, err
	}
	if err := VerifyRevocationEnvelope(list.envelope, root, now); err != nil {
		return revocationsFile{}, err
	}
	return list, nil
}

func revocationsForNextSnapshot(opts SignRoleOptions, root *metadata.RootType) (revocationsFile, error) {
	list, err := readValidRevocationsFile(opts.RepoDir, root, resolveNow(opts.Now))
	if err != nil {
		return revocationsFile{}, err
	}
	if err := requireNoRevocationsRollback(opts.RepoDir, list.version()); err != nil {
		return revocationsFile{}, err
	}
	return list, nil
}

func requireNoRevocationsRollback(repoDir string, version int64) error {
	latest, _, err := loadLatestSnapshotWithBytes(repoDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the latest snapshot: %w", err)
	}
	listed := latest.Signed.Meta[RevocationsMetaKey]
	if listed == nil || version >= listed.Version {
		return nil
	}
	return fmt.Errorf("%w: revocations.json v%d is older than the v%d that snapshot v%d lists, and clients would refuse the rollback; restore v%d or sign a newer list",
		ErrInvalidRevocation, version, listed.Version, latest.Signed.Version, listed.Version)
}

func requireLatestRevocationsCovered(repoDir string, snap *metadata.SnapshotType) error {
	list, err := readRevocationsFile(repoDir)
	if err != nil {
		return err
	}
	return list.requireCoveredBy(snap)
}

func (f revocationsFile) requireCoveredBy(snap *metadata.SnapshotType) error {
	listed := snap.Meta[RevocationsMetaKey]
	if listed == nil {
		return f.notCovered(snap, "which lists no revocations.json")
	}
	if listed.Version != f.version() {
		return f.notCovered(snap, fmt.Sprintf("which lists v%d", listed.Version))
	}
	if err := checkListedBytes(RevocationsMetaKey, f.raw, listed); err != nil {
		return f.notCovered(snap, fmt.Sprintf("which lists other bytes for v%d (%v)", listed.Version, err))
	}
	return nil
}

func (f revocationsFile) notCovered(snap *metadata.SnapshotType, lists string) error {
	return fmt.Errorf("%w: revocations.json v%d is not covered by snapshot v%d, %s; sign a new snapshot first",
		ErrRevocationsNotCovered, f.version(), snap.Version, lists)
}

func verifyRevocations(repoDir string, tm *trustedmetadata.TrustedMetadata, now time.Time) (*release.RevocationList, error) {
	list, err := readValidRevocationsFile(repoDir, &tm.Root.Signed, now)
	if err != nil {
		return nil, err
	}
	if err := list.requirePublishedBy(repoDir, &tm.Snapshot.Signed); err != nil {
		return nil, err
	}
	return &list.envelope.Signed, nil
}

func (f revocationsFile) requirePublishedBy(repoDir string, snap *metadata.SnapshotType) error {
	listed := snap.Meta[RevocationsMetaKey]
	if err := checkMetaEntry(RevocationsMetaKey, listed); err != nil {
		return fmt.Errorf("%w: %w", ErrRevocationsNotCovered, err)
	}
	if err := f.requireCoveredBy(snap); err != nil {
		return err
	}
	if _, err := readListedFile(versionedRevocationsPath(repoDir, listed.Version), listed); err != nil {
		return fmt.Errorf("%w: %w", ErrRevocationsNotCovered, err)
	}
	return nil
}
