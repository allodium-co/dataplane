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
	if err := list.requireSuccessorOfListed(opts.RepoDir); err != nil {
		return revocationsFile{}, err
	}
	return list, nil
}

func (f revocationsFile) requireSuccessorOfListed(repoDir string) error {
	latest, _, err := loadLatestSnapshotWithBytes(repoDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the latest snapshot, %d.snapshot.json: %w", latestMetadataVersion(repoDir, metadata.SNAPSHOT), err)
	}
	listed := latest.Signed.Meta[RevocationsMetaKey]
	if listed == nil || f.version() > listed.Version {
		return nil
	}
	if f.version() < listed.Version {
		return f.notSuccessor(&latest.Signed, "is older than")
	}
	if !f.hasContentOfListed(repoDir, listed) {
		return f.notSuccessor(&latest.Signed, "is not shown to have the content of")
	}
	return nil
}

func (f revocationsFile) hasContentOfListed(repoDir string, listed *metadata.MetaFiles) bool {
	if checkListedBytes(RevocationsMetaKey, f.raw, listed) == nil {
		return true
	}
	raw, err := readListedFile(versionedRevocationsPath(repoDir, listed.Version), listed)
	if err != nil {
		return false
	}
	published, err := ParseRevocationEnvelope(raw)
	return err == nil && f.envelope.Signed.Equal(published.Signed)
}

func (f revocationsFile) notSuccessor(latest *metadata.SnapshotType, difference string) error {
	listed := latest.Meta[RevocationsMetaKey].Version
	return fmt.Errorf("%w: revocations.json v%d %s the v%d that snapshot v%d lists, and clients would refuse it; copy metadata/%d.%s over revocations.json, then make any change to it with `allodium-release root revoke`, which gives it a new version",
		ErrInvalidRevocation, f.version(), difference, listed, latest.Version, listed, RevocationsMetaKey)
}

func requireLatestRevocationsCovered(repoDir string, snap *metadata.SnapshotType) error {
	list, err := readRevocationsFile(repoDir)
	if err != nil {
		return err
	}
	if err := list.requireCoveredBy(snap); err != nil {
		return err
	}
	return requireListedRevocationsCopy(repoDir, snap.Meta[RevocationsMetaKey])
}

func requireListedRevocationsCopy(repoDir string, listed *metadata.MetaFiles) error {
	if _, err := readListedFile(versionedRevocationsPath(repoDir, listed.Version), listed); err != nil {
		return fmt.Errorf("%w: %w; signing a new snapshot writes the copy again", ErrRevocationsNotCovered, err)
	}
	return nil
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
	return requireListedRevocationsCopy(repoDir, listed)
}
