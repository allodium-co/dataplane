package releasetrust

import (
	"fmt"
	"slices"
	"strings"

	"github.com/allodium-co/contract/release"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
)

const revocationListRole = "revocation list"

type MetadataVersions struct {
	Root          int64
	RootDigest    release.Digest
	Timestamp     int64
	TimestampKeys release.Digest
	Snapshot      int64
	SnapshotKeys  release.Digest
	Targets       int64
	Revocations   int64
}

type onlineRoleVersion struct {
	version int64
	keys    release.Digest
}

type rootAtOrAbove struct {
	newer MetadataVersions
	older MetadataVersions
}

func (v MetadataVersions) Merge(other MetadataVersions) MetadataVersions {
	if other.Root > v.Root {
		return rootAtOrAbove{newer: other, older: v}.combined()
	}
	return rootAtOrAbove{newer: v, older: other}.combined()
}

func (v MetadataVersions) CheckNotBelow(floor MetadataVersions) error {
	if err := v.checkMetadata(floor); err != nil {
		return err
	}
	return checkRoleVersion(revocationListRole, v.Revocations, floor.Revocations)
}

func (v MetadataVersions) checkMetadata(floor MetadataVersions) error {
	admitted, err := floor.admitRoot(v)
	if err != nil {
		return err
	}
	return admitted.checkRoles()
}

func (v MetadataVersions) checkMetadataAgainst(recorded []MetadataVersions) error {
	for _, floor := range recorded {
		if err := v.checkMetadata(floor); err != nil {
			return err
		}
	}
	return nil
}

func highestRevocations(recorded []MetadataVersions) int64 {
	var highest int64
	for _, versions := range recorded {
		highest = max(highest, versions.Revocations)
	}
	return highest
}

func (v MetadataVersions) advancedBy(served MetadataVersions) MetadataVersions {
	admitted, err := v.admitRoot(served)
	if err != nil {
		return v
	}
	return admitted.combined()
}

func (v MetadataVersions) admitRoot(served MetadataVersions) (rootAtOrAbove, error) {
	if err := checkRoleVersion(metadata.ROOT, served.Root, v.Root); err != nil {
		return rootAtOrAbove{}, err
	}
	return rootAtOrAbove{newer: served, older: v}, nil
}

func (v MetadataVersions) timestamp() onlineRoleVersion {
	return onlineRoleVersion{version: v.Timestamp, keys: v.TimestampKeys}
}

func (v MetadataVersions) snapshot() onlineRoleVersion {
	return onlineRoleVersion{version: v.Snapshot, keys: v.SnapshotKeys}
}

func (r rootAtOrAbove) checkRoles() error {
	if err := r.newer.timestamp().check(metadata.TIMESTAMP, r.older.timestamp()); err != nil {
		return err
	}
	if err := r.newer.snapshot().check(metadata.SNAPSHOT, r.older.snapshot()); err != nil {
		return err
	}
	return checkRoleVersion(metadata.TARGETS, r.newer.Targets, r.older.Targets)
}

func (r rootAtOrAbove) combined() MetadataVersions {
	timestamp := r.newer.timestamp().combinedWith(r.older.timestamp())
	snapshot := r.newer.snapshot().combinedWith(r.older.snapshot())
	return MetadataVersions{
		Root:          r.newer.Root,
		RootDigest:    r.newer.RootDigest,
		Timestamp:     timestamp.version,
		TimestampKeys: timestamp.keys,
		Snapshot:      snapshot.version,
		SnapshotKeys:  snapshot.keys,
		Targets:       max(r.newer.Targets, r.older.Targets),
		Revocations:   max(r.newer.Revocations, r.older.Revocations),
	}
}

func (o onlineRoleVersion) check(role string, floor onlineRoleVersion) error {
	if o.keys != floor.keys {
		return nil
	}
	return checkRoleVersion(role, o.version, floor.version)
}

func (o onlineRoleVersion) combinedWith(older onlineRoleVersion) onlineRoleVersion {
	if o.keys == "" || (o.keys == older.keys && o.version < older.version) {
		return older
	}
	return o
}

func checkRoleVersion(role string, served, recorded int64) error {
	if served < recorded {
		return refuse(ReasonRollback, belowRecorded(role, served, recorded), nil)
	}
	return nil
}

func belowRecorded(role string, served, recorded int64) string {
	return fmt.Sprintf("%s version %d is below recorded version %d", role, served, recorded)
}

func observedVersions(trusted trustedmetadata.TrustedMetadata, storedRoot []byte) MetadataVersions {
	root, err := metadata.Root().FromBytes(storedRoot)
	if err != nil {
		return MetadataVersions{}
	}
	observed := MetadataVersions{
		Root:          root.Signed.Version,
		RootDigest:    release.DigestBytes(storedRoot),
		TimestampKeys: roleKeysDigest(root, metadata.TIMESTAMP),
		SnapshotKeys:  roleKeysDigest(root, metadata.SNAPSHOT),
	}
	if trusted.Timestamp != nil {
		observed.Timestamp = trusted.Timestamp.Signed.Version
	}
	if trusted.Snapshot != nil {
		observed.Snapshot = trusted.Snapshot.Signed.Version
	}
	if targets := trusted.Targets[metadata.TARGETS]; targets != nil {
		observed.Targets = targets.Signed.Version
	}
	return observed
}

func roleKeysDigest(root *metadata.Metadata[metadata.RootType], role string) release.Digest {
	keyIDs := slices.Sorted(slices.Values(root.Signed.Roles[role].KeyIDs))
	return release.DigestBytes([]byte(strings.Join(slices.Compact(keyIDs), "\n")))
}

func checkRevocationsVersion(list release.RevocationList, recorded int64) error {
	if recorded < 1 {
		return nil
	}
	if err := list.CheckMinVersion(recorded); err != nil {
		return refuse(ReasonInvalidRevocationList, belowRecorded(revocationListRole, list.Version, recorded), err)
	}
	return nil
}
