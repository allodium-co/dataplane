package releasetrust

import (
	"cmp"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"

	"github.com/allodium-co/contract/release"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
)

const revocationListRole = "revocation list"

type RoleVersion struct {
	Version int64
	Keys    []release.Digest
}

type MetadataVersions struct {
	Root        int64
	RootDigest  release.Digest
	Timestamps  []RoleVersion
	Snapshots   []RoleVersion
	Targets     int64
	Revocations int64
}

type ServedVersions struct {
	Root          int64
	RootDigest    release.Digest
	Timestamp     int64
	TimestampKeys []release.Digest
	Snapshot      int64
	SnapshotKeys  []release.Digest
	Targets       int64
	Revocations   int64
}

func (v MetadataVersions) Merge(other MetadataVersions) MetadataVersions {
	newest := v
	if other.Root > v.Root {
		newest = other
	}
	return MetadataVersions{
		Root:        newest.Root,
		RootDigest:  newest.RootDigest,
		Timestamps:  mergeRoleVersions(v.Timestamps, other.Timestamps),
		Snapshots:   mergeRoleVersions(v.Snapshots, other.Snapshots),
		Targets:     max(v.Targets, other.Targets),
		Revocations: max(v.Revocations, other.Revocations),
	}
}

func (v MetadataVersions) advancedBy(served ServedVersions) MetadataVersions {
	if served.Root < v.Root {
		return v
	}
	return served.record().Merge(v)
}

func highestRevocations(recorded []MetadataVersions) int64 {
	var highest int64
	for _, versions := range recorded {
		highest = max(highest, versions.Revocations)
	}
	return highest
}

func (v ServedVersions) record() MetadataVersions {
	return MetadataVersions{
		Root:        v.Root,
		RootDigest:  v.RootDigest,
		Timestamps:  acceptedUnder(v.TimestampKeys, v.Timestamp),
		Snapshots:   acceptedUnder(v.SnapshotKeys, v.Snapshot),
		Targets:     v.Targets,
		Revocations: v.Revocations,
	}
}

func acceptedUnder(keys []release.Digest, version int64) []RoleVersion {
	if version < 1 {
		return nil
	}
	return []RoleVersion{{Version: version, Keys: keys}}
}

func (v ServedVersions) CheckNotBelow(recorded MetadataVersions) error {
	if err := v.checkMetadata(recorded); err != nil {
		return err
	}
	return checkRoleVersion(revocationListRole, v.Revocations, recorded.Revocations)
}

func (v ServedVersions) checkMetadata(recorded MetadataVersions) error {
	return cmp.Or(
		checkRoleVersion(metadata.ROOT, v.Root, recorded.Root),
		checkRoleVersion(metadata.TIMESTAMP, v.Timestamp, highestCounting(recorded.Timestamps, v.TimestampKeys)),
		checkRoleVersion(metadata.SNAPSHOT, v.Snapshot, highestCounting(recorded.Snapshots, v.SnapshotKeys)),
		checkRoleVersion(metadata.TARGETS, v.Targets, recorded.Targets),
	)
}

func (v ServedVersions) checkMetadataAgainst(recorded []MetadataVersions) error {
	for _, versions := range recorded {
		if err := v.checkMetadata(versions); err != nil {
			return err
		}
	}
	return nil
}

func highestCounting(recorded []RoleVersion, trusted []release.Digest) int64 {
	var highest int64
	for _, entry := range recorded {
		if entry.everyKeyIn(trusted) {
			highest = max(highest, entry.Version)
		}
	}
	return highest
}

func (r RoleVersion) everyKeyIn(trusted []release.Digest) bool {
	return !slices.ContainsFunc(r.Keys, func(key release.Digest) bool { return !slices.Contains(trusted, key) })
}

func (r RoleVersion) covers(other RoleVersion) bool {
	return r.Version >= other.Version && r.everyKeyIn(other.Keys)
}

func (r RoleVersion) compare(other RoleVersion) int {
	return cmp.Or(cmp.Compare(r.Version, other.Version), slices.Compare(r.Keys, other.Keys))
}

func mergeRoleVersions(a, b []RoleVersion) []RoleVersion {
	var kept []RoleVersion
	for _, entry := range slices.Concat(a, b) {
		if slices.ContainsFunc(kept, func(other RoleVersion) bool { return other.covers(entry) }) {
			continue
		}
		kept = append(slices.DeleteFunc(kept, entry.covers), entry)
	}
	slices.SortFunc(kept, RoleVersion.compare)
	return kept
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

func observedVersions(trusted trustedmetadata.TrustedMetadata, storedRoot []byte) ServedVersions {
	root, err := metadata.Root().FromBytes(storedRoot)
	if err != nil {
		return ServedVersions{}
	}
	observed := ServedVersions{
		Root:          root.Signed.Version,
		RootDigest:    release.DigestBytes(storedRoot),
		TimestampKeys: trustedKeys(root, metadata.TIMESTAMP),
		SnapshotKeys:  trustedKeys(root, metadata.SNAPSHOT),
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

func trustedKeys(root *metadata.Metadata[metadata.RootType], role string) []release.Digest {
	var keys []release.Digest
	for _, id := range root.Signed.Roles[role].KeyIDs {
		if key, err := PublicKeyDigest(root.Signed.Keys[id]); err == nil {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	return slices.Compact(keys)
}

func dropsSnapshotKey(previousRoot, nextRoot []byte) bool {
	previous, previousErr := metadata.Root().FromBytes(previousRoot)
	next, nextErr := metadata.Root().FromBytes(nextRoot)
	if previousErr != nil || nextErr != nil {
		return false
	}
	before := RoleVersion{Keys: trustedKeys(previous, metadata.SNAPSHOT)}
	return !before.everyKeyIn(trustedKeys(next, metadata.SNAPSHOT))
}

func PublicKeyDigest(key *metadata.Key) (release.Digest, error) {
	if key == nil {
		return "", errors.New("listed for the role but missing from the root's keys")
	}
	public, err := key.ToPublicKey()
	if err != nil {
		return "", fmt.Errorf("parse public key: %w", err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return "", fmt.Errorf("encode public key: %w", err)
	}
	return release.DigestBytes(der), nil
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
