package releaseapplier

import (
	"cmp"
	"context"
	"fmt"
	"reflect"
	"slices"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

func (r FeedRecord) knows(fingerprint string) bool {
	return fingerprint != "" && (r.RootFingerprint == fingerprint || r.ActiveRootFingerprint == fingerprint)
}

func (r FeedRecord) versions() releasetrust.MetadataVersions {
	return releasetrust.MetadataVersions{
		Root:        r.RootVersion,
		RootDigest:  release.Digest(r.ActiveRootFingerprint),
		Timestamps:  trustedRoleVersions(r.TimestampVersions),
		Snapshots:   trustedRoleVersions(r.SnapshotVersions),
		Targets:     r.TargetsVersion,
		Revocations: r.RevocationsVersion,
	}
}

func newFeedRecord(root string, versions releasetrust.MetadataVersions) FeedRecord {
	return FeedRecord{
		RootFingerprint:       root,
		ActiveRootFingerprint: string(versions.RootDigest),
		RootVersion:           versions.Root,
		TimestampVersions:     recordedRoleVersions(versions.Timestamps),
		SnapshotVersions:      recordedRoleVersions(versions.Snapshots),
		TargetsVersion:        versions.Targets,
		RevocationsVersion:    versions.Revocations,
	}
}

func trustedRoleVersions(recorded []RoleVersion) []releasetrust.RoleVersion {
	out := make([]releasetrust.RoleVersion, 0, len(recorded))
	for _, entry := range recorded {
		out = append(out, releasetrust.RoleVersion{Version: entry.Version, Keys: convertStrings[release.Digest](entry.Keys)})
	}
	return out
}

func recordedRoleVersions(versions []releasetrust.RoleVersion) []RoleVersion {
	out := make([]RoleVersion, 0, len(versions))
	for _, entry := range versions {
		out = append(out, RoleVersion{Version: entry.Version, Keys: convertStrings[string](entry.Keys)})
	}
	return out
}

func convertStrings[To, From ~string](in []From) []To {
	out := make([]To, 0, len(in))
	for _, value := range in {
		out = append(out, To(value))
	}
	return out
}

func (r FeedRecord) equal(other FeedRecord) bool {
	return reflect.DeepEqual(r, other)
}

func versionsKnownTo(records []FeedRecord, root string) releasetrust.MetadataVersions {
	var known releasetrust.MetadataVersions
	for _, record := range records {
		if record.knows(root) {
			known = known.Merge(record.versions())
		}
	}
	return known
}

func versionsOfEvery(records []FeedRecord) []releasetrust.MetadataVersions {
	versions := make([]releasetrust.MetadataVersions, 0, len(records))
	for _, record := range records {
		versions = append(versions, record.versions())
	}
	return versions
}

func raiseFeedRecords(records []FeedRecord, pinned string, accepted releasetrust.MetadataVersions) ([]FeedRecord, FeedRecord) {
	related := func(record FeedRecord) bool {
		return record.knows(pinned) || record.knows(string(accepted.RootDigest))
	}
	lineage := accepted
	for _, record := range records {
		if related(record) {
			lineage = lineage.Merge(record.versions())
		}
	}
	own := newFeedRecord(pinned, lineage)
	out := slices.Clone(records)
	for i, record := range out {
		if related(record) {
			out[i] = newFeedRecord(record.RootFingerprint, lineage)
		}
	}
	if slices.ContainsFunc(out, own.equal) {
		return out, own
	}
	return append(out, own), own
}

func (s *session) recordFeed(ctx context.Context, accepted releasetrust.MetadataVersions) error {
	if accepted.Root == 0 {
		return nil
	}
	status := &s.state.Status
	records, own := raiseFeedRecords(status.FeedRecords, s.pinned, accepted)
	floors := trackActiveRoot(status.Floors, s.pinned, own.ActiveRootFingerprint)
	if slices.EqualFunc(records, status.FeedRecords, FeedRecord.equal) && reflect.DeepEqual(floors, status.Floors) {
		return nil
	}
	status.FeedRecords = records
	status.Floors = floors
	if err := s.persist(ctx); err != nil {
		return err
	}
	if !slices.ContainsFunc(s.state.Status.FeedRecords, own.equal) {
		return blocked(ReasonTrustRecordUnreadable, "the PlatformState CRD on this cluster does not keep status.feedRecords; upgrade the CRD before a release can be applied")
	}
	return nil
}

func checkActiveRootRecords(records []FeedRecord, pinned string, served releasetrust.ServedVersions) error {
	for _, record := range records {
		if record.knows(pinned) || !record.knows(string(served.RootDigest)) {
			continue
		}
		if err := served.CheckNotBelow(record.versions()); err != nil {
			return blocked(string(releasetrust.ReasonRollback), "the feed is older than what was recorded for the active root: %v", err)
		}
	}
	return nil
}

func checkTrustRecord(status PlatformStatus) error {
	problem := cmp.Or(malformedRecords(status.FeedRecords), appliedWithoutFloor(status), floorsWithoutRecord(status))
	if problem == "" {
		return nil
	}
	return blocked(ReasonTrustRecordUnreadable, "the PlatformState cannot show which feed metadata was accepted before: %s. Nothing is applied until the status is restored", problem)
}

func malformedRecords(records []FeedRecord) string {
	seen := make(map[string]bool, len(records))
	for _, record := range records {
		if seen[record.RootFingerprint] {
			return fmt.Sprintf("feedRecords holds root %s twice", record.RootFingerprint)
		}
		seen[record.RootFingerprint] = true
		if problem := record.malformed(); problem != "" {
			return fmt.Sprintf("the feed record of root %s has %s", record.RootFingerprint, problem)
		}
	}
	return ""
}

func (r FeedRecord) malformed() string {
	switch {
	case !release.Digest(r.RootFingerprint).Valid():
		return "an invalid rootFingerprint"
	case !release.Digest(r.ActiveRootFingerprint).Valid():
		return "an invalid activeRootFingerprint"
	case r.RootVersion < 1:
		return "no rootVersion"
	case min(r.TargetsVersion, r.RevocationsVersion) < 0:
		return "a negative version"
	}
	return cmp.Or(
		malformedRoleVersions("timestampVersions", r.TimestampVersions),
		malformedRoleVersions("snapshotVersions", r.SnapshotVersions),
	)
}

func malformedRoleVersions(field string, recorded []RoleVersion) string {
	if recorded == nil {
		return "no " + field
	}
	for _, entry := range recorded {
		if problem := entry.malformed(); problem != "" {
			return problem + " in " + field
		}
	}
	return ""
}

func (v RoleVersion) malformed() string {
	switch {
	case v.Version < 1:
		return "a version below 1"
	case len(v.Keys) == 0:
		return "a version without keys"
	case slices.ContainsFunc(v.Keys, func(key string) bool { return !release.Digest(key).Valid() }):
		return "a version with an invalid key digest"
	}
	return ""
}

func appliedWithoutFloor(status PlatformStatus) string {
	if status.Applied == nil {
		return ""
	}
	if _, found := floorFor(status.Floors, status.Applied.RootFingerprint); !found {
		return fmt.Sprintf("release %s is applied but no floor knows its root %s", status.Applied.Version, status.Applied.RootFingerprint)
	}
	return ""
}

func floorsWithoutRecord(status PlatformStatus) string {
	for _, floor := range status.Floors {
		found := false
		for _, record := range status.FeedRecords {
			if !record.knows(floor.RootFingerprint) {
				continue
			}
			if !record.complete() {
				return fmt.Sprintf("the feed record of root %s is incomplete though a release was applied under it", record.RootFingerprint)
			}
			found = true
		}
		if !found {
			return fmt.Sprintf("no feed record knows root %s though a release was applied under it", floor.RootFingerprint)
		}
	}
	return ""
}

func (r FeedRecord) complete() bool {
	return min(len(r.TimestampVersions), len(r.SnapshotVersions)) > 0 && min(r.TargetsVersion, r.RevocationsVersion) > 0
}
