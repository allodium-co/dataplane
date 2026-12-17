package releaseapplier

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	NoReturnAnnotation = "allodium.io/no-return-from"

	noReturnSeparator = ","
)

type markedRelease struct {
	version string
	digest  string
}

func parseMarkedRelease(value string) (markedRelease, bool) {
	version, digest, _ := strings.Cut(value, "@")
	_, err := releasetrust.ParseSemVer(version)
	return markedRelease{version: version, digest: digest}, err == nil && release.Digest(digest).Valid()
}

type noReturnMarker struct {
	carrier  ownedObject
	value    string
	releases []markedRelease
	readable bool
}

func readNoReturnMarker(carrier ownedObject) (noReturnMarker, bool) {
	raw, marked := child(carrier.live, "metadata", "annotations")[NoReturnAnnotation]
	value, _ := raw.(string)
	marker := noReturnMarker{carrier: carrier, value: value, readable: true}
	for entry := range strings.SplitSeq(value, noReturnSeparator) {
		named, readable := parseMarkedRelease(entry)
		if !readable {
			marker.readable = false
			continue
		}
		marker.releases = append(marker.releases, named)
	}
	return marker, marked
}

func (m noReturnMarker) namesOnly(digest string) bool {
	return m.readable && !slices.ContainsFunc(m.releases, func(named markedRelease) bool { return named.digest != digest })
}

func (o ownedObject) isMarkedWith(recorded AppliedRelease) bool {
	marker, _ := readNoReturnMarker(o)
	return slices.Contains(marker.releases, markedRelease{version: recorded.Version, digest: recorded.Digest})
}

func allNameOnly(markers []noReturnMarker, digest string) bool {
	return len(markers) > 0 && !slices.ContainsFunc(markers, func(marker noReturnMarker) bool { return !marker.namesOnly(digest) })
}

func (m noReturnMarker) allowsInstallOf(version, digest string) bool {
	return m.readable && !slices.ContainsFunc(m.releases, func(named markedRelease) bool {
		return named.digest != digest && compareVersions(version, named.version) <= 0
	})
}

func (m noReturnMarker) refuses(version string) error {
	if !m.readable {
		return blocked(ReasonPointOfNoReturn, "the annotation %s of %s does not name a release (%q), so release %s is refused like any other: an administrator has to remove the annotation", NoReturnAnnotation, m.carrier.key, m.value, version)
	}
	return blocked(ReasonPointOfNoReturn, "the annotation %s of %s names %s: that release is recorded as installed here, or started a migration that cannot be undone, so release %s is refused", NoReturnAnnotation, m.carrier.key, m.value, version)
}

func (s *session) noReturnMarkers(ctx context.Context) ([]noReturnMarker, error) {
	carriers, err := s.listOwned(ctx, deploymentType, statefulSetType, jobType)
	var markers []noReturnMarker
	for _, carrier := range carriers {
		if marker, marked := readNoReturnMarker(carrier); marked {
			markers = append(markers, marker)
		}
	}
	return markers, err
}

func (s *session) installedBefore(markers []noReturnMarker, verified verifiedRelease) release.Installed {
	applied, signed := s.state.Status.Applied, verified.installedManifest
	if applied == nil || signed == nil || !allNameOnly(markers, applied.Digest) {
		return release.UnknownInstall()
	}
	return release.KnownInstall(*signed)
}

func migrationsWithoutReturn(manifest release.Manifest, installed release.Installed) []release.Migration {
	return slices.DeleteFunc(manifest.PendingMigrations(installed), func(migration release.Migration) bool {
		return !releaseverifier.CannotBeUndone(migration)
	})
}

func (p plannedRelease) marker() string {
	return p.manifest.Version + "@" + p.digest
}

func (p plannedRelease) migrationWithoutReturnIn(job releaseverifier.RenderedObject) (release.Migration, bool) {
	i := slices.IndexFunc(p.withoutReturn, func(migration release.Migration) bool {
		return migration.Component == job.Component && migration.Job == job.Name
	})
	if i < 0 {
		return release.Migration{}, false
	}
	return p.withoutReturn[i], true
}

func (s *session) passPointOfNoReturn(ctx context.Context, plan plannedRelease, job releaseverifier.RenderedObject, jobMetadata map[string]any) error {
	migration, found := plan.migrationWithoutReturnIn(job)
	if !found {
		return nil
	}
	if err := s.markWorkloads(ctx, plan.marker()); err != nil {
		return err
	}
	setMetadataEntry(jobMetadata, "annotations", NoReturnAnnotation, plan.marker())
	return s.recordPointOfNoReturn(ctx, migration)
}

func (s *session) recordPointOfNoReturn(ctx context.Context, migration release.Migration) error {
	if s.state.Status.Operation.PointOfNoReturn != "" {
		return nil
	}
	s.state.Status.Operation.PointOfNoReturn = migration.ID
	if err := s.persist(ctx); err != nil {
		return err
	}
	if op := s.state.Status.Operation; op == nil || op.PointOfNoReturn == "" {
		return blocked(ReasonTrustRecordUnreadable, "the PlatformState CRD on this cluster does not keep status.operation.pointOfNoReturn; upgrade the CRD before migration %s can run", migration.ID)
	}
	return nil
}

func (s *session) markWorkloads(ctx context.Context, marker string) error {
	workloads, err := s.listOwned(ctx, deploymentType, statefulSetType)
	if err != nil {
		return err
	}
	for _, workload := range workloads {
		if err := s.markNoReturn(ctx, workload, marker); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) markNoReturn(ctx context.Context, carrier ownedObject, marker string) error {
	if carrier.annotation(NoReturnAnnotation) == marker {
		return nil
	}
	return s.writeMarker(ctx, carrier, marker)
}

func (s *session) copyMarkersToEveryWorkload(ctx context.Context) error {
	markers, err := s.noReturnMarkers(ctx)
	if err != nil || len(markers) == 0 {
		return err
	}
	return s.markWorkloads(ctx, unionOfMarkers(markers))
}

func unionOfMarkers(markers []noReturnMarker, added ...string) string {
	named := slices.Clone(added)
	for _, marker := range markers {
		named = append(named, strings.Split(marker.value, noReturnSeparator)...)
	}
	slices.Sort(named)
	return strings.Join(slices.Compact(named), noReturnSeparator)
}

func (s *session) markCompleted(ctx context.Context, completed plannedRelease) error {
	running, err := s.runningVersions(ctx)
	if err != nil {
		return err
	}
	if running.isOnly(completed.manifest.Version) {
		return s.replaceMarkers(ctx, completed.marker())
	}
	markers, err := s.noReturnMarkers(ctx)
	if err != nil {
		return err
	}
	return s.markWorkloads(ctx, unionOfMarkers(markers, completed.marker()))
}

func (s *session) replaceMarkers(ctx context.Context, marker string) error {
	carriers, err := s.listOwned(ctx, deploymentType, statefulSetType, jobType)
	if err != nil {
		return err
	}
	for _, carrier := range carriers {
		if _, marked := readNoReturnMarker(carrier); !marked && !isScalable(carrier.key) {
			continue
		}
		if err := s.markIfStillThere(ctx, carrier, marker); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) markIfStillThere(ctx context.Context, carrier ownedObject, marker string) error {
	err := s.markNoReturn(ctx, carrier, marker)
	if isRefusedWith(err, http.StatusNotFound) {
		return nil
	}
	return err
}

func checkRecordAllowsReturn(status PlatformStatus) error {
	if status.Operation.PointOfNoReturn == "" {
		return nil
	}
	return blocked(ReasonPointOfNoReturn, "migration %s may have changed data in a way that release %s cannot work with", status.Operation.PointOfNoReturn, status.Applied.Version)
}

func (s *session) checkMarkersAllowReturn(ctx context.Context, verified verifiedRelease) error {
	markers, err := s.noReturnMarkers(ctx)
	if err != nil {
		return err
	}
	for _, marker := range markers {
		if !marker.namesOnly(verified.digest) {
			return marker.refuses(verified.manifest.Version)
		}
	}
	return nil
}

func (s *session) checkMarkersAllowInstall(ctx context.Context, verified verifiedRelease) error {
	markers, err := s.noReturnMarkers(ctx)
	if err != nil {
		return err
	}
	version := verified.manifest.Version
	if i := slices.IndexFunc(markers, func(marker noReturnMarker) bool { return !marker.readable }); i >= 0 {
		return markers[i].refuses(version)
	}
	i := slices.IndexFunc(markers, func(marker noReturnMarker) bool { return !marker.allowsInstallOf(version, verified.digest) })
	if i < 0 {
		return nil
	}
	if byHand, err := s.isNamedAndApproved(ctx, verified); byHand || err != nil {
		return err
	}
	return markers[i].refuses(version)
}

func (s *session) isNamedAndApproved(ctx context.Context, verified verifiedRelease) (bool, error) {
	if s.cfg.Policy != releaseverifier.UpdatePolicyManual || s.cfg.ReleaseVersion != verified.manifest.Version {
		return false, nil
	}
	approvals, err := s.deps.Approvals.List(ctx)
	if err != nil {
		return false, fmt.Errorf("read release approvals: %w", err)
	}
	_, approved := releaseverifier.FindMatchingApproval(releaseverifier.ApprovalsUnderPinnedRoot(approvals, s.pinned), release.Digest(verified.digest))
	return approved, nil
}
