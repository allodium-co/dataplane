package releasecli

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

type listedRelease struct {
	digest   release.Digest
	manifest release.Manifest
}

func (r listedRelease) String() string {
	return fmt.Sprintf("%s (%s)", r.manifest.Version, r.digest)
}

type StrandedReleases struct {
	releases []listedRelease
	unknown  error
}

func (s StrandedReleases) report(stdout, stderr io.Writer) {
	if s.unknown != nil {
		_, _ = fmt.Fprintf(stderr, "warning: could not determine which releases this revocation strands: %v\n", s.unknown)
	}
	if len(s.releases) == 0 {
		return
	}
	_, _ = fmt.Fprintln(stdout, "Stranded: no release leads to these any more, so publish a replacement release for them:")
	for _, r := range s.releases {
		_, _ = fmt.Fprintf(stdout, "  %s\n", r)
	}
}

func checkRevocationStrands(opts RevokeReleaseOptions, next release.RevocationList) (StrandedReleases, error) {
	listed, err := loadListedReleases(opts.RepoDir)
	if err != nil {
		return strandedUnknown(opts, err)
	}
	stranded := strandedByRevoking(opts.Digest, listed, next)
	if len(stranded) > 0 && !opts.AllowStranded {
		return StrandedReleases{}, fmt.Errorf("%w: without %s, no release leads to %s; hold it and publish a replacement release first, or pass --allow-stranded to revoke it anyway",
			ErrStrandedRelease, opts.Digest, joinReleases(stranded))
	}
	return StrandedReleases{releases: stranded}, nil
}

func strandedUnknown(opts RevokeReleaseOptions, cause error) (StrandedReleases, error) {
	if opts.AllowStranded {
		return StrandedReleases{unknown: cause}, nil
	}
	return StrandedReleases{}, fmt.Errorf("cannot determine which releases revoking %s would strand: %w; repair the repository, or pass --allow-stranded to revoke it anyway", opts.Digest, cause)
}

func checkReleaseHasPath(repoDir string, targets map[string]*metadata.TargetFiles, digest release.Digest, manifest release.Manifest) error {
	if !releasetrust.NeedsEarlierRelease(manifest) {
		return nil
	}
	listed, err := readListedReleases(repoDir, targets)
	if err != nil {
		return err
	}
	revocations, _, err := loadRevocationsIfPresent(repoDir)
	if err != nil {
		return err
	}
	if hasPath(manifest, releasesWithPath(listed, revocations.Signed.IsRevoked)) {
		return nil
	}
	return fmt.Errorf("%w: no listed, unrevoked release on channel %s leads to %s; add one that does first",
		ErrStrandedRelease, manifest.Channel, listedRelease{digest: digest, manifest: manifest})
}

func loadListedReleases(repoDir string) ([]listedRelease, error) {
	targets, err := loadLatestTargets(repoDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return readListedReleases(repoDir, targets.Signed.Targets)
}

func readListedReleases(repoDir string, targets map[string]*metadata.TargetFiles) ([]listedRelease, error) {
	listed := make([]listedRelease, 0, len(targets))
	for _, path := range sortedTargetPaths(targets) {
		target, manifest, _, err := unwrapTargetFromRepo(repoDir, path, targets[path])
		if err != nil {
			return nil, err
		}
		listed = append(listed, listedRelease{digest: target.Digest(), manifest: manifest})
	}
	return listed, nil
}

func strandedByRevoking(digest release.Digest, listed []listedRelease, next release.RevocationList) []listedRelease {
	revoked := slices.IndexFunc(listed, func(r listedRelease) bool { return r.digest == digest })
	if revoked < 0 {
		return nil
	}
	revokedEarlier := func(d release.Digest) bool { return d != digest && next.IsRevoked(d) }
	var stranded []listedRelease
	for _, installed := range listed {
		if !installed.isOlderOnChannelOf(listed[revoked]) {
			continue
		}
		after := reachableFrom(installed, listed, next.IsRevoked)
		for _, r := range reachableFrom(installed, listed, revokedEarlier) {
			if r.digest != digest && !slices.ContainsFunc(after, r.isOrIsReplacedBy) {
				stranded = append(stranded, r)
			}
		}
	}
	return uniqueInOrder(stranded)
}

func reachableFrom(installed listedRelease, listed []listedRelease, isRevoked func(release.Digest) bool) []listedRelease {
	newer := slices.DeleteFunc(slices.Clone(listed), func(r listedRelease) bool { return !installed.isOlderOnChannelOf(r) })
	return extendPath([]listedRelease{installed}, newer, isRevoked)[1:]
}

func uniqueInOrder(releases []listedRelease) []listedRelease {
	slices.SortFunc(releases, bySequence)
	return slices.CompactFunc(releases, func(a, b listedRelease) bool { return a.digest == b.digest })
}

func bySequence(a, b listedRelease) int {
	return cmp.Compare(a.manifest.Sequence, b.manifest.Sequence)
}

func (r listedRelease) isOlderOnChannelOf(other listedRelease) bool {
	return r.manifest.Channel == other.manifest.Channel && r.manifest.Sequence < other.manifest.Sequence
}

func (r listedRelease) isOrIsReplacedBy(reachable listedRelease) bool {
	newer := r.isOlderOnChannelOf(reachable) &&
		releasetrust.VersionMeets(reachable.manifest.Version, r.manifest.Version)
	return reachable.digest == r.digest || newer
}

func releasesWithPath(listed []listedRelease, isRevoked func(release.Digest) bool) []listedRelease {
	return extendPath(nil, listed, isRevoked)
}

func extendPath(reached, listed []listedRelease, isRevoked func(release.Digest) bool) []listedRelease {
	for _, r := range slices.SortedFunc(slices.Values(listed), bySequence) {
		if !isRevoked(r.digest) && hasPath(r.manifest, reached) {
			reached = append(reached, r)
		}
	}
	return reached
}

func hasPath(manifest release.Manifest, reached []listedRelease) bool {
	return !releasetrust.NeedsEarlierRelease(manifest) || slices.ContainsFunc(reached, func(r listedRelease) bool {
		return r.manifest.Channel == manifest.Channel && releasetrust.LeadsTo(r.manifest.Version, r.manifest.Sequence, manifest)
	})
}

func joinReleases(releases []listedRelease) string {
	names := make([]string, 0, len(releases))
	for _, r := range releases {
		names = append(names, r.String())
	}
	return strings.Join(names, ", ")
}
