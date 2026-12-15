package releaseverifier

import (
	"context"
	"maps"
	"slices"

	"github.com/allodium-co/contract/release"
)

func (v *Verifier) verifiedReleaseOf(ctx context.Context, promotion verifiedReleasePromotion) (VerifiedRelease, bool, error) {
	images := make(map[string][]string)
	if err := v.mergeVerifiedAllowDigests(ctx, images, promotion); err != nil {
		return VerifiedRelease{}, false, err
	}
	return VerifiedRelease{Sequence: promotion.manifest.Sequence, Images: images}, len(images) > 0, nil
}

func (v *Verifier) verifiedReleases(
	ctx context.Context,
	current map[string]VerifiedRelease,
	promotions []verifiedReleasePromotion,
) (map[string]VerifiedRelease, error) {
	releases := maps.Clone(current)
	if releases == nil {
		releases = make(map[string]VerifiedRelease)
	}
	for _, promotion := range slices.Concat(v.installed, promotions) {
		verified, promoted, err := v.verifiedReleaseOf(ctx, promotion)
		if err != nil {
			return nil, err
		}
		if promoted {
			releases[string(promotion.digest)] = verified
		}
	}
	v.dropRevokedAndReplaced(releases)
	return releases, nil
}

func (v *Verifier) dropRevokedAndReplaced(releases map[string]VerifiedRelease) {
	installedSequence := v.installedSequence()
	maps.DeleteFunc(releases, func(digest string, verified VerifiedRelease) bool {
		return v.revocations.IsRevoked(release.Digest(digest)) || verified.Sequence < installedSequence
	})
}

func (v *Verifier) installedSequence() int64 {
	var sequence int64
	for _, installed := range v.installed {
		sequence = max(sequence, installed.manifest.Sequence)
	}
	return sequence
}

func verifiedImages(releases map[string]VerifiedRelease) map[string][]string {
	images := make(map[string][]string)
	for _, verified := range releases {
		mergeImages(images, verified.Images)
	}
	return images
}

func mergeImages(into, from map[string][]string) {
	for key, digests := range from {
		for _, digest := range digests {
			into[key] = addUniqueDigest(into[key], digest)
		}
	}
}

func equalVerifiedReleases(a, b map[string]VerifiedRelease) bool {
	return maps.EqualFunc(a, b, func(x, y VerifiedRelease) bool {
		return x.Sequence == y.Sequence && maps.EqualFunc(x.Images, y.Images, slices.Equal)
	})
}
