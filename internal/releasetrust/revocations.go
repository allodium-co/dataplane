package releasetrust

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"github.com/allodium-co/contract/release"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

var listedRevocationList = snapshotListedFile{
	metaKey:  RevocationsPath,
	name:     revocationListRole,
	maxBytes: maxRevocationBytes,
	reason:   ReasonInvalidRevocationList,
}

func RevocationListPath(listVersion int64) string {
	return fmt.Sprintf("metadata/%d.%s", listVersion, RevocationsPath)
}

func loadRevocationList(ctx context.Context, repo Repository, tc trustContext, vreq validatedRequest) (release.RevocationList, error) {
	list, err := fetchListedRevocationList(ctx, repo, tc.root, tc.snapshot)
	if err != nil {
		return release.RevocationList{}, err
	}
	if err := list.CheckFresh(vreq.now); err != nil {
		return release.RevocationList{}, refuse(ReasonStale, "revocation list is expired", err)
	}
	if err := checkRevocationsVersion(list, max(vreq.floor.Revocations, vreq.carried.Revocations)); err != nil {
		return release.RevocationList{}, err
	}
	if err := checkRevocationsUpdate(list, vreq.state.RevocationList); err != nil {
		return release.RevocationList{}, err
	}
	return list, nil
}

func fetchListedRevocationList(
	ctx context.Context,
	repo Repository,
	root *metadata.Metadata[metadata.RootType],
	snapshot *metadata.Metadata[metadata.SnapshotType],
) (release.RevocationList, error) {
	entry, err := revocationListEntry(snapshot)
	if err != nil {
		return release.RevocationList{}, err
	}
	raw, err := repo.Fetch(ctx, RevocationListPath(entry.Version), maxRevocationBytes)
	if err != nil {
		return release.RevocationList{}, classifyRevocationFetchError(err)
	}
	if err := listedRevocationList.checkBytes(raw, entry); err != nil {
		return release.RevocationList{}, err
	}
	list, err := ParseAndVerifyRevocationList(raw, root)
	if err != nil {
		return release.RevocationList{}, refuse(ReasonInvalidRevocationList, "verify revocation list", err)
	}
	if list.Version != entry.Version {
		return release.RevocationList{}, refuse(ReasonInvalidRevocationList, fmt.Sprintf("revocation list version %d does not match snapshot entry version %d", list.Version, entry.Version), nil)
	}
	return list, nil
}

func revocationListEntry(snapshot *metadata.Metadata[metadata.SnapshotType]) (*metadata.MetaFiles, error) {
	entry, err := listedRevocationList.entry(snapshot)
	if err != nil {
		return nil, err
	}
	if entry.Version < 1 {
		return nil, refuse(ReasonInvalidRevocationList, fmt.Sprintf("%s version %d must be at least 1", RevocationsPath, entry.Version), nil)
	}
	return entry, listedRevocationList.checkEntry(entry)
}

func checkRevocationsUpdate(list release.RevocationList, prev *release.RevocationList) error {
	if prev == nil {
		return nil
	}
	if err := list.CheckUpdate(*prev); err != nil {
		return refuse(ReasonInvalidRevocationList, "revocation list replay or conflict", err)
	}
	return nil
}

func classifyRevocationFetchError(err error) error {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errResponseTooLarge) {
		return refuse(ReasonInvalidRevocationList, "revocation list missing or oversized", err)
	}
	return refuse(ReasonRepositoryUnavailable, "fetch revocation list", err)
}
