package releasetrust

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"github.com/allodium-co/contract/release"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

const (
	HoldsIndexMetaKey              = "holds-index.json"
	CurrentHoldsIndexSchemaVersion = 1
)

var listedHoldsIndex = snapshotListedFile{
	metaKey:  HoldsIndexMetaKey,
	name:     "holds index",
	maxBytes: maxHoldsIndexBytes,
	reason:   ReasonInvalidHoldsIndex,
}

type HoldsIndex struct {
	Schema int                               `json:"schema"`
	Holds  map[release.Digest]release.Digest `json:"holds"`
}

func HoldsIndexPath(snapshotVersion int64) string {
	return fmt.Sprintf("metadata/%d.%s", snapshotVersion, HoldsIndexMetaKey)
}

func (idx HoldsIndex) Validate() error {
	if idx.Schema != CurrentHoldsIndexSchemaVersion {
		return fmt.Errorf("unsupported holds index schema %d", idx.Schema)
	}
	if idx.Holds == nil {
		return errors.New("holds index must carry a holds map")
	}
	for manifestDigest, holdFileDigest := range idx.Holds {
		if !manifestDigest.Valid() || !holdFileDigest.Valid() {
			return fmt.Errorf("holds index entry %q: %q is not a pair of sha256 digests", manifestDigest, holdFileDigest)
		}
	}
	return nil
}

func ParseHoldsIndex(raw []byte) (HoldsIndex, error) {
	var idx HoldsIndex
	if err := decodeStrict(raw, &idx); err != nil {
		return HoldsIndex{}, err
	}
	if err := idx.Validate(); err != nil {
		return HoldsIndex{}, err
	}
	return idx, nil
}

func loadHoldsIndex(ctx context.Context, repo Repository, snapshot *metadata.Metadata[metadata.SnapshotType]) (HoldsIndex, error) {
	meta, err := holdsIndexMeta(snapshot)
	if err != nil {
		return HoldsIndex{}, err
	}
	raw, err := repo.Fetch(ctx, HoldsIndexPath(meta.Version), maxHoldsIndexBytes)
	if err != nil {
		return HoldsIndex{}, classifyHoldsIndexFetchError(err)
	}
	if err := listedHoldsIndex.checkBytes(raw, meta); err != nil {
		return HoldsIndex{}, err
	}
	idx, err := ParseHoldsIndex(raw)
	if err != nil {
		return HoldsIndex{}, refuse(ReasonInvalidHoldsIndex, "holds index content is invalid", err)
	}
	return idx, nil
}

func holdsIndexMeta(snapshot *metadata.Metadata[metadata.SnapshotType]) (*metadata.MetaFiles, error) {
	meta, err := listedHoldsIndex.entry(snapshot)
	if err != nil {
		return nil, err
	}
	if meta.Version != snapshot.Signed.Version {
		return nil, refuse(ReasonInvalidHoldsIndex, fmt.Sprintf("%s version %d does not match snapshot version %d", HoldsIndexMetaKey, meta.Version, snapshot.Signed.Version), nil)
	}
	return meta, listedHoldsIndex.checkEntry(meta)
}

func classifyHoldsIndexFetchError(err error) error {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrResponseTooLarge) {
		return refuse(ReasonInvalidHoldsIndex, "holds index listed in snapshot is missing or oversized", err)
	}
	return refuse(ReasonRepositoryUnavailable, "fetch holds index", err)
}
