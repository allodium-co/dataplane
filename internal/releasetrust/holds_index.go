package releasetrust

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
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
	if err := checkHoldsIndexBytes(raw, meta); err != nil {
		return HoldsIndex{}, err
	}
	idx, err := ParseHoldsIndex(raw)
	if err != nil {
		return HoldsIndex{}, refuse(ReasonInvalidHoldsIndex, "holds index content is invalid", err)
	}
	return idx, nil
}

func holdsIndexMeta(snapshot *metadata.Metadata[metadata.SnapshotType]) (*metadata.MetaFiles, error) {
	if snapshot == nil || snapshot.Signed.Meta[HoldsIndexMetaKey] == nil {
		return nil, refuse(ReasonInvalidHoldsIndex, "snapshot does not list "+HoldsIndexMetaKey, nil)
	}
	meta := snapshot.Signed.Meta[HoldsIndexMetaKey]
	if meta.Version != snapshot.Signed.Version {
		return nil, refuse(ReasonInvalidHoldsIndex, fmt.Sprintf("%s version %d does not match snapshot version %d", HoldsIndexMetaKey, meta.Version, snapshot.Signed.Version), nil)
	}
	if meta.Length <= 0 || meta.Length > maxHoldsIndexBytes {
		return nil, refuse(ReasonInvalidHoldsIndex, fmt.Sprintf("%s length %d must be within 1..%d", HoldsIndexMetaKey, meta.Length, maxHoldsIndexBytes), nil)
	}
	if len(meta.Hashes[release.HashSHA256]) != sha256.Size {
		return nil, refuse(ReasonInvalidHoldsIndex, "snapshot lists "+HoldsIndexMetaKey+" without a sha256 hash", nil)
	}
	return meta, nil
}

func classifyHoldsIndexFetchError(err error) error {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errResponseTooLarge) {
		return refuse(ReasonInvalidHoldsIndex, "holds index listed in snapshot is missing or oversized", err)
	}
	return refuse(ReasonRepositoryUnavailable, "fetch holds index", err)
}

func checkHoldsIndexBytes(raw []byte, meta *metadata.MetaFiles) error {
	if int64(len(raw)) != meta.Length {
		return refuse(ReasonInvalidHoldsIndex, fmt.Sprintf("holds index length %d does not match snapshot length %d", len(raw), meta.Length), nil)
	}
	sum := sha256.Sum256(raw)
	if subtle.ConstantTimeCompare(sum[:], meta.Hashes[release.HashSHA256]) != 1 {
		return refuse(ReasonInvalidHoldsIndex, "holds index bytes do not match snapshot sha256", nil)
	}
	return nil
}
