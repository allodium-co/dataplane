package releasetrust

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"

	"github.com/allodium-co/contract/release"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

type snapshotListedFile struct {
	metaKey  string
	name     string
	maxBytes int64
	reason   Reason
}

func (f snapshotListedFile) entry(snapshot *metadata.Metadata[metadata.SnapshotType]) (*metadata.MetaFiles, error) {
	if snapshot == nil || snapshot.Signed.Meta[f.metaKey] == nil {
		return nil, refuse(f.reason, "snapshot does not list "+f.metaKey, nil)
	}
	return snapshot.Signed.Meta[f.metaKey], nil
}

func (f snapshotListedFile) checkEntry(entry *metadata.MetaFiles) error {
	if entry.Length <= 0 || entry.Length > f.maxBytes {
		return refuse(f.reason, fmt.Sprintf("%s length %d must be within 1..%d", f.metaKey, entry.Length, f.maxBytes), nil)
	}
	if len(entry.Hashes[release.HashSHA256]) != sha256.Size {
		return refuse(f.reason, "snapshot lists "+f.metaKey+" without a sha256 hash", nil)
	}
	return nil
}

func (f snapshotListedFile) checkBytes(raw []byte, entry *metadata.MetaFiles) error {
	if int64(len(raw)) != entry.Length {
		return refuse(f.reason, fmt.Sprintf("%s length %d does not match snapshot length %d", f.name, len(raw), entry.Length), nil)
	}
	sum := sha256.Sum256(raw)
	if subtle.ConstantTimeCompare(sum[:], entry.Hashes[release.HashSHA256]) != 1 {
		return refuse(f.reason, f.name+" bytes do not match snapshot sha256", nil)
	}
	return nil
}
