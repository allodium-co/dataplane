package releasecli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"

	"github.com/allodium-co/contract/release"
)

const (
	CurrentHoldsIndexSchemaVersion = 1
	HoldsIndexMetaKey              = "holds-index.json"
)

type HoldsIndex struct {
	Schema int                               `json:"schema"`
	Holds  map[release.Digest]release.Digest `json:"holds"`
}

type verifiedHoldEntry struct {
	hold   Hold
	rawSum release.Digest
}

func holdsIndexPath(repoDir string, version int64) string {
	return filepath.Join(metadataDir(repoDir), fmt.Sprintf("%d.%s", version, HoldsIndexMetaKey))
}

func (idx HoldsIndex) Validate() error {
	if idx.Schema != CurrentHoldsIndexSchemaVersion {
		return fmt.Errorf("%w: unsupported holds index schema %d", ErrInvalidHoldsIndex, idx.Schema)
	}
	if idx.Holds == nil {
		return fmt.Errorf("%w: holds map is required", ErrInvalidHoldsIndex)
	}
	for manifestDigest, holdDigest := range idx.Holds {
		if err := validateHoldsIndexEntry(manifestDigest, holdDigest); err != nil {
			return err
		}
	}
	return nil
}

func validateHoldsIndexEntry(manifestDigest, holdDigest release.Digest) error {
	if !manifestDigest.Valid() {
		return fmt.Errorf("%w: invalid manifest digest %q", ErrInvalidHoldsIndex, manifestDigest)
	}
	if !holdDigest.Valid() {
		return fmt.Errorf("%w: invalid hold file digest %q for %s", ErrInvalidHoldsIndex, holdDigest, manifestDigest)
	}
	return nil
}

func EncodeHoldsIndex(idx HoldsIndex) ([]byte, error) {
	if err := idx.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(idx)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal: %w", ErrInvalidHoldsIndex, err)
	}
	return raw, nil
}

func ParseHoldsIndex(raw []byte) (HoldsIndex, error) {
	if err := checkNoDuplicateJSONKeys(raw); err != nil {
		return HoldsIndex{}, fmt.Errorf("%w: %w", ErrInvalidHoldsIndex, err)
	}
	if err := checkTopLevelHoldsIndexKeys(raw); err != nil {
		return HoldsIndex{}, fmt.Errorf("%w: %w", ErrInvalidHoldsIndex, err)
	}
	var idx HoldsIndex
	if err := decodeStrictJSON(raw, &idx); err != nil {
		return HoldsIndex{}, fmt.Errorf("%w: %w", ErrInvalidHoldsIndex, err)
	}
	if err := idx.Validate(); err != nil {
		return HoldsIndex{}, err
	}
	return idx, nil
}

func checkTopLevelHoldsIndexKeys(raw []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	for k := range fields {
		if k != "schema" && k != "holds" {
			return fmt.Errorf("unknown field %q", k)
		}
	}
	return nil
}

func buildHoldsIndex(entries []verifiedHoldEntry) HoldsIndex {
	holds := make(map[release.Digest]release.Digest, len(entries))
	for _, entry := range entries {
		holds[entry.hold.Digest] = entry.rawSum
	}
	return HoldsIndex{
		Schema: CurrentHoldsIndexSchemaVersion,
		Holds:  holds,
	}
}

func matchHoldsIndex(idx HoldsIndex, active []verifiedHoldEntry) error {
	activeByDigest := make(map[release.Digest]release.Digest, len(active))
	for _, entry := range active {
		activeByDigest[entry.hold.Digest] = entry.rawSum
	}
	if err := checkIndexedHoldsPresent(idx.Holds, activeByDigest); err != nil {
		return err
	}
	return checkActiveHoldsIndexed(idx.Holds, active)
}

func checkIndexedHoldsPresent(indexed, active map[release.Digest]release.Digest) error {
	for manifestDigest, wantHoldDigest := range indexed {
		gotHoldDigest, ok := active[manifestDigest]
		if !ok {
			return fmt.Errorf("%w: indexed hold for %s is missing or expired", ErrInvalidHoldsIndex, manifestDigest)
		}
		if gotHoldDigest != wantHoldDigest {
			return fmt.Errorf("%w: hold %s digest mismatch: got %s, want %s", ErrInvalidHoldsIndex, manifestDigest, gotHoldDigest, wantHoldDigest)
		}
	}
	return nil
}

func checkActiveHoldsIndexed(indexed map[release.Digest]release.Digest, active []verifiedHoldEntry) error {
	for _, entry := range active {
		if _, ok := indexed[entry.hold.Digest]; !ok {
			return fmt.Errorf("%w: active hold %s is not listed in snapshot holds index", ErrInvalidHoldsIndex, entry.hold.Digest)
		}
	}
	return nil
}

func checkNoDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := checkJSONValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("trailing data after JSON value")
	}
	return nil
}

func checkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('{'):
		return checkJSONObject(dec)
	case json.Delim('['):
		return checkJSONArray(dec)
	default:
		return nil
	}
}

func checkJSONObject(dec *json.Decoder) error {
	seen := make(map[string]struct{})
	for dec.More() {
		if err := checkJSONObjectEntry(dec, seen); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

func checkJSONObjectEntry(dec *json.Decoder, seen map[string]struct{}) error {
	keyTok, err := dec.Token()
	if err != nil {
		return err
	}
	key, ok := keyTok.(string)
	if !ok {
		return fmt.Errorf("expected object key string")
	}
	if _, dup := seen[key]; dup {
		return fmt.Errorf("duplicate JSON key %q", key)
	}
	seen[key] = struct{}{}
	return checkJSONValue(dec)
}

func checkJSONArray(dec *json.Decoder) error {
	for dec.More() {
		if err := checkJSONValue(dec); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}
