package releasetrust

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

const (
	MaxHoldDuration  = 7 * 24 * time.Hour
	MaxHoldClockSkew = 5 * time.Minute
)

type Hold struct {
	Schema   int            `json:"schema"`
	Digest   release.Digest `json:"digest"`
	Reason   string         `json:"reason"`
	IssuedAt string         `json:"issued_at"`
	Expires  string         `json:"expires"`
}

func HoldPath(d release.Digest) (string, error) {
	if !d.Valid() {
		return "", fmt.Errorf("invalid hold digest %q", d)
	}
	return "holds/" + d.Hex() + ".json", nil
}

func ParseHold(raw []byte) (Hold, error) {
	var h Hold
	if err := decodeStrict(raw, &h); err != nil {
		return Hold{}, err
	}
	if err := h.Validate(); err != nil {
		return Hold{}, err
	}
	return h, nil
}

func (h Hold) Validate() error {
	_, _, err := h.validateWindow()
	return err
}

func (h Hold) validateWindow() (time.Time, time.Time, error) {
	if h.Schema != release.CurrentSchemaVersion {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: got %d, supported %d", release.ErrUnsupportedSchema, h.Schema, release.CurrentSchemaVersion)
	}
	if !h.Digest.Valid() {
		return time.Time{}, time.Time{}, fmt.Errorf("hold digest %q must be sha256:<64 lowercase hex>", h.Digest)
	}
	if strings.TrimSpace(h.Reason) == "" {
		return time.Time{}, time.Time{}, errors.New("hold reason is required")
	}
	return parseHoldWindow(h.IssuedAt, h.Expires)
}

func parseHoldWindow(issuedRaw, expiresRaw string) (time.Time, time.Time, error) {
	issuedAt, err := time.Parse(time.RFC3339, issuedRaw)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("hold issued_at %q must be RFC 3339: %w", issuedRaw, err)
	}
	expiresAt, err := time.Parse(time.RFC3339, expiresRaw)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("hold expires %q must be RFC 3339: %w", expiresRaw, err)
	}
	if !expiresAt.After(issuedAt) {
		return time.Time{}, time.Time{}, errors.New("hold expires must be after issued_at")
	}
	if expiresAt.Sub(issuedAt) > MaxHoldDuration {
		return time.Time{}, time.Time{}, errors.New("hold duration exceeds maximum 7 days")
	}
	return issuedAt, expiresAt, nil
}

func (h Hold) IsActive(now time.Time) (bool, error) {
	issuedAt, expiresAt, err := h.validateWindow()
	if err != nil {
		return false, err
	}
	if issuedAt.After(now.Add(MaxHoldClockSkew)) {
		return false, nil
	}
	return now.Before(expiresAt), nil
}

func SignHold(h Hold, signer signature.Signer) ([]byte, error) {
	if err := h.Validate(); err != nil {
		return nil, err
	}
	return SignEnvelope(h, signer)
}

func VerifyHold(raw []byte, expected release.Digest, root *metadata.Metadata[metadata.RootType], now time.Time) (*Hold, bool) {
	if root == nil || !expected.Valid() {
		return nil, false
	}
	env, hold, ok := parseActiveHold(raw, expected, now)
	if !ok {
		return nil, false
	}
	allowed := holdAllowedKeyIDs(root)
	if err := VerifyEnvelopeSignatures(env.Signed, env.Signatures, root.Signed.Keys, allowed, 1); err != nil {
		return nil, false
	}
	return &hold, true
}

func parseActiveHold(raw []byte, expected release.Digest, now time.Time) (SignedEnvelope, Hold, bool) {
	env, err := ParseSignedEnvelope(raw)
	if err != nil {
		return SignedEnvelope{}, Hold{}, false
	}
	hold, err := ParseHold(env.Signed)
	if err != nil || hold.Digest != expected {
		return SignedEnvelope{}, Hold{}, false
	}
	active, err := hold.IsActive(now)
	if err != nil || !active {
		return SignedEnvelope{}, Hold{}, false
	}
	return env, hold, true
}

func holdAllowedKeyIDs(root *metadata.Metadata[metadata.RootType]) []string {
	var ids []string
	for _, roleName := range []string{metadata.TARGETS, metadata.ROOT} {
		role := root.Signed.Roles[roleName]
		if role == nil {
			continue
		}
		for _, id := range role.KeyIDs {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}
