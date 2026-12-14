package releasetrust

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"golang.org/x/crypto/ssh"
	sigsumcrypto "sigsum.org/sigsum-go/pkg/crypto"
	"sigsum.org/sigsum-go/pkg/merkle"
	"sigsum.org/sigsum-go/pkg/proof"
	sigsumtypes "sigsum.org/sigsum-go/pkg/types"
)

type unitKey struct {
	signer signature.Signer
	tufKey *metadata.Key
	keyID  string
}

type unitSigsum struct {
	submitPub    sigsumcrypto.PublicKey
	submitSigner sigsumcrypto.Signer
	logPub       sigsumcrypto.PublicKey
	logSigner    sigsumcrypto.Signer
	witnessPub   sigsumcrypto.PublicKey
	witnessSign  sigsumcrypto.Signer
}

type unitRepo struct {
	t           *testing.T
	now         time.Time
	rootKeys    []unitKey
	targetKeys  []unitKey
	snapKey     unitKey
	tsKey       unitKey
	sigsum      unitSigsum
	consistent  bool
	embedSigsum bool
	tgtThresh   int
	rootVersion int64
	snapVersion int64
	tsVersion   int64
	tgtVersion  int64
	pinnedRoot  []byte
	files       map[string][]byte
	targets     map[string]*metadata.TargetFiles
	listedHolds map[release.Digest]release.Digest
}

func makeECDSAKey(t *testing.T, curve elliptic.Curve, h crypto.Hash) unitKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := signature.LoadECDSASigner(priv, h)
	if err != nil {
		t.Fatal(err)
	}
	tufKey, err := metadata.KeyFromPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	id, err := tufKey.ID()
	if err != nil {
		t.Fatal(err)
	}
	return unitKey{signer: signer, tufKey: tufKey, keyID: id}
}

func makeEd25519Key(t *testing.T) unitKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := signature.LoadED25519Signer(priv)
	if err != nil {
		t.Fatal(err)
	}
	tufKey, err := metadata.KeyFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	id, err := tufKey.ID()
	if err != nil {
		t.Fatal(err)
	}
	return unitKey{signer: signer, tufKey: tufKey, keyID: id}
}

func makeRSAKey(t *testing.T) unitKey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := signature.LoadRSAPSSSigner(priv, crypto.SHA256, &rsa.PSSOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	tufKey, err := metadata.KeyFromPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	id, err := tufKey.ID()
	if err != nil {
		t.Fatal(err)
	}
	return unitKey{signer: signer, tufKey: tufKey, keyID: id}
}

func makeSigsum(t *testing.T) unitSigsum {
	t.Helper()
	sp, ss, err := sigsumcrypto.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	lp, ls, err := sigsumcrypto.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	wp, ws, err := sigsumcrypto.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return unitSigsum{
		submitPub:    sp,
		submitSigner: ss,
		logPub:       lp,
		logSigner:    ls,
		witnessPub:   wp,
		witnessSign:  ws,
	}
}

func (s unitSigsum) cfg() SigsumConfig {
	return SigsumConfig{
		Policy:     fmt.Sprintf("log %x\nwitness w1 %x\nquorum w1\n", s.logPub[:], s.witnessPub[:]),
		SubmitKeys: []string{fmt.Sprintf("%x", s.submitPub[:])},
	}
}

func (s unitSigsum) prove(t *testing.T, raw []byte) []byte {
	t.Helper()
	msg := sigsumcrypto.HashBytes(raw)
	checksum := sigsumcrypto.HashBytes(msg[:])
	sig, err := sigsumtypes.SignLeafChecksum(s.submitSigner, &checksum)
	if err != nil {
		t.Fatal(err)
	}
	leaf := sigsumtypes.Leaf{Checksum: checksum, Signature: sig, KeyHash: s.submitPub.Hash()}
	sibling := sigsumcrypto.HashBytes([]byte("unit-sibling"))
	lh := leaf.ToHash()
	rootHash := merkle.HashInteriorNode(&sibling, &lh)
	th := sigsumtypes.TreeHead{Size: 2, RootHash: rootHash}
	sth, err := th.Sign(s.logSigner)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := th.Cosign(s.witnessSign, sigsumtypes.SigsumCheckpointOrigin(&s.logPub), 1797163200)
	if err != nil {
		t.Fatal(err)
	}
	sp := proof.SigsumProof{
		LogKeyHash: s.logPub.Hash(),
		Leaf:       proof.NewShortLeaf(&leaf),
		TreeHead: sigsumtypes.CosignedTreeHead{
			SignedTreeHead: sth,
			Cosignatures:   map[sigsumcrypto.Hash]sigsumtypes.Cosignature{s.witnessPub.Hash(): cs},
		},
		Inclusion: sigsumtypes.InclusionProof{LeafIndex: 1, Path: []sigsumcrypto.Hash{sibling}},
	}
	var buf bytes.Buffer
	if err := sp.ToASCII(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newUnitRepo(t *testing.T, now time.Time) *unitRepo {
	t.Helper()
	r := &unitRepo{
		t:           t,
		now:         now.UTC().Truncate(time.Second),
		rootKeys:    []unitKey{makeECDSAKey(t, elliptic.P256(), crypto.SHA256), makeECDSAKey(t, elliptic.P256(), crypto.SHA256), makeECDSAKey(t, elliptic.P256(), crypto.SHA256)},
		targetKeys:  []unitKey{makeECDSAKey(t, elliptic.P256(), crypto.SHA256), makeECDSAKey(t, elliptic.P256(), crypto.SHA256), makeECDSAKey(t, elliptic.P256(), crypto.SHA256)},
		snapKey:     makeEd25519Key(t),
		tsKey:       makeEd25519Key(t),
		sigsum:      makeSigsum(t),
		consistent:  true,
		embedSigsum: true,
		tgtThresh:   2,
		files:       make(map[string][]byte),
		targets:     make(map[string]*metadata.TargetFiles),
		listedHolds: make(map[release.Digest]release.Digest),
	}
	r.writeRoot(1, r.now.Add(365*24*time.Hour), r.rootKeys[:2])
	r.pinnedRoot = append([]byte(nil), r.files["metadata/1.root.json"]...)
	r.writeRevocations(release.RevocationList{
		Schema:  release.CurrentSchemaVersion,
		Version: 1,
		Expires: r.now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
		Revoked: []release.Revocation{},
	}, r.rootKeys[:2])
	return r
}

func (r *unitRepo) writeRoot(version int64, exp time.Time, signers []unitKey) {
	r.t.Helper()
	root := metadata.Root(exp)
	root.Signed.Version = version
	root.Signed.ConsistentSnapshot = r.consistent
	for _, k := range r.rootKeys {
		if err := root.Signed.AddKey(k.tufKey, metadata.ROOT); err != nil {
			r.t.Fatal(err)
		}
	}
	root.Signed.Roles[metadata.ROOT].Threshold = 2
	for _, k := range r.targetKeys {
		if err := root.Signed.AddKey(k.tufKey, metadata.TARGETS); err != nil {
			r.t.Fatal(err)
		}
	}
	root.Signed.Roles[metadata.TARGETS].Threshold = r.tgtThresh
	if err := root.Signed.AddKey(r.snapKey.tufKey, metadata.SNAPSHOT); err != nil {
		r.t.Fatal(err)
	}
	if err := root.Signed.AddKey(r.tsKey.tufKey, metadata.TIMESTAMP); err != nil {
		r.t.Fatal(err)
	}
	if r.embedSigsum {
		root.Signed.UnrecognizedFields = map[string]any{RootSigsumExtensionKey: r.sigsum.cfg()}
	}
	for _, k := range signers {
		if _, err := root.Sign(k.signer); err != nil {
			r.t.Fatal(err)
		}
	}
	raw, err := root.ToBytes(false)
	if err != nil {
		r.t.Fatal(err)
	}
	r.rootVersion = version
	r.files[fmt.Sprintf("metadata/%d.root.json", version)] = raw
}

func (r *unitRepo) writeRevocations(rl release.RevocationList, signers []unitKey) {
	r.t.Helper()
	s := make([]signature.Signer, len(signers))
	for i, k := range signers {
		s[i] = k.signer
	}
	raw, err := SignRevocationList(rl, s...)
	if err != nil {
		r.t.Fatal(err)
	}
	r.files[RevocationsPath] = raw
}

func unitManifest(ch release.Channel, version string, seq int64, kind release.Kind) release.Manifest {
	return release.Manifest{
		Schema:   release.CurrentSchemaVersion,
		Version:  version,
		Sequence: seq,
		Channel:  ch,
		Kind:     kind,
		Source:   release.Source{Repo: "allodium-co/dataplane", Tag: "v" + version, Commit: strings.Repeat("b", 40)},
		Requires: release.Requirements{Updater: 1},
		Components: []release.Component{{
			Name:      "agent",
			Module:    release.ModuleBase,
			Namespace: "compute",
			Images: []release.Image{{
				Name:   "allodium-agent",
				Digest: release.Digest("sha256:" + strings.Repeat("3", 64)),
				Origin: release.OriginFirstParty,
			}},
		}},
	}
}

func (r *unitRepo) publish(m release.Manifest, setProofField bool) release.Target {
	r.t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		r.t.Fatal(err)
	}
	tgt, err := release.WrapTarget(raw)
	if err != nil {
		r.t.Fatal(err)
	}
	proofPath, err := release.SigsumProofPath(m.Channel, m.Version)
	if err != nil {
		r.t.Fatal(err)
	}
	if setProofField {
		tgt.Custom.SigsumProof = proofPath
	}
	customBytes, err := json.Marshal(tgt.Custom)
	if err != nil {
		r.t.Fatal(err)
	}
	rawCustom := json.RawMessage(customBytes)
	hBytes, err := hex.DecodeString(tgt.Hashes[release.HashSHA256])
	if err != nil {
		r.t.Fatal(err)
	}
	r.targets[tgt.Path] = &metadata.TargetFiles{
		Length: tgt.Length,
		Hashes: metadata.Hashes{release.HashSHA256: hBytes},
		Custom: &rawCustom,
	}
	remote := tgt.Path
	if r.consistent {
		idx := strings.LastIndex(tgt.Path, "/")
		remote = tgt.Path[:idx+1] + tgt.Hashes[release.HashSHA256] + "." + tgt.Path[idx+1:]
	}
	r.files["targets/"+remote] = raw
	r.files["targets/"+proofPath] = r.sigsum.prove(r.t, raw)
	r.resignOnline(r.targetKeys[:2])
	return tgt
}

func (r *unitRepo) resignOnline(targetSigners []unitKey) {
	r.t.Helper()
	r.tgtVersion++
	tgts := metadata.Targets(r.now.Add(180 * 24 * time.Hour))
	tgts.Signed.Version = r.tgtVersion
	for p, tf := range r.targets {
		tgts.Signed.Targets[p] = tf
	}
	for _, k := range targetSigners {
		if _, err := tgts.Sign(k.signer); err != nil {
			r.t.Fatal(err)
		}
	}
	tgtRaw, err := tgts.ToBytes(false)
	if err != nil {
		r.t.Fatal(err)
	}
	if r.consistent {
		r.files[fmt.Sprintf("metadata/%d.targets.json", r.tgtVersion)] = tgtRaw
	} else {
		r.files["metadata/targets.json"] = tgtRaw
	}

	r.snapVersion++
	snap := metadata.Snapshot(r.now.Add(30 * 24 * time.Hour))
	snap.Signed.Version = r.snapVersion
	snap.Signed.Meta["targets.json"] = metadata.MetaFile(r.tgtVersion)
	r.writeHoldsIndex(snap)
	if _, err := snap.Sign(r.snapKey.signer); err != nil {
		r.t.Fatal(err)
	}
	snapRaw, err := snap.ToBytes(false)
	if err != nil {
		r.t.Fatal(err)
	}
	if r.consistent {
		r.files[fmt.Sprintf("metadata/%d.snapshot.json", r.snapVersion)] = snapRaw
	} else {
		r.files["metadata/snapshot.json"] = snapRaw
	}

	r.tsVersion++
	ts := metadata.Timestamp(r.now.Add(7 * 24 * time.Hour))
	ts.Signed.Version = r.tsVersion
	ts.Signed.Meta["snapshot.json"] = metadata.MetaFile(r.snapVersion)
	if _, err := ts.Sign(r.tsKey.signer); err != nil {
		r.t.Fatal(err)
	}
	tsRaw, err := ts.ToBytes(false)
	if err != nil {
		r.t.Fatal(err)
	}
	r.files["metadata/timestamp.json"] = tsRaw
}

func (r *unitRepo) writeHoldsIndex(snap *metadata.Metadata[metadata.SnapshotType]) {
	r.t.Helper()
	raw, err := json.Marshal(HoldsIndex{Schema: CurrentHoldsIndexSchemaVersion, Holds: r.listedHolds})
	if err != nil {
		r.t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	snap.Signed.Meta[HoldsIndexMetaKey] = &metadata.MetaFiles{
		Version: snap.Signed.Version,
		Length:  int64(len(raw)),
		Hashes:  metadata.Hashes{release.HashSHA256: sum[:]},
	}
	r.files[HoldsIndexPath(snap.Signed.Version)] = raw
}

func (r *unitRepo) placeListedHold(d release.Digest, raw []byte) {
	r.t.Helper()
	p, err := HoldPath(d)
	if err != nil {
		r.t.Fatal(err)
	}
	r.files[p] = raw
	r.listedHolds[d] = release.DigestBytes(raw)
	r.resignOnline(r.targetKeys[:2])
}

func (r *unitRepo) fsRepo() Repository {
	m := make(fstest.MapFS, len(r.files))
	for k, v := range r.files {
		m[k] = &fstest.MapFile{Data: append([]byte(nil), v...)}
	}
	return NewFSRepository(m)
}

func TestRefusalErrorFormattingAndHelpers(t *testing.T) {
	cause := errors.New("boom")
	cases := []struct {
		err  *RefusalError
		want string
	}{
		{&RefusalError{Reason: ReasonStale, Detail: "expired", Cause: cause}, "release refused (stale): expired: boom"},
		{&RefusalError{Reason: ReasonHeld, Detail: "soak pause"}, "release refused (held): soak pause"},
		{&RefusalError{Reason: ReasonTampered, Cause: cause}, "release refused (tampered): boom"},
		{&RefusalError{Reason: ReasonRollback}, "release refused (rollback)"},
	}
	for _, tc := range cases {
		if got := tc.err.Error(); got != tc.want {
			t.Errorf("Error() = %q, want %q", got, tc.want)
		}
		if tc.err.Unwrap() != tc.err.Cause {
			t.Errorf("Unwrap() mismatch")
		}
	}
	if reason, ok := ReasonOf(cases[0].err); !ok || reason != ReasonStale {
		t.Fatalf("ReasonOf = (%q, %v)", reason, ok)
	}
	if !IsStale(cases[0].err) || IsStale(cases[1].err) || IsStale(cause) {
		t.Fatalf("IsStale helper returned wrong result")
	}
	if _, ok := ReasonOf(cause); ok {
		t.Fatalf("ReasonOf should be false for non-refusal error")
	}
}

func TestStrictJSONDecoderRejectsMalformedAndAmbiguousInput(t *testing.T) {
	type sample struct {
		Name  string          `json:"name"`
		Items []string        `json:"items,omitempty"`
		Extra map[string]int  `json:"extra,omitempty"`
		Raw   json.RawMessage `json:"raw,omitempty"`
		Skip  string          `json:"-"`
		hide  string
	}
	_ = sample{hide: "x"}

	var okVal sample
	if err := decodeStrict([]byte(`{"name":"a","items":["x"],"extra":{"k":1},"raw":{"any":true}}`), &okVal); err != nil {
		t.Fatalf("valid strict json failed: %v", err)
	}

	badInputs := []struct {
		name string
		raw  string
		want error
	}{
		{"empty", "", release.ErrInvalidJSON},
		{"array", `["a"]`, release.ErrInvalidJSON},
		{"duplicate key", `{"name":"a","name":"b"}`, release.ErrDuplicateKey},
		{"case folded key", `{"Name":"a"}`, release.ErrUnknownField},
		{"unknown key", `{"name":"a","other":1}`, release.ErrUnknownField},
		{"trailing json", `{"name":"a"}{"name":"b"}`, release.ErrInvalidJSON},
		{"truncated object", `{"name":`, release.ErrInvalidJSON},
		{"truncated array", `{"name":"a","items":[`, release.ErrInvalidJSON},
		{"bad type", `{"name":123}`, release.ErrInvalidJSON},
		{"nested dup in raw", `{"name":"a","raw":{"k":1,"k":2}}`, release.ErrDuplicateKey},
	}
	for _, tc := range badInputs {
		var dst sample
		err := decodeStrict([]byte(tc.raw), &dst)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestEnvelopeSigningVerificationAndKeyTypes(t *testing.T) {
	p256 := makeECDSAKey(t, elliptic.P256(), crypto.SHA256)
	p384 := makeECDSAKey(t, elliptic.P384(), crypto.SHA384)
	ed := makeEd25519Key(t)
	rsaKey := makeRSAKey(t)

	if _, err := SignEnvelope(map[string]any{"ok": true}); err == nil {
		t.Fatal("expected error with zero signers")
	}

	payload := map[string]any{"version": 1}
	raw, err := SignEnvelope(payload, p256.signer, p256.signer, p384.signer, ed.signer, rsaKey.signer)
	if err != nil {
		t.Fatalf("SignEnvelope: %v", err)
	}
	env, err := ParseSignedEnvelope(raw)
	if err != nil {
		t.Fatalf("ParseSignedEnvelope: %v", err)
	}
	if len(env.Signatures) != 4 {
		t.Fatalf("expected deduplicated 4 signatures, got %d", len(env.Signatures))
	}

	keys := map[string]*metadata.Key{
		p256.keyID:   p256.tufKey,
		p384.keyID:   p384.tufKey,
		ed.keyID:     ed.tufKey,
		rsaKey.keyID: rsaKey.tufKey,
	}
	allowed := []string{p256.keyID, p384.keyID, ed.keyID, rsaKey.keyID}
	if err := VerifyEnvelopeSignatures(env.Signed, env.Signatures, keys, allowed, 4); err != nil {
		t.Fatalf("VerifyEnvelopeSignatures 4-of-4: %v", err)
	}
	if err := VerifyEnvelopeSignatures(env.Signed, env.Signatures, keys, allowed, 5); err == nil {
		t.Fatal("expected threshold failure for 5")
	}
	if err := VerifyEnvelopeSignatures(env.Signed, env.Signatures, keys, nil, 1); err == nil {
		t.Fatal("expected error for empty allowed keys")
	}
	if err := VerifyEnvelopeSignatures(env.Signed, env.Signatures, map[string]*metadata.Key{}, allowed, 1); err == nil {
		t.Fatal("expected error when key missing from map")
	}

	dupSigs := []EnvelopeSignature{env.Signatures[0], env.Signatures[0]}
	if err := VerifyEnvelopeSignatures(env.Signed, dupSigs, keys, allowed, 1); !errors.Is(err, release.ErrDuplicateKey) {
		t.Fatalf("expected duplicate keyid error, got %v", err)
	}
	if _, err := ParseSignedEnvelope([]byte(`{"signed":{},"signatures":[{"keyid":"","sig":"aa"}]}`)); err == nil {
		t.Fatal("expected empty keyid error")
	}
	if _, err := ParseSignedEnvelope([]byte(`{"signatures":[]}`)); err == nil {
		t.Fatal("expected missing signed payload error")
	}

	tamperedSig := append([]byte(nil), env.Signatures[0].Signature...)
	tamperedSig[0] ^= 0xff
	if err := VerifyEnvelopeSignatures(env.Signed, []EnvelopeSignature{{KeyID: p256.keyID, Signature: tamperedSig}}, keys, []string{p256.keyID}, 1); err == nil {
		t.Fatal("expected verification failure on tampered signature")
	}

	if _, err := ParseAndVerifyRevocationList(raw, nil); err == nil {
		t.Fatal("expected error for nil root")
	}
	emptyRoot := metadata.Root()
	delete(emptyRoot.Signed.Roles, metadata.ROOT)
	if _, err := ParseAndVerifyRevocationList(raw, emptyRoot); err == nil {
		t.Fatal("expected error for missing root role")
	}
	if _, err := SignRevocationList(release.RevocationList{}, p256.signer); err == nil {
		t.Fatal("expected validation error for empty revocation list")
	}

	aliasKey := &metadata.Key{
		Type:   metadata.KeyTypeECDSA_SHA2_P256_COMPAT,
		Scheme: p256.tufKey.Scheme,
		Value:  p256.tufKey.Value,
	}
	aliasID, err := aliasKey.ID()
	if err != nil {
		t.Fatal(err)
	}
	if aliasID == p256.keyID {
		t.Fatal("expected distinct key IDs for ecdsa vs ecdsa-sha2-nistp256 alias")
	}
	aliasKeys := map[string]*metadata.Key{
		p256.keyID: p256.tufKey,
		aliasID:    aliasKey,
	}
	aliasSigs := []EnvelopeSignature{
		env.Signatures[0],
		{KeyID: aliasID, Signature: env.Signatures[0].Signature},
	}
	if err := VerifyEnvelopeSignatures(env.Signed, aliasSigs, aliasKeys, []string{p256.keyID, aliasID}, 2); err == nil {
		t.Fatal("aliased key IDs for the same underlying public key must not satisfy threshold 2")
	}
}

func TestHoldValidationSigningAndVerification(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	validDigest := release.Digest("sha256:" + strings.Repeat("a", 64))

	if p, err := HoldPath(validDigest); err != nil || p != "holds/"+strings.Repeat("a", 64)+".json" {
		t.Fatalf("HoldPath = (%q, %v)", p, err)
	}
	if _, err := HoldPath("bad"); err == nil {
		t.Fatal("expected HoldPath error for invalid digest")
	}

	valid := Hold{
		Schema:   release.CurrentSchemaVersion,
		Digest:   validDigest,
		Reason:   "soak pause",
		IssuedAt: now.Add(-time.Hour).Format(time.RFC3339),
		Expires:  now.Add(time.Hour).Format(time.RFC3339),
	}
	if active, err := valid.IsActive(now); err != nil || !active {
		t.Fatalf("expected active hold, got (%v, %v)", active, err)
	}
	if active, err := valid.IsActive(now.Add(2 * time.Hour)); err != nil || active {
		t.Fatalf("expected expired hold, got (%v, %v)", active, err)
	}

	badHolds := []Hold{
		{Schema: 99, Digest: validDigest, Reason: "x", IssuedAt: valid.IssuedAt, Expires: valid.Expires},
		{Schema: 1, Digest: "bad", Reason: "x", IssuedAt: valid.IssuedAt, Expires: valid.Expires},
		{Schema: 1, Digest: validDigest, Reason: "  ", IssuedAt: valid.IssuedAt, Expires: valid.Expires},
		{Schema: 1, Digest: validDigest, Reason: "x", IssuedAt: "bad", Expires: valid.Expires},
		{Schema: 1, Digest: validDigest, Reason: "x", IssuedAt: valid.IssuedAt, Expires: "bad"},
		{Schema: 1, Digest: validDigest, Reason: "x", IssuedAt: valid.Expires, Expires: valid.IssuedAt},
	}
	for i, bh := range badHolds {
		if err := bh.Validate(); err == nil {
			t.Errorf("badHolds[%d] unexpectedly validated", i)
		}
		if _, err := bh.IsActive(now); err == nil {
			t.Errorf("badHolds[%d].IsActive unexpectedly succeeded", i)
		}
		if _, err := SignHold(bh, makeEd25519Key(t).signer); err == nil {
			t.Errorf("badHolds[%d] SignHold unexpectedly succeeded", i)
		}
	}

	if _, err := ParseHold([]byte(`{"schema":1,"schema":1}`)); !errors.Is(err, release.ErrDuplicateKey) {
		t.Fatalf("expected duplicate key error, got %v", err)
	}
	if _, ok := VerifyHold([]byte(`{}`), validDigest, nil, now); ok {
		t.Fatal("nil root should not verify hold")
	}
	repo := newUnitRepo(t, now)
	root, err := metadata.Root().FromBytes(repo.pinnedRoot)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := VerifyHold([]byte(`not json`), validDigest, root, now); ok {
		t.Fatal("malformed envelope should not verify hold")
	}
	signedHold, err := SignHold(valid, repo.targetKeys[0].signer)
	if err != nil {
		t.Fatal(err)
	}
	otherDigest := release.Digest("sha256:" + strings.Repeat("b", 64))
	if _, ok := VerifyHold(signedHold, otherDigest, root, now); ok {
		t.Fatal("hold for another digest must not match")
	}
	if h, ok := VerifyHold(signedHold, validDigest, root, now); !ok || h.Reason != valid.Reason {
		t.Fatalf("expected valid hold, got (%+v, %v)", h, ok)
	}
}

func TestHoldDurationCapAndFutureIssuedSkew(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	validDigest := release.Digest("sha256:" + strings.Repeat("c", 64))
	repo := newUnitRepo(t, now)
	root, err := metadata.Root().FromBytes(repo.pinnedRoot)
	if err != nil {
		t.Fatal(err)
	}

	maxHold := Hold{
		Schema:   release.CurrentSchemaVersion,
		Digest:   validDigest,
		Reason:   "seven day cap",
		IssuedAt: now.Format(time.RFC3339),
		Expires:  now.Add(MaxHoldDuration).Format(time.RFC3339),
	}
	if err := maxHold.Validate(); err != nil {
		t.Fatalf("7-day hold should validate: %v", err)
	}
	if active, err := maxHold.IsActive(now); err != nil || !active {
		t.Fatalf("7-day hold IsActive = (%v, %v), want (true, nil)", active, err)
	}
	rawMax, err := json.Marshal(maxHold)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseHold(rawMax); err != nil {
		t.Fatalf("ParseHold 7-day hold failed: %v", err)
	}
	signedMax, err := SignHold(maxHold, repo.targetKeys[0].signer)
	if err != nil {
		t.Fatalf("SignHold 7-day hold failed: %v", err)
	}
	if h, ok := VerifyHold(signedMax, validDigest, root, now); !ok || h == nil {
		t.Fatalf("VerifyHold 7-day hold = (%v, %v), want valid", h, ok)
	}

	tooLong := Hold{
		Schema:   release.CurrentSchemaVersion,
		Digest:   validDigest,
		Reason:   "exceeds cap",
		IssuedAt: now.Format(time.RFC3339),
		Expires:  now.Add(MaxHoldDuration + time.Second).Format(time.RFC3339),
	}
	if err := tooLong.Validate(); err == nil {
		t.Fatal("expected 7d+1s hold Validate error")
	}
	if _, err := tooLong.IsActive(now); err == nil {
		t.Fatal("expected 7d+1s hold IsActive error")
	}
	rawTooLong, err := json.Marshal(tooLong)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseHold(rawTooLong); err == nil {
		t.Fatal("expected 7d+1s hold ParseHold error")
	}
	if _, err := SignHold(tooLong, repo.targetKeys[0].signer); err == nil {
		t.Fatal("expected 7d+1s hold SignHold error")
	}
	signedTooLong, err := SignEnvelope(tooLong, repo.targetKeys[0].signer)
	if err != nil {
		t.Fatal(err)
	}
	if h, ok := VerifyHold(signedTooLong, validDigest, root, now); ok || h != nil {
		t.Fatalf("VerifyHold 7d+1s hold = (%v, %v), want (nil, false)", h, ok)
	}

	skewOK := Hold{
		Schema:   release.CurrentSchemaVersion,
		Digest:   validDigest,
		Reason:   "within skew",
		IssuedAt: now.Add(MaxHoldClockSkew).Format(time.RFC3339),
		Expires:  now.Add(MaxHoldClockSkew + time.Hour).Format(time.RFC3339),
	}
	if active, err := skewOK.IsActive(now); err != nil || !active {
		t.Fatalf("issued_at=now+5m IsActive = (%v, %v), want (true, nil)", active, err)
	}
	signedSkewOK, err := SignHold(skewOK, repo.targetKeys[0].signer)
	if err != nil {
		t.Fatal(err)
	}
	if h, ok := VerifyHold(signedSkewOK, validDigest, root, now); !ok || h == nil {
		t.Fatalf("VerifyHold issued_at=now+5m = (%v, %v), want valid", h, ok)
	}

	skewFuture := Hold{
		Schema:   release.CurrentSchemaVersion,
		Digest:   validDigest,
		Reason:   "beyond skew",
		IssuedAt: now.Add(MaxHoldClockSkew + time.Second).Format(time.RFC3339),
		Expires:  now.Add(MaxHoldClockSkew + time.Hour).Format(time.RFC3339),
	}
	if active, err := skewFuture.IsActive(now); err != nil || active {
		t.Fatalf("issued_at=now+5m+1s IsActive = (%v, %v), want (false, nil)", active, err)
	}
	signedSkewFuture, err := SignHold(skewFuture, repo.targetKeys[0].signer)
	if err != nil {
		t.Fatal(err)
	}
	if h, ok := VerifyHold(signedSkewFuture, validDigest, root, now); ok || h != nil {
		t.Fatalf("VerifyHold issued_at=now+5m+1s = (%v, %v), want (nil, false)", h, ok)
	}
}

func TestSigsumParsingAndOpenSSHSubmitKey(t *testing.T) {
	ss := makeSigsum(t)
	sshPub, err := ssh.NewPublicKey(ed25519.PublicKey(ss.submitPub[:]))
	if err != nil {
		t.Fatal(err)
	}
	sshLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	cfg := SigsumConfig{
		Policy:     ss.cfg().Policy,
		SubmitKeys: []string{sshLine},
	}
	pol, keys, err := ParseSigsumConfig(cfg)
	if err != nil || pol == nil || len(keys) != 1 {
		t.Fatalf("ParseSigsumConfig openssh: pol=%v keys=%d err=%v", pol, len(keys), err)
	}

	proofBytes := ss.prove(t, []byte("hello"))
	if err := VerifySigsumProof([]byte("hello"), proofBytes, pol, keys); err != nil {
		t.Fatalf("VerifySigsumProof: %v", err)
	}
	if err := VerifySigsumProof([]byte("tampered"), proofBytes, pol, keys); err == nil {
		t.Fatal("expected proof failure for tampered bytes")
	}
	if err := VerifySigsumProof([]byte("hello"), []byte("bad proof"), pol, keys); err == nil {
		t.Fatal("expected parse error for bad proof")
	}
	if err := VerifySigsumProof([]byte("hello"), proofBytes, nil, keys); err == nil {
		t.Fatal("expected error for nil policy")
	}

	badConfigs := []SigsumConfig{
		{Policy: "", SubmitKeys: []string{sshLine}},
		{Policy: "not a valid policy", SubmitKeys: []string{sshLine}},
		{Policy: cfg.Policy, SubmitKeys: nil},
		{Policy: cfg.Policy, SubmitKeys: []string{""}},
		{Policy: cfg.Policy, SubmitKeys: []string{strings.Repeat("z", 64)}},
		{Policy: cfg.Policy, SubmitKeys: []string{"ssh-ed25519 invalid"}},
	}
	for i, bc := range badConfigs {
		if _, _, err := ParseSigsumConfig(bc); err == nil {
			t.Errorf("badConfigs[%d] unexpectedly succeeded", i)
		}
	}

	if _, found, err := ExtractRootSigsumConfig(nil); found || err != nil {
		t.Fatalf("nil root should return not found, got (%v, %v)", found, err)
	}
	badRoot := metadata.Root()
	badRoot.Signed.UnrecognizedFields = map[string]any{RootSigsumExtensionKey: map[string]any{"unknown": 1}}
	if _, found, err := ExtractRootSigsumConfig(badRoot); !found || err == nil {
		t.Fatalf("expected invalid root sigsum extension error, got (%v, %v)", found, err)
	}
}

type failingRepo struct {
	err error
}

func (f failingRepo) Fetch(context.Context, string, int64) ([]byte, error) {
	return nil, f.err
}

func TestRepositoryHTTPFSAndHelpers(t *testing.T) {
	if _, err := NewHTTPRepository("ftp://example.com", nil); err == nil {
		t.Fatal("expected invalid scheme error")
	}
	if _, err := NewHTTPRepository("https://", nil); err == nil {
		t.Fatal("expected empty host error")
	}
	if _, err := NewHTTPRepository("https://example.com?q=1", nil); err == nil {
		t.Fatal("expected query rejection in base URL")
	}
	if _, err := NewHTTPRepository("https://example.com#frag", nil); err == nil {
		t.Fatal("expected fragment rejection in base URL")
	}
	if _, err := NewHTTPRepository("https://example.com", nil); err != nil {
		t.Fatalf("valid URL failed: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/ok.txt":
			_, _ = w.Write([]byte("12345"))
		case "/err":
			http.Error(w, "boom", http.StatusInternalServerError)
		default:
			http.NotFound(w, req)
		}
	}))
	defer srv.Close()

	httpRepo, err := NewHTTPRepository(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if data, err := httpRepo.Fetch(context.Background(), "ok.txt", 10); err != nil || string(data) != "12345" {
		t.Fatalf("http ok fetch = (%q, %v)", string(data), err)
	}
	if _, err := httpRepo.Fetch(context.Background(), "ok.txt", 3); !errors.Is(err, errResponseTooLarge) {
		t.Fatalf("expected size limit error, got %v", err)
	}
	if _, err := httpRepo.Fetch(context.Background(), "missing.txt", 10); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected fs.ErrNotExist on 404, got %v", err)
	}
	if _, err := httpRepo.Fetch(context.Background(), "err", 10); !errors.Is(err, errRepositoryFetch) {
		t.Fatalf("expected fetch error on 500, got %v", err)
	}
	if _, err := httpRepo.Fetch(context.Background(), "../escape", 10); err == nil {
		t.Fatal("expected traversal rejection")
	}
	for _, bad := range []string{"a?q=1", "a#frag", "%2e%2e/x", "a\x00b"} {
		if _, err := httpRepo.Fetch(context.Background(), bad, 10); err == nil {
			t.Errorf("expected path smuggling rejection for %q", bad)
		}
	}

	fsRepo := NewFSRepository(fstest.MapFS{"a/b.txt": {Data: []byte("abc")}})
	if data, err := fsRepo.Fetch(context.Background(), "a/b.txt", 10); err != nil || string(data) != "abc" {
		t.Fatalf("fs ok fetch = (%q, %v)", string(data), err)
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fsRepo.Fetch(canceledCtx, "a/b.txt", 10); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context canceled, got %v", err)
	}
	if _, err := fsRepo.Fetch(context.Background(), "bad path", 10); err == nil {
		t.Fatal("expected whitespace path rejection")
	}
	if _, err := readBounded(strings.NewReader("x"), 0); err == nil {
		t.Fatal("expected positive maxBytes check")
	}
	if _, err := readBounded(strings.NewReader("x"), math.MaxInt64); err == nil {
		t.Fatal("expected MaxInt64 overflow check")
	}

	store := newMemoryMetadataStore()
	if _, err := store.Load(canceledCtx, metadata.ROOT); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled store load, got %v", err)
	}
	if err := store.Persist(canceledCtx, metadata.ROOT, []byte("x")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled store persist, got %v", err)
	}
	if err := store.Persist(context.Background(), metadata.ROOT, []byte("root")); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Load(context.Background(), metadata.ROOT); err != nil || string(got) != "root" {
		t.Fatalf("store roundtrip = (%q, %v)", string(got), err)
	}

	rf := &repoFetcher{repo: fsRepo}
	if _, err := rf.DownloadFile("https://wrong.local/metadata/timestamp.json", 10, 0); !errors.Is(err, errRepositoryFetch) {
		t.Fatalf("expected unexpected URL error, got %v", err)
	}
	if got := metadataRoleFromFilename("2.targets.json"); got != "targets" {
		t.Fatalf("metadataRoleFromFilename = %q", got)
	}
	if got := metadataRoleFromFilename("notjson"); got != "" {
		t.Fatalf("metadataRoleFromFilename non-json = %q", got)
	}
	if err := translateFetchError("u", errResponseTooLarge); !errors.Is(err, &metadata.ErrDownloadLengthMismatch{}) {
		t.Fatalf("expected ErrDownloadLengthMismatch, got %v", err)
	}
}

func TestVerifierEdgeCasesAndErrorPaths(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	if _, err := Verify(context.Background(), nil, Request{}); err == nil {
		t.Fatal("expected nil repo error")
	}
	if _, err := Verify(context.Background(), failingRepo{err: io.EOF}, Request{}); !errors.Is(err, &RefusalError{}) {
		var r *RefusalError
		if !errors.As(err, &r) || r.Reason != ReasonBrokenRootChain {
			t.Fatalf("expected broken root chain for empty pinned root, got %v", err)
		}
	}
	if _, err := Verify(context.Background(), failingRepo{err: io.EOF}, Request{PinnedRoot: []byte("{}"), Channel: "bad"}); !errors.Is(err, release.ErrUnknownChannel) {
		t.Fatalf("expected unknown channel error, got %v", err)
	}
	if _, err := Verify(context.Background(), failingRepo{err: io.EOF}, Request{PinnedRoot: []byte("{}"), Channel: release.ChannelStable, MinSequence: -1}); err == nil {
		t.Fatal("expected negative min sequence error")
	}
	if _, err := Verify(context.Background(), failingRepo{err: io.EOF}, Request{PinnedRoot: []byte("{}"), Channel: release.ChannelStable, RunningUpdater: -1}); err == nil {
		t.Fatal("expected negative updater error")
	}

	t.Run("pinned sigsum fallback and explicit target path and non-consistent snapshots", func(t *testing.T) {
		repo := newUnitRepo(t, now)
		repo.consistent = false
		repo.embedSigsum = false
		repo.writeRoot(1, now.Add(365*24*time.Hour), repo.rootKeys[:2])
		repo.pinnedRoot = append([]byte(nil), repo.files["metadata/1.root.json"]...)
		tgt := repo.publish(unitManifest(release.ChannelBeta, "1.4.0-beta.1", 5, release.KindFeature), false)

		cfg := repo.sigsum.cfg()
		res, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelBeta,
			TargetPath: tgt.Path,
			Sigsum:     &cfg,
			Now:        func() time.Time { return now },
		})
		if err != nil || res.Manifest.Version != "1.4.0-beta.1" {
			t.Fatalf("expected explicit beta release to verify, got (%+v, %v)", res.Manifest.Version, err)
		}

		_, err = Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelStable,
			TargetPath: tgt.Path,
			Sigsum:     &cfg,
			Now:        func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonInvalidManifest {
			t.Fatalf("expected channel mismatch invalid manifest, got %v", err)
		}

		_, err = Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelBeta,
			TargetPath: "releases/beta/9.9.9.json",
			Sigsum:     &cfg,
			Now:        func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonNoRelease {
			t.Fatalf("expected ReasonNoRelease for missing explicit target, got %v", err)
		}

		_, err = Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelBeta,
			Now:        func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonInvalidLogProof {
			t.Fatalf("expected ReasonInvalidLogProof when no sigsum configured, got %v", err)
		}
	})

	t.Run("root targets threshold governs without hard-coded constant", func(t *testing.T) {
		repo := newUnitRepo(t, now)
		repo.targetKeys = repo.targetKeys[:1]
		repo.tgtThresh = 1
		repo.writeRoot(1, now.Add(365*24*time.Hour), repo.rootKeys[:2])
		repo.pinnedRoot = append([]byte(nil), repo.files["metadata/1.root.json"]...)
		repo.publish(unitManifest(release.ChannelStable, "1.0.0", 1, release.KindFeature), true)
		repo.resignOnline(repo.targetKeys[:1])

		res, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelStable,
			Now:        func() time.Time { return now },
		})
		if err != nil || res.Manifest.Version != "1.0.0" {
			t.Fatalf("expected 1-of-1 targets root to verify, got (%q, %v)", res.Manifest.Version, err)
		}

		repo.resignOnline(nil)
		_, err = Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelStable,
			Now:        func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonInsufficientSignatures {
			t.Fatalf("expected ReasonInsufficientSignatures when fewer signatures than root threshold, got %v", err)
		}
	})

	t.Run("log proof warn mode without policy keys and invalid mode", func(t *testing.T) {
		if _, err := (SigsumConfig{Mode: "bogus"}).EffectiveMode(); err == nil {
			t.Fatal("expected error for unknown log proof mode")
		}
		rs, err := parseResolvedSigsum(SigsumConfig{Mode: LogProofWarn})
		if err != nil || rs.mode != LogProofWarn || rs.policy != nil {
			t.Fatalf("expected bare warn mode to parse, got (%+v, %v)", rs, err)
		}
		if _, err := handleLogProofFailure(refuse(ReasonRepositoryUnavailable, "net", nil), LogProofWarn); err == nil {
			t.Fatal("transport failure must not be downgraded to warning")
		}
	})

	t.Run("missing revocation list and bad sigsum proof and repository error", func(t *testing.T) {
		repo := newUnitRepo(t, now)
		tgt := repo.publish(unitManifest(release.ChannelStable, "1.0.0", 1, release.KindFeature), true)

		noRev := newUnitRepo(t, now)
		noRev.pinnedRoot = repo.pinnedRoot
		for k, v := range repo.files {
			noRev.files[k] = append([]byte(nil), v...)
		}
		delete(noRev.files, RevocationsPath)
		_, err := Verify(context.Background(), noRev.fsRepo(), Request{
			PinnedRoot: noRev.pinnedRoot,
			Channel:    release.ChannelStable,
			Now:        func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonInvalidRevocationList {
			t.Fatalf("expected ReasonInvalidRevocationList when revocations missing, got %v", err)
		}

		badProof := newUnitRepo(t, now)
		badProof.pinnedRoot = repo.pinnedRoot
		for k, v := range repo.files {
			badProof.files[k] = append([]byte(nil), v...)
		}
		badProof.files["targets/"+tgt.Custom.SigsumProof] = []byte("corrupt proof")
		_, err = Verify(context.Background(), badProof.fsRepo(), Request{
			PinnedRoot: badProof.pinnedRoot,
			Channel:    release.ChannelStable,
			Now:        func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonInvalidLogProof {
			t.Fatalf("expected ReasonInvalidLogProof for corrupt proof, got %v", err)
		}

		_, err = Verify(context.Background(), failingRepo{err: fmt.Errorf("%w: offline", errRepositoryFetch)}, Request{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelStable,
			Now:        func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonRepositoryUnavailable {
			t.Fatalf("expected ReasonRepositoryUnavailable on network failure, got %v", err)
		}
	})

	t.Run("conflicting digest at same sequence and newer pinned root overrides stale state root", func(t *testing.T) {
		repo := newUnitRepo(t, now)
		repo.publish(unitManifest(release.ChannelStable, "1.0.0", 5, release.KindFeature), true)
		_, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelStable,
			State: State{
				LastSeenSequence: 5,
				LastSeenDigest:   release.Digest("sha256:" + strings.Repeat("f", 64)),
			},
			Now: func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonRollback {
			t.Fatalf("expected ReasonRollback on conflicting digest at same sequence, got %v", err)
		}

		oldRoot := append([]byte(nil), repo.pinnedRoot...)
		repo.writeRoot(2, now.Add(365*24*time.Hour), repo.rootKeys[:2])
		newerPinned := repo.files["metadata/2.root.json"]
		res, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot: newerPinned,
			Channel:    release.ChannelStable,
			State:      State{Root: oldRoot},
			Now:        func() time.Time { return now },
		})
		if err != nil || res.RootVersion != 2 {
			t.Fatalf("expected newer pinned root to supersede older cached root, got (v=%d, %v)", res.RootVersion, err)
		}
	})

	t.Run("no releases on channel and duplicate sequence rejected", func(t *testing.T) {
		repo := newUnitRepo(t, now)
		repo.publish(unitManifest(release.ChannelBeta, "1.0.0-beta.1", 1, release.KindFeature), true)
		_, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelStable,
			Now:        func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonNoRelease {
			t.Fatalf("expected ReasonNoRelease on empty channel, got %v", err)
		}

		dupRepo := newUnitRepo(t, now)
		dupRepo.publish(unitManifest(release.ChannelStable, "1.0.0", 1, release.KindFeature), true)
		dupRepo.publish(unitManifest(release.ChannelStable, "1.0.1", 1, release.KindFeature), true)
		_, err = Verify(context.Background(), dupRepo.fsRepo(), Request{
			PinnedRoot: dupRepo.pinnedRoot,
			Channel:    release.ChannelStable,
			Now:        func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonInvalidManifest {
			t.Fatalf("expected ReasonInvalidManifest on duplicate sequence, got %v", err)
		}
	})

	t.Run("revocation recovery, security transition, holds, and fetch classifications", func(t *testing.T) {
		repo := newUnitRepo(t, now)
		m1 := unitManifest(release.ChannelStable, "1.4.0", 10, release.KindFeature)
		t1 := repo.publish(m1, true)
		res1, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelStable,
			Now:        func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("initial verify: %v", err)
		}

		mSecGood := unitManifest(release.ChannelStable, "1.4.1", 11, release.KindSecurity)
		repo.publish(mSecGood, true)
		secState := res1.State
		secState.InstalledManifest = &res1.Manifest
		if _, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelStable,
			State:      secState,
			Now:        func() time.Time { return now },
		}); err != nil {
			t.Fatalf("valid security patch should pass: %v", err)
		}

		mSecBad := unitManifest(release.ChannelStable, "1.4.2", 12, release.KindSecurity)
		mSecBad.Requires.CRDRevision = 1
		repo.publish(mSecBad, true)
		if _, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelStable,
			State:      secState,
			Now:        func() time.Time { return now },
		}); !errors.Is(err, release.ErrInvalidSecurityRelease) {
			t.Fatalf("expected invalid security release error, got %v", err)
		}

		holdPath, err := HoldPath(t1.Digest())
		if err != nil {
			t.Fatal(err)
		}
		holdDoc, err := SignHold(Hold{
			Schema:   release.CurrentSchemaVersion,
			Digest:   t1.Digest(),
			Reason:   "pause",
			IssuedAt: now.Add(-time.Hour).Format(time.RFC3339),
			Expires:  now.Add(time.Hour).Format(time.RFC3339),
		}, repo.targetKeys[0].signer)
		if err != nil {
			t.Fatal(err)
		}
		rootMeta, err := metadata.Root().FromBytes(repo.pinnedRoot)
		if err != nil {
			t.Fatal(err)
		}
		emptyIndex := HoldsIndex{Schema: CurrentHoldsIndexSchemaVersion, Holds: map[release.Digest]release.Digest{}}
		holdFS := NewFSRepository(fstest.MapFS{holdPath: {Data: holdDoc}})
		if err := checkHold(context.Background(), holdFS, t1.Digest(), rootMeta, emptyIndex, now); err == nil {
			t.Fatal("expected ReasonHeld from checkHold")
		}
		bigHoldFS := NewFSRepository(fstest.MapFS{holdPath: {Data: bytes.Repeat([]byte("a"), maxHoldBytes+10)}})
		if reason, _ := ReasonOf(checkHold(context.Background(), bigHoldFS, t1.Digest(), rootMeta, emptyIndex, now)); reason != ReasonHeld {
			t.Fatalf("oversized unlisted hold must refuse as held, got %q", reason)
		}
		if reason, _ := ReasonOf(checkHold(context.Background(), failingRepo{err: errRepositoryFetch}, t1.Digest(), rootMeta, emptyIndex, now)); reason != ReasonRepositoryUnavailable {
			t.Fatalf("expected unavailable error when hold fetch fails, got %q", reason)
		}
		if err := checkHold(context.Background(), holdFS, "bad-digest", rootMeta, emptyIndex, now); err == nil {
			t.Fatal("expected invalid digest error in checkHold")
		}

		revList := release.RevocationList{
			Schema:  release.CurrentSchemaVersion,
			Version: 2,
			Expires: now.Add(time.Hour).Format(time.RFC3339),
			Revoked: []release.Revocation{{
				Digest:                 t1.Digest(),
				MinReplacementSequence: 15,
				Reason:                 "compromised",
				RevokedAt:              now.Format(time.RFC3339),
			}},
		}
		revState := State{LastSeenSequence: 999, LastSeenDigest: t1.Digest()}
		if err := checkRevocationRecoverySequence(14, revList.Revoked[0], revList, 1, revState); err == nil {
			t.Fatal("expected rollback refusal below min_replacement_sequence")
		}
		if err := checkRevocationRecoverySequence(15, revList.Revoked[0], revList, 1, revState); err != nil {
			t.Fatalf("expected recovery allowed at min_replacement_sequence: %v", err)
		}

		if r, _ := ReasonOf(classifyTargetFetchError(errResponseTooLarge)); r != ReasonTampered {
			t.Fatalf("oversized target should be tampered, got %q", r)
		}
		if r, _ := ReasonOf(classifyTargetFetchError(fs.ErrNotExist)); r != ReasonTampered {
			t.Fatalf("missing signed target should be tampered, got %q", r)
		}
		if r, _ := ReasonOf(classifyTargetFetchError(errRepositoryFetch)); r != ReasonRepositoryUnavailable {
			t.Fatalf("transport target error should be unavailable, got %q", r)
		}
		if r, _ := ReasonOf(classifyProofFetchError(fs.ErrNotExist)); r != ReasonMissingLogProof {
			t.Fatalf("missing proof should be missing_log_proof, got %q", r)
		}
		if r, _ := ReasonOf(classifyProofFetchError(errResponseTooLarge)); r != ReasonInvalidLogProof {
			t.Fatalf("oversized proof should be invalid_log_proof, got %q", r)
		}
		if r, _ := ReasonOf(classifyProofFetchError(errRepositoryFetch)); r != ReasonRepositoryUnavailable {
			t.Fatalf("transport proof error should be unavailable, got %q", r)
		}

		mFuture := unitManifest(release.ChannelStable, "2.0.0", 20, release.KindFeature)
		mFuture.Requires.Updater = 2
		rawFuture, err := json.Marshal(mFuture)
		if err != nil {
			t.Fatal(err)
		}
		tFuture, err := release.WrapTarget(rawFuture)
		if err != nil {
			t.Fatal(err)
		}
		vreq := validatedRequest{runningUpdater: 1}
		if _, err := unwrapManifest(tFuture, rawFuture, vreq, false); !errors.Is(err, release.ErrUpdaterTooOld) {
			t.Fatalf("expected ErrUpdaterTooOld from unwrapManifest, got %v", err)
		}
		if _, err := unwrapManifest(t1, []byte(`{"bad":`), vreq, false); err == nil {
			t.Fatal("expected invalid manifest error from unwrapManifest")
		}
		mMismatch := unitManifest(release.ChannelStable, "1.4.0", 11, release.KindFeature)
		rawMismatch, err := json.Marshal(mMismatch)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := unwrapManifest(t1, rawMismatch, vreq, false); !errors.Is(err, release.ErrTargetMismatch) {
			t.Fatalf("expected ErrTargetMismatch from unwrapManifest, got %v", err)
		}

		oversizedCand := targetCandidate{
			path:   t1.Path,
			target: t1,
			tuf:    &metadata.TargetFiles{Length: maxManifestBytes + 1},
		}
		if _, _, err := fetchAndVerifyManifest(context.Background(), repo.fsRepo(), rootMeta, oversizedCand, vreq, false); err == nil {
			t.Fatal("expected refusal when signed target length exceeds maxManifestBytes")
		} else if r, _ := ReasonOf(err); r != ReasonInvalidManifest {
			t.Fatalf("expected ReasonInvalidManifest for oversized target length, got %q", r)
		}
	})

	t.Run("failing signer returns error from SignEnvelope", func(t *testing.T) {
		if _, err := SignEnvelope(map[string]any{"a": 1}, badSigner{}); err == nil {
			t.Fatal("expected error from failing signer")
		}
		if _, err := SignEnvelope(map[string]any{"a": 1}, badSigSigner{k: makeEd25519Key(t)}); err == nil {
			t.Fatal("expected self-verify failure from badSigSigner")
		}
	})
}

type badSigner struct{}

func (badSigner) PublicKey(...signature.PublicKeyOption) (crypto.PublicKey, error) {
	return nil, errors.New("no key")
}

func (badSigner) SignMessage(io.Reader, ...signature.SignOption) ([]byte, error) {
	return nil, errors.New("cannot sign")
}

type badSigSigner struct {
	k unitKey
}

func (b badSigSigner) PublicKey(opts ...signature.PublicKeyOption) (crypto.PublicKey, error) {
	return b.k.signer.PublicKey(opts...)
}

func (badSigSigner) SignMessage(io.Reader, ...signature.SignOption) ([]byte, error) {
	return bytes.Repeat([]byte{0x42}, ed25519.SignatureSize), nil
}

func TestSemVerParsingComparisonAndSameMinor(t *testing.T) {
	validCases := []struct {
		raw  string
		want SemVer
	}{
		{"0.0.0", SemVer{Major: 0, Minor: 0, Patch: 0}},
		{"1.4.2", SemVer{Major: 1, Minor: 4, Patch: 2}},
		{"1.4.2-alpha.1", SemVer{Major: 1, Minor: 4, Patch: 2, Prerelease: "alpha.1"}},
		{"1.4.2-0.3.7", SemVer{Major: 1, Minor: 4, Patch: 2, Prerelease: "0.3.7"}},
		{"1.4.2-x-y-z.--", SemVer{Major: 1, Minor: 4, Patch: 2, Prerelease: "x-y-z.--"}},
	}
	for _, tc := range validCases {
		got, err := ParseSemVer(tc.raw)
		if err != nil {
			t.Fatalf("ParseSemVer(%q) unexpected error: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Errorf("ParseSemVer(%q) = %+v, want %+v", tc.raw, got, tc.want)
		}
		if got.String() != tc.raw {
			t.Errorf("SemVer.String() = %q, want %q", got.String(), tc.raw)
		}
	}

	invalidCases := []string{
		"",
		" 1.0.0",
		"1.0.0 ",
		"1.0.0+build.1",
		"1.0",
		"01.0.0",
		"1.01.0",
		"1.0.01",
		"v1.0.0",
		"1.0.0-",
		"1.0.0-01",
		"1.0.0-a..b",
		"1.0.0-a_b",
		"999999999999999999999999.0.0",
		"1.999999999999999999999999.0",
		"1.0.999999999999999999999999",
	}
	for _, raw := range invalidCases {
		if _, err := ParseSemVer(raw); err == nil {
			t.Errorf("ParseSemVer(%q) unexpectedly succeeded", raw)
		}
	}

	runningValid := []struct {
		raw  string
		want SemVer
	}{
		{"1.4.2", SemVer{Major: 1, Minor: 4, Patch: 2}},
		{"v1.4.2", SemVer{Major: 1, Minor: 4, Patch: 2}},
		{"  v1.4.2-beta.1  ", SemVer{Major: 1, Minor: 4, Patch: 2, Prerelease: "beta.1"}},
	}
	for _, tc := range runningValid {
		got, err := ParseRunningVersion(tc.raw)
		if err != nil || got != tc.want {
			t.Errorf("ParseRunningVersion(%q) = (%+v, %v), want %+v", tc.raw, got, err, tc.want)
		}
	}
	for _, raw := range []string{"", "   ", "vv1.4.2", "v 1.4.2"} {
		if _, err := ParseRunningVersion(raw); err == nil {
			t.Errorf("ParseRunningVersion(%q) unexpectedly succeeded", raw)
		}
	}

	compareCases := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "2.0.0", -1},
		{"2.0.0", "1.0.0", 1},
		{"1.4.0", "1.5.0", -1},
		{"1.5.0", "1.4.0", 1},
		{"1.4.2", "1.4.3", -1},
		{"1.4.3", "1.4.2", 1},
		{"1.4.2", "1.4.2", 0},
		{"1.4.2-alpha", "1.4.2", -1},
		{"1.4.2", "1.4.2-alpha", 1},
		{"1.4.2-alpha.1", "1.4.2-alpha.1", 0},
		{"1.4.2-alpha.2", "1.4.2-alpha.10", -1},
		{"1.4.2-alpha.10", "1.4.2-alpha.2", 1},
		{"1.4.2-alpha.1", "1.4.2-alpha.beta", -1},
		{"1.4.2-alpha.beta", "1.4.2-alpha.1", 1},
		{"1.4.2-alpha", "1.4.2-beta", -1},
		{"1.4.2-beta", "1.4.2-alpha", 1},
		{"1.4.2-alpha", "1.4.2-alpha.1", -1},
		{"1.4.2-alpha.1", "1.4.2-alpha", 1},
	}
	for _, tc := range compareCases {
		av, err := ParseSemVer(tc.a)
		if err != nil {
			t.Fatal(err)
		}
		bv, err := ParseSemVer(tc.b)
		if err != nil {
			t.Fatal(err)
		}
		if got := CompareSemVer(av, bv); got != tc.want {
			t.Errorf("CompareSemVer(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	v142 := SemVer{Major: 1, Minor: 4, Patch: 2}
	v143 := SemVer{Major: 1, Minor: 4, Patch: 3, Prerelease: "rc.1"}
	v150 := SemVer{Major: 1, Minor: 5, Patch: 0}
	v240 := SemVer{Major: 2, Minor: 4, Patch: 0}
	if !SameMinor(v142, v143) {
		t.Fatal("expected 1.4.2 and 1.4.3-rc.1 to share minor")
	}
	if SameMinor(v142, v150) || SameMinor(v142, v240) {
		t.Fatal("expected different major or minor to fail SameMinor")
	}
}

func TestTwoMinorReleaseSelectionAndRePolling(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	repo := newUnitRepo(t, now)
	m142 := unitManifest(release.ChannelStable, "1.4.2", 8, release.KindFeature)
	m151 := unitManifest(release.ChannelStable, "1.5.1", 10, release.KindFeature)
	m143 := unitManifest(release.ChannelStable, "1.4.3", 11, release.KindSecurity)
	repo.publish(m142, true)
	t151 := repo.publish(m151, true)
	t143 := repo.publish(m143, true)

	t.Run("install on 1.5.1 gets zero candidates and updates state", func(t *testing.T) {
		res, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.5.1",
			State:          State{LastSeenSequence: 10, LastSeenDigest: t151.Digest(), InstalledManifest: &m151},
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(res.Candidates) != 0 || res.SameMinor != nil || res.NextMinor != nil {
			t.Fatalf("expected 0 candidates, got %d (same=%v next=%v)", len(res.Candidates), res.SameMinor, res.NextMinor)
		}
		if len(res.State.Root) == 0 || len(res.State.Targets) == 0 || res.State.RevocationList == nil {
			t.Fatalf("expected updated TUF and revocation state")
		}
		if res.State.LastSeenSequence != 10 || res.State.InstalledManifest != &m151 {
			t.Fatalf("expected preserved last seen sequence and installed manifest, got seq=%d", res.State.LastSeenSequence)
		}
	})

	t.Run("install on 1.4.2 gets both candidates and keeps both on re-poll", func(t *testing.T) {
		res, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "v1.4.2",
			State:          State{InstalledManifest: &m142},
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("first poll failed: %v", err)
		}
		if res.SameMinor == nil || res.SameMinor.Manifest.Version != "1.4.3" {
			t.Fatalf("expected SameMinor 1.4.3, got %+v", res.SameMinor)
		}
		if res.NextMinor == nil || res.NextMinor.Manifest.Version != "1.5.1" {
			t.Fatalf("expected NextMinor 1.5.1, got %+v", res.NextMinor)
		}
		if len(res.Candidates) != 2 || res.Candidates[0].Manifest.Version != "1.4.3" || res.Candidates[1].Manifest.Version != "1.5.1" {
			t.Fatalf("expected Candidates [1.4.3, 1.5.1], got %d", len(res.Candidates))
		}
		if res.Manifest.Version != "1.4.3" || res.Digest != t143.Digest() {
			t.Fatalf("expected primary fields from SameMinor 1.4.3, got %q", res.Manifest.Version)
		}
		if res.State.LastSeenSequence != 11 || res.State.LastSeenDigest != t143.Digest() {
			t.Fatalf("expected state to advance to seq 11, got seq=%d", res.State.LastSeenSequence)
		}

		res2, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.4.2",
			State:          res.State,
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("re-poll failed: %v", err)
		}
		if res2.SameMinor == nil || res2.SameMinor.Manifest.Version != "1.4.3" || res2.NextMinor == nil || res2.NextMinor.Manifest.Version != "1.5.1" {
			t.Fatalf("expected both candidates on re-poll, got same=%+v next=%+v", res2.SameMinor, res2.NextMinor)
		}
	})

	t.Run("install on 1.4.3 ignores older 1.5.1 then accepts cross-minor security 1.5.2", func(t *testing.T) {
		res0, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.4.3",
			State:          State{InstalledManifest: &m143},
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("poll on 1.4.3 failed: %v", err)
		}
		if len(res0.Candidates) != 0 {
			t.Fatalf("expected 0 candidates on 1.4.3 before 1.5.2, got %d", len(res0.Candidates))
		}

		m152 := unitManifest(release.ChannelStable, "1.5.2", 12, release.KindSecurity)
		m152.Requires.CRDRevision = 2
		repo.publish(m152, true)
		res1, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.4.3",
			State:          res0.State,
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("poll for 1.5.2 failed: %v", err)
		}
		if res1.SameMinor != nil || res1.NextMinor == nil || res1.NextMinor.Manifest.Version != "1.5.2" {
			t.Fatalf("expected only NextMinor 1.5.2, got same=%+v next=%+v", res1.SameMinor, res1.NextMinor)
		}
		if res1.Manifest.Version != "1.5.2" || len(res1.Candidates) != 1 {
			t.Fatalf("expected primary manifest 1.5.2, got %q (len=%d)", res1.Manifest.Version, len(res1.Candidates))
		}
	})

	t.Run("running version absent from feed uses version ordering and picks newest per bucket", func(t *testing.T) {
		pruned := newUnitRepo(t, now)
		pruned.publish(unitManifest(release.ChannelStable, "1.4.3", 11, release.KindSecurity), true)
		pruned.publish(unitManifest(release.ChannelStable, "1.4.4", 13, release.KindSecurity), true)
		pruned.publish(unitManifest(release.ChannelStable, "1.5.0", 9, release.KindFeature), true)
		pruned.publish(unitManifest(release.ChannelStable, "1.5.1", 10, release.KindFeature), true)

		res, err := Verify(context.Background(), pruned.fsRepo(), Request{
			PinnedRoot:     pruned.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.4.2",
			MinSequence:    10,
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("verify failed: %v", err)
		}
		if res.SameMinor == nil || res.SameMinor.Manifest.Version != "1.4.4" {
			t.Fatalf("expected newest SameMinor 1.4.4, got %+v", res.SameMinor)
		}
		if res.NextMinor == nil || res.NextMinor.Manifest.Version != "1.5.1" {
			t.Fatalf("expected newest NextMinor 1.5.1, got %+v", res.NextMinor)
		}
	})
}

func TestTwoMinorRollbackAndRequestValidation(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	repo := newUnitRepo(t, now)
	t142 := repo.publish(unitManifest(release.ChannelStable, "1.4.2", 8, release.KindFeature), true)

	if _, err := Verify(context.Background(), repo.fsRepo(), Request{
		PinnedRoot:     repo.pinnedRoot,
		Channel:        release.ChannelStable,
		RunningVersion: "not-semver",
		Now:            func() time.Time { return now },
	}); err == nil {
		t.Fatal("expected error for invalid running version")
	}

	if _, err := Verify(context.Background(), repo.fsRepo(), Request{
		PinnedRoot:      repo.pinnedRoot,
		Channel:         release.ChannelStable,
		RunningSequence: -1,
		Now:             func() time.Time { return now },
	}); err == nil {
		t.Fatal("expected error for negative running sequence")
	}

	_, err := Verify(context.Background(), repo.fsRepo(), Request{
		PinnedRoot:      repo.pinnedRoot,
		Channel:         release.ChannelStable,
		RunningVersion:  "1.5.1",
		RunningSequence: 10,
		Now:             func() time.Time { return now },
	})
	if reason, _ := ReasonOf(err); reason != ReasonRollback {
		t.Fatalf("expected ReasonRollback for feed rollback below running sequence, got %v", err)
	}

	_, err = Verify(context.Background(), repo.fsRepo(), Request{
		PinnedRoot:     repo.pinnedRoot,
		Channel:        release.ChannelStable,
		RunningVersion: "1.5.1",
		TargetPath:     t142.Path,
		Now:            func() time.Time { return now },
	})
	if reason, _ := ReasonOf(err); reason != ReasonRollback {
		t.Fatalf("expected ReasonRollback for explicit target older than running version, got %v", err)
	}
}

func TestTwoMinorCandidateIsolation(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	t.Run("held next minor is isolated while same minor succeeds", func(t *testing.T) {
		repo := newUnitRepo(t, now)
		repo.publish(unitManifest(release.ChannelStable, "1.4.2", 8, release.KindFeature), true)
		t151 := repo.publish(unitManifest(release.ChannelStable, "1.5.1", 10, release.KindFeature), true)
		repo.publish(unitManifest(release.ChannelStable, "1.4.3", 11, release.KindSecurity), true)

		holdPath, err := HoldPath(t151.Digest())
		if err != nil {
			t.Fatal(err)
		}
		holdDoc, err := SignHold(Hold{
			Schema:   release.CurrentSchemaVersion,
			Digest:   t151.Digest(),
			Reason:   "soak pause",
			IssuedAt: now.Add(-time.Hour).Format(time.RFC3339),
			Expires:  now.Add(time.Hour).Format(time.RFC3339),
		}, repo.targetKeys[0].signer)
		if err != nil {
			t.Fatal(err)
		}
		repo.files[holdPath] = holdDoc

		res, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.4.2",
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("verify failed: %v", err)
		}
		if res.SameMinor == nil || res.SameMinor.Manifest.Version != "1.4.3" || res.NextMinor != nil {
			t.Fatalf("expected only SameMinor 1.4.3, got same=%+v next=%+v", res.SameMinor, res.NextMinor)
		}
		if len(res.Refusals) != 1 || res.Refusals[0].Target.Custom.Version != "1.5.1" {
			t.Fatalf("expected 1 refusal for 1.5.1, got %+v", res.Refusals)
		}
		if reason, _ := ReasonOf(res.Refusals[0].Err); reason != ReasonHeld {
			t.Fatalf("expected ReasonHeld in refusal, got %v", res.Refusals[0].Err)
		}
	})

	t.Run("next minor requiring newer updater is isolated while same minor succeeds", func(t *testing.T) {
		repo := newUnitRepo(t, now)
		repo.publish(unitManifest(release.ChannelStable, "1.4.2", 8, release.KindFeature), true)
		m151 := unitManifest(release.ChannelStable, "1.5.1", 10, release.KindFeature)
		m151.Requires.Updater = 2
		repo.publish(m151, true)
		repo.publish(unitManifest(release.ChannelStable, "1.4.3", 11, release.KindSecurity), true)

		res, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.4.2",
			RunningUpdater: 1,
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("verify failed: %v", err)
		}
		if res.SameMinor == nil || res.SameMinor.Manifest.Version != "1.4.3" || res.NextMinor != nil {
			t.Fatalf("expected only SameMinor 1.4.3, got same=%+v next=%+v", res.SameMinor, res.NextMinor)
		}
		if len(res.Refusals) != 1 || res.Refusals[0].Target.Custom.Version != "1.5.1" {
			t.Fatalf("expected 1 refusal for 1.5.1, got %+v", res.Refusals)
		}
		if reason, _ := ReasonOf(res.Refusals[0].Err); reason != ReasonUpdaterTooOld {
			t.Fatalf("expected ReasonUpdaterTooOld, got %v", res.Refusals[0].Err)
		}

		_, err = Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.4.3",
			RunningUpdater: 1,
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("expected 0 candidates for 1.4.3 when 1.5.1 has lower sequence, got %v", err)
		}
	})

	t.Run("revoked next minor is isolated and all-refused returns first refusal", func(t *testing.T) {
		repo := newUnitRepo(t, now)
		repo.publish(unitManifest(release.ChannelStable, "1.4.2", 8, release.KindFeature), true)
		t151 := repo.publish(unitManifest(release.ChannelStable, "1.5.1", 10, release.KindFeature), true)
		t143 := repo.publish(unitManifest(release.ChannelStable, "1.4.3", 11, release.KindSecurity), true)

		repo.writeRevocations(release.RevocationList{
			Schema:  release.CurrentSchemaVersion,
			Version: 2,
			Expires: now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
			Revoked: []release.Revocation{{
				Digest:                 t151.Digest(),
				Version:                "1.5.1",
				Sequence:               10,
				MinReplacementSequence: 12,
				Reason:                 "bad minor",
				RevokedAt:              now.Format(time.RFC3339),
			}},
		}, repo.rootKeys[:2])

		res, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.4.2",
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("verify failed: %v", err)
		}
		if res.SameMinor == nil || res.SameMinor.Manifest.Version != "1.4.3" || len(res.Refusals) != 1 {
			t.Fatalf("expected 1.4.3 verified and 1.5.1 refused, got same=%+v refusals=%+v", res.SameMinor, res.Refusals)
		}
		if reason, _ := ReasonOf(res.Refusals[0].Err); reason != ReasonRevoked {
			t.Fatalf("expected ReasonRevoked refusal, got %v", res.Refusals[0].Err)
		}

		holdPath, err := HoldPath(t143.Digest())
		if err != nil {
			t.Fatal(err)
		}
		holdDoc, err := SignHold(Hold{
			Schema:   release.CurrentSchemaVersion,
			Digest:   t143.Digest(),
			Reason:   "paused",
			IssuedAt: now.Add(-time.Hour).Format(time.RFC3339),
			Expires:  now.Add(time.Hour).Format(time.RFC3339),
		}, repo.targetKeys[0].signer)
		if err != nil {
			t.Fatal(err)
		}
		repo.files[holdPath] = holdDoc

		_, err = Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.4.2",
			Now:            func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonHeld {
			t.Fatalf("expected first refusal ReasonHeld when all candidates refused, got %v", err)
		}
	})

	t.Run("non-candidate-scoped error aborts verification immediately", func(t *testing.T) {
		repo := newUnitRepo(t, now)
		repo.publish(unitManifest(release.ChannelStable, "1.4.2", 8, release.KindFeature), true)
		t151 := repo.publish(unitManifest(release.ChannelStable, "1.5.1", 10, release.KindFeature), true)
		repo.publish(unitManifest(release.ChannelStable, "1.4.3", 11, release.KindSecurity), true)

		delete(repo.files, "targets/"+t151.Custom.SigsumProof)
		_, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.4.2",
			Now:            func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonMissingLogProof {
			t.Fatalf("expected ReasonMissingLogProof abort, got %v", err)
		}
	})
}

func TestTwoMinorRevocationRecovery(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	t.Run("poisoned 9.9.9 with installed manifest recovers to 1.4.3", func(t *testing.T) {
		repo := newUnitRepo(t, now)
		m999 := unitManifest(release.ChannelStable, "9.9.9", 999, release.KindFeature)
		t999 := repo.publish(m999, true)
		initRes, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot: repo.pinnedRoot,
			Channel:    release.ChannelStable,
			Now:        func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}

		repo.writeRevocations(release.RevocationList{
			Schema:  release.CurrentSchemaVersion,
			Version: 2,
			Expires: now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
			Revoked: []release.Revocation{{
				Digest:                 t999.Digest(),
				Version:                "9.9.9",
				Sequence:               999,
				MinReplacementSequence: 11,
				Reason:                 "compromised",
				RevokedAt:              now.Format(time.RFC3339),
			}},
		}, repo.rootKeys[:2])

		st := initRes.State
		st.InstalledManifest = &m999
		_, err = Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "9.9.9",
			State:          st,
			Now:            func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonRevoked {
			t.Fatalf("expected ReasonRevoked when only revoked release exists, got %v", err)
		}

		t143 := repo.publish(unitManifest(release.ChannelStable, "1.4.3", 11, release.KindSecurity), true)
		rec, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "9.9.9",
			State:          st,
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("recovery failed: %v", err)
		}
		if rec.Manifest.Version != "1.4.3" || rec.Digest != t143.Digest() || rec.State.LastSeenSequence != 11 {
			t.Fatalf("unexpected recovery result: ver=%q seq=%d", rec.Manifest.Version, rec.State.LastSeenSequence)
		}
	})

	t.Run("revoked 1.4.2 recovers to 1.4.3 and skips 1.5.1 below min replacement sequence", func(t *testing.T) {
		repo := newUnitRepo(t, now)
		t142 := repo.publish(unitManifest(release.ChannelStable, "1.4.2", 8, release.KindFeature), true)
		repo.publish(unitManifest(release.ChannelStable, "1.5.1", 10, release.KindFeature), true)
		repo.publish(unitManifest(release.ChannelStable, "1.4.3", 11, release.KindSecurity), true)

		repo.writeRevocations(release.RevocationList{
			Schema:  release.CurrentSchemaVersion,
			Version: 2,
			Expires: now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
			Revoked: []release.Revocation{{
				Digest:                 t142.Digest(),
				Version:                "1.4.2",
				Sequence:               8,
				MinReplacementSequence: 11,
				Reason:                 "vuln",
				RevokedAt:              now.Format(time.RFC3339),
			}},
		}, repo.rootKeys[:2])

		rec, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.4.2",
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("recovery failed: %v", err)
		}
		if rec.SameMinor == nil || rec.SameMinor.Manifest.Version != "1.4.3" || rec.NextMinor != nil {
			t.Fatalf("expected only SameMinor 1.4.3, got same=%+v next=%+v", rec.SameMinor, rec.NextMinor)
		}
	})

	t.Run("revoked 1.5.1 refuses older-minor 1.4.4 even at min replacement sequence then recovers to 1.5.2", func(t *testing.T) {
		repo := newUnitRepo(t, now)
		repo.publish(unitManifest(release.ChannelStable, "1.4.2", 8, release.KindFeature), true)
		t151 := repo.publish(unitManifest(release.ChannelStable, "1.5.1", 10, release.KindFeature), true)
		repo.publish(unitManifest(release.ChannelStable, "1.4.3", 11, release.KindSecurity), true)
		repo.publish(unitManifest(release.ChannelStable, "1.4.4", 12, release.KindSecurity), true)

		repo.writeRevocations(release.RevocationList{
			Schema:  release.CurrentSchemaVersion,
			Version: 2,
			Expires: now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
			Revoked: []release.Revocation{{
				Digest:                 t151.Digest(),
				Version:                "1.5.1",
				Sequence:               10,
				MinReplacementSequence: 12,
				Reason:                 "vuln",
				RevokedAt:              now.Format(time.RFC3339),
			}},
		}, repo.rootKeys[:2])

		_, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.5.1",
			Now:            func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonRollback {
			t.Fatalf("expected ReasonRollback when only older-minor 1.4.4 (seq 12) exists for revoked 1.5.1, got %v", err)
		}

		repo.publish(unitManifest(release.ChannelStable, "1.5.2", 13, release.KindSecurity), true)
		rec, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.5.1",
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("recovery to 1.5.2 failed: %v", err)
		}
		if rec.SameMinor == nil || rec.SameMinor.Manifest.Version != "1.5.2" || rec.NextMinor != nil {
			t.Fatalf("expected SameMinor 1.5.2, got same=%+v next=%+v", rec.SameMinor, rec.NextMinor)
		}
	})

	t.Run("explicit target path enforces running sequence from feed and detects running revocation", func(t *testing.T) {
		repo := newUnitRepo(t, now)
		repo.publish(unitManifest(release.ChannelStable, "1.4.2", 8, release.KindFeature), true)
		t151 := repo.publish(unitManifest(release.ChannelStable, "1.5.1", 10, release.KindFeature), true)
		repo.publish(unitManifest(release.ChannelStable, "1.4.3", 11, release.KindSecurity), true)

		_, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.4.3",
			TargetPath:     t151.Path,
			Now:            func() time.Time { return now },
		})
		if reason, _ := ReasonOf(err); reason != ReasonRollback {
			t.Fatalf("expected ReasonRollback for explicit 1.5.1 (seq 10) while running 1.4.3 (seq 11), got %v", err)
		}

		t152 := repo.publish(unitManifest(release.ChannelStable, "1.5.2", 12, release.KindSecurity), true)
		repo.writeRevocations(release.RevocationList{
			Schema:  release.CurrentSchemaVersion,
			Version: 2,
			Expires: now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
			Revoked: []release.Revocation{{
				Digest:                 t151.Digest(),
				Version:                "1.5.1",
				Sequence:               10,
				MinReplacementSequence: 12,
				Reason:                 "vuln",
				RevokedAt:              now.Format(time.RFC3339),
			}},
		}, repo.rootKeys[:2])

		res, err := Verify(context.Background(), repo.fsRepo(), Request{
			PinnedRoot:     repo.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.5.1",
			TargetPath:     t152.Path,
			Now:            func() time.Time { return now },
		})
		if err != nil || res.Manifest.Version != "1.5.2" {
			t.Fatalf("expected explicit recovery to 1.5.2, got (%+v, %v)", res.Manifest.Version, err)
		}
	})
}

func TestTwoMinorHelperEdgeCases(t *testing.T) {
	if isCandidateScopedRefusal(errors.New("plain")) {
		t.Fatal("non-refusal error must not be candidate-scoped")
	}
	if !isNewerCandidate(
		targetCandidate{ver: SemVer{1, 4, 3, ""}, target: release.Target{Custom: release.TargetCustom{Sequence: 12}}},
		targetCandidate{ver: SemVer{1, 4, 3, ""}, target: release.Target{Custom: release.TargetCustom{Sequence: 11}}},
	) {
		t.Fatal("expected higher sequence tie-break to win")
	}
	if _, err := handleTargetParseError("p", nil, []byte(`not-json`), release.ErrUpdaterTooOld); err == nil {
		t.Fatal("expected error on invalid json in handleTargetParseError")
	}
	if _, err := handleTargetParseError("p", nil, []byte(`{"custom":{"version":"bad","sequence":1}}`), release.ErrUpdaterTooOld); err == nil {
		t.Fatal("expected error on invalid version in handleTargetParseError")
	}
	if _, err := handleTargetParseError("p", nil, []byte(`{"custom":{"version":"1.0.0","sequence":0}}`), release.ErrUpdaterTooOld); err == nil {
		t.Fatal("expected error on non-positive sequence in handleTargetParseError")
	}
	if _, err := handleTargetParseError("p", nil, []byte(`{}`), release.ErrInvalidTarget); err == nil {
		t.Fatal("expected error on non-updater error in handleTargetParseError")
	}
	if _, err := isSameMinorTransition("bad", "1.0.0"); err == nil {
		t.Fatal("expected error on bad next version")
	}
	if _, err := isSameMinorTransition("1.0.0", "bad"); err == nil {
		t.Fatal("expected error on bad installed version")
	}
	badInstalled := unitManifest(release.ChannelStable, "bad", 1, release.KindFeature)
	goodNext := unitManifest(release.ChannelStable, "1.0.1", 2, release.KindSecurity)
	if err := checkSecurityTransition(goodNext, "sha256:"+release.Digest(strings.Repeat("1", 64)), State{InstalledManifest: &badInstalled}, false); err == nil {
		t.Fatal("expected error on bad installed manifest version")
	}
	if resolved := resolveRequestTime(nil); resolved.IsZero() {
		t.Fatal("expected non-zero default request time")
	}
}
