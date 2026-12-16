package releaseapplier

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	sigsumcrypto "sigsum.org/sigsum-go/pkg/crypto"
	"sigsum.org/sigsum-go/pkg/merkle"
	"sigsum.org/sigsum-go/pkg/proof"
	sigsumtypes "sigsum.org/sigsum-go/pkg/types"
)

type testKey struct {
	signer signature.Signer
	tufKey *metadata.Key
}

type testSigsum struct {
	submitPub    sigsumcrypto.PublicKey
	submitSigner sigsumcrypto.Signer
	logPub       sigsumcrypto.PublicKey
	logSigner    sigsumcrypto.Signer
	witnessPub   sigsumcrypto.PublicKey
	witnessSign  sigsumcrypto.Signer
}

type signedFeed struct {
	t           *testing.T
	now         time.Time
	rootKeys    []testKey
	targetKeys  []testKey
	snapKey     testKey
	tsKey       testKey
	sigsum      testSigsum
	snapVersion int64
	tsVersion   int64
	tgtVersion  int64
	pinnedRoot  []byte
	files       map[string][]byte
	targets     map[string]*metadata.TargetFiles
	listedHolds map[release.Digest]release.Digest

	listedRevocations *metadata.MetaFiles
	revocations       int64
	unreachable       bool
}

func makeTestECDSAKey(t *testing.T) testKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := signature.LoadECDSASigner(priv, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	tufKey, err := metadata.KeyFromPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{signer: signer, tufKey: tufKey}
}

func makeTestEd25519Key(t *testing.T) testKey {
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
	return testKey{signer: signer, tufKey: tufKey}
}

func makeTestSigsum(t *testing.T) testSigsum {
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
	return testSigsum{
		submitPub:    sp,
		submitSigner: ss,
		logPub:       lp,
		logSigner:    ls,
		witnessPub:   wp,
		witnessSign:  ws,
	}
}

func (s testSigsum) config(mode releasetrust.LogProofMode) releasetrust.SigsumConfig {
	return releasetrust.SigsumConfig{
		Mode:       mode,
		Policy:     fmt.Sprintf("log %x\nwitness w1 %x\nquorum w1\n", s.logPub[:], s.witnessPub[:]),
		SubmitKeys: []string{fmt.Sprintf("%x", s.submitPub[:])},
	}
}

func (s testSigsum) prove(t *testing.T, raw []byte) []byte {
	t.Helper()
	msg := sigsumcrypto.HashBytes(raw)
	checksum := sigsumcrypto.HashBytes(msg[:])
	sig, err := sigsumtypes.SignLeafChecksum(s.submitSigner, &checksum)
	if err != nil {
		t.Fatal(err)
	}
	leaf := sigsumtypes.Leaf{Checksum: checksum, Signature: sig, KeyHash: s.submitPub.Hash()}
	sibling := sigsumcrypto.HashBytes([]byte("test-sibling"))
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

func newSignedFeed(t *testing.T, now time.Time, mode releasetrust.LogProofMode) *signedFeed {
	t.Helper()
	r := &signedFeed{
		t:           t,
		now:         now.UTC().Truncate(time.Second),
		rootKeys:    []testKey{makeTestECDSAKey(t), makeTestECDSAKey(t), makeTestECDSAKey(t)},
		targetKeys:  []testKey{makeTestECDSAKey(t), makeTestECDSAKey(t), makeTestECDSAKey(t)},
		snapKey:     makeTestEd25519Key(t),
		tsKey:       makeTestEd25519Key(t),
		sigsum:      makeTestSigsum(t),
		files:       make(map[string][]byte),
		targets:     make(map[string]*metadata.TargetFiles),
		listedHolds: make(map[release.Digest]release.Digest),
	}
	r.writeRoot(1, mode)
	r.pinnedRoot = append([]byte(nil), r.files["metadata/1.root.json"]...)
	r.revoke()
	return r
}

func (r *signedFeed) writeRoot(version int64, mode releasetrust.LogProofMode) {
	r.t.Helper()
	root := metadata.Root(r.now.Add(365 * 24 * time.Hour))
	root.Signed.Version = version
	root.Signed.ConsistentSnapshot = true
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
	root.Signed.Roles[metadata.TARGETS].Threshold = 2
	if err := root.Signed.AddKey(r.snapKey.tufKey, metadata.SNAPSHOT); err != nil {
		r.t.Fatal(err)
	}
	if err := root.Signed.AddKey(r.tsKey.tufKey, metadata.TIMESTAMP); err != nil {
		r.t.Fatal(err)
	}
	root.Signed.UnrecognizedFields = map[string]any{releasetrust.RootSigsumExtensionKey: r.sigsum.config(mode)}
	for _, k := range r.rootKeys[:2] {
		if _, err := root.Sign(k.signer); err != nil {
			r.t.Fatal(err)
		}
	}
	raw, err := root.ToBytes(false)
	if err != nil {
		r.t.Fatal(err)
	}
	r.files[fmt.Sprintf("metadata/%d.root.json", version)] = raw
}

func (r *signedFeed) revoke(revoked ...release.Revocation) {
	r.t.Helper()
	r.revocations++
	rl := release.RevocationList{
		Schema:  release.CurrentSchemaVersion,
		Version: r.revocations,
		Expires: r.now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
		Revoked: append([]release.Revocation{}, revoked...),
	}
	raw, err := releasetrust.SignRevocationList(rl, r.rootKeys[0].signer, r.rootKeys[1].signer)
	if err != nil {
		r.t.Fatal(err)
	}
	r.listedRevocations = snapshotEntryFor(rl.Version, raw)
	r.files[releasetrust.RevocationsPath] = raw
	r.files[releasetrust.RevocationListPath(rl.Version)] = raw
	if r.snapVersion > 0 {
		r.writeSnapshot()
		r.writeTimestamp()
	}
}

func snapshotEntryFor(version int64, raw []byte) *metadata.MetaFiles {
	sum := sha256.Sum256(raw)
	return &metadata.MetaFiles{
		Version: version,
		Length:  int64(len(raw)),
		Hashes:  metadata.Hashes{release.HashSHA256: sum[:]},
	}
}

func (r *signedFeed) writeHold(d release.Digest) {
	r.t.Helper()
	h := releasetrust.Hold{
		Schema:   release.CurrentSchemaVersion,
		Digest:   d,
		Reason:   "bad release",
		IssuedAt: r.now.Add(-time.Hour).Format(time.RFC3339),
		Expires:  r.now.Add(24 * time.Hour).Format(time.RFC3339),
	}
	raw, err := releasetrust.SignHold(h, r.targetKeys[0].signer)
	if err != nil {
		r.t.Fatal(err)
	}
	p, err := releasetrust.HoldPath(d)
	if err != nil {
		r.t.Fatal(err)
	}
	r.files[p] = raw
	r.listedHolds[d] = release.DigestBytes(raw)
	r.writeSnapshot()
	r.writeTimestamp()
}

func (r *signedFeed) publish(m release.Manifest) release.Digest {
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
	tgt.Custom.SigsumProof = proofPath
	r.files["targets/"+proofPath] = r.sigsum.prove(r.t, raw)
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
	idx := strings.LastIndex(tgt.Path, "/")
	remote := tgt.Path[:idx+1] + tgt.Hashes[release.HashSHA256] + "." + tgt.Path[idx+1:]
	r.files["targets/"+remote] = raw
	r.resignOnline()
	return release.DigestBytes(raw)
}

func (r *signedFeed) resignOnline() {
	r.t.Helper()
	r.tgtVersion++
	tgts := metadata.Targets(r.now.Add(180 * 24 * time.Hour))
	tgts.Signed.Version = r.tgtVersion
	for p, tf := range r.targets {
		tgts.Signed.Targets[p] = tf
	}
	for _, k := range r.targetKeys[:2] {
		if _, err := tgts.Sign(k.signer); err != nil {
			r.t.Fatal(err)
		}
	}
	tgtRaw, err := tgts.ToBytes(false)
	if err != nil {
		r.t.Fatal(err)
	}
	r.files[fmt.Sprintf("metadata/%d.targets.json", r.tgtVersion)] = tgtRaw
	r.writeSnapshot()
	r.writeTimestamp()
}

func (r *signedFeed) writeSnapshot() {
	r.t.Helper()
	r.snapVersion++
	snap := metadata.Snapshot(r.now.Add(30 * 24 * time.Hour))
	snap.Signed.Version = r.snapVersion
	snap.Signed.Meta["targets.json"] = metadata.MetaFile(r.tgtVersion)
	indexRaw, err := json.Marshal(releasetrust.HoldsIndex{Schema: releasetrust.CurrentHoldsIndexSchemaVersion, Holds: r.listedHolds})
	if err != nil {
		r.t.Fatal(err)
	}
	snap.Signed.Meta[releasetrust.HoldsIndexMetaKey] = snapshotEntryFor(r.snapVersion, indexRaw)
	snap.Signed.Meta[releasetrust.RevocationsPath] = r.listedRevocations
	r.files[releasetrust.HoldsIndexPath(r.snapVersion)] = indexRaw
	if _, err := snap.Sign(r.snapKey.signer); err != nil {
		r.t.Fatal(err)
	}
	snapRaw, err := snap.ToBytes(false)
	if err != nil {
		r.t.Fatal(err)
	}
	r.files[fmt.Sprintf("metadata/%d.snapshot.json", r.snapVersion)] = snapRaw
}

func (r *signedFeed) writeTimestamp() {
	r.t.Helper()
	r.tsVersion++
	ts := metadata.Timestamp(r.now.Add(24 * time.Hour))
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

func (r *signedFeed) Fetch(ctx context.Context, relPath string, maxBytes int64) ([]byte, error) {
	if r.unreachable {
		return nil, fmt.Errorf("connection refused: %w", context.DeadlineExceeded)
	}
	fsys := make(fstest.MapFS, len(r.files))
	for name, data := range r.files {
		fsys[name] = &fstest.MapFile{Data: data}
	}
	return releasetrust.NewFSRepository(fsys).Fetch(ctx, relPath, maxBytes)
}

type archiveSource map[release.Digest][]byte

func (s archiveSource) FetchChart(_ context.Context, chart release.Chart) ([]byte, error) {
	raw, ok := s[chart.Digest]
	if !ok {
		return nil, releaseverifier.ErrChartFetch
	}
	return raw, nil
}

func (s archiveSource) add(t *testing.T, version string, templates map[string]string) *release.Chart {
	t.Helper()
	files := map[string]string{"Chart.yaml": "apiVersion: v2\nname: app\nversion: " + version + "\n"}
	for name, content := range templates {
		files["templates/"+name+".yaml"] = content
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		hdr := &tar.Header{Name: "app/" + name, Mode: 0o644, Size: int64(len(files[name]))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, files[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	chart := release.Chart{Name: "app", Version: version, Digest: release.DigestBytes(buf.Bytes())}
	s[chart.Digest] = buf.Bytes()
	return &chart
}
