package symptom

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	sigsumcrypto "sigsum.org/sigsum-go/pkg/crypto"
	"sigsum.org/sigsum-go/pkg/merkle"
	"sigsum.org/sigsum-go/pkg/proof"
	sigsumtypes "sigsum.org/sigsum-go/pkg/types"

	"github.com/allodium-co/dataplane/internal/releasecli"
	"github.com/allodium-co/dataplane/internal/releasetrust"
)

type testKey struct {
	signer signature.Signer
	tufKey *metadata.Key
	keyID  string
}

type testSigsum struct {
	submitPub    sigsumcrypto.PublicKey
	submitSigner sigsumcrypto.Signer
	logPub       sigsumcrypto.PublicKey
	logSigner    sigsumcrypto.Signer
	witnessPub   sigsumcrypto.PublicKey
	witnessSign  sigsumcrypto.Signer
}

type testReleaseRepo struct {
	t           *testing.T
	now         time.Time
	rootKeys    []testKey
	targetKeys  []testKey
	rootThresh  int
	tgtThresh   int
	snapKey     testKey
	tsKey       testKey
	listedKeys  map[string][]testKey
	sigsum      testSigsum
	logMode     releasetrust.LogProofMode
	rootVersion int64
	snapVersion int64
	tsVersion   int64
	tgtVersion  int64
	pinnedRoot  []byte
	files       map[string][]byte
	targets     map[string]*metadata.TargetFiles
	revocations release.RevocationList
	listedHolds map[release.Digest]release.Digest
	holdsIndex  holdsIndexPublication

	revocationsRaw      []byte
	omitRevocationsMeta bool
}

type holdsIndexPublication struct {
	omitMeta     bool
	replaceBytes []byte
}

func newTestECDSAKey(t *testing.T) testKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	signer, err := signature.LoadECDSASigner(priv, crypto.SHA256)
	if err != nil {
		t.Fatalf("load ecdsa signer: %v", err)
	}
	tufKey, err := metadata.KeyFromPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("tuf key from ecdsa: %v", err)
	}
	keyID, err := tufKey.ID()
	if err != nil {
		t.Fatalf("ecdsa key id: %v", err)
	}
	return testKey{signer: signer, tufKey: tufKey, keyID: keyID}
}

func newTestEd25519Key(t *testing.T) testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	signer, err := signature.LoadED25519Signer(priv)
	if err != nil {
		t.Fatalf("load ed25519 signer: %v", err)
	}
	tufKey, err := metadata.KeyFromPublicKey(pub)
	if err != nil {
		t.Fatalf("tuf key from ed25519: %v", err)
	}
	keyID, err := tufKey.ID()
	if err != nil {
		t.Fatalf("ed25519 key id: %v", err)
	}
	return testKey{signer: signer, tufKey: tufKey, keyID: keyID}
}

func newTestSigsum(t *testing.T) testSigsum {
	t.Helper()
	submitPub, submitSigner, err := sigsumcrypto.NewKeyPair()
	if err != nil {
		t.Fatalf("sigsum submit key: %v", err)
	}
	logPub, logSigner, err := sigsumcrypto.NewKeyPair()
	if err != nil {
		t.Fatalf("sigsum log key: %v", err)
	}
	witnessPub, witnessSigner, err := sigsumcrypto.NewKeyPair()
	if err != nil {
		t.Fatalf("sigsum witness key: %v", err)
	}
	return testSigsum{
		submitPub:    submitPub,
		submitSigner: submitSigner,
		logPub:       logPub,
		logSigner:    logSigner,
		witnessPub:   witnessPub,
		witnessSign:  witnessSigner,
	}
}

func (s testSigsum) config() releasetrust.SigsumConfig {
	policyText := fmt.Sprintf("log %x\nwitness w1 %x\nquorum w1\n", s.logPub[:], s.witnessPub[:])
	return releasetrust.SigsumConfig{
		Policy:     policyText,
		SubmitKeys: []string{fmt.Sprintf("%x", s.submitPub[:])},
	}
}

func (s testSigsum) prove(t *testing.T, rawManifest []byte) []byte {
	t.Helper()
	msg := sigsumcrypto.HashBytes(rawManifest)
	checksum := sigsumcrypto.HashBytes(msg[:])
	sig, err := sigsumtypes.SignLeafChecksum(s.submitSigner, &checksum)
	if err != nil {
		t.Fatalf("sign sigsum leaf: %v", err)
	}
	leaf := sigsumtypes.Leaf{
		Checksum:  checksum,
		Signature: sig,
		KeyHash:   s.submitPub.Hash(),
	}
	otherLeafHash := sigsumcrypto.HashBytes([]byte("earlier-log-entry"))
	leafHash := leaf.ToHash()
	rootHash := merkle.HashInteriorNode(&otherLeafHash, &leafHash)
	th := sigsumtypes.TreeHead{Size: 2, RootHash: rootHash}
	sth, err := th.Sign(s.logSigner)
	if err != nil {
		t.Fatalf("sign sigsum tree head: %v", err)
	}
	origin := sigsumtypes.SigsumCheckpointOrigin(&s.logPub)
	cs, err := th.Cosign(s.witnessSign, origin, 1797163200)
	if err != nil {
		t.Fatalf("cosign sigsum tree head: %v", err)
	}
	sp := proof.SigsumProof{
		LogKeyHash: s.logPub.Hash(),
		Leaf:       proof.NewShortLeaf(&leaf),
		TreeHead: sigsumtypes.CosignedTreeHead{
			SignedTreeHead: sth,
			Cosignatures: map[sigsumcrypto.Hash]sigsumtypes.Cosignature{
				s.witnessPub.Hash(): cs,
			},
		},
		Inclusion: sigsumtypes.InclusionProof{
			LeafIndex: 1,
			Path:      []sigsumcrypto.Hash{otherLeafHash},
		},
	}
	var buf bytes.Buffer
	if err := sp.ToASCII(&buf); err != nil {
		t.Fatalf("encode sigsum proof: %v", err)
	}
	return buf.Bytes()
}

func newTestReleaseRepo(t *testing.T, now time.Time) *testReleaseRepo {
	t.Helper()
	r := &testReleaseRepo{
		t:           t,
		now:         now.UTC().Truncate(time.Second),
		rootKeys:    []testKey{newTestECDSAKey(t), newTestECDSAKey(t), newTestECDSAKey(t)},
		targetKeys:  []testKey{newTestECDSAKey(t), newTestECDSAKey(t), newTestECDSAKey(t)},
		rootThresh:  2,
		tgtThresh:   2,
		snapKey:     newTestEd25519Key(t),
		tsKey:       newTestEd25519Key(t),
		sigsum:      newTestSigsum(t),
		logMode:     releasetrust.LogProofRequired,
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

func (r *testReleaseRepo) buildRootMeta(version int64, expires time.Time) *metadata.Metadata[metadata.RootType] {
	r.t.Helper()
	root := metadata.Root(expires)
	root.Signed.Version = version
	root.Signed.ConsistentSnapshot = true
	for _, k := range r.rootKeys {
		if err := root.Signed.AddKey(k.tufKey, metadata.ROOT); err != nil {
			r.t.Fatalf("add root key: %v", err)
		}
	}
	root.Signed.Roles[metadata.ROOT].Threshold = r.rootThresh
	for _, k := range r.targetKeys {
		if err := root.Signed.AddKey(k.tufKey, metadata.TARGETS); err != nil {
			r.t.Fatalf("add targets key: %v", err)
		}
	}
	root.Signed.Roles[metadata.TARGETS].Threshold = r.tgtThresh
	for _, role := range []string{metadata.SNAPSHOT, metadata.TIMESTAMP} {
		for _, k := range r.keysListedFor(role) {
			if err := root.Signed.AddKey(k.tufKey, role); err != nil {
				r.t.Fatalf("add %s key: %v", role, err)
			}
		}
	}
	sigsumCfg := r.sigsum.config()
	sigsumCfg.Mode = r.logMode
	root.Signed.UnrecognizedFields = map[string]any{
		releasetrust.RootSigsumExtensionKey: sigsumCfg,
	}
	return root
}

func (r *testReleaseRepo) keysListedFor(role string) []testKey {
	if listed := r.listedKeys[role]; listed != nil {
		return listed
	}
	if role == metadata.SNAPSHOT {
		return []testKey{r.snapKey}
	}
	return []testKey{r.tsKey}
}

func signUnderKeyID[T metadata.Roles](t *testing.T, meta *metadata.Metadata[T], key testKey) {
	t.Helper()
	meta.ClearSignatures()
	if _, err := meta.Sign(key.signer); err != nil {
		t.Fatalf("sign online metadata: %v", err)
	}
	meta.Signatures[0].KeyID = key.keyID
}

func (r *testReleaseRepo) writeRoot(version int64, expires time.Time, signers []testKey) {
	r.t.Helper()
	root := r.buildRootMeta(version, expires)
	for _, k := range signers {
		if _, err := root.Sign(k.signer); err != nil {
			r.t.Fatalf("sign root: %v", err)
		}
	}
	raw, err := root.ToBytes(false)
	if err != nil {
		r.t.Fatalf("marshal root: %v", err)
	}
	r.rootVersion = version
	r.files[fmt.Sprintf("metadata/%d.root.json", version)] = raw
}

func (r *testReleaseRepo) writeRevocations(rl release.RevocationList, signers []testKey) {
	r.t.Helper()
	s := make([]signature.Signer, len(signers))
	for i, k := range signers {
		s[i] = k.signer
	}
	raw, err := releasetrust.SignRevocationList(rl, s...)
	if err != nil {
		r.t.Fatalf("sign revocation list: %v", err)
	}
	r.revocations = rl
	r.revocationsRaw = raw
	r.files[releasetrust.RevocationsPath] = raw
	r.files[revocationListCopy(rl.Version)] = raw
	if r.snapVersion > 0 {
		r.signSnapshotTimestamp(r.now.Add(30*24*time.Hour), r.now.Add(7*24*time.Hour))
	}
}

func revocationListCopy(version int64) string {
	return fmt.Sprintf("metadata/%d.revocations.json", version)
}

func sampleManifest(version string, seq int64, updaterVer int) release.Manifest {
	return release.Manifest{
		Schema:   release.CurrentSchemaVersion,
		Version:  version,
		Sequence: seq,
		Channel:  release.ChannelStable,
		Source: release.Source{
			Repo:   "allodium-co/dataplane",
			Tag:    "v" + version,
			Commit: strings.Repeat("a", 40),
		},
		Requires: release.Requirements{
			Updater: updaterVer,
		},
		Components: []release.Component{
			{
				Name:      "agent",
				Module:    release.ModuleBase,
				Namespace: "compute",
				Chart: &release.Chart{
					Name:    "allodium-dataplane-compute",
					Version: version,
					Digest:  release.Digest("sha256:" + strings.Repeat("1", 64)),
				},
				Images: []release.Image{
					{
						Name:   "allodium-agent",
						Digest: release.Digest("sha256:" + strings.Repeat("2", 64)),
						Origin: release.OriginFirstParty,
					},
				},
			},
		},
	}
}

func (r *testReleaseRepo) publishRelease(m release.Manifest, targetSigners []testKey, withProof bool) release.Target {
	r.t.Helper()
	rawManifest, err := json.Marshal(m)
	if err != nil {
		r.t.Fatalf("marshal manifest: %v", err)
	}
	target, err := release.WrapTarget(rawManifest)
	if err != nil {
		r.t.Fatalf("wrap target: %v", err)
	}
	proofPath, err := release.SigsumProofPath(m.Channel, m.Version)
	if err != nil {
		r.t.Fatalf("proof path: %v", err)
	}
	target.Custom.SigsumProof = proofPath
	customBytes, err := json.Marshal(target.Custom)
	if err != nil {
		r.t.Fatalf("marshal target custom: %v", err)
	}
	rawCustom := json.RawMessage(customBytes)
	hashBytes, err := hex.DecodeString(target.Hashes[release.HashSHA256])
	if err != nil {
		r.t.Fatalf("decode target sha256: %v", err)
	}
	r.targets[target.Path] = &metadata.TargetFiles{
		Length: target.Length,
		Hashes: metadata.Hashes{release.HashSHA256: hashBytes},
		Custom: &rawCustom,
	}
	idx := strings.LastIndex(target.Path, "/")
	hashedPath := target.Path[:idx+1] + target.Hashes[release.HashSHA256] + "." + target.Path[idx+1:]
	r.files["targets/"+hashedPath] = rawManifest
	if withProof {
		r.files["targets/"+proofPath] = r.sigsum.prove(r.t, rawManifest)
	}
	r.signTargetsSnapshotTimestamp(targetSigners, r.now.Add(180*24*time.Hour), r.now.Add(30*24*time.Hour), r.now.Add(7*24*time.Hour))
	return target
}

func (r *testReleaseRepo) signTargetsSnapshotTimestamp(
	targetSigners []testKey,
	targetsExp time.Time,
	snapExp time.Time,
	tsExp time.Time,
) {
	r.t.Helper()
	r.tgtVersion++
	tgts := metadata.Targets(targetsExp)
	tgts.Signed.Version = r.tgtVersion
	for p, tf := range r.targets {
		tgts.Signed.Targets[p] = tf
	}
	for _, k := range targetSigners {
		if _, err := tgts.Sign(k.signer); err != nil {
			r.t.Fatalf("sign targets: %v", err)
		}
	}
	tgtRaw, err := tgts.ToBytes(false)
	if err != nil {
		r.t.Fatalf("marshal targets: %v", err)
	}
	r.files[fmt.Sprintf("metadata/%d.targets.json", r.tgtVersion)] = tgtRaw
	r.signSnapshotTimestamp(snapExp, tsExp)
}

func (r *testReleaseRepo) signSnapshotTimestamp(snapExp, tsExp time.Time) {
	r.t.Helper()
	r.snapVersion++
	snap := metadata.Snapshot(snapExp)
	snap.Signed.Version = r.snapVersion
	snap.Signed.Meta["targets.json"] = metadata.MetaFile(r.tgtVersion)
	r.writeHoldsIndex(snap)
	r.listRevocations(snap)
	signUnderKeyID(r.t, snap, r.snapKey)
	snapRaw, err := snap.ToBytes(false)
	if err != nil {
		r.t.Fatalf("marshal snapshot: %v", err)
	}
	r.files[fmt.Sprintf("metadata/%d.snapshot.json", r.snapVersion)] = snapRaw
	r.signTimestamp(tsExp)
}

func (r *testReleaseRepo) signTimestamp(tsExp time.Time) {
	r.t.Helper()
	r.tsVersion++
	ts := metadata.Timestamp(tsExp)
	ts.Signed.Version = r.tsVersion
	ts.Signed.Meta["snapshot.json"] = metadata.MetaFile(r.snapVersion)
	signUnderKeyID(r.t, ts, r.tsKey)
	tsRaw, err := ts.ToBytes(false)
	if err != nil {
		r.t.Fatalf("marshal timestamp: %v", err)
	}
	r.files["metadata/timestamp.json"] = tsRaw
}

func (r *testReleaseRepo) writeHoldsIndex(snap *metadata.Metadata[metadata.SnapshotType]) {
	r.t.Helper()
	raw := r.holdsIndex.replaceBytes
	if raw == nil {
		encoded, err := json.Marshal(releasetrust.HoldsIndex{Schema: releasetrust.CurrentHoldsIndexSchemaVersion, Holds: r.listedHolds})
		if err != nil {
			r.t.Fatalf("marshal holds index: %v", err)
		}
		raw = encoded
	}
	r.files[releasetrust.HoldsIndexPath(snap.Signed.Version)] = raw
	if r.holdsIndex.omitMeta {
		return
	}
	sum := sha256.Sum256(raw)
	snap.Signed.Meta[releasetrust.HoldsIndexMetaKey] = &metadata.MetaFiles{
		Version: snap.Signed.Version,
		Length:  int64(len(raw)),
		Hashes:  metadata.Hashes{release.HashSHA256: sum[:]},
	}
}

func (r *testReleaseRepo) listRevocations(snap *metadata.Metadata[metadata.SnapshotType]) {
	if r.omitRevocationsMeta {
		return
	}
	sum := sha256.Sum256(r.revocationsRaw)
	snap.Signed.Meta[releasetrust.RevocationsPath] = &metadata.MetaFiles{
		Version: r.revocations.Version,
		Length:  int64(len(r.revocationsRaw)),
		Hashes:  metadata.Hashes{release.HashSHA256: sum[:]},
	}
}

func (r *testReleaseRepo) placeListedHold(d release.Digest, raw []byte) {
	r.t.Helper()
	holdPath, err := releasetrust.HoldPath(d)
	if err != nil {
		r.t.Fatalf("hold path: %v", err)
	}
	r.files[holdPath] = raw
	r.listedHolds[d] = release.DigestBytes(raw)
	r.signSnapshotTimestamp(r.now.Add(30*24*time.Hour), r.now.Add(7*24*time.Hour))
}

func (r *testReleaseRepo) hold(d release.Digest) {
	r.t.Helper()
	raw, err := releasetrust.SignHold(releasetrust.Hold{
		Schema:   release.CurrentSchemaVersion,
		Digest:   d,
		Reason:   "halt rollout",
		IssuedAt: r.now.Add(-time.Minute).Format(time.RFC3339),
		Expires:  r.now.Add(24 * time.Hour).Format(time.RFC3339),
	}, r.targetKeys[0].signer)
	if err != nil {
		r.t.Fatalf("sign hold: %v", err)
	}
	r.placeListedHold(d, raw)
}

func (r *testReleaseRepo) revoke(digests ...release.Digest) {
	r.t.Helper()
	revoked := make([]release.Revocation, 0, len(digests))
	for _, digest := range digests {
		revoked = append(revoked, release.Revocation{
			Digest:                 digest,
			MinReplacementSequence: 1,
			Reason:                 "compromised build",
			RevokedAt:              r.now.Format(time.RFC3339),
		})
	}
	r.writeRevocations(release.RevocationList{
		Schema:  release.CurrentSchemaVersion,
		Version: r.revocations.Version + 1,
		Expires: r.revocations.Expires,
		Revoked: revoked,
	}, r.rootKeys[:2])
}

func (r *testReleaseRepo) rotateRoot() []byte {
	r.t.Helper()
	r.writeRoot(r.rootVersion+1, r.now.Add(365*24*time.Hour), r.rootKeys[:2])
	return r.files[fmt.Sprintf("metadata/%d.root.json", r.rootVersion)]
}

func (r *testReleaseRepo) liftHold(d release.Digest) {
	r.t.Helper()
	holdPath, err := releasetrust.HoldPath(d)
	if err != nil {
		r.t.Fatalf("hold path: %v", err)
	}
	delete(r.files, holdPath)
	delete(r.listedHolds, d)
	r.signSnapshotTimestamp(r.now.Add(30*24*time.Hour), r.now.Add(7*24*time.Hour))
}

func (r *testReleaseRepo) httpRepo() releasetrust.Repository {
	r.t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		key := strings.TrimPrefix(req.URL.Path, "/")
		data, ok := r.files[key]
		if !ok {
			http.NotFound(w, req)
			return
		}
		_, _ = w.Write(data)
	}))
	r.t.Cleanup(srv.Close)
	repo, err := releasetrust.NewHTTPRepository(srv.URL, srv.Client())
	if err != nil {
		r.t.Fatalf("new http repo: %v", err)
	}
	return repo
}

func (r *testReleaseRepo) fsRepo() releasetrust.Repository {
	mapFS := make(fstest.MapFS, len(r.files))
	for k, v := range r.files {
		mapFS[k] = &fstest.MapFile{Data: append([]byte(nil), v...)}
	}
	return releasetrust.NewFSRepository(mapFS)
}

func (r *testReleaseRepo) clone() *testReleaseRepo {
	files := make(map[string][]byte, len(r.files))
	for k, v := range r.files {
		files[k] = append([]byte(nil), v...)
	}
	targets := make(map[string]*metadata.TargetFiles, len(r.targets))
	for k, v := range r.targets {
		cp := *v
		targets[k] = &cp
	}
	listedHolds := make(map[release.Digest]release.Digest, len(r.listedHolds))
	for k, v := range r.listedHolds {
		listedHolds[k] = v
	}
	return &testReleaseRepo{
		t:           r.t,
		now:         r.now,
		rootKeys:    append([]testKey(nil), r.rootKeys...),
		targetKeys:  append([]testKey(nil), r.targetKeys...),
		rootThresh:  r.rootThresh,
		tgtThresh:   r.tgtThresh,
		snapKey:     r.snapKey,
		tsKey:       r.tsKey,
		listedKeys:  maps.Clone(r.listedKeys),
		sigsum:      r.sigsum,
		logMode:     r.logMode,
		rootVersion: r.rootVersion,
		snapVersion: r.snapVersion,
		tsVersion:   r.tsVersion,
		tgtVersion:  r.tgtVersion,
		pinnedRoot:  append([]byte(nil), r.pinnedRoot...),
		files:       files,
		targets:     targets,
		revocations: r.revocations,
		listedHolds: listedHolds,
		holdsIndex:  r.holdsIndex,

		revocationsRaw:      r.revocationsRaw,
		omitRevocationsMeta: r.omitRevocationsMeta,
	}
}

func assertRefusal(t *testing.T, err error, want releasetrust.Reason) releasetrust.RefusalError {
	t.Helper()
	if err == nil {
		t.Fatalf("expected refusal %q, got nil", want)
	}
	var ref *releasetrust.RefusalError
	if !errors.As(err, &ref) {
		t.Fatalf("expected *RefusalError(%q), got %T: %v", want, err, err)
	}
	if ref.Reason != want {
		t.Fatalf("refusal reason = %q, want %q (err: %v)", ref.Reason, want, err)
	}
	return *ref
}

func TestReleaseTrustAcceptsValidRepositoryAndRefusesEachViolationWithDistinctReason(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	base := newTestReleaseRepo(t, now)
	target := base.publishRelease(sampleManifest("1.4.2", 10, 1), base.targetKeys[:2], true)

	req := releasetrust.Request{
		PinnedRoot:     base.pinnedRoot,
		MinSequence:    10,
		Channel:        release.ChannelStable,
		RunningUpdater: 1,
		Now:            func() time.Time { return now },
	}

	res, err := releasetrust.Verify(context.Background(), base.httpRepo(), req)
	if err != nil {
		t.Fatalf("valid HTTP repository refused: %v", err)
	}
	if res.Manifest.Version != "1.4.2" || res.Manifest.Sequence != 10 || res.Digest != target.Digest() {
		t.Fatalf("unexpected verified manifest: version=%s seq=%d digest=%s", res.Manifest.Version, res.Manifest.Sequence, res.Digest)
	}
	if _, err := releasetrust.Verify(context.Background(), base.fsRepo(), req); err != nil {
		t.Fatalf("valid FS repository control refused: %v", err)
	}

	seenReasons := make(map[releasetrust.Reason]string)
	recordReason := func(caseName string, r releasetrust.Reason) {
		if prev, dup := seenReasons[r]; dup {
			t.Fatalf("case %q reused refusal reason %q already claimed by %q", caseName, r, prev)
		}
		seenReasons[r] = caseName
	}

	t.Run("one signature on targets", func(t *testing.T) {
		bad := newTestReleaseRepo(t, now)
		bad.publishRelease(sampleManifest("1.4.2", 10, 1), bad.targetKeys[:1], true)
		oneSigReq := req
		oneSigReq.PinnedRoot = bad.pinnedRoot
		ref := assertRefusal(t, mustVerifyErr(bad.httpRepo(), oneSigReq), releasetrust.ReasonInsufficientSignatures)
		recordReason("one-signature", ref.Reason)
	})

	t.Run("tampered manifest", func(t *testing.T) {
		bad := base.clone()
		idx := strings.LastIndex(target.Path, "/")
		hashedPath := "targets/" + target.Path[:idx+1] + target.Hashes[release.HashSHA256] + "." + target.Path[idx+1:]
		tampered := append([]byte(nil), bad.files[hashedPath]...)
		tampered[len(tampered)-1] = ' '
		bad.files[hashedPath] = tampered
		err := mustVerifyErr(bad.httpRepo(), req)
		ref := assertRefusal(t, err, releasetrust.ReasonTampered)
		if releasetrust.IsStale(err) {
			t.Fatalf("tampered manifest must not be reported as stale")
		}
		recordReason("tampered-manifest", ref.Reason)
	})

	t.Run("expired timestamp reported as stale", func(t *testing.T) {
		bad := base.clone()
		bad.signTargetsSnapshotTimestamp(
			bad.targetKeys[:2],
			now.Add(180*24*time.Hour),
			now.Add(30*24*time.Hour),
			now.Add(-time.Minute),
		)
		err := mustVerifyErr(bad.httpRepo(), req)
		ref := assertRefusal(t, err, releasetrust.ReasonStale)
		if !releasetrust.IsStale(err) {
			t.Fatalf("expired timestamp must report IsStale=true")
		}
		recordReason("expired-timestamp", ref.Reason)
	})

	t.Run("expired snapshot also reported as stale", func(t *testing.T) {
		bad := base.clone()
		bad.signTargetsSnapshotTimestamp(
			bad.targetKeys[:2],
			now.Add(180*24*time.Hour),
			now.Add(-time.Minute),
			now.Add(7*24*time.Hour),
		)
		err := mustVerifyErr(bad.httpRepo(), req)
		assertRefusal(t, err, releasetrust.ReasonStale)
		if !releasetrust.IsStale(err) {
			t.Fatalf("expired snapshot must report IsStale=true")
		}
	})

	t.Run("lower sequence than minimum and last seen", func(t *testing.T) {
		minReq := req
		minReq.MinSequence = 11
		ref := assertRefusal(t, mustVerifyErr(base.httpRepo(), minReq), releasetrust.ReasonRollback)
		recordReason("lower-sequence", ref.Reason)

		lastSeenReq := req
		lastSeenReq.MinSequence = 1
		lastSeenReq.State.LastSeenSequence = 12
		lastSeenReq.State.LastSeenDigest = release.Digest("sha256:" + strings.Repeat("9", 64))
		assertRefusal(t, mustVerifyErr(base.httpRepo(), lastSeenReq), releasetrust.ReasonRollback)
	})

	t.Run("missing log proof", func(t *testing.T) {
		bad := base.clone()
		delete(bad.files, "targets/"+target.Custom.SigsumProof)
		ref := assertRefusal(t, mustVerifyErr(bad.httpRepo(), req), releasetrust.ReasonMissingLogProof)
		recordReason("missing-log-proof", ref.Reason)
	})

	t.Run("broken root chain", func(t *testing.T) {
		bad := base.clone()
		rogueRootKey := newTestECDSAKey(t)
		bad.writeRoot(2, now.Add(365*24*time.Hour), []testKey{bad.rootKeys[0], rogueRootKey})
		ref := assertRefusal(t, mustVerifyErr(bad.httpRepo(), req), releasetrust.ReasonBrokenRootChain)
		recordReason("broken-root-chain", ref.Reason)
	})

	t.Run("release under a hold from targets or root key", func(t *testing.T) {
		hold := releasetrust.Hold{
			Schema:   release.CurrentSchemaVersion,
			Digest:   target.Digest(),
			Reason:   "investigating elevated latency in early ring",
			IssuedAt: now.Add(-time.Hour).Format(time.RFC3339),
			Expires:  now.Add(24 * time.Hour).Format(time.RFC3339),
		}
		holdPath, err := releasetrust.HoldPath(target.Digest())
		if err != nil {
			t.Fatalf("hold path: %v", err)
		}

		heldByTargets := base.clone()
		rawHold, err := releasetrust.SignHold(hold, heldByTargets.targetKeys[2].signer)
		if err != nil {
			t.Fatalf("sign hold with targets key: %v", err)
		}
		heldByTargets.files[holdPath] = rawHold
		ref := assertRefusal(t, mustVerifyErr(heldByTargets.httpRepo(), req), releasetrust.ReasonHeld)
		if ref.Hold == nil || ref.Hold.Digest != target.Digest() || ref.Hold.Reason != hold.Reason {
			t.Fatalf("unexpected hold details: %+v", ref.Hold)
		}
		recordReason("held", ref.Reason)

		heldByRoot := base.clone()
		rootHold, err := releasetrust.SignHold(hold, heldByRoot.rootKeys[2].signer)
		if err != nil {
			t.Fatalf("sign hold with root key: %v", err)
		}
		heldByRoot.files[holdPath] = rootHold
		assertRefusal(t, mustVerifyErr(heldByRoot.httpRepo(), req), releasetrust.ReasonHeld)

		afterExpiryReq := req
		afterExpiryReq.Now = func() time.Time { return now.Add(25 * time.Hour) }
		if _, err := releasetrust.Verify(context.Background(), heldByTargets.httpRepo(), afterExpiryReq); err != nil {
			t.Fatalf("expired hold should only delay and no longer block: %v", err)
		}

		forged := base.clone()
		unknownKey := newTestECDSAKey(t)
		forgedHold, err := releasetrust.SignHold(hold, unknownKey.signer)
		if err != nil {
			t.Fatalf("sign forged hold: %v", err)
		}
		forged.files[holdPath] = forgedHold
		if _, err := releasetrust.Verify(context.Background(), forged.httpRepo(), req); err != nil {
			t.Fatalf("unauthenticated hold from unknown key must not block release: %v", err)
		}
	})
}

func TestReleaseTrustAcceptsRootRotationAndPreservesRotatedTrust(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	repo := newTestReleaseRepo(t, now)
	repo.publishRelease(sampleManifest("1.4.2", 10, 1), repo.targetKeys[:2], true)

	req := releasetrust.Request{
		PinnedRoot:     repo.pinnedRoot,
		MinSequence:    10,
		Channel:        release.ChannelStable,
		RunningUpdater: 1,
		Now:            func() time.Time { return now },
	}
	first, err := releasetrust.Verify(context.Background(), repo.httpRepo(), req)
	if err != nil {
		t.Fatalf("initial verify failed: %v", err)
	}
	if first.RootVersion != 1 {
		t.Fatalf("initial root version = %d, want 1", first.RootVersion)
	}

	oldRootSigners := append([]testKey(nil), repo.rootKeys[:2]...)
	newRootKeys := []testKey{repo.rootKeys[0], newTestECDSAKey(t), newTestECDSAKey(t)}
	newTargetKeys := []testKey{newTestECDSAKey(t), newTestECDSAKey(t), newTestECDSAKey(t)}
	repo.rootKeys = newRootKeys
	repo.targetKeys = newTargetKeys
	repo.sigsum = newTestSigsum(t)

	allSigners := append(append([]testKey(nil), oldRootSigners...), newRootKeys[1])
	repo.writeRoot(2, now.Add(365*24*time.Hour), allSigners)
	repo.writeRevocations(release.RevocationList{
		Schema:  release.CurrentSchemaVersion,
		Version: 2,
		Expires: now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
		Revoked: []release.Revocation{},
	}, newRootKeys[:2])
	repo.publishRelease(sampleManifest("1.4.3", 11, 1), newTargetKeys[1:], true)

	nextReq := req
	nextReq.State = first.State
	second, err := releasetrust.Verify(context.Background(), repo.httpRepo(), nextReq)
	if err != nil {
		t.Fatalf("verify after root rotation failed: %v", err)
	}
	if second.RootVersion != 2 || second.Manifest.Version != "1.4.3" || second.Manifest.Sequence != 11 {
		t.Fatalf("unexpected rotated result: root=%d version=%s seq=%d", second.RootVersion, second.Manifest.Version, second.Manifest.Sequence)
	}

	reusedReq := req
	reusedReq.State = second.State
	if _, err := releasetrust.Verify(context.Background(), repo.httpRepo(), reusedReq); err != nil {
		t.Fatalf("subsequent verify with persisted rotated state failed: %v", err)
	}
}

func TestReleaseTrustRecoversFromRevokedReleaseWithReplacementFloor(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	repo := newTestReleaseRepo(t, now)
	poisonedTarget := repo.publishRelease(sampleManifest("9.9.9", 999, 1), repo.targetKeys[:2], true)

	req := releasetrust.Request{
		PinnedRoot:     repo.pinnedRoot,
		MinSequence:    10,
		Channel:        release.ChannelStable,
		RunningUpdater: 1,
		Now:            func() time.Time { return now },
	}
	poisonedRes, err := releasetrust.Verify(context.Background(), repo.httpRepo(), req)
	if err != nil {
		t.Fatalf("verify poisoned release before revocation: %v", err)
	}

	repo.writeRevocations(release.RevocationList{
		Schema:  release.CurrentSchemaVersion,
		Version: 2,
		Expires: now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
		Revoked: []release.Revocation{
			{
				Digest:                 poisonedTarget.Digest(),
				Version:                "9.9.9",
				Sequence:               999,
				MinReplacementSequence: 11,
				Reason:                 "compromised targets keys published sequence 999",
				RevokedAt:              now.Format(time.RFC3339),
			},
		},
	}, repo.rootKeys[:2])

	revokedOnlyReq := req
	revokedOnlyReq.State = poisonedRes.State
	assertRefusal(t, mustVerifyErr(repo.httpRepo(), revokedOnlyReq), releasetrust.ReasonRevoked)

	oldRootSigners := append([]testKey(nil), repo.rootKeys[:2]...)
	repo.targetKeys = []testKey{newTestECDSAKey(t), newTestECDSAKey(t), newTestECDSAKey(t)}
	repo.writeRoot(2, now.Add(365*24*time.Hour), oldRootSigners)

	tooOldRepo := repo.clone()
	tooOldRepo.targets = make(map[string]*metadata.TargetFiles)
	tooOldRepo.publishRelease(sampleManifest("1.4.2", 10, 1), tooOldRepo.targetKeys[:2], true)
	assertRefusal(t, mustVerifyErr(tooOldRepo.httpRepo(), revokedOnlyReq), releasetrust.ReasonRollback)

	recoveryRepo := repo.clone()
	recoveryRepo.targets = make(map[string]*metadata.TargetFiles)
	recoveryTarget := recoveryRepo.publishRelease(sampleManifest("1.4.3", 11, 1), recoveryRepo.targetKeys[:2], true)
	recovered, err := releasetrust.Verify(context.Background(), recoveryRepo.httpRepo(), revokedOnlyReq)
	if err != nil {
		t.Fatalf("recovery from revoked release failed: %v", err)
	}
	if recovered.Manifest.Sequence != 11 || recovered.Digest != recoveryTarget.Digest() {
		t.Fatalf("unexpected recovery result: seq=%d digest=%s", recovered.Manifest.Sequence, recovered.Digest)
	}
}

func TestReleaseTrustEnforcesUpdaterVersionAndRevocationFreshness(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	repo := newTestReleaseRepo(t, now)
	repo.publishRelease(sampleManifest("1.4.2", 10, 1), repo.targetKeys[:2], true)

	req := releasetrust.Request{
		PinnedRoot:     repo.pinnedRoot,
		MinSequence:    10,
		Channel:        release.ChannelStable,
		RunningUpdater: 1,
		Now:            func() time.Time { return now },
	}
	installed, err := releasetrust.Verify(context.Background(), repo.httpRepo(), req)
	if err != nil {
		t.Fatalf("initial verify failed: %v", err)
	}

	t.Run("updater too old", func(t *testing.T) {
		future := repo.clone()
		future.publishRelease(sampleManifest("2.0.0", 11, 2), future.targetKeys[:2], true)
		err := mustVerifyErr(future.httpRepo(), req)
		assertRefusal(t, err, releasetrust.ReasonUpdaterTooOld)
		if !errors.Is(err, release.ErrUpdaterTooOld) {
			t.Fatalf("expected wrapped release.ErrUpdaterTooOld, got %v", err)
		}
	})

	t.Run("expired revocation list reported as stale", func(t *testing.T) {
		staleRev := repo.clone()
		staleRev.writeRevocations(release.RevocationList{
			Schema:  release.CurrentSchemaVersion,
			Version: 2,
			Expires: now.Add(-time.Minute).Format(time.RFC3339),
			Revoked: []release.Revocation{},
		}, staleRev.rootKeys[:2])
		err := mustVerifyErr(staleRev.httpRepo(), req)
		assertRefusal(t, err, releasetrust.ReasonStale)
		if !errors.Is(err, release.ErrRevocationExpired) {
			t.Fatalf("expected wrapped release.ErrRevocationExpired, got %v", err)
		}
	})

	t.Run("replayed revocation list refused", func(t *testing.T) {
		olderRev := repo.clone()
		olderRev.writeRevocations(release.RevocationList{
			Schema:  release.CurrentSchemaVersion,
			Version: 1,
			Expires: now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
			Revoked: []release.Revocation{},
		}, olderRev.rootKeys[:2])
		replayReq := req
		replayReq.State = installed.State
		replayReq.State.RevocationList = &release.RevocationList{
			Schema:  release.CurrentSchemaVersion,
			Version: 2,
			Expires: now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
			Revoked: []release.Revocation{},
		}
		err := mustVerifyErr(olderRev.httpRepo(), replayReq)
		assertRefusal(t, err, releasetrust.ReasonInvalidRevocationList)
		if !errors.Is(err, release.ErrRevocationReplay) {
			t.Fatalf("expected wrapped release.ErrRevocationReplay, got %v", err)
		}
	})
}

func TestReleaseTrustHonoursRootConfiguredThresholdAndLogProofPolicy(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	t.Run("1-of-1 targets root verifies and rejects fewer than root threshold", func(t *testing.T) {
		repo := newTestReleaseRepo(t, now)
		repo.rootKeys = repo.rootKeys[:1]
		repo.targetKeys = repo.targetKeys[:1]
		repo.rootThresh = 1
		repo.tgtThresh = 1
		repo.writeRoot(1, now.Add(365*24*time.Hour), repo.rootKeys)
		repo.pinnedRoot = append([]byte(nil), repo.files["metadata/1.root.json"]...)
		repo.writeRevocations(release.RevocationList{
			Schema:  release.CurrentSchemaVersion,
			Version: 1,
			Expires: now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
			Revoked: []release.Revocation{},
		}, repo.rootKeys)
		repo.publishRelease(sampleManifest("1.4.2", 10, 1), repo.targetKeys, true)

		req := releasetrust.Request{
			PinnedRoot:     repo.pinnedRoot,
			MinSequence:    10,
			Channel:        release.ChannelStable,
			RunningUpdater: 1,
			Now:            func() time.Time { return now },
		}
		res, err := releasetrust.Verify(context.Background(), repo.httpRepo(), req)
		if err != nil || res.Manifest.Version != "1.4.2" {
			t.Fatalf("1-of-1 targets root should verify, got (%q, %v)", res.Manifest.Version, err)
		}

		unsigned := repo.clone()
		unsigned.signTargetsSnapshotTimestamp(
			nil,
			now.Add(180*24*time.Hour),
			now.Add(30*24*time.Hour),
			now.Add(7*24*time.Hour),
		)
		assertRefusal(t, mustVerifyErr(unsigned.httpRepo(), req), releasetrust.ReasonInsufficientSignatures)
	})

	t.Run("warn mode yields typed warning and root update moves policy to required", func(t *testing.T) {
		repo := newTestReleaseRepo(t, now)
		repo.logMode = releasetrust.LogProofWarn
		repo.writeRoot(1, now.Add(365*24*time.Hour), repo.rootKeys[:2])
		repo.pinnedRoot = append([]byte(nil), repo.files["metadata/1.root.json"]...)
		target := repo.publishRelease(sampleManifest("1.4.2", 10, 1), repo.targetKeys[:2], false)

		req := releasetrust.Request{
			PinnedRoot:     repo.pinnedRoot,
			MinSequence:    10,
			Channel:        release.ChannelStable,
			RunningUpdater: 1,
			Now:            func() time.Time { return now },
		}

		missingRes, err := releasetrust.Verify(context.Background(), repo.httpRepo(), req)
		if err != nil {
			t.Fatalf("warn mode should accept missing proof with warning: %v", err)
		}
		if len(missingRes.Warnings) != 1 || missingRes.Warnings[0].Reason != releasetrust.ReasonMissingLogProof {
			t.Fatalf("expected single missing_log_proof warning, got %+v", missingRes.Warnings)
		}

		invalidProofRepo := repo.clone()
		invalidProofRepo.files["targets/"+target.Custom.SigsumProof] = []byte("corrupt sigsum proof")
		invalidRes, err := releasetrust.Verify(context.Background(), invalidProofRepo.httpRepo(), req)
		if err != nil {
			t.Fatalf("warn mode should accept invalid proof with warning: %v", err)
		}
		if len(invalidRes.Warnings) != 1 || invalidRes.Warnings[0].Reason != releasetrust.ReasonInvalidLogProof {
			t.Fatalf("expected single invalid_log_proof warning, got %+v", invalidRes.Warnings)
		}

		validProofRepo := repo.clone()
		validProofRepo.publishRelease(sampleManifest("1.4.2", 10, 1), validProofRepo.targetKeys[:2], true)
		cleanRes, err := releasetrust.Verify(context.Background(), validProofRepo.httpRepo(), req)
		if err != nil || len(cleanRes.Warnings) != 0 {
			t.Fatalf("valid proof in warn mode should yield zero warnings, got (warnings=%+v, err=%v)", cleanRes.Warnings, err)
		}

		repo.logMode = releasetrust.LogProofRequired
		repo.writeRoot(2, now.Add(365*24*time.Hour), repo.rootKeys[:2])
		nextReq := req
		nextReq.State = missingRes.State
		assertRefusal(t, mustVerifyErr(repo.httpRepo(), nextReq), releasetrust.ReasonMissingLogProof)
	})

	t.Run("non-root signer cannot change log proof policy", func(t *testing.T) {
		repo := newTestReleaseRepo(t, now)
		target := repo.publishRelease(sampleManifest("1.4.2", 10, 1), repo.targetKeys[:2], false)

		req := releasetrust.Request{
			PinnedRoot:     repo.pinnedRoot,
			MinSequence:    10,
			Channel:        release.ChannelStable,
			RunningUpdater: 1,
			Now:            func() time.Time { return now },
		}

		forgedRoot := repo.clone()
		forgedRoot.logMode = releasetrust.LogProofWarn
		forgedRoot.writeRoot(2, now.Add(365*24*time.Hour), forgedRoot.targetKeys[:2])
		assertRefusal(t, mustVerifyErr(forgedRoot.httpRepo(), req), releasetrust.ReasonBrokenRootChain)

		smuggledInTargets := repo.clone()
		tgts := metadata.Targets(now.Add(180 * 24 * time.Hour))
		smuggledInTargets.tgtVersion++
		tgts.Signed.Version = smuggledInTargets.tgtVersion
		for p, tf := range smuggledInTargets.targets {
			tgts.Signed.Targets[p] = tf
		}
		tgts.Signed.UnrecognizedFields = map[string]any{
			releasetrust.RootSigsumExtensionKey: releasetrust.SigsumConfig{Mode: releasetrust.LogProofWarn},
		}
		for _, k := range smuggledInTargets.targetKeys[:2] {
			if _, err := tgts.Sign(k.signer); err != nil {
				t.Fatalf("sign smuggled targets: %v", err)
			}
		}
		rawTgts, err := tgts.ToBytes(false)
		if err != nil {
			t.Fatalf("marshal smuggled targets: %v", err)
		}
		smuggledInTargets.files[fmt.Sprintf("metadata/%d.targets.json", smuggledInTargets.tgtVersion)] = rawTgts
		smuggledInTargets.snapVersion++
		snap := metadata.Snapshot(now.Add(30 * 24 * time.Hour))
		snap.Signed.Version = smuggledInTargets.snapVersion
		snap.Signed.Meta["targets.json"] = metadata.MetaFile(smuggledInTargets.tgtVersion)
		smuggledInTargets.writeHoldsIndex(snap)
		smuggledInTargets.listRevocations(snap)
		if _, err := snap.Sign(smuggledInTargets.snapKey.signer); err != nil {
			t.Fatalf("sign snapshot: %v", err)
		}
		rawSnap, err := snap.ToBytes(false)
		if err != nil {
			t.Fatalf("marshal snapshot: %v", err)
		}
		smuggledInTargets.files[fmt.Sprintf("metadata/%d.snapshot.json", smuggledInTargets.snapVersion)] = rawSnap
		smuggledInTargets.tsVersion++
		ts := metadata.Timestamp(now.Add(7 * 24 * time.Hour))
		ts.Signed.Version = smuggledInTargets.tsVersion
		ts.Signed.Meta["snapshot.json"] = metadata.MetaFile(smuggledInTargets.snapVersion)
		if _, err := ts.Sign(smuggledInTargets.tsKey.signer); err != nil {
			t.Fatalf("sign timestamp: %v", err)
		}
		rawTS, err := ts.ToBytes(false)
		if err != nil {
			t.Fatalf("marshal timestamp: %v", err)
		}
		smuggledInTargets.files["metadata/timestamp.json"] = rawTS
		delete(smuggledInTargets.files, "targets/"+target.Custom.SigsumProof)

		assertRefusal(t, mustVerifyErr(smuggledInTargets.httpRepo(), req), releasetrust.ReasonMissingLogProof)
	})
}

func mustVerifyErr(repo releasetrust.Repository, req releasetrust.Request) error {
	_, err := releasetrust.Verify(context.Background(), repo, req)
	return err
}

type testPIVSigner struct {
	*releasecli.SoftwareSigner
}

func (s *testPIVSigner) Hardware() bool {
	return true
}

func newTestPIVSigner(t *testing.T, desc string) *testPIVSigner {
	t.Helper()
	priv, err := releasecli.GenerateSoftwareP256Key()
	if err != nil {
		t.Fatalf("generate p256 key: %v", err)
	}
	sw, err := releasecli.NewSoftwareSigner(priv, desc)
	if err != nil {
		t.Fatalf("new software signer: %v", err)
	}
	return &testPIVSigner{SoftwareSigner: sw}
}

func newTestSoftwareSigner(t *testing.T, desc string) *releasecli.SoftwareSigner {
	t.Helper()
	priv, err := releasecli.GenerateSoftwareP256Key()
	if err != nil {
		t.Fatalf("generate p256 key: %v", err)
	}
	sw, err := releasecli.NewSoftwareSigner(priv, desc)
	if err != nil {
		t.Fatalf("new software signer: %v", err)
	}
	return sw
}

func (s testSigsum) Submit(_ context.Context, req releasecli.SigsumSubmitRequest) (proof.SigsumProof, error) {
	checksum := sigsumcrypto.HashBytes(req.Message[:])
	sig, err := sigsumtypes.SignLeafChecksum(req.Signer, &checksum)
	if err != nil {
		return proof.SigsumProof{}, err
	}
	pub := req.Signer.Public()
	leaf := sigsumtypes.Leaf{
		Checksum:  checksum,
		Signature: sig,
		KeyHash:   pub.Hash(),
	}
	otherLeafHash := sigsumcrypto.HashBytes([]byte("earlier-log-entry"))
	leafHash := leaf.ToHash()
	rootHash := merkle.HashInteriorNode(&otherLeafHash, &leafHash)
	th := sigsumtypes.TreeHead{Size: 2, RootHash: rootHash}
	sth, err := th.Sign(s.logSigner)
	if err != nil {
		return proof.SigsumProof{}, err
	}
	origin := sigsumtypes.SigsumCheckpointOrigin(&s.logPub)
	cs, err := th.Cosign(s.witnessSign, origin, 1797163200)
	if err != nil {
		return proof.SigsumProof{}, err
	}
	return proof.SigsumProof{
		LogKeyHash: s.logPub.Hash(),
		Leaf:       proof.NewShortLeaf(&leaf),
		TreeHead: sigsumtypes.CosignedTreeHead{
			SignedTreeHead: sth,
			Cosignatures: map[sigsumcrypto.Hash]sigsumtypes.Cosignature{
				s.witnessPub.Hash(): cs,
			},
		},
		Inclusion: sigsumtypes.InclusionProof{
			LeafIndex: 1,
			Path:      []sigsumcrypto.Hash{otherLeafHash},
		},
	}, nil
}

type cliFeedHarness struct {
	t           *testing.T
	repoDir     string
	now         time.Time
	rootSigners []releasecli.Signer
	targSigners []releasecli.Signer
	snapSigner  releasecli.Signer
	tsSigner    releasecli.Signer
	sigsum      testSigsum
	pinnedRoot  []byte
}

func newCLIFeedHarness(t *testing.T, now time.Time) *cliFeedHarness {
	t.Helper()
	repoDir := filepath.Join(t.TempDir(), "repo")
	rootSigners := []releasecli.Signer{
		newTestPIVSigner(t, "root-1"),
		newTestPIVSigner(t, "root-2"),
		newTestPIVSigner(t, "root-3"),
	}
	targSigners := []releasecli.Signer{
		newTestPIVSigner(t, "targets-1"),
		newTestPIVSigner(t, "targets-2"),
		newTestPIVSigner(t, "targets-3"),
	}
	snapSigner := newTestSoftwareSigner(t, "snapshot")
	tsSigner := newTestSoftwareSigner(t, "timestamp")
	sigsum := newTestSigsum(t)
	sigsumCfg := sigsum.config()
	sigsumCfg.SubmitKeys = []string{formatOpenSSHEd25519Pub(sigsum.submitPub)}
	sigsumCfg.Mode = releasetrust.LogProofRequired

	_, err := releasecli.InitRoot(releasecli.RootInitOptions{
		RepoDir:            repoDir,
		RootKeys:           tufKeysForSigners(t, rootSigners),
		RootThreshold:      2,
		TargetsKeys:        tufKeysForSigners(t, targSigners),
		TargetsThreshold:   2,
		SnapshotKeys:       tufKeysForSigners(t, []releasecli.Signer{snapSigner}),
		SnapshotThreshold:  1,
		TimestampKeys:      tufKeysForSigners(t, []releasecli.Signer{tsSigner}),
		TimestampThreshold: 1,
		Sigsum:             &sigsumCfg,
		Environment:        releasetrust.RootEnvironmentStaging,
		Signers:            rootSigners[:2],
		Now:                now,
	})
	if err != nil {
		t.Fatalf("InitRoot: %v", err)
	}
	pinnedRoot, err := os.ReadFile(filepath.Join(repoDir, "metadata", "1.root.json"))
	if err != nil {
		t.Fatalf("read pinned root: %v", err)
	}
	return &cliFeedHarness{
		t:           t,
		repoDir:     repoDir,
		now:         now,
		rootSigners: rootSigners,
		targSigners: targSigners,
		snapSigner:  snapSigner,
		tsSigner:    tsSigner,
		sigsum:      sigsum,
		pinnedRoot:  pinnedRoot,
	}
}

func formatOpenSSHEd25519Pub(pub sigsumcrypto.PublicKey) string {
	var buf bytes.Buffer
	buf.Write([]byte{0, 0, 0, 11})
	buf.WriteString("ssh-ed25519")
	buf.Write([]byte{0, 0, 0, 32})
	buf.Write(pub[:])
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(buf.Bytes()) + " test-submitter"
}

func tufKeysForSigners(t *testing.T, signers []releasecli.Signer) []*metadata.Key {
	t.Helper()
	keys := make([]*metadata.Key, 0, len(signers))
	for _, s := range signers {
		k, err := s.TUFKey()
		if err != nil {
			t.Fatalf("TUFKey: %v", err)
		}
		keys = append(keys, k)
	}
	return keys
}

func (h *cliFeedHarness) publish(m release.Manifest) release.Digest {
	h.t.Helper()
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		h.t.Fatalf("marshal manifest %s: %v", m.Version, err)
	}
	res, err := releasecli.AddRelease(context.Background(), releasecli.AddReleaseOptions{
		RepoDir:      h.repoDir,
		RawManifest:  raw,
		SigsumSubmit: h.sigsum,
		SigsumSigner: h.sigsum.submitSigner,
		Signers:      h.targSigners[:2],
		Now:          h.now,
	})
	if err != nil {
		h.t.Fatalf("AddRelease %s: %v", m.Version, err)
	}
	if _, err := releasecli.SignRole(releasecli.SignRoleOptions{
		RepoDir: h.repoDir,
		Role:    metadata.SNAPSHOT,
		Signer:  h.snapSigner,
		Now:     h.now,
	}); err != nil {
		h.t.Fatalf("SignRole snapshot: %v", err)
	}
	if _, err := releasecli.SignRole(releasecli.SignRoleOptions{
		RepoDir: h.repoDir,
		Role:    metadata.TIMESTAMP,
		Signer:  h.tsSigner,
		Now:     h.now,
	}); err != nil {
		h.t.Fatalf("SignRole timestamp: %v", err)
	}
	return res.ManifestDigest
}

func (h *cliFeedHarness) revoke(digest release.Digest, version string, seq, minReplacement int64, reason string) {
	h.t.Helper()
	if _, err := releasecli.RevokeRelease(releasecli.RevokeReleaseOptions{
		RepoDir:                h.repoDir,
		Digest:                 digest,
		Version:                version,
		Sequence:               seq,
		MinReplacementSequence: minReplacement,
		Reason:                 reason,
		Signers:                h.rootSigners[:2],
		Now:                    h.now,
	}); err != nil {
		h.t.Fatalf("RevokeRelease %s: %v", version, err)
	}
	signSymptomOnlineRoles(h.t, h)
}

func (h *cliFeedHarness) verifyRepo() {
	h.t.Helper()
	if _, err := releasecli.VerifyRepo(releasecli.VerifyOptions{
		RepoDir: h.repoDir,
		Now:     h.now,
	}); err != nil {
		h.t.Fatalf("VerifyRepo: %v", err)
	}
}

func (h *cliFeedHarness) fsRepo() releasetrust.Repository {
	return releasetrust.NewFSRepository(os.DirFS(h.repoDir))
}

func (h *cliFeedHarness) requestFor(runningVersion string, state releasetrust.State) releasetrust.Request {
	return releasetrust.Request{
		PinnedRoot:     h.pinnedRoot,
		MinSequence:    1,
		Channel:        release.ChannelStable,
		RunningUpdater: releasetrust.UpdaterVersion,
		RunningVersion: runningVersion,
		State:          state,
		Now:            func() time.Time { return h.now },
	}
}

func (h *cliFeedHarness) verifyOK(req releasetrust.Request) releasetrust.Result {
	h.t.Helper()
	res, err := releasetrust.Verify(context.Background(), h.fsRepo(), req)
	if err != nil {
		h.t.Fatalf("releasetrust.Verify(%s): %v", req.RunningVersion, err)
	}
	return res
}

func assertNoCandidates(t *testing.T, label string, res releasetrust.Result) {
	t.Helper()
	if len(res.Candidates) != 0 || res.SameMinor != nil || res.NextMinor != nil || len(res.Refusals) != 0 {
		t.Fatalf("%s: expected 0 candidates and 0 refusals, got candidates=%d same=%v next=%v refusals=%d",
			label, len(res.Candidates), res.SameMinor, res.NextMinor, len(res.Refusals))
	}
}

func assertCandidateSlot(t *testing.T, label string, cand *releasetrust.Candidate, wantVer string, wantSeq int64) {
	t.Helper()
	if cand == nil {
		t.Fatalf("%s: expected candidate %s (seq %d), got nil", label, wantVer, wantSeq)
	}
	if cand.Manifest.Version != wantVer || cand.Manifest.Sequence != wantSeq {
		t.Fatalf("%s: got %s (seq %d), want %s (seq %d)",
			label, cand.Manifest.Version, cand.Manifest.Sequence, wantVer, wantSeq)
	}
}

func TestReleaseTrustTwoSupportedMinorsBackportAndRecovery(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	h := newCLIFeedHarness(t, now)

	m142 := sampleManifest("1.4.2", 8, releasetrust.UpdaterVersion)
	m142.Requires.CRDRevision = 1
	m151 := sampleManifest("1.5.1", 10, releasetrust.UpdaterVersion)
	m151.Requires.CRDRevision = 2
	m143 := sampleManifest("1.4.3", 11, releasetrust.UpdaterVersion)
	m143.Requires.CRDRevision = 1
	m152 := sampleManifest("1.5.2", 12, releasetrust.UpdaterVersion)
	m152.Requires.CRDRevision = 2

	d142 := h.publish(m142)
	d151 := h.publish(m151)
	h.publish(m143)
	h.verifyRepo()

	assertNoCandidates(t, "1.5.1 before 1.5.2", h.verifyOK(h.requestFor("1.5.1", releasetrust.State{})))

	poll142 := h.verifyOK(h.requestFor("1.4.2", releasetrust.State{}))
	if len(poll142.Candidates) != 2 {
		t.Fatalf("1.4.2 first poll: got %d candidates, want 2", len(poll142.Candidates))
	}
	assertCandidateSlot(t, "1.4.2 first poll same-minor", poll142.SameMinor, "1.4.3", 11)
	assertCandidateSlot(t, "1.4.2 first poll next-minor", poll142.NextMinor, "1.5.1", 10)

	poll142Again := h.verifyOK(h.requestFor("1.4.2", poll142.State))
	if len(poll142Again.Candidates) != 2 {
		t.Fatalf("1.4.2 second poll: got %d candidates, want 2", len(poll142Again.Candidates))
	}
	assertCandidateSlot(t, "1.4.2 second poll same-minor", poll142Again.SameMinor, "1.4.3", 11)
	assertCandidateSlot(t, "1.4.2 second poll next-minor", poll142Again.NextMinor, "1.5.1", 10)

	assertNoCandidates(t, "1.4.3 before 1.5.2", h.verifyOK(h.requestFor("1.4.3", releasetrust.State{})))

	h.publish(m152)
	h.verifyRepo()

	poll143After152 := h.verifyOK(h.requestFor("1.4.3", releasetrust.State{}))
	if len(poll143After152.Candidates) != 1 || poll143After152.SameMinor != nil {
		t.Fatalf("1.4.3 after 1.5.2: expected 1 next-minor candidate, got len=%d same=%v", len(poll143After152.Candidates), poll143After152.SameMinor)
	}
	assertCandidateSlot(t, "1.4.3 after 1.5.2 next-minor", poll143After152.NextMinor, "1.5.2", 12)

	poll151After152 := h.verifyOK(h.requestFor("1.5.1", releasetrust.State{}))
	if len(poll151After152.Candidates) != 1 || poll151After152.NextMinor != nil {
		t.Fatalf("1.5.1 after 1.5.2: expected 1 same-minor candidate, got len=%d next=%v", len(poll151After152.Candidates), poll151After152.NextMinor)
	}
	assertCandidateSlot(t, "1.5.1 after 1.5.2 same-minor", poll151After152.SameMinor, "1.5.2", 12)

	h.revoke(d142, "1.4.2", 8, 11, "critical defect in 1.4.2")
	revoked142State := releasetrust.State{LastSeenDigest: d142, LastSeenSequence: 8}
	rec142 := h.verifyOK(h.requestFor("1.4.2", revoked142State))
	if len(rec142.Candidates) != 2 {
		t.Fatalf("revoked 1.4.2 recovery: got %d candidates, want 2", len(rec142.Candidates))
	}
	assertCandidateSlot(t, "revoked 1.4.2 same-minor", rec142.SameMinor, "1.4.3", 11)
	assertCandidateSlot(t, "revoked 1.4.2 next-minor", rec142.NextMinor, "1.5.2", 12)

	explicit151 := h.requestFor("1.4.2", revoked142State)
	explicit151.TargetPath = "releases/stable/1.5.1.json"
	assertRefusal(t, mustVerifyErr(h.fsRepo(), explicit151), releasetrust.ReasonRollback)

	h.revoke(d151, "1.5.1", 10, 12, "critical defect in 1.5.1")
	revoked151State := releasetrust.State{LastSeenDigest: d151, LastSeenSequence: 10}
	rec151 := h.verifyOK(h.requestFor("1.5.1", revoked151State))
	if len(rec151.Candidates) != 1 || rec151.NextMinor != nil {
		t.Fatalf("revoked 1.5.1 recovery: expected 1 same-minor candidate, got len=%d next=%v", len(rec151.Candidates), rec151.NextMinor)
	}
	assertCandidateSlot(t, "revoked 1.5.1 same-minor", rec151.SameMinor, "1.5.2", 12)
	h.verifyRepo()
}
