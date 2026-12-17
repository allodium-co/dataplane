package releaseverifier

import (
	"bytes"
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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releasetrust"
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

type testFeedRepo struct {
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

func newTestFeedRepo(t *testing.T, now time.Time) *testFeedRepo {
	return newTestFeedRepoWithMode(t, now, releasetrust.LogProofRequired)
}

func newTestFeedRepoWithMode(t *testing.T, now time.Time, mode releasetrust.LogProofMode) *testFeedRepo {
	t.Helper()
	r := &testFeedRepo{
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
	r.writeRoot(1, r.now.Add(365*24*time.Hour), mode)
	r.pinnedRoot = append([]byte(nil), r.files["metadata/1.root.json"]...)
	r.writeRevocations(release.RevocationList{
		Schema:  release.CurrentSchemaVersion,
		Version: 1,
		Expires: r.now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
		Revoked: []release.Revocation{},
	})
	return r
}

func (r *testFeedRepo) writeRoot(version int64, exp time.Time, mode releasetrust.LogProofMode) {
	r.t.Helper()
	root := metadata.Root(exp)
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

func (r *testFeedRepo) writeRevocations(rl release.RevocationList) {
	r.t.Helper()
	raw, err := releasetrust.SignRevocationList(rl, r.rootKeys[0].signer, r.rootKeys[1].signer)
	if err != nil {
		r.t.Fatal(err)
	}
	r.listedRevocations = snapshotEntryFor(rl.Version, raw)
	r.files[releasetrust.RevocationsPath] = raw
	r.files[releasetrust.RevocationListPath(rl.Version)] = raw
	if r.snapVersion > 0 {
		r.writeSnapshot()
		r.writeTimestamp(r.now.Add(24 * time.Hour))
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

func (r *testFeedRepo) writeHold(d release.Digest, reason string) {
	r.t.Helper()
	h := releasetrust.Hold{
		Schema:   release.CurrentSchemaVersion,
		Digest:   d,
		Reason:   reason,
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
	r.writeTimestamp(r.now.Add(24 * time.Hour))
}

func (r *testFeedRepo) publish(m release.Manifest, includeProof bool, targetSigners []testKey) release.Target {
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
	if includeProof {
		tgt.Custom.SigsumProof = proofPath
		r.files["targets/"+proofPath] = r.sigsum.prove(r.t, raw)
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
	idx := strings.LastIndex(tgt.Path, "/")
	remote := tgt.Path[:idx+1] + tgt.Hashes[release.HashSHA256] + "." + tgt.Path[idx+1:]
	r.files["targets/"+remote] = raw
	r.resignOnline(targetSigners, r.now.Add(24*time.Hour))
	return tgt
}

func (r *testFeedRepo) resignOnline(targetSigners []testKey, tsExp time.Time) {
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
	r.files[fmt.Sprintf("metadata/%d.targets.json", r.tgtVersion)] = tgtRaw
	r.writeSnapshot()
	r.writeTimestamp(tsExp)
}

func (r *testFeedRepo) writeSnapshot() {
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

func (r *testFeedRepo) writeTimestamp(exp time.Time) {
	r.t.Helper()
	r.tsVersion++
	ts := metadata.Timestamp(exp)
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

func (r *testFeedRepo) fsRepo() releasetrust.Repository {
	m := make(fstest.MapFS, len(r.files))
	for k, v := range r.files {
		m[k] = &fstest.MapFile{Data: append([]byte(nil), v...)}
	}
	return releasetrust.NewFSRepository(m)
}

func (r *testFeedRepo) writeToDir(dir string) {
	r.t.Helper()
	for rel, data := range r.files {
		dst := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			r.t.Fatal(err)
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			r.t.Fatal(err)
		}
	}
}

func testNamespaceMap() map[string]string {
	return map[string]string{
		NamespaceRoleIssuer:  "tenant-issuer",
		NamespaceRoleStorage: "tenant-storage",
		NamespaceRoleCompute: "tenant-compute",
	}
}

func sampleManifest(version string, seq int64, chart *release.Chart) release.Manifest {
	return release.Manifest{
		Schema:     release.CurrentSchemaVersion,
		Version:    version,
		Sequence:   seq,
		Channel:    release.ChannelStable,
		Disruption: release.DisruptionNone,
		Source:     release.Source{Repo: "allodium-co/dataplane", Tag: "v" + version, Commit: strings.Repeat("a", 40)},
		Requires:   release.Requirements{Updater: 1},
		Components: []release.Component{{
			Name:      "agent",
			Module:    release.ModuleBase,
			Namespace: NamespaceRoleCompute,
			Chart:     chart,
			Images: []release.Image{{
				Name:   "allodium-agent",
				Digest: release.Digest("sha256:" + strings.Repeat("1", 64)),
				Origin: release.OriginFirstParty,
			}},
		}},
		Steps: []release.Step{{
			Name:           "apply-agent",
			Kind:           release.StepApply,
			Component:      "agent",
			TimeoutSeconds: 120,
		}},
	}
}

type memReleaseStore struct {
	mu         sync.Mutex
	items      map[string]Release
	getErr     error
	listErr    error
	upsertErr  error
	failOnName string
}

func newMemReleaseStore() *memReleaseStore {
	return &memReleaseStore{items: make(map[string]Release)}
}

func (s *memReleaseStore) Get(_ context.Context, name string) (Release, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.getErr != nil {
		return Release{}, false, s.getErr
	}
	rel, ok := s.items[name]
	return rel, ok, nil
}

func (s *memReleaseStore) List(_ context.Context) ([]Release, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listErr != nil {
		return nil, s.listErr
	}
	out := make([]Release, 0, len(s.items))
	for _, rel := range s.items {
		out = append(out, rel)
	}
	return out, nil
}

func (s *memReleaseStore) Upsert(_ context.Context, rel Release) (Release, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.upsertErr != nil && (s.failOnName == "" || s.failOnName == rel.Metadata.Name) {
		return Release{}, s.upsertErr
	}
	if existing, ok := s.items[rel.Metadata.Name]; ok {
		rel.Status.FirstVerifiedAt = preserveFirstVerifiedAt(existing.Status, rel.Status)
	}
	s.items[rel.Metadata.Name] = rel
	return rel, nil
}

func (s *memReleaseStore) assertFeedCleared(t *testing.T, at string) {
	t.Helper()
	rel, found, _ := s.Get(context.Background(), "feed-stable")
	if !found {
		t.Fatal("the feed object is gone, want it kept and cleared")
	}
	status := rel.Status
	if status.RootFingerprint == "" || status.PinnedRootFingerprint == "" {
		t.Errorf("cleared feed status names no root: %+v", status)
	}
	status.RootFingerprint, status.PinnedRootFingerprint = "", ""
	want := ReleaseStatus{Phase: PhaseReplaced, Channel: "stable", Message: feedProblemOverMessage, LastCheckedAt: at}
	if !reflect.DeepEqual(status, want) || rel.Spec != (ReleaseSpec{Channel: "stable"}) {
		t.Errorf("feed object = %+v %+v, want only %+v", rel.Spec, status, want)
	}
}

type recordedEvent struct {
	eventType   string
	reason      string
	releaseName string
	message     string
}

type memEventRecorder struct {
	mu     sync.Mutex
	events []recordedEvent
}

func (r *memEventRecorder) Record(_ context.Context, eventType, reason, releaseName, message string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, recordedEvent{
		eventType:   eventType,
		reason:      reason,
		releaseName: releaseName,
		message:     message,
	})
	return nil
}

func TestNewVerifierValidation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	feed := newTestFeedRepo(t, now)
	validRender := RenderOptions{NamespaceMap: testNamespaceMap()}

	if _, err := NewVerifier(Config{PinnedRoot: feed.pinnedRoot, Channel: release.ChannelStable, Render: validRender}, nil, nil, nil, nil, nil, nil); err == nil {
		t.Error("expected error for nil repo")
	}
	if _, err := NewVerifier(Config{Channel: release.ChannelStable, Render: validRender}, feed.fsRepo(), nil, nil, nil, nil, nil); err == nil {
		t.Error("expected error for empty pinned root")
	}
	if _, err := NewVerifier(Config{PinnedRoot: feed.pinnedRoot, Channel: "invalid", Render: validRender}, feed.fsRepo(), nil, nil, nil, nil, nil); err == nil {
		t.Error("expected error for invalid channel")
	}
	if _, err := NewVerifier(Config{PinnedRoot: feed.pinnedRoot, Channel: release.ChannelStable, UpdatePolicy: "bad", Render: validRender}, feed.fsRepo(), nil, nil, nil, nil, nil); err == nil {
		t.Error("expected error for invalid update policy")
	}
	if _, err := NewVerifier(Config{PinnedRoot: feed.pinnedRoot, Channel: release.ChannelStable}, feed.fsRepo(), nil, nil, nil, nil, nil); !errors.Is(err, ErrInvalidNamespaceMap) {
		t.Errorf("missing namespace map err = %v, want ErrInvalidNamespaceMap", err)
	}
	if _, err := NewVerifier(Config{
		PinnedRoot: feed.pinnedRoot,
		Channel:    release.ChannelStable,
		Render:     RenderOptions{NamespaceMap: map[string]string{NamespaceRoleIssuer: "i", NamespaceRoleCompute: "c"}},
	}, feed.fsRepo(), nil, nil, nil, nil, nil); !errors.Is(err, ErrInvalidNamespaceMap) {
		t.Errorf("incomplete namespace map err = %v, want ErrInvalidNamespaceMap", err)
	}
	if _, err := NewVerifier(Config{
		PinnedRoot: feed.pinnedRoot,
		Channel:    release.ChannelStable,
		Render: RenderOptions{NamespaceMap: map[string]string{
			NamespaceRoleIssuer:  "i",
			NamespaceRoleStorage: "s",
			NamespaceRoleCompute: "c",
			"updater":            "u",
		}},
	}, feed.fsRepo(), nil, nil, nil, nil, nil); !errors.Is(err, ErrInvalidNamespaceMap) {
		t.Errorf("extended namespace map err = %v, want ErrInvalidNamespaceMap", err)
	}
	if _, err := NewVerifier(Config{
		PinnedRoot:     feed.pinnedRoot,
		Channel:        release.ChannelStable,
		ReleaseVersion: "not-semver",
		Render:         validRender,
	}, feed.fsRepo(), nil, nil, nil, nil, nil); err == nil {
		t.Error("expected error for invalid release version")
	}
	if _, err := NewVerifier(Config{
		PinnedRoot: feed.pinnedRoot,
		Channel:    release.ChannelStable,
		Ring:       "bogus-ring",
		Render:     validRender,
	}, feed.fsRepo(), nil, nil, nil, nil, nil); err == nil {
		t.Error("expected error for invalid ring")
	}
	if _, err := NewVerifier(Config{
		PinnedRoot: feed.pinnedRoot,
		Channel:    release.ChannelStable,
		Ring:       "bogus-ring",
		PolicyGate: U1PolicyGate{},
		Render:     validRender,
	}, feed.fsRepo(), nil, nil, nil, nil, nil); err == nil {
		t.Error("expected error for invalid ring even with custom PolicyGate")
	}
	neg := -time.Second
	if _, err := NewVerifier(Config{
		PinnedRoot: feed.pinnedRoot,
		Channel:    release.ChannelStable,
		Soak:       &neg,
		Render:     validRender,
	}, feed.fsRepo(), nil, nil, nil, nil, nil); err == nil {
		t.Error("expected error for negative soak")
	}
	if _, err := NewVerifier(Config{
		PinnedRoot:       feed.pinnedRoot,
		Channel:          release.ChannelStable,
		CosignPublicKeys: []string{"not-a-pem-key"},
		Render:           validRender,
	}, feed.fsRepo(), nil, nil, nil, nil, nil); err == nil {
		t.Error("expected error for invalid cosign public keys")
	}
}

func TestVerifier_RefusalAfterRootRotationUsesRotatedRootFingerprint(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	currentTime := now
	feed := newTestFeedRepo(t, now)
	feed.writeRoot(2, now.Add(365*24*time.Hour), releasetrust.LogProofRequired)
	feed.publish(sampleManifest("1.0.0", 1, nil), true, feed.targetKeys[:2])

	v1Fingerprint := string(release.DigestBytes(feed.pinnedRoot))
	v2Fingerprint := string(release.DigestBytes(feed.files["metadata/2.root.json"]))
	if v1Fingerprint == v2Fingerprint {
		t.Fatal("v1 and v2 root fingerprints must differ")
	}

	dynRepo := &mutableRepo{feed: feed}
	store := newMemReleaseStore()
	v, err := NewVerifier(Config{
		PinnedRoot: feed.pinnedRoot,
		Channel:    release.ChannelStable,
		Render:     RenderOptions{NamespaceMap: testNamespaceMap()},
		Now:        func() time.Time { return currentTime },
	}, dynRepo, nil, store, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	rel1, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce 1: %v", err)
	}
	if rel1.Status.Phase != PhaseAvailable || rel1.Status.RootVersion != 2 || rel1.Status.RootFingerprint != v2Fingerprint {
		t.Fatalf("poll 1 = %+v, want Available rootVersion=2 fingerprint=%s", rel1.Status, v2Fingerprint)
	}

	currentTime = now.Add(48 * time.Hour)
	rel2, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce 2: %v", err)
	}
	if rel2.Status.Phase != PhaseStale || rel2.Status.RootFingerprint != v2Fingerprint {
		t.Errorf("poll 2 refusal = %+v, want rotated v2 RootFingerprint %s (not v1 %s)", rel2.Status, v2Fingerprint, v1Fingerprint)
	}
}

func TestVerifier_PollOnceVerifiedWithDiffDriftMetricsEvents(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	feed := newTestFeedRepo(t, now)
	chartRaw, chartMeta := buildTestChartArchive(t, "allodium-agent", "1.0.0", standardChartFiles("allodium-agent", "1.0.0"))
	feed.files["charts/allodium-agent-1.0.0.tgz"] = chartRaw
	manifest := sampleManifest("1.0.0", 1, &chartMeta)
	feed.publish(manifest, true, feed.targetKeys[:2])

	store := newMemReleaseStore()
	_, _ = store.Upsert(context.Background(), Release{Metadata: ObjectMeta{Name: "feed-stable"}})
	events := &memEventRecorder{}
	metrics := NewMetrics()
	cluster := &fakeClusterReader{
		objects: map[string]map[string]any{
			"apps/v1|Deployment|tenant-compute|allodium-agent-web": {
				"apiVersion": "apps/v1",
				"kind":       "Deployment",
				"metadata":   map[string]any{"name": "allodium-agent-web", "labels": map[string]any{"app.kubernetes.io/name": "allodium-agent"}, "annotations": map[string]any{"lookup-present": "no"}},
				"spec": map[string]any{
					"replicas": float64(9),
					"template": map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "app", "image": "ghcr.io/allodium/app:1.0.0", "args": []any{"--serve"}}}}},
				},
			},
			"v1|ConfigMap|tenant-compute|allodium-agent-cfg": {
				"apiVersion": "v1",
				"kind":       "ConfigMap",
				"metadata": map[string]any{
					"name":        "allodium-agent-cfg",
					"labels":      map[string]any{"app.kubernetes.io/managed-by": "Helm"},
					"annotations": map[string]any{"meta.helm.sh/release-name": "allodium-agent"},
				},
				"data": map[string]any{"mode": "prod", "extra": "base"},
			},
		},
	}

	v, err := NewVerifier(Config{
		PinnedRoot:     feed.pinnedRoot,
		Channel:        release.ChannelStable,
		RunningVersion: "0.9.0",
		Render:         RenderOptions{NamespaceMap: testNamespaceMap()},
		Now:            func() time.Time { return now },
	}, feed.fsRepo(), nil, store, cluster, events, metrics)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if v.Ready() {
		t.Fatal("verifier should not be ready before first poll")
	}

	rel, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if !v.Ready() {
		t.Fatal("verifier should be ready after first poll")
	}
	if rel.Metadata.Name != "release-1.0.0" || rel.Status.Phase != PhaseAvailable || !rel.Status.Verified || rel.Status.Stale {
		t.Fatalf("unexpected release status: %+v", rel)
	}
	if rel.Status.TimestampExpiresAt == "" || rel.Status.Plan == nil || rel.Status.Diff == nil || rel.Status.Drift == nil {
		t.Fatalf("expected plan, diff, drift, timestampExpiresAt: %+v", rel.Status)
	}
	if !rel.Status.Drift.Drifted || rel.Status.Drift.DriftedCount != 1 || rel.Status.Drift.AdoptableCount != 1 {
		t.Errorf("drift = %+v, want drifted=1 adoptable=1", rel.Status.Drift)
	}
	store.assertFeedCleared(t, now.Format(time.RFC3339))
	if len(events.events) != 2 || events.events[0].reason != "ReleaseVerified" || events.events[1].reason != "ReleaseDrifted" {
		t.Errorf("events = %+v", events.events)
	}

	rec := httptest.NewRecorder()
	NewHTTPHandler(metrics, v.Ready).ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, wantMetric := range []string{
		"allodium_release_verifier_running_info",
		"allodium_release_verifier_newest_verified_sequence 1",
		"allodium_release_verifier_drifted_objects 1",
		"allodium_release_verifier_adoptable_objects 1",
		"allodium_release_verifier_feed_stale 0",
	} {
		if !strings.Contains(body, wantMetric) {
			t.Errorf("/metrics missing %q", wantMetric)
		}
	}
}

func TestVerifier_RefusalsAndStaleAndRecovery(t *testing.T) {
	t.Parallel()

	t.Run("single signature refused", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		feed := newTestFeedRepo(t, now)
		feed.publish(sampleManifest("1.0.0", 1, nil), true, feed.targetKeys[:1])

		store := newMemReleaseStore()
		events := &memEventRecorder{}
		v, err := NewVerifier(Config{PinnedRoot: feed.pinnedRoot, Channel: release.ChannelStable, Render: RenderOptions{NamespaceMap: testNamespaceMap()}, Now: func() time.Time { return now }}, feed.fsRepo(), nil, store, nil, events, nil)
		if err != nil {
			t.Fatal(err)
		}
		rel, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce: %v", err)
		}
		if rel.Metadata.Name != "feed-stable" || rel.Status.Phase != PhaseRefused || rel.Status.Reason != string(releasetrust.ReasonInsufficientSignatures) {
			t.Errorf("got = %+v", rel)
		}
		if len(events.events) != 1 || events.events[0].reason != "ReleaseRefused" {
			t.Errorf("events = %+v", events.events)
		}
	})

	t.Run("tampered chart and missing chart refuse without advancing state", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		feed := newTestFeedRepo(t, now)
		chartRaw, chartMeta := buildTestChartArchive(t, "allodium-agent", "1.0.0", standardChartFiles("allodium-agent", "1.0.0"))
		tampered := append([]byte(nil), chartRaw...)
		tampered[0] ^= 0xff
		feed.files["charts/allodium-agent-1.0.0.tgz"] = tampered
		feed.publish(sampleManifest("1.0.0", 1, &chartMeta), true, feed.targetKeys[:2])

		v, err := NewVerifier(Config{PinnedRoot: feed.pinnedRoot, Channel: release.ChannelStable, Render: RenderOptions{NamespaceMap: testNamespaceMap()}, Now: func() time.Time { return now }}, feed.fsRepo(), nil, newMemReleaseStore(), nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		rel, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if rel.Status.Phase != PhaseRefused || rel.Status.Reason != string(releasetrust.ReasonInvalidChart) {
			t.Errorf("tampered chart = %+v", rel.Status)
		}

		missingFeed := newTestFeedRepo(t, now)
		missingFeed.publish(sampleManifest("1.0.0", 1, &chartMeta), true, missingFeed.targetKeys[:2])
		v2, _ := NewVerifier(Config{PinnedRoot: missingFeed.pinnedRoot, Channel: release.ChannelStable, Render: RenderOptions{NamespaceMap: testNamespaceMap()}, Now: func() time.Time { return now }}, missingFeed.fsRepo(), nil, nil, nil, nil, nil)
		rel2, err := v2.PollOnce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if rel2.Status.Reason != string(releasetrust.ReasonMissingChart) {
			t.Errorf("missing chart = %+v", rel2.Status)
		}
	})

	t.Run("stale preserves prior verified release and recovers cleanly", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		currentTime := now
		feed := newTestFeedRepo(t, now)
		feed.publish(sampleManifest("1.0.0", 1, nil), true, feed.targetKeys[:2])

		store := newMemReleaseStore()
		events := &memEventRecorder{}
		dynRepo := &mutableRepo{feed: feed}
		v, err := NewVerifier(Config{PinnedRoot: feed.pinnedRoot, Channel: release.ChannelStable, Render: RenderOptions{NamespaceMap: testNamespaceMap()}, Now: func() time.Time { return currentTime }}, dynRepo, nil, store, nil, events, nil)
		if err != nil {
			t.Fatal(err)
		}
		if rel, err := v.PollOnce(context.Background()); err != nil || rel.Status.Phase != PhaseAvailable {
			t.Fatalf("initial poll = %+v, %v", rel, err)
		}

		currentTime = now.Add(48 * time.Hour)
		staleRel, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if staleRel.Metadata.Name != "feed-stable" || staleRel.Status.Phase != PhaseStale || !staleRel.Status.Stale || staleRel.Status.Reason != string(releasetrust.ReasonStale) {
			t.Errorf("stale rel = %+v", staleRel)
		}
		if prior, ok, _ := store.Get(context.Background(), "release-1.0.0"); !ok || prior.Status.Phase != PhaseAvailable {
			t.Errorf("prior verified release corrupted: %+v", prior)
		}
		if events.events[len(events.events)-1].reason != "FeedStale" {
			t.Errorf("last event = %+v, want FeedStale", events.events[len(events.events)-1])
		}

		feed.writeTimestamp(currentTime.Add(24 * time.Hour))
		recovered, err := v.PollOnce(context.Background())
		if err != nil || recovered.Status.Phase != PhaseAvailable {
			t.Fatalf("recovery = %+v, %v", recovered, err)
		}
		store.assertFeedCleared(t, currentTime.Format(time.RFC3339))
	})

	t.Run("held release also marks existing release CR refused", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		feed := newTestFeedRepo(t, now)
		tgt := feed.publish(sampleManifest("1.0.0", 1, nil), true, feed.targetKeys[:2])
		store := newMemReleaseStore()
		dynRepo := &mutableRepo{feed: feed}
		v, _ := NewVerifier(Config{PinnedRoot: feed.pinnedRoot, Channel: release.ChannelStable, Render: RenderOptions{NamespaceMap: testNamespaceMap()}, Now: func() time.Time { return now }}, dynRepo, nil, store, nil, nil, nil)

		if _, err := v.PollOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		feed.writeHold(tgt.Digest(), "regression in trino")
		heldFeed, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if heldFeed.Status.Reason != string(releasetrust.ReasonHeld) || heldFeed.Status.Hold == nil {
			t.Fatalf("held feed = %+v", heldFeed.Status)
		}
		existing, ok, _ := store.Get(context.Background(), "release-1.0.0")
		if !ok || existing.Status.Phase != PhaseRefused || existing.Status.Reason != string(releasetrust.ReasonHeld) || existing.Status.Hold == nil {
			t.Errorf("existing release should be marked held: %+v", existing)
		}
	})

	t.Run("revoked and rollback refused", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		feed := newTestFeedRepo(t, now)
		tgt := feed.publish(sampleManifest("1.0.0", 1, nil), true, feed.targetKeys[:2])
		feed.writeRevocations(release.RevocationList{
			Schema:  release.CurrentSchemaVersion,
			Version: 2,
			Expires: now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
			Revoked: []release.Revocation{{Digest: tgt.Digest(), Version: "1.0.0", Reason: "cve", RevokedAt: now.Format(time.RFC3339), MinReplacementSequence: 2}},
		})
		v, _ := NewVerifier(Config{PinnedRoot: feed.pinnedRoot, Channel: release.ChannelStable, Render: RenderOptions{NamespaceMap: testNamespaceMap()}, Now: func() time.Time { return now }}, feed.fsRepo(), nil, nil, nil, nil, nil)
		rel, err := v.PollOnce(context.Background())
		if err != nil || rel.Status.Reason != string(releasetrust.ReasonRevoked) {
			t.Fatalf("revoked = %+v, %v", rel.Status, err)
		}

		store := newMemReleaseStore()
		_, _ = store.Upsert(context.Background(), Release{
			Metadata: ObjectMeta{Name: "release-2.0.0"},
			Status:   ReleaseStatus{Phase: PhaseAvailable, Verified: true, Sequence: 5, Digest: "sha256:" + strings.Repeat("9", 64)},
		})
		rbFeed := newTestFeedRepo(t, now)
		rbFeed.publish(sampleManifest("1.0.0", 4, nil), true, rbFeed.targetKeys[:2])
		vRB, _ := NewVerifier(Config{PinnedRoot: rbFeed.pinnedRoot, Channel: release.ChannelStable, Render: RenderOptions{NamespaceMap: testNamespaceMap()}, Now: func() time.Time { return now }}, rbFeed.fsRepo(), nil, store, nil, nil, nil)
		rbRel, err := vRB.PollOnce(context.Background())
		if err != nil || rbRel.Status.Reason != string(releasetrust.ReasonRollback) {
			t.Fatalf("rollback = %+v, %v", rbRel.Status, err)
		}
	})
}

type mutableRepo struct {
	feed *testFeedRepo
}

func (m *mutableRepo) Fetch(ctx context.Context, relPath string, maxBytes int64) ([]byte, error) {
	return m.feed.fsRepo().Fetch(ctx, relPath, maxBytes)
}

func TestVerifier_BlockedRequirementsSigsumWarnAndRun(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	feed := newTestFeedRepoWithMode(t, now, releasetrust.LogProofWarn)
	m := sampleManifest("1.0.1", 12, nil)
	m.Requires = release.Requirements{
		Updater:             1,
		CRDRevision:         5,
		ConfigSchema:        3,
		UpgradeFromSequence: 10,
		Module:              "2.0.0",
		Kubernetes:          "1.31.0",
	}
	m.Migrations = []release.Migration{{
		ID:        "m1",
		Component: "agent",
		Database:  "polaris",
		Job:       "polaris-migrate",
		Class:     release.MigrationExpand,
	}}
	feed.publish(m, false, feed.targetKeys[:2])

	events := &memEventRecorder{}
	metrics := NewMetrics()
	v, err := NewVerifier(Config{
		PinnedRoot:      feed.pinnedRoot,
		Channel:         release.ChannelStable,
		RunningVersion:  "0.9.0",
		CurrentSequence: 1,
		InstallConfig: &memInstallConfigReader{
			cfg:   sampleInstallConfig(),
			facts: installconfig.Facts{CRDRevision: 2, ModuleVersion: "1.5.0"},
		},
		KubeVersion:  staticKubeVersion("v1.30.0"),
		Render:       RenderOptions{NamespaceMap: testNamespaceMap()},
		PollInterval: 5 * time.Millisecond,
		Now:          func() time.Time { return now },
	}, feed.fsRepo(), nil, newMemReleaseStore(), nil, events, metrics)
	if err != nil {
		t.Fatal(err)
	}
	rel, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rel.Status.Phase != PhaseBlocked || rel.Status.Reason != "requirements_unmet" {
		t.Fatalf("status = %+v, want Blocked", rel.Status)
	}
	wantBlocked := []string{"crd_revision", "config_schema", "upgrade_from_sequence", "module", "kubernetes"}
	if !slices.Equal(rel.Status.Requirements.BlockedBy, wantBlocked) {
		t.Errorf("blockedBy = %v, want %v", rel.Status.Requirements.BlockedBy, wantBlocked)
	}
	if len(rel.Status.Warnings) == 0 {
		t.Error("expected sigsum warn warning")
	}
	if events.events[0].reason != "ReleaseBlocked" {
		t.Errorf("event = %+v, want ReleaseBlocked", events.events[0])
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := v.Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Run err = %v, want DeadlineExceeded", err)
	}
}

func TestVerifier_ErrorPathsAndHelpers(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	feed := newTestFeedRepo(t, now)
	chartRaw, chartMeta := buildTestChartArchive(t, "allodium-agent", "1.0.0", standardChartFiles("allodium-agent", "1.0.0"))
	feed.files["charts/allodium-agent-1.0.0.tgz"] = chartRaw
	feed.publish(sampleManifest("1.0.0", 1, &chartMeta), true, feed.targetKeys[:2])

	listErrStore := newMemReleaseStore()
	listErrStore.listErr = errors.New("list failed")
	v1, _ := NewVerifier(Config{PinnedRoot: feed.pinnedRoot, Channel: release.ChannelStable, Render: RenderOptions{NamespaceMap: testNamespaceMap()}, Now: func() time.Time { return now }}, feed.fsRepo(), nil, listErrStore, nil, nil, nil)
	if _, err := v1.PollOnce(context.Background()); err == nil {
		t.Error("expected list error")
	}

	upsertErrStore := newMemReleaseStore()
	upsertErrStore.upsertErr = errors.New("upsert failed")
	v2, _ := NewVerifier(Config{PinnedRoot: feed.pinnedRoot, Channel: release.ChannelStable, Render: RenderOptions{NamespaceMap: testNamespaceMap()}, Now: func() time.Time { return now }}, feed.fsRepo(), nil, upsertErrStore, nil, nil, nil)
	if _, err := v2.PollOnce(context.Background()); err == nil {
		t.Error("expected upsert error")
	}

	v3, _ := NewVerifier(Config{PinnedRoot: feed.pinnedRoot, Channel: release.ChannelStable, Render: RenderOptions{NamespaceMap: testNamespaceMap()}, Now: func() time.Time { return now }}, feed.fsRepo(), nil, nil, &fakeClusterReader{err: errors.New("cluster down")}, nil, nil)
	if _, err := v3.PollOnce(context.Background()); err == nil {
		t.Error("expected cluster diff error")
	}

	if rootFingerprint(nil, nil) != "" {
		t.Error("rootFingerprint empty fallback failed")
	}
	if rootFingerprint(nil, []byte("pinned")) != string(release.DigestBytes([]byte("pinned"))) {
		t.Error("rootFingerprint fallback failed")
	}
	if rootFingerprint([]byte("rotated"), []byte("pinned")) != string(release.DigestBytes([]byte("rotated"))) {
		t.Error("rootFingerprint rotated root failed")
	}
	if _, ok := parseMatchingFirstVerifiedAt(ReleaseStatus{Digest: "sha256:1", FirstVerifiedAt: "not-a-timestamp"}, "sha256:1"); ok {
		t.Error("parseMatchingFirstVerifiedAt invalid timestamp should return false")
	}
	if _, ok := parseMatchingFirstVerifiedAt(ReleaseStatus{Digest: "sha256:other", FirstVerifiedAt: now.Format(time.RFC3339)}, "sha256:1"); ok {
		t.Error("parseMatchingFirstVerifiedAt mismatched digest should return false")
	}
	if gotTS, ok := parseMatchingFirstVerifiedAt(ReleaseStatus{Digest: "sha256:1", FirstVerifiedAt: now.Format(time.RFC3339)}, "sha256:1"); !ok || !gotTS.Equal(now) {
		t.Errorf("parseMatchingFirstVerifiedAt valid = (%v, %v), want (%v, true)", gotTS, ok, now)
	}
	var seeded releasetrust.State
	seedFromStoredReleases(&seeded, release.ChannelStable, "sha256:root-b", []Release{
		{Spec: ReleaseSpec{Channel: "beta"}, Status: ReleaseStatus{Verified: true, Digest: "sha256:1", Sequence: 99}},
		{Spec: ReleaseSpec{Channel: "stable"}, Status: ReleaseStatus{Verified: true, Digest: "sha256:2", Sequence: 5}},
	})
	if seeded.LastSeenSequence != 5 {
		t.Errorf("seeded sequence = %d, want 5 (filtered by channel)", seeded.LastSeenSequence)
	}
	for _, tc := range []struct {
		name         string
		status       ReleaseStatus
		wantSequence int64
	}{
		{name: "another pinned root", status: ReleaseStatus{PinnedRootFingerprint: "sha256:root-a"}, wantSequence: 0},
		{name: "same pinned root", status: ReleaseStatus{PinnedRootFingerprint: "sha256:root-b"}, wantSequence: 7},
		{name: "same pinned root after the feed rotated its root", status: ReleaseStatus{PinnedRootFingerprint: "sha256:root-b", RootFingerprint: "sha256:root-b-v2"}, wantSequence: 7},
		{name: "no recorded pinned root", status: ReleaseStatus{RootFingerprint: "sha256:root-a"}, wantSequence: 7},
	} {
		tc.status.Verified, tc.status.Digest, tc.status.Sequence = true, "sha256:1", 7
		var state releasetrust.State
		seedFromStoredReleases(&state, release.ChannelStable, "sha256:root-b", []Release{{Spec: ReleaseSpec{Channel: "stable"}, Status: tc.status}})
		if state.LastSeenSequence != tc.wantSequence {
			t.Errorf("%s: seeded sequence = %d, want %d", tc.name, state.LastSeenSequence, tc.wantSequence)
		}
	}
	if r, ok := releasetrust.ReasonOf(wrapChartRefusal(errors.New("bad template"))); !ok || r != releasetrust.ReasonInvalidManifest {
		t.Errorf("wrapChartRefusal(template) = %s, want invalid_manifest", r)
	}
	if r, ok := releasetrust.ReasonOf(wrapChartRefusal(fmt.Errorf("%w: kube-system", ErrUnmappedNamespace))); !ok || r != releasetrust.ReasonUnmappedNamespace {
		t.Errorf("wrapChartRefusal(unmapped) = %s, want unmapped_namespace", r)
	}
	if r, ok := releasetrust.ReasonOf(wrapChartRefusal(fmt.Errorf("%w: net", ErrChartFetch))); !ok || r != releasetrust.ReasonRepositoryUnavailable {
		t.Errorf("wrapChartRefusal(fetch) = %s, want repository_unavailable", r)
	}
	if timestampExpiry(nil) != "" || timestampExpiry([]byte("{bad")) != "" {
		t.Error("timestampExpiry invalid input should return empty")
	}
	if buildPlanStatus(release.Manifest{}) != nil {
		t.Error("empty manifest should produce nil PlanStatus")
	}
}

func TestMetricsAndHTTPHandler(t *testing.T) {
	t.Parallel()

	m := NewMetrics()
	if m.Registry() == nil {
		t.Fatal("Registry() is nil")
	}
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	m.ObserveVerified(ReleaseStatus{
		Version:            "1.0.0",
		Sequence:           3,
		Digest:             "sha256:abc",
		LastCheckedAt:      now.Add(-10 * time.Second).Format(time.RFC3339),
		TimestampExpiresAt: now.Add(time.Hour).Format(time.RFC3339),
		Diff:               &DiffStatus{DriftedCount: 2, AdoptableCount: 1},
	}, now)
	m.ObserveVerified(ReleaseStatus{Version: "1.0.0", Sequence: 3}, now)
	m.ObserveCurrentDrift("0.9.0", 1)
	m.AddDriftedObjects(2)
	m.ObserveFeedFresh(now.Add(2*time.Hour).Format(time.RFC3339), now)
	m.ObserveFeedFresh("invalid-timestamp", now)
	m.ObserveRefused("", false)

	ready := false
	h := NewHTTPHandler(nil, func() bool { return ready })

	recHealth := httptest.NewRecorder()
	h.ServeHTTP(recHealth, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil))
	if recHealth.Code != http.StatusOK {
		t.Errorf("/healthz = %d, want 200", recHealth.Code)
	}

	recNotReady := httptest.NewRecorder()
	h.ServeHTTP(recNotReady, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil))
	if recNotReady.Code != http.StatusServiceUnavailable {
		t.Errorf("/readyz (false) = %d, want 503", recNotReady.Code)
	}

	ready = true
	recReady := httptest.NewRecorder()
	h.ServeHTTP(recReady, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil))
	if recReady.Code != http.StatusOK {
		t.Errorf("/readyz (true) = %d, want 200", recReady.Code)
	}

	recMetrics := httptest.NewRecorder()
	NewHTTPHandler(m, nil).ServeHTTP(recMetrics, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil))
	raw, _ := io.ReadAll(recMetrics.Body)
	if recMetrics.Code != http.StatusOK || !strings.Contains(string(raw), `reason="unknown"`) {
		t.Errorf("/metrics = %d, body missing unknown refusal counter", recMetrics.Code)
	}
}

type versionAllowPolicyGate struct {
	allowVersion string
}

func (g versionAllowPolicyGate) Evaluate(
	_ context.Context,
	_ UpdatePolicy,
	_ Install,
	manifest release.Manifest,
	_ release.Digest,
	_, _ time.Time,
) PolicyGateDecision {
	if manifest.Version == g.allowVersion {
		return PolicyGateDecision{SoakSatisfied: true, Approved: true, Cosigned: true}
	}
	return PolicyGateDecision{}
}

type stubPodReader struct {
	pods []PodSummary
}

func (r *stubPodReader) ListPods(context.Context, string) ([]PodSummary, error) {
	return r.pods, nil
}

func podsRunning(manifests ...release.Manifest) *memPodReader {
	reader := &memPodReader{pods: map[string][]PodSummary{}}
	for _, manifest := range manifests {
		reader.runCoordinator(string(manifest.Components[0].Images[0].Digest))
	}
	return reader
}

func (r *memPodReader) runCoordinator(digest string) {
	r.pods["tenant-compute"] = append(r.pods["tenant-compute"], PodSummary{
		Namespace: "tenant-compute", Name: "trino-" + digest[len(digest)-1:], Phase: "Running",
		Labels:     map[string]string{"app.kubernetes.io/component": "trino-coordinator"},
		Containers: []PodContainerSummary{{Kind: "containers", Name: "main", Image: "r/app@" + digest}},
	})
}

func twoMinorTestManifest(version string, seq int64, crdRev int, digestChar string) release.Manifest {
	m := sampleManifest(version, seq, nil)
	m.Requires.CRDRevision = crdRev
	m.Components[0].Images[0].Name = "trino"
	m.Components[0].Images[0].Digest = release.Digest("sha256:" + strings.Repeat(digestChar, 64))
	return m
}

func scrapeMetricsBody(t *testing.T, m *Metrics, ready func() bool) string {
	t.Helper()
	rec := httptest.NewRecorder()
	NewHTTPHandler(m, ready).ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/metrics = %d, want 200", rec.Code)
	}
	return rec.Body.String()
}

func TestVerifier_TwoSupportedMinorsUpToDateOn151(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	feed := newTestFeedRepo(t, now)
	m142 := twoMinorTestManifest("1.4.2", 8, 0, "a")
	m151 := twoMinorTestManifest("1.5.1", 10, 0, "b")
	m143 := twoMinorTestManifest("1.4.3", 11, 0, "c")
	feed.publish(m142, true, feed.targetKeys[:2])
	feed.publish(m151, true, feed.targetKeys[:2])
	feed.publish(m143, true, feed.targetKeys[:2])

	store := newMemReleaseStore()
	_, _ = store.Upsert(context.Background(), Release{
		Metadata: ObjectMeta{Name: "feed-stable"},
		Status:   ReleaseStatus{Phase: PhaseStale, Stale: true, Reason: string(releasetrust.ReasonStale)},
	})
	metrics := NewMetrics()
	metrics.ObserveRefused(releasetrust.ReasonStale, true)

	cfg := Config{
		PinnedRoot:      feed.pinnedRoot,
		Channel:         release.ChannelStable,
		RunningVersion:  "1.5.1",
		CurrentSequence: 10,
		Render:          RenderOptions{NamespaceMap: testNamespaceMap()},
		Now:             func() time.Time { return now },
	}
	v, err := NewVerifier(cfg, feed.fsRepo(), nil, store, nil, nil, metrics)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if _, err := v.PollOnce(context.Background()); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if !v.Ready() {
		t.Fatal("verifier should be ready when up to date")
	}
	store.assertFeedCleared(t, now.Format(time.RFC3339))
	if _, exists, _ := store.Get(context.Background(), "release-1.4.3"); exists {
		t.Error("release-1.4.3 must not be written for install on 1.5.1")
	}
	body := scrapeMetricsBody(t, metrics, v.Ready)
	if !strings.Contains(body, "allodium_release_verifier_feed_stale 0") {
		t.Errorf("/metrics missing feed_stale 0:\n%s", body)
	}

	feedRes, err := VerifyFeed(context.Background(), feed.fsRepo(), cfg)
	if err != nil {
		t.Fatalf("VerifyFeed: %v", err)
	}
	if len(feedRes.Candidates) != 0 {
		t.Errorf("VerifyFeed candidates = %d, want 0", len(feedRes.Candidates))
	}
}

func TestVerifier_TwoSupportedMinorsDualCandidatesAndPerCandidateAllowList(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	feed := newTestFeedRepo(t, now)
	m142 := twoMinorTestManifest("1.4.2", 8, 0, "a")
	m151 := twoMinorTestManifest("1.5.1", 10, 0, "b")
	m143 := twoMinorTestManifest("1.4.3", 11, 0, "c")
	m152 := twoMinorTestManifest("1.5.2", 12, 0, "d")
	feed.publish(m142, true, feed.targetKeys[:2])
	feed.publish(m151, true, feed.targetKeys[:2])
	feed.publish(m143, true, feed.targetKeys[:2])

	d142 := string(m142.Components[0].Images[0].Digest)
	d151 := string(m151.Components[0].Images[0].Digest)
	d143 := string(m143.Components[0].Images[0].Digest)

	store := newMemReleaseStore()
	allowStore := newMemAllowListStore(ImageAllowListSpec{})
	pods := &stubPodReader{pods: []PodSummary{{
		Namespace: "tenant-compute",
		Name:      "agent-0",
		Labels:    map[string]string{"app.kubernetes.io/component": "trino-coordinator"},
		Containers: []PodContainerSummary{{
			Kind:  "containers",
			Name:  "trino",
			Image: "trinodb/trino@" + d142,
		}},
	}}}
	metrics := NewMetrics()
	dynRepo := &mutableRepo{feed: feed}
	v, err := NewVerifier(Config{
		PinnedRoot:         feed.pinnedRoot,
		Channel:            release.ChannelStable,
		RunningVersion:     "1.4.2",
		CurrentSequence:    8,
		PlatformNamespaces: []string{"tenant-compute"},
		Render:             RenderOptions{NamespaceMap: testNamespaceMap()},
		PolicyGate:         versionAllowPolicyGate{allowVersion: "1.4.3"},
		AllowList:          allowStore,
		Pods:               pods,
		Now:                func() time.Time { return now },
	}, dynRepo, nil, store, nil, nil, metrics)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	got, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if got.Metadata.Name != "release-1.4.3" {
		t.Fatalf("PollOnce returned %q, want release-1.4.3 (SameMinor first)", got.Metadata.Name)
	}
	rel143, ok143, _ := store.Get(context.Background(), "release-1.4.3")
	if !ok143 || rel143.Status.Phase != PhaseAvailable {
		t.Fatalf("release-1.4.3 = (%+v, %v), want Available", rel143.Status, ok143)
	}
	rel151, ok151, _ := store.Get(context.Background(), "release-1.5.1")
	if !ok151 || rel151.Status.Phase != PhaseAvailable {
		t.Fatalf("release-1.5.1 = (%+v, %v), want Available", rel151.Status, ok151)
	}
	if _, exists, _ := store.Get(context.Background(), "feed-stable"); exists {
		t.Error("unexpected feed-stable refusal")
	}

	key := AllowListKey("tenant-compute", "trino-coordinator")
	allowed := allowStore.spec.Components[key]
	if !slices.Contains(allowed, d142) || !slices.Contains(allowed, d143) {
		t.Errorf("allowlist[%s] = %v, want baseline %s and promoted %s", key, allowed, d142, d143)
	}
	if slices.Contains(allowed, d151) {
		t.Errorf("allowlist[%s] = %v must not contain unpromoted 1.5.1 digest %s", key, allowed, d151)
	}

	feed.publish(m152, true, feed.targetKeys[:2])
	got2, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("second PollOnce: %v", err)
	}
	if got2.Metadata.Name != "release-1.4.3" {
		t.Fatalf("second PollOnce returned %q, want release-1.4.3", got2.Metadata.Name)
	}
	rel152, ok152, _ := store.Get(context.Background(), "release-1.5.2")
	if !ok152 || rel152.Status.Phase != PhaseAvailable {
		t.Fatalf("release-1.5.2 = (%+v, %v), want Available", rel152.Status, ok152)
	}
	body := scrapeMetricsBody(t, metrics, v.Ready)
	if !strings.Contains(body, "allodium_release_verifier_newest_verified_sequence 12") {
		t.Errorf("/metrics missing newest_verified_sequence 12:\n%s", body)
	}
}

func TestVerifier_TwoSupportedMinorsInstallOn143Then152Published(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	feed := newTestFeedRepo(t, now)
	m142 := twoMinorTestManifest("1.4.2", 8, 0, "a")
	m151 := twoMinorTestManifest("1.5.1", 10, 0, "b")
	m143 := twoMinorTestManifest("1.4.3", 11, 0, "c")
	m152 := twoMinorTestManifest("1.5.2", 12, 0, "d")
	feed.publish(m142, true, feed.targetKeys[:2])
	feed.publish(m151, true, feed.targetKeys[:2])
	feed.publish(m143, true, feed.targetKeys[:2])

	store := newMemReleaseStore()
	dynRepo := &mutableRepo{feed: feed}
	v, err := NewVerifier(Config{
		PinnedRoot:      feed.pinnedRoot,
		Channel:         release.ChannelStable,
		RunningVersion:  "1.4.3",
		CurrentSequence: 11,
		Render:          RenderOptions{NamespaceMap: testNamespaceMap()},
		Now:             func() time.Time { return now },
	}, dynRepo, nil, store, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	if _, err := v.PollOnce(context.Background()); err != nil {
		t.Fatalf("first PollOnce: %v", err)
	}
	if _, exists, _ := store.Get(context.Background(), "release-1.5.1"); exists {
		t.Error("1.4.3 must not write older-sequence release-1.5.1")
	}
	if _, exists, _ := store.Get(context.Background(), "feed-stable"); exists {
		t.Error("1.4.3 must not write feed-stable")
	}

	feed.publish(m152, true, feed.targetKeys[:2])
	got, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("second PollOnce: %v", err)
	}
	if got.Metadata.Name != "release-1.5.2" || got.Status.Phase != PhaseAvailable {
		t.Fatalf("got = %+v, want Available release-1.5.2", got)
	}
}

func TestVerifier_TwoSupportedMinorsCandidateRefusalIsolation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	feed := newTestFeedRepo(t, now)
	m142 := twoMinorTestManifest("1.4.2", 8, 0, "a")
	m151 := twoMinorTestManifest("1.5.1", 10, 0, "b")
	m143 := twoMinorTestManifest("1.4.3", 11, 0, "c")
	feed.publish(m142, true, feed.targetKeys[:2])
	tgt151 := feed.publish(m151, true, feed.targetKeys[:2])
	feed.publish(m143, true, feed.targetKeys[:2])
	feed.writeHold(tgt151.Digest(), "next minor soak regression")

	store := newMemReleaseStore()
	_, _ = store.Upsert(context.Background(), Release{Metadata: ObjectMeta{Name: "feed-stable"}})
	events := &memEventRecorder{}
	metrics := NewMetrics()
	v, err := NewVerifier(Config{
		PinnedRoot:      feed.pinnedRoot,
		Channel:         release.ChannelStable,
		RunningVersion:  "1.4.2",
		CurrentSequence: 8,
		Render:          RenderOptions{NamespaceMap: testNamespaceMap()},
		Now:             func() time.Time { return now },
	}, feed.fsRepo(), nil, store, nil, events, metrics)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	got, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if got.Metadata.Name != "release-1.4.3" || got.Status.Phase != PhaseAvailable {
		t.Fatalf("PollOnce = %+v, want Available release-1.4.3", got)
	}
	rel143, ok143, _ := store.Get(context.Background(), "release-1.4.3")
	if !ok143 || rel143.Status.Phase != PhaseAvailable || !rel143.Status.Verified {
		t.Fatalf("release-1.4.3 = (%+v, %v)", rel143.Status, ok143)
	}
	rel151, ok151, _ := store.Get(context.Background(), "release-1.5.1")
	if !ok151 || rel151.Status.Phase != PhaseRefused || rel151.Status.Verified {
		t.Fatalf("release-1.5.1 = (%+v, %v), want Refused", rel151.Status, ok151)
	}
	if rel151.Status.Reason != string(releasetrust.ReasonHeld) || rel151.Status.Hold == nil || rel151.Status.Hold.Reason != "next minor soak regression" {
		t.Fatalf("release-1.5.1 hold = %+v, reason=%q", rel151.Status.Hold, rel151.Status.Reason)
	}
	if rel151.Spec.Version != "1.5.1" || rel151.Spec.Sequence != 10 || rel151.Spec.Digest != string(tgt151.Digest()) {
		t.Fatalf("release-1.5.1 spec = %+v", rel151.Spec)
	}
	store.assertFeedCleared(t, now.Format(time.RFC3339))
	if len(events.events) != 2 || events.events[0].reason != "ReleaseVerified" || events.events[1].reason != "ReleaseRefused" || events.events[1].releaseName != "release-1.5.1" {
		t.Errorf("events = %+v", events.events)
	}
	body := scrapeMetricsBody(t, metrics, v.Ready)
	if !strings.Contains(body, `allodium_release_verifier_verification_failures_total{reason="held"} 1`) {
		t.Errorf("/metrics missing held refusal counter:\n%s", body)
	}

	failStore := newMemReleaseStore()
	failStore.failOnName = "release-1.5.1"
	failStore.upsertErr = errors.New("refusal upsert failed")
	vFail, err := NewVerifier(Config{
		PinnedRoot:     feed.pinnedRoot,
		Channel:        release.ChannelStable,
		RunningVersion: "1.4.2",
		Render:         RenderOptions{NamespaceMap: testNamespaceMap()},
		Now:            func() time.Time { return now },
	}, feed.fsRepo(), nil, failStore, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewVerifier failStore: %v", err)
	}
	if _, err := vFail.PollOnce(context.Background()); err == nil {
		t.Error("expected error when saving candidate refusal fails")
	}
}

func TestVerifier_TwoSupportedMinorsChartRenderFailureDoesNotAdvanceState(t *testing.T) {
	t.Parallel()

	t.Run("missing chart on next minor still offers newest patch", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		feed := newTestFeedRepo(t, now)
		_, chartMeta := buildTestChartArchive(t, "allodium-agent", "1.5.1", standardChartFiles("allodium-agent", "1.5.1"))
		m142 := twoMinorTestManifest("1.4.2", 8, 0, "a")
		m151 := twoMinorTestManifest("1.5.1", 10, 0, "b")
		m151.Components[0].Chart = &chartMeta
		m143 := twoMinorTestManifest("1.4.3", 11, 0, "c")
		feed.publish(m142, true, feed.targetKeys[:2])
		feed.publish(m151, true, feed.targetKeys[:2])
		feed.publish(m143, true, feed.targetKeys[:2])

		store := newMemReleaseStore()
		v, err := NewVerifier(Config{
			PinnedRoot:     feed.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.4.2",
			Render:         RenderOptions{NamespaceMap: testNamespaceMap()},
			Now:            func() time.Time { return now },
		}, feed.fsRepo(), nil, store, nil, nil, nil)
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}

		got, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce: %v", err)
		}
		if got.Metadata.Name != "release-1.4.3" || got.Status.Phase != PhaseAvailable {
			t.Fatalf("got = %+v, want Available release-1.4.3", got)
		}
		refused, ok, _ := store.Get(context.Background(), "release-1.5.1")
		if !ok || refused.Status.Phase != PhaseRefused || refused.Status.Reason != string(releasetrust.ReasonMissingChart) {
			t.Fatalf("release-1.5.1 = (%+v, %v), want Refused/missing_chart", refused.Status, ok)
		}
	})

	t.Run("missing chart on newest patch refuses poll and does not advance state", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		feed := newTestFeedRepo(t, now)
		_, chartMeta := buildTestChartArchive(t, "allodium-agent", "1.4.3", standardChartFiles("allodium-agent", "1.4.3"))
		m142 := twoMinorTestManifest("1.4.2", 8, 0, "a")
		m151 := twoMinorTestManifest("1.5.1", 10, 0, "b")
		m143 := twoMinorTestManifest("1.4.3", 11, 0, "c")
		m143.Components[0].Chart = &chartMeta
		feed.publish(m142, true, feed.targetKeys[:2])
		feed.publish(m151, true, feed.targetKeys[:2])
		feed.publish(m143, true, feed.targetKeys[:2])

		store := newMemReleaseStore()
		v, err := NewVerifier(Config{
			PinnedRoot:     feed.pinnedRoot,
			Channel:        release.ChannelStable,
			RunningVersion: "1.4.2",
			Render:         RenderOptions{NamespaceMap: testNamespaceMap()},
			Now:            func() time.Time { return now },
		}, feed.fsRepo(), nil, store, nil, nil, nil)
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}

		got, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce: %v", err)
		}
		if got.Metadata.Name != "feed-stable" || got.Status.Reason != string(releasetrust.ReasonMissingChart) {
			t.Fatalf("got = %+v, want feed-stable missing_chart", got)
		}
		if v.state.LastSeenSequence != 0 {
			t.Errorf("state.LastSeenSequence = %d, want 0 after newest-patch chart refusal", v.state.LastSeenSequence)
		}
		refused, ok, _ := store.Get(context.Background(), "release-1.4.3")
		if !ok || refused.Status.Phase != PhaseRefused || refused.Status.Reason != string(releasetrust.ReasonMissingChart) {
			t.Fatalf("release-1.4.3 = (%+v, %v), want Refused/missing_chart", refused.Status, ok)
		}
	})
}

func TestVerifier_UnmappedNamespaceRefusedBeforeChartFetchOrPromotion(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	feed := newTestFeedRepo(t, now)
	chartRaw, chartMeta := buildTestChartArchive(t, "allodium-agent", "1.0.0", standardChartFiles("allodium-agent", "1.0.0"))
	feed.files["charts/allodium-agent-1.0.0.tgz"] = chartRaw

	dBase := testDigest("a")
	dEvil := testDigest("e")
	manifest := sampleManifest("1.0.0", 7, &chartMeta)
	manifest.Components[0].Namespace = "kube-system"
	manifest.Components[0].Images = []release.Image{{
		Name:   "allodium-agent",
		Digest: release.Digest(dEvil),
		Origin: release.OriginFirstParty,
	}}
	feed.publish(manifest, true, feed.targetKeys[:2])

	fsRepo := feed.fsRepo()
	charts := &countingChartSource{inner: NewRepoChartSource(fsRepo, defaultChartPrefix)}
	store := newMemReleaseStore()
	allowStore := newMemAllowListStore(ImageAllowListSpec{})
	podReader := &memPodReader{
		pods: map[string][]PodSummary{
			"tenant-compute": {{
				Namespace: "tenant-compute",
				Name:      "agent-0",
				Labels:    map[string]string{"app.kubernetes.io/component": "agent"},
				Phase:     "Running",
				Containers: []PodContainerSummary{{
					Kind:  "containers",
					Name:  "agent",
					Image: "ghcr.io/allodium/agent@" + dBase,
				}},
			}},
		},
	}
	gate := &staticPolicyGate{decision: PolicyGateDecision{SoakSatisfied: true, Approved: true, Cosigned: true}}
	events := &memEventRecorder{}

	v, err := NewVerifier(Config{
		PinnedRoot:         feed.pinnedRoot,
		Channel:            release.ChannelStable,
		RunningVersion:     "0.9.0",
		PlatformNamespaces: []string{"tenant-compute"},
		Render:             RenderOptions{NamespaceMap: testNamespaceMap()},
		PolicyGate:         gate,
		AllowList:          allowStore,
		Pods:               podReader,
		Now:                func() time.Time { return now },
	}, fsRepo, charts, store, nil, events, nil)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	rel, err := v.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if rel.Metadata.Name != "feed-stable" || rel.Status.Phase != PhaseRefused || rel.Status.Verified || rel.Status.Stale {
		t.Fatalf("rel = %+v, want refused feed-stable", rel)
	}
	if rel.Status.Reason != string(releasetrust.ReasonUnmappedNamespace) {
		t.Errorf("reason = %q, want %q", rel.Status.Reason, releasetrust.ReasonUnmappedNamespace)
	}
	if len(rel.Status.Checks) != 1 || rel.Status.Checks[0].Name != "namespaces" || rel.Status.Checks[0].Status != CheckFailed || rel.Status.Checks[0].Reason != string(releasetrust.ReasonUnmappedNamespace) {
		t.Errorf("checks = %+v, want single failed namespaces check", rel.Status.Checks)
	}
	if charts.calls != 0 {
		t.Errorf("FetchChart calls = %d, want 0", charts.calls)
	}
	if gate.calls != 0 {
		t.Errorf("PolicyGate calls = %d, want 0", gate.calls)
	}
	if v.state.LastSeenSequence != 0 {
		t.Errorf("v.state.LastSeenSequence = %d, want 0 (state must not advance)", v.state.LastSeenSequence)
	}
	refused, exists, _ := store.Get(context.Background(), "release-1.0.0")
	if !exists || refused.Status.Phase != PhaseRefused || refused.Status.Verified || refused.Status.Reason != string(releasetrust.ReasonUnmappedNamespace) {
		t.Errorf("release-1.0.0 = (%+v, %v), want Refused/unmapped_namespace", refused.Status, exists)
	}
	for k, digests := range allowStore.spec.Components {
		if slices.Contains(digests, dEvil) {
			t.Errorf("allowlist[%s] unexpectedly contains refused digest %s", k, dEvil)
		}
	}
	if !slices.Equal(allowStore.spec.Components["tenant-compute__agent"], []string{dBase}) {
		t.Errorf("allowlist[tenant-compute__agent] = %v, want baseline [%s]", allowStore.spec.Components["tenant-compute__agent"], dBase)
	}
}

func TestVerifier_U2PolicyGateIntegration(t *testing.T) {
	t.Parallel()

	t.Run("patch-auto waits full soak preserves firstVerifiedAt and keeps checks passed", func(t *testing.T) {
		t.Parallel()
		t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		currentTime := t0
		feed := newTestFeedRepo(t, t0)
		installed := twoMinorTestManifest("1.4.2", 8, 0, "a")
		patchRelease := twoMinorTestManifest("1.4.3", 9, 0, "b")
		feed.publish(installed, true, feed.targetKeys[:2])
		feed.publish(patchRelease, true, feed.targetKeys[:2])
		feed.writeTimestamp(t0.Add(10 * 24 * time.Hour))

		dInstalled := string(installed.Components[0].Images[0].Digest)
		dPatch := string(patchRelease.Components[0].Images[0].Digest)
		key := AllowListKey("tenant-compute", "trino-coordinator")

		store := newMemReleaseStore()
		allowStore := newMemAllowListStore(ImageAllowListSpec{})
		soak := 72 * time.Hour
		dynRepo := &mutableRepo{feed: feed}
		v, err := NewVerifier(Config{
			PinnedRoot:         feed.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     "1.4.2",
			CurrentSequence:    8,
			UpdatePolicy:       UpdatePolicyPatchAuto,
			Soak:               &soak,
			PlatformNamespaces: []string{"tenant-compute"},
			Render:             RenderOptions{NamespaceMap: testNamespaceMap()},
			AllowList:          allowStore,
			Pods:               podsRunning(installed),
			Now:                func() time.Time { return currentTime },
		}, dynRepo, nil, store, nil, nil, nil)
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}

		rel1, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce 1: %v", err)
		}
		if rel1.Status.Phase != PhaseAvailable || rel1.Status.Gate == nil {
			t.Fatalf("poll 1 status = %+v", rel1.Status)
		}
		if rel1.Status.Gate.Policy != string(UpdatePolicyPatchAuto) ||
			rel1.Status.Gate.Ring != string(release.RingStandard) ||
			rel1.Status.Gate.Promoted ||
			rel1.Status.Gate.SoakSatisfied ||
			!rel1.Status.Gate.Approved ||
			!rel1.Status.Gate.Cosigned ||
			rel1.Status.Gate.SoakEndsAt != t0.Add(72*time.Hour).Format(time.RFC3339) ||
			!slices.Equal(rel1.Status.Gate.WaitingFor, []string{WaitReasonSoak}) {
			t.Fatalf("poll 1 gate = %+v", rel1.Status.Gate)
		}
		if rel1.Status.Message != "release 1.4.3 verified; waiting for soak" {
			t.Errorf("poll 1 message = %q", rel1.Status.Message)
		}
		for _, chk := range rel1.Status.Checks {
			if chk.Status == CheckFailed {
				t.Errorf("check %s unexpectedly failed while waiting on soak: %+v", chk.Name, chk)
			}
		}
		if !slices.Equal(allowStore.spec.Components[key], []string{dInstalled}) {
			t.Fatalf("allowlist before soak = %v, want [%s]", allowStore.spec.Components[key], dInstalled)
		}

		currentTime = t0.Add(71*time.Hour + 59*time.Minute)
		rel2, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce 2: %v", err)
		}
		if rel2.Status.FirstVerifiedAt != t0.Format(time.RFC3339) || rel2.Status.Gate.Promoted {
			t.Fatalf("poll 2 should preserve firstVerifiedAt and remain unpromoted: %+v", rel2.Status)
		}

		currentTime = t0.Add(72 * time.Hour)
		vRestarted, err := NewVerifier(Config{
			PinnedRoot:         feed.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     "1.4.2",
			CurrentSequence:    8,
			UpdatePolicy:       UpdatePolicyPatchAuto,
			Soak:               &soak,
			PlatformNamespaces: []string{"tenant-compute"},
			Render:             RenderOptions{NamespaceMap: testNamespaceMap()},
			AllowList:          allowStore,
			Pods:               podsRunning(installed),
			Now:                func() time.Time { return currentTime },
		}, dynRepo, nil, store, nil, nil, nil)
		if err != nil {
			t.Fatalf("NewVerifier restarted: %v", err)
		}
		rel3, err := vRestarted.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce 3: %v", err)
		}
		if !rel3.Status.Gate.Promoted || !rel3.Status.Gate.SoakSatisfied || len(rel3.Status.Gate.WaitingFor) != 0 {
			t.Fatalf("poll 3 gate = %+v, want promoted", rel3.Status.Gate)
		}
		if rel3.Status.Message != "release 1.4.3 verified and promoted" {
			t.Errorf("poll 3 message = %q", rel3.Status.Message)
		}
		if !slices.Equal(allowStore.spec.Components[key], []string{dInstalled, dPatch}) {
			t.Fatalf("allowlist after soak = %v, want [%s %s]", allowStore.spec.Components[key], dInstalled, dPatch)
		}
	})

	t.Run("auto applies minor soak plus ring delay and ignores backdated feed timestamps", func(t *testing.T) {
		t.Parallel()
		observedAt := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		backdated := observedAt.Add(-10 * 24 * time.Hour)
		currentTime := observedAt
		feed := newTestFeedRepo(t, backdated)
		installed := twoMinorTestManifest("1.4.2", 8, 0, "a")
		minor := twoMinorTestManifest("1.5.0", 9, 0, "c")
		minor.Rollout = &release.Rollout{
			RingDelayHours: map[release.Ring]int{release.RingLate: 24},
		}
		feed.publish(installed, true, feed.targetKeys[:2])
		feed.publish(minor, true, feed.targetKeys[:2])
		feed.writeTimestamp(observedAt.Add(30 * 24 * time.Hour))

		allowStore := newMemAllowListStore(ImageAllowListSpec{})
		minorSoak := 168 * time.Hour
		dynRepo := &mutableRepo{feed: feed}
		v, err := NewVerifier(Config{
			PinnedRoot:         feed.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     "1.4.2",
			CurrentSequence:    8,
			UpdatePolicy:       UpdatePolicyAuto,
			Ring:               release.RingLate,
			MinorSoak:          &minorSoak,
			PlatformNamespaces: []string{"tenant-compute"},
			Render:             RenderOptions{NamespaceMap: testNamespaceMap()},
			AllowList:          allowStore,
			Pods:               podsRunning(installed),
			Now:                func() time.Time { return currentTime },
		}, dynRepo, nil, nil, nil, nil, nil)
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}

		rel1, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce 1: %v", err)
		}
		if rel1.Status.Gate == nil {
			t.Fatalf("poll 1 gate is nil; status = %+v", rel1.Status)
		}
		wantEnds := observedAt.Add(192 * time.Hour).Format(time.RFC3339)
		if rel1.Status.Gate.Promoted || rel1.Status.Gate.Ring != string(release.RingLate) ||
			rel1.Status.Gate.RingDelayHours != 24 || rel1.Status.Gate.SoakEndsAt != wantEnds {
			t.Fatalf("backdated poll 1 gate = %+v, want soakEndsAt=%s", rel1.Status.Gate, wantEnds)
		}

		currentTime = observedAt.Add(191 * time.Hour)
		rel2, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce 2: %v", err)
		}
		if rel2.Status.Gate.Promoted || rel2.Status.FirstVerifiedAt != observedAt.Format(time.RFC3339) {
			t.Fatalf("poll 2 without store should preserve in-memory firstVerifiedAt: %+v", rel2.Status)
		}

		currentTime = observedAt.Add(192 * time.Hour)
		rel3, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce 3: %v", err)
		}
		if !rel3.Status.Gate.Promoted {
			t.Fatalf("poll 3 should promote after minor soak + ring delay: %+v", rel3.Status.Gate)
		}
	})

	t.Run("approve waits for approval cosign and soak then promotes with skipSoak", func(t *testing.T) {
		t.Parallel()
		t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		feed := newTestFeedRepo(t, t0)
		installed := twoMinorTestManifest("1.4.2", 8, 0, "a")
		nextRel := twoMinorTestManifest("1.5.0", 9, 0, "d")
		feed.publish(installed, true, feed.targetKeys[:2])
		tgt := feed.publish(nextRel, true, feed.targetKeys[:2])

		privKey, pubPEM := mustGenerateEd25519(t)
		sig, err := SignCosignPayload(tgt.Digest(), nextRel.Sequence, privKey)
		if err != nil {
			t.Fatalf("SignCosignPayload: %v", err)
		}

		approvals := &stubApprovalReader{}
		allowStore := newMemAllowListStore(ImageAllowListSpec{})
		v, err := NewVerifier(Config{
			PinnedRoot:         feed.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     "1.4.2",
			CurrentSequence:    8,
			UpdatePolicy:       UpdatePolicyApprove,
			CosignPublicKeys:   []string{pubPEM},
			Approvals:          approvals,
			ServerClock:        stubServerClock{now: t0},
			PlatformNamespaces: []string{"tenant-compute"},
			Render:             RenderOptions{NamespaceMap: testNamespaceMap()},
			AllowList:          allowStore,
			Pods:               podsRunning(installed),
			Now:                func() time.Time { return t0 },
		}, feed.fsRepo(), nil, newMemReleaseStore(), nil, nil, nil)
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}

		rel1, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce 1: %v", err)
		}
		wantWaiting := []string{WaitReasonSoak, WaitReasonApproval, WaitReasonCosign}
		if rel1.Status.Gate.Promoted || !slices.Equal(rel1.Status.Gate.WaitingFor, wantWaiting) {
			t.Fatalf("poll 1 gate = %+v, want waitingFor=%v", rel1.Status.Gate, wantWaiting)
		}

		approvals.items = []ReleaseApproval{{
			Metadata: ObjectMeta{Name: "approval-1.5.0-skip-soak"},
			Spec: ReleaseApprovalSpec{
				Version:     "1.5.0",
				Digest:      string(tgt.Digest()),
				SkipSoak:    true,
				Cosignature: sig,

				PinnedRootFingerprint: pinnedRootFingerprint(feed.pinnedRoot),
			},
		}}
		rel2, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce 2: %v", err)
		}
		if !rel2.Status.Gate.Promoted || !rel2.Status.Gate.SkipSoak || !rel2.Status.Gate.Approved ||
			!rel2.Status.Gate.Cosigned || rel2.Status.Gate.ApprovalName != "approval-1.5.0-skip-soak" {
			t.Fatalf("poll 2 gate = %+v, want promoted with approval and cosign", rel2.Status.Gate)
		}
	})

	t.Run("manual pins release_version refuses rollback and retains promoted digests on hold", func(t *testing.T) {
		t.Parallel()
		t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		feed := newTestFeedRepo(t, t0)
		m142 := twoMinorTestManifest("1.4.2", 8, 0, "a")
		m150 := twoMinorTestManifest("1.5.0", 9, 0, "b")
		m160 := twoMinorTestManifest("1.6.0", 10, 0, "c")
		feed.publish(m142, true, feed.targetKeys[:2])
		tgt150 := feed.publish(m150, true, feed.targetKeys[:2])
		feed.publish(m160, true, feed.targetKeys[:2])

		d142 := string(m142.Components[0].Images[0].Digest)
		d150 := string(m150.Components[0].Images[0].Digest)
		key := AllowListKey("tenant-compute", "trino-coordinator")

		store := newMemReleaseStore()
		allowStore := newMemAllowListStore(ImageAllowListSpec{})
		dynRepo := &mutableRepo{feed: feed}
		vPin, err := NewVerifier(Config{
			PinnedRoot:         feed.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     "1.4.2",
			CurrentSequence:    8,
			UpdatePolicy:       UpdatePolicyManual,
			ReleaseVersion:     "1.5.0",
			PlatformNamespaces: []string{"tenant-compute"},
			Render:             RenderOptions{NamespaceMap: testNamespaceMap()},
			AllowList:          allowStore,
			Pods:               podsRunning(m142),
			Now:                func() time.Time { return t0 },
		}, dynRepo, nil, store, nil, nil, nil)
		if err != nil {
			t.Fatalf("NewVerifier pin: %v", err)
		}

		relPin, err := vPin.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce pin: %v", err)
		}
		if relPin.Metadata.Name != "release-1.5.0" || !relPin.Status.Gate.Promoted {
			t.Fatalf("pinned manual release = %+v, want promoted release-1.5.0", relPin)
		}
		if !slices.Equal(allowStore.spec.Components[key], []string{d142, d150}) {
			t.Fatalf("allowlist after manual promote = %v, want [%s %s]", allowStore.spec.Components[key], d142, d150)
		}

		feed.writeHold(tgt150.Digest(), "post-promotion hold")
		heldRel, err := vPin.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce hold: %v", err)
		}
		if heldRel.Status.Phase != PhaseRefused || heldRel.Status.Reason != string(releasetrust.ReasonHeld) {
			t.Fatalf("held poll = %+v, want Refused/held", heldRel.Status)
		}
		if !slices.Equal(allowStore.spec.Components[key], []string{d142, d150}) {
			t.Fatalf("hold after promotion must keep promoted digests in allowlist: got %v", allowStore.spec.Components[key])
		}

		vRollback, err := NewVerifier(Config{
			PinnedRoot:      feed.pinnedRoot,
			Channel:         release.ChannelStable,
			RunningVersion:  "1.6.0",
			CurrentSequence: 10,
			UpdatePolicy:    UpdatePolicyManual,
			ReleaseVersion:  "1.4.2",
			Render:          RenderOptions{NamespaceMap: testNamespaceMap()},
			Now:             func() time.Time { return t0 },
		}, feed.fsRepo(), nil, newMemReleaseStore(), nil, nil, nil)
		if err != nil {
			t.Fatalf("NewVerifier rollback: %v", err)
		}
		rbRel, err := vRollback.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce rollback: %v", err)
		}
		if rbRel.Status.Phase != PhaseRefused || rbRel.Status.Reason != string(releasetrust.ReasonRollback) {
			t.Fatalf("manual rollback = %+v, want Refused/rollback", rbRel.Status)
		}

		vCustom, err := NewVerifier(Config{
			PinnedRoot: feed.pinnedRoot,
			Channel:    release.ChannelStable,
			PolicyGate: U1PolicyGate{},
			Render:     RenderOptions{NamespaceMap: testNamespaceMap()},
			Now:        func() time.Time { return t0 },
		}, feed.fsRepo(), nil, nil, nil, nil, nil)
		if err != nil {
			t.Fatalf("NewVerifier custom: %v", err)
		}
		customRel, err := vCustom.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce custom: %v", err)
		}
		if customRel.Status.Message != "release 1.6.0 verified and available" {
			t.Errorf("custom gate message = %q, want verified and available", customRel.Status.Message)
		}
	})

	t.Run("skewed clock does not record firstVerifiedAt and full soak starts from server time upon alignment", func(t *testing.T) {
		t.Parallel()
		t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		feed := newTestFeedRepo(t, t0.Add(-10*24*time.Hour))
		m142 := twoMinorTestManifest("1.4.2", 8, 0, "a")
		m143 := twoMinorTestManifest("1.4.3", 9, 0, "b")
		feed.publish(m142, true, feed.targetKeys[:2])
		feed.publish(m143, true, feed.targetKeys[:2])
		feed.writeTimestamp(t0.Add(30 * 24 * time.Hour))

		localNow := t0.Add(-7 * 24 * time.Hour)
		serverNow := t0
		var clockErr error
		clk := &dynamicServerClock{
			fn: func() (time.Time, error) {
				if clockErr != nil {
					return time.Time{}, clockErr
				}
				return serverNow, nil
			},
		}
		store := newMemReleaseStore()
		allowStore := newMemAllowListStore(ImageAllowListSpec{})
		v, err := NewVerifier(Config{
			PinnedRoot:         feed.pinnedRoot,
			Channel:            release.ChannelStable,
			RunningVersion:     "1.4.2",
			CurrentSequence:    8,
			UpdatePolicy:       UpdatePolicyPatchAuto,
			PlatformNamespaces: []string{"tenant-compute"},
			Render:             RenderOptions{NamespaceMap: testNamespaceMap()},
			AllowList:          allowStore,
			Pods:               podsRunning(m142),
			ServerClock:        clk,
			Now:                func() time.Time { return localNow },
		}, feed.fsRepo(), nil, store, nil, nil, nil)
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}

		relSkew, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce skewed: %v", err)
		}
		if relSkew.Status.FirstVerifiedAt != "" || relSkew.Status.Gate.Promoted || !relSkew.Status.Gate.ClockSkewed {
			t.Fatalf("skewed poll must not record firstVerifiedAt or promote: %+v", relSkew.Status)
		}

		clockErr = errors.New("api unreachable")
		relErr, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce clock err: %v", err)
		}
		if relErr.Status.FirstVerifiedAt != "" || !relErr.Status.Gate.ClockSkewed {
			t.Fatalf("clock error must fail closed without recording firstVerifiedAt: %+v", relErr.Status)
		}

		clockErr = nil
		localNow = t0.Add(-30 * time.Second)
		serverNow = t0
		relAligned, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce aligned: %v", err)
		}
		if relAligned.Status.FirstVerifiedAt != serverNow.Format(time.RFC3339) {
			t.Fatalf("aligned FirstVerifiedAt = %q, want server time %q", relAligned.Status.FirstVerifiedAt, serverNow.Format(time.RFC3339))
		}
		if relAligned.Status.Gate.Promoted || relAligned.Status.Gate.ClockSkewed || !slices.Equal(relAligned.Status.Gate.WaitingFor, []string{WaitReasonSoak}) {
			t.Fatalf("aligned poll must start full soak: %+v", relAligned.Status.Gate)
		}

		localNow = t0.Add(72 * time.Hour)
		serverNow = t0.Add(72*time.Hour - 2*time.Hour)
		relLaterSkew, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce later skew: %v", err)
		}
		if relLaterSkew.Status.FirstVerifiedAt != t0.Format(time.RFC3339) || relLaterSkew.Status.Gate.Promoted || !relLaterSkew.Status.Gate.ClockSkewed {
			t.Fatalf("later skew must keep existing FirstVerifiedAt and refuse promotion: %+v", relLaterSkew.Status)
		}

		localNow = t0.Add(72 * time.Hour)
		serverNow = t0.Add(72 * time.Hour)
		relPromoted, err := v.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce promoted: %v", err)
		}
		if !relPromoted.Status.Gate.Promoted || relPromoted.Status.Gate.ClockSkewed {
			t.Fatalf("expected promotion after full aligned soak: %+v", relPromoted.Status.Gate)
		}

		vCustomSkew, err := NewVerifier(Config{
			PinnedRoot: feed.pinnedRoot,
			Channel:    release.ChannelStable,
			PolicyGate: &staticPolicyGate{decision: PolicyGateDecision{SoakSatisfied: true, Approved: true, Cosigned: true}},
			ServerClock: stubServerClock{
				now: t0.Add(20 * time.Minute),
			},
			Render: RenderOptions{NamespaceMap: testNamespaceMap()},
			Now:    func() time.Time { return t0 },
		}, feed.fsRepo(), nil, newMemReleaseStore(), nil, nil, nil)
		if err != nil {
			t.Fatalf("NewVerifier custom skew: %v", err)
		}
		relCustomSkew, err := vCustomSkew.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce custom skew: %v", err)
		}
		if relCustomSkew.Status.FirstVerifiedAt != "" || relCustomSkew.Status.Gate.Promoted || !relCustomSkew.Status.Gate.ClockSkewed {
			t.Fatalf("custom gate with server skew must refuse and not write FirstVerifiedAt: %+v", relCustomSkew.Status)
		}
	})
}

type dynamicServerClock struct {
	fn func() (time.Time, error)
}

func (c *dynamicServerClock) ServerTime(context.Context) (time.Time, error) {
	return c.fn()
}
