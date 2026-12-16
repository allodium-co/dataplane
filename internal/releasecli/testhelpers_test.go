package releasecli

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releasetrust"
	sigsumcrypto "sigsum.org/sigsum-go/pkg/crypto"
	"sigsum.org/sigsum-go/pkg/merkle"
	"sigsum.org/sigsum-go/pkg/proof"
	"sigsum.org/sigsum-go/pkg/types"
)

type fakePIVCard struct {
	mu      sync.Mutex
	serial  uint32
	keys    map[PIVSlot]crypto.Signer
	pin     string
	attCert *x509.Certificate
	closed  bool
}

func newFakePIVCard(t *testing.T, serial uint32, pin string) *fakePIVCard {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate fake PIV key: %v", err)
	}
	return &fakePIVCard{
		serial: serial,
		keys:   map[PIVSlot]crypto.Signer{SlotSignature: priv},
		pin:    pin,
	}
}

func (c *fakePIVCard) Serial() (uint32, error) {
	return c.serial, nil
}

func (c *fakePIVCard) PublicKey(slot PIVSlot) (crypto.PublicKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k, ok := c.keys[slot]
	if !ok {
		return nil, fmt.Errorf("slot %s empty", slot)
	}
	return k.Public(), nil
}

func (c *fakePIVCard) PrivateKey(slot PIVSlot, _ crypto.PublicKey, pin string, pinPrompt func() (string, error)) (crypto.Signer, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if pin == "" && pinPrompt != nil {
		var err error
		pin, err = pinPrompt()
		if err != nil {
			return nil, err
		}
	}
	if c.pin != "" && pin != c.pin {
		return nil, errors.New("wrong PIN")
	}
	k, ok := c.keys[slot]
	if !ok {
		return nil, fmt.Errorf("slot %s empty", slot)
	}
	return k, nil
}

func (c *fakePIVCard) GenerateP256Key(_ []byte, slot PIVSlot) (crypto.PublicKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	c.keys[slot] = priv
	c.attCert = makeSelfSignedCert(priv)
	return priv.Public(), nil
}

func (c *fakePIVCard) Attest(_ PIVSlot) (*x509.Certificate, error) {
	return c.attCert, nil
}

func (c *fakePIVCard) AttestationCertificate() (*x509.Certificate, error) {
	return c.attCert, nil
}

func (c *fakePIVCard) Close() error {
	c.closed = true
	return nil
}

func makeSelfSignedCert(priv *ecdsa.PrivateKey) *x509.Certificate {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fake-yubikey-attestation"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil
	}
	cert, _ := x509.ParseCertificate(der)
	return cert
}

type fakePIVBackend struct {
	cards map[string]*fakePIVCard
	order []string
}

func newFakePIVBackend() *fakePIVBackend {
	return &fakePIVBackend{cards: make(map[string]*fakePIVCard)}
}

func (b *fakePIVBackend) add(reader string, card *fakePIVCard) {
	b.cards[reader] = card
	b.order = append(b.order, reader)
}

func (b *fakePIVBackend) Cards() ([]string, error) {
	out := make([]string, len(b.order))
	copy(out, b.order)
	return out, nil
}

func (b *fakePIVBackend) Open(card string) (PIVCard, error) {
	c, ok := b.cards[card]
	if !ok {
		return nil, fmt.Errorf("unknown card %q", card)
	}
	return c, nil
}

type fakeSigsumLog struct {
	mu            sync.Mutex
	logPub        sigsumcrypto.PublicKey
	logSigner     sigsumcrypto.Signer
	witnessPub    sigsumcrypto.PublicKey
	witnessSigner sigsumcrypto.Signer
	submitPub     sigsumcrypto.PublicKey
	submitSigner  sigsumcrypto.Signer
	submitPrivHex string
	submitPubSSH  string
	policyText    string
	tree          merkle.Tree
}

func newFakeSigsumLog(t *testing.T) *fakeSigsumLog {
	t.Helper()
	logPub, logSigner, err := sigsumcrypto.NewKeyPair()
	if err != nil {
		t.Fatalf("sigsum log keypair: %v", err)
	}
	witPub, witSigner, err := sigsumcrypto.NewKeyPair()
	if err != nil {
		t.Fatalf("sigsum witness keypair: %v", err)
	}
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("sigsum submitter keypair: %v", err)
	}
	var privBytes sigsumcrypto.PrivateKey
	copy(privBytes[:], edPriv.Seed())
	subSigner := sigsumcrypto.NewEd25519Signer(&privBytes)
	subPub := subSigner.Public()
	policyText := fmt.Sprintf("log %x http://fake-sigsum.local\nwitness w1 %x\ngroup g1 1 w1\nquorum g1\n", logPub[:], witPub[:])
	sshPub := formatOpenSSHEd25519PublicKey(subPub[:])
	privHex := hex.EncodeToString(privBytes[:])
	return &fakeSigsumLog{
		logPub:        logPub,
		logSigner:     logSigner,
		witnessPub:    witPub,
		witnessSigner: witSigner,
		submitPub:     subPub,
		submitSigner:  subSigner,
		submitPrivHex: privHex,
		submitPubSSH:  sshPub,
		policyText:    policyText,
		tree:          merkle.NewTree(),
	}
}

func (l *fakeSigsumLog) rootConfig() SigsumRootConfig {
	return SigsumRootConfig{
		Policy:     l.policyText,
		SubmitKeys: []string{l.submitPubSSH},
	}
}

func (l *fakeSigsumLog) writeFiles(t *testing.T, dir string) (policyFile, pubFile, privFile string) {
	t.Helper()
	policyFile = filepath.Join(dir, "sigsum.policy")
	pubFile = filepath.Join(dir, "sigsum-submit.pub")
	privFile = filepath.Join(dir, "sigsum-submit.key")
	if err := os.WriteFile(policyFile, []byte(l.policyText), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	if err := os.WriteFile(pubFile, []byte(l.submitPubSSH+"\n"), 0o600); err != nil {
		t.Fatalf("write pub: %v", err)
	}
	if err := os.WriteFile(privFile, []byte(l.submitPrivHex+"\n"), 0o600); err != nil {
		t.Fatalf("write priv: %v", err)
	}
	return policyFile, pubFile, privFile
}

func (l *fakeSigsumLog) Submit(_ context.Context, req SigsumSubmitRequest) (proof.SigsumProof, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	sig, err := types.SignLeafMessage(req.Signer, req.Message[:])
	if err != nil {
		return proof.SigsumProof{}, err
	}
	checksum := sigsumcrypto.HashBytes(req.Message[:])
	pub := req.Signer.Public()
	leaf := types.Leaf{
		Checksum:  checksum,
		Signature: sig,
		KeyHash:   pub.Hash(),
	}
	leafHash := leaf.ToHash()
	l.tree.AddLeafHash(&leafHash)
	idx, err := l.tree.GetLeafIndex(&leafHash)
	if err != nil {
		return proof.SigsumProof{}, err
	}
	size := l.tree.Size()
	path, err := l.tree.ProveInclusion(idx, size)
	if err != nil {
		return proof.SigsumProof{}, err
	}
	th := types.TreeHead{Size: size, RootHash: l.tree.GetRootHash()}
	sth, err := th.Sign(l.logSigner)
	if err != nil {
		return proof.SigsumProof{}, err
	}
	origin := types.SigsumCheckpointOrigin(&l.logPub)
	cosig, err := th.Cosign(l.witnessSigner, origin, 1700000000)
	if err != nil {
		return proof.SigsumProof{}, err
	}
	return proof.SigsumProof{
		LogKeyHash: l.logPub.Hash(),
		Leaf:       proof.NewShortLeaf(&leaf),
		TreeHead: types.CosignedTreeHead{
			SignedTreeHead: sth,
			Cosignatures: map[sigsumcrypto.Hash]types.Cosignature{
				l.witnessPub.Hash(): cosig,
			},
		},
		Inclusion: types.InclusionProof{
			LeafIndex: idx,
			Path:      path,
		},
	}, nil
}

func formatOpenSSHEd25519PublicKey(pub ed25519.PublicKey) string {
	var buf bytes.Buffer
	writeSSHString(&buf, []byte("ssh-ed25519"))
	writeSSHString(&buf, pub)
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(buf.Bytes()) + " test-submitter"
}

func writeSSHString(buf *bytes.Buffer, data []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(data))) //nolint:gosec // G115: SSH key material length is at most 32 bytes
	buf.Write(lenBuf[:])
	buf.Write(data)
}

func sampleManifestBytes(t *testing.T, version string, seq int64, imgHex string) []byte {
	t.Helper()
	provHex := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	sbomHex := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	chartHex := "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	thirdHex := "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	m := release.Manifest{
		Schema:   release.CurrentSchemaVersion,
		Version:  version,
		Sequence: seq,
		Channel:  release.ChannelStable,
		Summary:  "release " + version,
		Source: release.Source{
			Repo:   "allodium-co/dataplane",
			Tag:    "v" + version,
			Commit: "0123456789abcdef0123456789abcdef01234567",
		},
		Requires: release.Requirements{
			Updater:    releasetrust.UpdaterVersion,
			Module:     "1.0.0",
			Kubernetes: "1.30",
		},
		Components: []release.Component{
			{
				Name:      "issuer",
				Module:    release.ModuleBase,
				Namespace: "issuer",
				Chart: &release.Chart{
					Name:    "allodium-dataplane-issuer",
					Version: version,
					Digest:  release.Digest("sha256:" + chartHex),
				},
				Images: []release.Image{
					{
						Name:       "issuer",
						Digest:     release.Digest("sha256:" + imgHex),
						Origin:     release.OriginFirstParty,
						SBOM:       release.Digest("sha256:" + sbomHex),
						Provenance: release.Digest("sha256:" + provHex),
					},
				},
			},
			{
				Name:      "trino",
				Module:    release.ModuleBase,
				Namespace: "compute",
				Images: []release.Image{
					{
						Name:     "trino",
						Digest:   release.Digest("sha256:" + thirdHex),
						Origin:   release.OriginThirdParty,
						Upstream: "trinodb/trino:484",
					},
				},
			},
		},
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatalf("marshal sample manifest: %v", err)
	}
	return raw
}

type stagingFixture struct {
	repoDir    string
	pivBackend *fakePIVBackend
	sigsumLog  *fakeSigsumLog
	opener     *DefaultSignerOpener
	rootSpecs  []string
	targSpecs  []string
	snapFile   string
	tsFile     string
	now        time.Time
}

func newProductionFixture(t *testing.T) *stagingFixture {
	t.Helper()
	f := newStagingFixture(t)
	f.pivBackend.add("Yubico YubiKey S1", newFakePIVCard(t, 30001, "123456"))
	f.pivBackend.add("Yubico YubiKey TS1", newFakePIVCard(t, 30002, "123456"))
	f.snapFile = "piv:serial=30001,slot=9c,pin=123456"
	f.tsFile = "piv:serial=30002,slot=9c,pin=123456"
	return f
}

func newStagingFixture(t *testing.T) *stagingFixture {
	t.Helper()
	dir := t.TempDir()
	backend := newFakePIVBackend()
	var rootSpecs, targSpecs []string
	for i := range 3 {
		rSerial := uint32(10001 + i)
		backend.add(fmt.Sprintf("Yubico YubiKey R%d", i+1), newFakePIVCard(t, rSerial, "123456"))
		rootSpecs = append(rootSpecs, fmt.Sprintf("piv:serial=%d,slot=9c,pin=123456", rSerial))

		tSerial := uint32(20001 + i)
		backend.add(fmt.Sprintf("Yubico YubiKey T%d", i+1), newFakePIVCard(t, tSerial, "123456"))
		targSpecs = append(targSpecs, fmt.Sprintf("piv:serial=%d,slot=9c,pin=123456", tSerial))
	}
	snapPriv, err := GenerateSoftwareP256Key()
	if err != nil {
		t.Fatalf("gen snap key: %v", err)
	}
	snapFile := filepath.Join(dir, "snapshot.pem")
	if err := WritePrivateKeyPEM(snapFile, snapPriv); err != nil {
		t.Fatalf("write snap key: %v", err)
	}
	tsPriv, err := GenerateSoftwareP256Key()
	if err != nil {
		t.Fatalf("gen ts key: %v", err)
	}
	tsFile := filepath.Join(dir, "timestamp.pem")
	if err := WritePrivateKeyPEM(tsFile, tsPriv); err != nil {
		t.Fatalf("write ts key: %v", err)
	}
	return &stagingFixture{
		repoDir:    filepath.Join(dir, "repo"),
		pivBackend: backend,
		sigsumLog:  newFakeSigsumLog(t),
		opener:     &DefaultSignerOpener{PIV: backend},
		rootSpecs:  rootSpecs,
		targSpecs:  targSpecs,
		snapFile:   "file:" + snapFile,
		tsFile:     "file:" + tsFile,
		now:        time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC),
	}
}
