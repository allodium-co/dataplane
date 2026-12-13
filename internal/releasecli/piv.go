package releasecli

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

type PIVSlot string

const (
	SlotAuthentication     PIVSlot = "9a"
	SlotSignature          PIVSlot = "9c"
	SlotKeyManagement      PIVSlot = "9d"
	SlotCardAuthentication PIVSlot = "9e"
)

type PIVBackend interface {
	Cards() ([]string, error)
	Open(card string) (PIVCard, error)
}

type PIVCard interface {
	Serial() (uint32, error)
	PublicKey(slot PIVSlot) (crypto.PublicKey, error)
	PrivateKey(slot PIVSlot, pub crypto.PublicKey, pin string, pinPrompt func() (string, error)) (crypto.Signer, error)
	GenerateP256Key(managementKey []byte, slot PIVSlot) (crypto.PublicKey, error)
	Attest(slot PIVSlot) (*x509.Certificate, error)
	AttestationCertificate() (*x509.Certificate, error)
	Close() error
}

type PIVSpec struct {
	Slot   PIVSlot
	Serial uint32
	Reader string
	PIN    string
}

type PIVDeviceInfo struct {
	Reader string
	Serial uint32
}

type PIVGeneratedKey struct {
	Reader          string
	Serial          uint32
	Slot            PIVSlot
	PublicKey       crypto.PublicKey
	TUFKey          *metadata.Key
	KeyID           string
	AttestationCert *x509.Certificate
	SlotCert        *x509.Certificate
}

type PIVSigner struct {
	card   PIVCard
	signer crypto.Signer
	pub    *ecdsa.PublicKey
	slot   PIVSlot
	serial uint32
	reader string
}

var _ Signer = (*PIVSigner)(nil)

func ParsePIVSlot(raw string) (PIVSlot, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "9c", "signature":
		return SlotSignature, nil
	case "9a", "authentication":
		return SlotAuthentication, nil
	case "9d", "key-management":
		return SlotKeyManagement, nil
	case "9e", "card-authentication":
		return SlotCardAuthentication, nil
	}
	v, err := strconv.ParseUint(s, 16, 32)
	if err == nil && v >= 0x82 && v <= 0x95 {
		return PIVSlot(fmt.Sprintf("%02x", v)), nil
	}
	return "", fmt.Errorf("unsupported PIV slot %q (use 9a, 9c, 9d, 9e, or retired 82-95)", raw)
}

func ParsePIVSpec(spec string) (PIVSpec, error) {
	body, ok := strings.CutPrefix(strings.TrimSpace(spec), "piv:")
	if !ok {
		return PIVSpec{}, fmt.Errorf("invalid PIV key spec %q: missing piv prefix", spec)
	}
	out := PIVSpec{Slot: SlotSignature}
	for _, part := range strings.Split(body, ",") {
		if err := applyPIVSpecPart(&out, strings.TrimSpace(part)); err != nil {
			return PIVSpec{}, err
		}
	}
	return out, nil
}

func applyPIVSpecPart(out *PIVSpec, part string) error {
	if part == "" {
		return nil
	}
	k, v, hasEq := strings.Cut(part, "=")
	if !hasEq {
		slot, err := ParsePIVSlot(part)
		if err != nil {
			return err
		}
		out.Slot = slot
		return nil
	}
	return applyPIVSpecField(out, strings.TrimSpace(k), strings.TrimSpace(v))
}

func applyPIVSpecField(out *PIVSpec, key, val string) error {
	switch key {
	case "slot":
		slot, err := ParsePIVSlot(val)
		if err != nil {
			return err
		}
		out.Slot = slot
	case "serial":
		n, err := strconv.ParseUint(val, 10, 32)
		if err != nil {
			return fmt.Errorf("invalid PIV serial %q: %w", val, err)
		}
		out.Serial = uint32(n)
	case "reader":
		out.Reader = val
	case "pin":
		out.PIN = val
	default:
		return fmt.Errorf("unknown PIV key option %q", key)
	}
	return nil
}

func ListPIVDevices(backend PIVBackend) ([]PIVDeviceInfo, error) {
	if backend == nil {
		return nil, ErrPIVUnavailable
	}
	cards, err := backend.Cards()
	if err != nil {
		return nil, fmt.Errorf("list smart cards: %w", err)
	}
	var out []PIVDeviceInfo
	for _, name := range cards {
		if info, ok := probeYubiKeyReader(backend, name); ok {
			out = append(out, info)
		}
	}
	return out, nil
}

func probeYubiKeyReader(backend PIVBackend, name string) (PIVDeviceInfo, bool) {
	if !strings.Contains(strings.ToLower(name), "yubikey") {
		return PIVDeviceInfo{}, false
	}
	card, err := backend.Open(name)
	if err != nil {
		return PIVDeviceInfo{}, false
	}
	serial, err := card.Serial()
	_ = card.Close()
	if err != nil {
		return PIVDeviceInfo{}, false
	}
	return PIVDeviceInfo{Reader: name, Serial: serial}, true
}

func OpenPIVSigner(backend PIVBackend, cfg PIVSpec, pinPrompt func(reader string) (string, error)) (*PIVSigner, error) {
	if backend == nil {
		return nil, ErrPIVUnavailable
	}
	card, reader, serial, err := selectPIVCard(backend, cfg.Reader, cfg.Serial)
	if err != nil {
		return nil, err
	}
	return openPIVSignerOnCard(card, reader, serial, cfg, pinPrompt)
}

func openPIVSignerOnCard(card PIVCard, reader string, serial uint32, cfg PIVSpec, pinPrompt func(reader string) (string, error)) (*PIVSigner, error) {
	pub, err := readPIVP256PublicKey(card, cfg.Slot)
	if err != nil {
		_ = card.Close()
		return nil, err
	}
	priv, err := card.PrivateKey(cfg.Slot, pub, cfg.PIN, makePINPrompt(cfg.PIN, reader, pinPrompt))
	if err != nil {
		_ = card.Close()
		return nil, fmt.Errorf("open PIV private key in slot %s: %w", cfg.Slot, err)
	}
	return &PIVSigner{
		card:   card,
		signer: priv,
		pub:    pub,
		slot:   cfg.Slot,
		serial: serial,
		reader: reader,
	}, nil
}

func makePINPrompt(pin, reader string, pinPrompt func(reader string) (string, error)) func() (string, error) {
	if pin != "" || pinPrompt == nil {
		return nil
	}
	return func() (string, error) {
		return pinPrompt(reader)
	}
}

func GeneratePIVKey(backend PIVBackend, cfg PIVSpec, mgmtKeyHex string) (*PIVGeneratedKey, error) {
	if backend == nil {
		return nil, ErrPIVUnavailable
	}
	mgmtKey, err := parseManagementKey(mgmtKeyHex)
	if err != nil {
		return nil, err
	}
	card, reader, serial, err := selectPIVCard(backend, cfg.Reader, cfg.Serial)
	if err != nil {
		return nil, err
	}
	defer func() { _ = card.Close() }()
	return generateKeyOnCard(card, reader, serial, cfg.Slot, mgmtKey)
}

func generateKeyOnCard(card PIVCard, reader string, serial uint32, slot PIVSlot, mgmtKey []byte) (*PIVGeneratedKey, error) {
	pub, err := card.GenerateP256Key(mgmtKey, slot)
	if err != nil {
		return nil, fmt.Errorf("generate P-256 key on PIV slot %s: %w", slot, err)
	}
	tufKey, err := metadata.KeyFromPublicKey(pub)
	if err != nil {
		return nil, err
	}
	keyID, err := tufKey.ID()
	if err != nil {
		return nil, err
	}
	slotCert, _ := card.Attest(slot)
	attCert, _ := card.AttestationCertificate()
	return &PIVGeneratedKey{
		Reader:          reader,
		Serial:          serial,
		Slot:            slot,
		PublicKey:       pub,
		TUFKey:          tufKey,
		KeyID:           keyID,
		AttestationCert: attCert,
		SlotCert:        slotCert,
	}, nil
}

func selectPIVCard(backend PIVBackend, wantReader string, wantSerial uint32) (PIVCard, string, uint32, error) {
	cards, err := backend.Cards()
	if err != nil {
		return nil, "", 0, fmt.Errorf("enumerate smart cards: %w", err)
	}
	var matchedCard PIVCard
	var matchedReader string
	var matchedSerial uint32
	for _, name := range cards {
		card, serial, ok := trySelectPIVCard(backend, name, wantReader, wantSerial)
		if !ok {
			continue
		}
		if matchedCard != nil {
			_ = matchedCard.Close()
			_ = card.Close()
			return nil, "", 0, fmt.Errorf("multiple YubiKeys matched (serials %d and %d); specify serial=<n> in piv: key spec", matchedSerial, serial)
		}
		matchedCard, matchedReader, matchedSerial = card, name, serial
	}
	if matchedCard == nil {
		return nil, "", 0, fmt.Errorf("%w (reader=%q serial=%d)", ErrPIVKeyNotFound, wantReader, wantSerial)
	}
	return matchedCard, matchedReader, matchedSerial, nil
}

func trySelectPIVCard(backend PIVBackend, name, wantReader string, wantSerial uint32) (PIVCard, uint32, bool) {
	if !matchesReaderFilter(name, wantReader) {
		return nil, 0, false
	}
	card, err := backend.Open(name)
	if err != nil {
		return nil, 0, false
	}
	serial, err := card.Serial()
	if err != nil || (wantSerial != 0 && serial != wantSerial) {
		_ = card.Close()
		return nil, 0, false
	}
	return card, serial, true
}

func matchesReaderFilter(name, wantReader string) bool {
	lower := strings.ToLower(name)
	if wantReader != "" {
		return strings.Contains(lower, strings.ToLower(wantReader))
	}
	return strings.Contains(lower, "yubikey")
}

func readPIVP256PublicKey(card PIVCard, slot PIVSlot) (*ecdsa.PublicKey, error) {
	pub, err := card.PublicKey(slot)
	if err != nil {
		return nil, fmt.Errorf("read PIV public key from slot %s: %w", slot, err)
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P256() {
		return nil, fmt.Errorf("PIV slot %s must hold an ECDSA P-256 key, got %T", slot, pub)
	}
	return ecPub, nil
}

func parseManagementKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []byte{
			0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
			0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
			0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		}, nil
	}
	b, err := hex.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("decode management key hex: %w", err)
	}
	if len(b) != 24 && len(b) != 16 && len(b) != 32 {
		return nil, errors.New("management key must be 16, 24, or 32 bytes (32, 48, or 64 hex chars)")
	}
	return b, nil
}

func (s *PIVSigner) Public() crypto.PublicKey {
	return s.pub
}

func (s *PIVSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.signer.Sign(r, digest, opts)
}

func (s *PIVSigner) TUFKey() (*metadata.Key, error) {
	return metadata.KeyFromPublicKey(s.pub)
}

func (s *PIVSigner) KeyID() (string, error) {
	k, err := s.TUFKey()
	if err != nil {
		return "", err
	}
	return k.ID()
}

func (s *PIVSigner) Hardware() bool {
	return true
}

func (s *PIVSigner) Serial() uint32 {
	return s.serial
}

func (s *PIVSigner) Description() string {
	return fmt.Sprintf("piv:serial=%d,slot=%s (%s)", s.serial, s.slot, s.reader)
}

func (s *PIVSigner) Close() error {
	if s.card == nil {
		return nil
	}
	return s.card.Close()
}

func resolveSlotPublicKey(slot PIVSlot, att *x509.Certificate, attErr error, cert *x509.Certificate, certErr error) (crypto.PublicKey, error) {
	if attErr == nil && att != nil {
		if err := checkCertMatchesAttestation(slot, att, cert, certErr); err != nil {
			return nil, err
		}
		return att.PublicKey, nil
	}
	if certErr == nil && cert != nil {
		return cert.PublicKey, nil
	}
	return nil, fmt.Errorf("read slot %s attestation (%v) or certificate (%v)", slot, attErr, certErr)
}

func checkCertMatchesAttestation(slot PIVSlot, att *x509.Certificate, cert *x509.Certificate, certErr error) error {
	if certErr != nil || cert == nil {
		return nil
	}
	attEq, ok := att.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if ok && !attEq.Equal(cert.PublicKey) {
		return fmt.Errorf("PIV slot %s certificate public key does not match attested hardware key (stale certificate in slot)", slot)
	}
	return nil
}
