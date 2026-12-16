package releasecli

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
)

func runKeyCommand(args []string, deps CLIDeps) int {
	if len(args) == 0 {
		_, _ = io.WriteString(deps.Stderr, "usage: allodium-release key <export|generate-piv|generate-software|list-piv> [flags]\n")
		return exitUsage
	}
	switch args[0] {
	case "export":
		return runKeyExport(args[1:], deps)
	case "generate-piv":
		return runKeyGeneratePIV(args[1:], deps)
	case "generate-software":
		return runKeyGenerateSoftware(args[1:], deps)
	case "list-piv":
		return runKeyListPIV(args[1:], deps)
	case "-h", "-help", "--help", "help":
		_, _ = io.WriteString(deps.Stdout, "usage: allodium-release key <export|generate-piv|generate-software|list-piv> [flags]\n")
		return exitOK
	default:
		_, _ = fmt.Fprintf(deps.Stderr, "unknown key subcommand %q\n", args[0])
		return exitUsage
	}
}

func runKeyExport(args []string, deps CLIDeps) int {
	fs := newFlagSet("key export", "Export a public key PEM and TUF key ID from a PIV or software key.", deps.Stderr)
	keySpec := fs.String("key", "", "key spec (piv:... or file:...)")
	outFile := fs.String("out", "", "optional file path to write the public key PEM")
	if code, done := parseFlags(fs, args); done {
		return code
	}
	if strings.TrimSpace(*keySpec) == "" {
		return failUsage(deps.Stderr, "--key is required")
	}
	keyID, pubPEM, err := exportPublicKeyPEM(deps.SignerOpener, *keySpec)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	return writeExportOutput(deps, *outFile, keyID, pubPEM)
}

func exportPublicKeyPEM(opener SignerOpener, keySpec string) (string, []byte, error) {
	k, err := opener.LoadPublicKey(keySpec)
	if err != nil {
		return "", nil, err
	}
	keyID, err := k.ID()
	if err != nil {
		return "", nil, err
	}
	pub, err := k.ToPublicKey()
	if err != nil {
		return "", nil, err
	}
	pubPEM, err := MarshalPublicKeyPEM(pub)
	return keyID, pubPEM, err
}

func writeExportOutput(deps CLIDeps, outFile, keyID string, pubPEM []byte) int {
	if outFile == "" {
		_, _ = fmt.Fprintf(deps.Stdout, "Key ID: %s\n%s", keyID, string(pubPEM))
		return exitOK
	}
	if err := writePublicKeyFile(outFile, pubPEM); err != nil {
		return failCommand(deps.Stderr, err)
	}
	_, _ = fmt.Fprintf(deps.Stdout, "Wrote %s\nKey ID: %s\n", outFile, keyID)
	return exitOK
}

func runKeyGeneratePIV(args []string, deps CLIDeps) int {
	fs := newFlagSet("key generate-piv", "Generate an ECDSA P-256 key on a YubiKey PIV slot with touch and PIN always required.", deps.Stderr)
	slotStr := fs.String("slot", string(SlotSignature), "PIV slot (9a, 9c, 9d, 9e, or retired 82-95)")
	serial := fs.Uint("serial", 0, "optional YubiKey serial number")
	reader := fs.String("reader", "", "optional PC/SC reader substring")
	mgmtKey := fs.String("management-key", "", "hex PIV management key (defaults to Yubico default if omitted)")
	outPub := fs.String("out-pub", "", "optional path to write public key PEM")
	outAttest := fs.String("out-attestation", "", "optional path to write slot attestation certificate PEM")
	if code, done := parseFlags(fs, args); done {
		return code
	}
	if *serial > math.MaxUint32 {
		return failUsage(deps.Stderr, "--serial exceeds 32-bit unsigned integer range")
	}
	return executeGeneratePIV(deps, *slotStr, uint32(*serial), *reader, *mgmtKey, *outPub, *outAttest)
}

func executeGeneratePIV(deps CLIDeps, slotStr string, serial uint32, reader, mgmtKey, outPub, outAttest string) int {
	slot, err := ParsePIVSlot(slotStr)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	gen, err := GeneratePIVKey(deps.PIV, PIVSpec{Slot: slot, Serial: serial, Reader: reader}, mgmtKey)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	if err := writePIVKeyOutputs(gen, outPub, outAttest); err != nil {
		return failCommand(deps.Stderr, err)
	}
	_, _ = fmt.Fprintf(deps.Stdout, "Generated PIV ECDSA P-256 key on %s (serial %d, slot %s)\nKey ID: %s\n", gen.Reader, gen.Serial, gen.Slot, gen.KeyID)
	return exitOK
}

func writePIVKeyOutputs(gen *PIVGeneratedKey, outPub, outAttest string) error {
	if outPub != "" {
		pubPEM, err := MarshalPublicKeyPEM(gen.PublicKey)
		if err != nil {
			return err
		}
		if err := writePublicKeyFile(outPub, pubPEM); err != nil {
			return err
		}
	}
	if outAttest == "" {
		return nil
	}
	return writePIVAttestationBundle(outAttest, gen)
}

func writePIVAttestationBundle(outAttest string, gen *PIVGeneratedKey) error {
	if gen.SlotCert == nil {
		return errors.New("PIV device did not return a slot attestation certificate")
	}
	var buf bytes.Buffer
	buf.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: gen.SlotCert.Raw}))
	if gen.AttestationCert != nil {
		buf.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: gen.AttestationCert.Raw}))
	}
	return writePublicKeyFile(outAttest, buf.Bytes())
}

func runKeyGenerateSoftware(args []string, deps CLIDeps) int {
	fs := newFlagSet("key generate-software", "Generate an ECDSA P-256 software key PEM for dev and staging repositories (refused for every role unless the root is marked dev or staging).", deps.Stderr)
	outFile := fs.String("out", "", "path to write the private key PEM (mode 0600)")
	outPub := fs.String("out-pub", "", "optional path to write the public key PEM")
	if code, done := parseFlags(fs, args); done {
		return code
	}
	if strings.TrimSpace(*outFile) == "" {
		return failUsage(deps.Stderr, "--out is required")
	}
	keyID, err := generateAndWriteSoftwareKey(*outFile, *outPub)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	_, _ = fmt.Fprintf(deps.Stdout, "Generated software P-256 key %s (refused unless the root is marked dev or staging)\nKey ID: %s\n", *outFile, keyID)
	return exitOK
}

func generateAndWriteSoftwareKey(outFile, outPub string) (string, error) {
	priv, err := GenerateSoftwareP256Key()
	if err != nil {
		return "", err
	}
	if err := WritePrivateKeyPEM(outFile, priv); err != nil {
		return "", err
	}
	s, err := NewSoftwareSigner(priv, "file:"+outFile)
	if err != nil {
		return "", err
	}
	return writeOptionalPublicKeyPEM(s, outPub)
}

func writeOptionalPublicKeyPEM(s Signer, outPub string) (string, error) {
	keyID, err := s.KeyID()
	if err != nil {
		return "", err
	}
	if outPub == "" {
		return keyID, nil
	}
	pubPEM, err := MarshalPublicKeyPEM(s.Public())
	if err != nil {
		return "", err
	}
	return keyID, writePublicKeyFile(outPub, pubPEM)
}

func runKeyListPIV(args []string, deps CLIDeps) int {
	fs := newFlagSet("key list-piv", "List attached YubiKey PIV hardware tokens.", deps.Stderr)
	if code, done := parseFlags(fs, args); done {
		return code
	}
	devices, err := ListPIVDevices(deps.PIV)
	if err != nil {
		return failCommand(deps.Stderr, err)
	}
	if len(devices) == 0 {
		_, _ = io.WriteString(deps.Stdout, "No YubiKey PIV devices found.\n")
		return exitOK
	}
	for _, d := range devices {
		_, _ = fmt.Fprintf(deps.Stdout, "serial=%d reader=%s\n", d.Serial, d.Reader)
	}
	return exitOK
}

func writePublicKeyFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644) //nolint:gosec // G306: public keys and attestations are public artifacts
}
