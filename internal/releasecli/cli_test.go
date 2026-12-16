package releasecli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
)

func runCLIForTest(t *testing.T, deps CLIDeps, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	deps.Stdout = &out
	deps.Stderr = &errBuf
	code := RunCLIWithDeps(context.Background(), args, deps)
	return code, out.String(), errBuf.String()
}

func TestCLIFullProductionWorkflowAndHardwareRefusal(t *testing.T) {
	f := newProductionFixture(t)
	tmp := t.TempDir()
	polFile, pubFile, privFile := f.sigsumLog.writeFiles(t, tmp)

	deps := CLIDeps{
		SignerOpener: f.opener,
		PIV:          f.pivBackend,
		Sigsum:       f.sigsumLog,
		Now:          func() time.Time { return f.now },
	}

	code, out, errOut := runCLIForTest(t, deps, "key", "list-piv")
	if code != exitOK || !strings.Contains(out, "serial=10001") {
		t.Fatalf("key list-piv failed code=%d out=%q err=%q", code, out, errOut)
	}

	swOut := filepath.Join(tmp, "soft-extra.pem")
	swPub := filepath.Join(tmp, "soft-extra.pub.pem")
	code, _, errOut = runCLIForTest(t, deps, "key", "generate-software", "--out", swOut, "--out-pub", swPub)
	if code != exitOK {
		t.Fatalf("key generate-software failed code=%d err=%q", code, errOut)
	}

	exportedPub := filepath.Join(tmp, "r1.pub.pem")
	code, out, errOut = runCLIForTest(t, deps, "key", "export", "--key", f.rootSpecs[0], "--out", exportedPub)
	if code != exitOK || !strings.Contains(out, "Key ID:") {
		t.Fatalf("key export failed code=%d out=%q err=%q", code, out, errOut)
	}

	code, out, errOut = runCLIForTest(t, deps,
		"root", "init",
		"--repo", f.repoDir,
		"--root-key", "pub:"+exportedPub,
		"--root-key", f.rootSpecs[1],
		"--root-key", f.rootSpecs[2],
		"--targets-key", f.targSpecs[0],
		"--targets-key", f.targSpecs[1],
		"--targets-key", f.targSpecs[2],
		"--snapshot-key", f.snapFile,
		"--timestamp-key", f.tsFile,
		"--sigsum-policy", polFile,
		"--sigsum-submit-key", pubFile,
		"--sign-key", f.rootSpecs[0],
		"--sign-key", f.rootSpecs[1],
	)
	if code != exitOK || !strings.Contains(out, "Signatures: 2/2") {
		t.Fatalf("root init failed code=%d out=%q err=%q", code, out, errOut)
	}

	rawV1 := sampleManifestBytes(t, "1.4.0", 10, "1111111111111111111111111111111111111111111111111111111111111111")
	manifestPath := filepath.Join(tmp, "1.4.0.json")
	if err := os.WriteFile(manifestPath, rawV1, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	code, _, errOut = runCLIForTest(t, deps,
		"add-release",
		"--repo", f.repoDir,
		"--manifest", manifestPath,
		"--sigsum-submit-key", privFile,
		"--sign-key", "file:"+swOut,
	)
	if code != exitFailed || !strings.Contains(errOut, "hardware token") {
		t.Fatalf("expected add-release to refuse software key, got code=%d err=%q", code, errOut)
	}

	code, out, errOut = runCLIForTest(t, deps,
		"add-release",
		"--repo", f.repoDir,
		"--manifest", manifestPath,
		"--sigsum-submit-key", privFile,
		"--sign-key", f.targSpecs[0],
	)
	if code != exitOK || !strings.Contains(out, "Signatures: 1/2") {
		t.Fatalf("add-release failed code=%d out=%q err=%q", code, out, errOut)
	}

	code, _, errOut = runCLIForTest(t, deps, "sign", "targets", "--repo", f.repoDir, "--key", "file:"+swOut)
	if code != exitFailed || !strings.Contains(errOut, "hardware token") {
		t.Fatalf("expected sign targets to refuse software key, got code=%d err=%q", code, errOut)
	}

	code, out, errOut = runCLIForTest(t, deps, "sign", "targets", "--repo", f.repoDir, "--key", f.targSpecs[1])
	if code != exitOK || !strings.Contains(out, "Signatures: 2/2") {
		t.Fatalf("sign targets T2 failed code=%d out=%q err=%q", code, out, errOut)
	}

	code, _, errOut = runCLIForTest(t, deps, "sign", "snapshot", "--repo", f.repoDir, "--key", f.snapFile)
	if code != exitOK {
		t.Fatalf("sign snapshot failed code=%d err=%q", code, errOut)
	}
	code, _, errOut = runCLIForTest(t, deps, "sign", "timestamp", "--repo", f.repoDir, "--key", f.tsFile)
	if code != exitOK {
		t.Fatalf("sign timestamp failed code=%d err=%q", code, errOut)
	}

	code, out, errOut = runCLIForTest(t, deps, "verify", "--repo", f.repoDir)
	if code != exitOK || !strings.Contains(out, "1.4.0") || !strings.Contains(out, "status=ok") {
		t.Fatalf("verify failed code=%d out=%q err=%q", code, out, errOut)
	}

	code, out, errOut = runCLIForTest(t, deps, "diff", "--repo", f.repoDir)
	if code != exitOK || !strings.Contains(out, "CI Provenance & Digest Evidence") {
		t.Fatalf("diff failed code=%d out=%q err=%q", code, out, errOut)
	}

	digest := release.DigestBytes(rawV1)
	code, out, errOut = runCLIForTest(t, deps, "hold", "--repo", f.repoDir, "--digest", string(digest), "--reason", "soak check", "--key", f.targSpecs[0])
	if code != exitOK || !strings.Contains(out, "Signed hold") {
		t.Fatalf("hold failed code=%d out=%q err=%q", code, out, errOut)
	}

	code, _, errOut = runCLIForTest(t, deps, "sign", "snapshot", "--repo", f.repoDir, "--key", f.snapFile)
	if code != exitOK {
		t.Fatalf("sign snapshot after hold failed code=%d err=%q", code, errOut)
	}
	code, _, errOut = runCLIForTest(t, deps, "sign", "timestamp", "--repo", f.repoDir, "--key", f.tsFile)
	if code != exitOK {
		t.Fatalf("sign timestamp after hold failed code=%d err=%q", code, errOut)
	}

	code, out, errOut = runCLIForTest(t, deps, "verify", "--repo", f.repoDir)
	if code != exitOK || !strings.Contains(out, "HELD (soak check)") {
		t.Fatalf("verify after hold failed code=%d out=%q err=%q", code, out, errOut)
	}

	code, out, errOut = runCLIForTest(t, deps,
		"root", "revoke",
		"--repo", f.repoDir,
		"--digest", string(digest),
		"--version", "1.4.0",
		"--sequence", "10",
		"--min-replacement-sequence", "11",
		"--reason", "regression",
		"--sign-key", f.rootSpecs[0],
		"--sign-key", f.rootSpecs[1],
	)
	if code != exitOK || !strings.Contains(out, "Signatures: 2/2") {
		t.Fatalf("root revoke failed code=%d out=%q err=%q", code, out, errOut)
	}

	code, _, errOut = runCLIForTest(t, deps, "sign", "snapshot", "--repo", f.repoDir, "--key", f.snapFile)
	if code != exitOK {
		t.Fatalf("sign snapshot after revoke failed code=%d err=%q", code, errOut)
	}
	code, _, errOut = runCLIForTest(t, deps, "sign", "timestamp", "--repo", f.repoDir, "--key", f.tsFile)
	if code != exitOK {
		t.Fatalf("sign timestamp after revoke failed code=%d err=%q", code, errOut)
	}

	code, out, errOut = runCLIForTest(t, deps, "verify", "--repo", f.repoDir)
	if code != exitOK || !strings.Contains(out, "status=REVOKED") {
		t.Fatalf("verify after revoke failed code=%d out=%q err=%q", code, out, errOut)
	}

	code, out, errOut = runCLIForTest(t, deps,
		"root", "rotate",
		"--repo", f.repoDir,
		"--sign-key", f.rootSpecs[0],
		"--sign-key", f.rootSpecs[2],
	)
	if code != exitOK || !strings.Contains(out, "(v2)") {
		t.Fatalf("root rotate failed code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = runCLIForTest(t, deps, "verify", "--repo", f.repoDir)
	if code != exitOK || !strings.Contains(out, "root v2") {
		t.Fatalf("verify after rotate failed code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestCLIHelpAndUsageErrors(t *testing.T) {
	deps := CLIDeps{}
	if code, _, _ := runCLIForTest(t, deps); code != exitUsage {
		t.Fatalf("empty args: want %d, got %d", exitUsage, code)
	}
	if code, _, _ := runCLIForTest(t, deps, "--help"); code != exitOK {
		t.Fatalf("--help: want %d, got %d", exitOK, code)
	}
	if code, _, _ := runCLIForTest(t, deps, "unknown"); code != exitUsage {
		t.Fatalf("unknown cmd: want %d, got %d", exitUsage, code)
	}
	if code, _, _ := runCLIForTest(t, deps, "root"); code != exitUsage {
		t.Fatalf("root no subcmd: want %d, got %d", exitUsage, code)
	}
	if code, _, _ := runCLIForTest(t, deps, "root", "--help"); code != exitOK {
		t.Fatalf("root --help: want %d, got %d", exitOK, code)
	}
	if code, _, _ := runCLIForTest(t, deps, "sign", "--help"); code != exitOK {
		t.Fatalf("sign --help: want %d, got %d", exitOK, code)
	}
	if code, _, _ := runCLIForTest(t, deps, "key", "--help"); code != exitOK {
		t.Fatalf("key --help: want %d, got %d", exitOK, code)
	}
}
