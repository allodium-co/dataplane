package releasecli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func TestSigsumAndHoldValidationEdgeCases(t *testing.T) {
	live := LiveSigsumSubmitter{}
	if _, err := live.Submit(context.Background(), SigsumSubmitRequest{}); err == nil {
		t.Fatal("expected error for nil signer")
	}
	log := newFakeSigsumLog(t)
	if _, err := live.Submit(context.Background(), SigsumSubmitRequest{Signer: log.submitSigner}); err == nil {
		t.Fatal("expected error for nil policy")
	}

	if _, err := GetRootSigsumConfig(nil); !errors.Is(err, ErrMissingSigsumPolicy) {
		t.Fatalf("expected ErrMissingSigsumPolicy for nil root, got %v", err)
	}
	emptyRoot := metadata.Root(time.Now().Add(time.Hour))
	if _, err := GetRootSigsumConfig(&emptyRoot.Signed); !errors.Is(err, ErrMissingSigsumPolicy) {
		t.Fatalf("expected ErrMissingSigsumPolicy for empty root, got %v", err)
	}
	emptyRoot.Signed.UnrecognizedFields = map[string]any{rootSigsumField: map[string]any{"policy": ""}}
	if _, err := GetRootSigsumConfig(&emptyRoot.Signed); !errors.Is(err, ErrMissingSigsumPolicy) {
		t.Fatalf("expected ErrMissingSigsumPolicy for empty policy, got %v", err)
	}

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	validDigest := release.DigestBytes([]byte("test"))
	badHolds := []Hold{
		{Schema: 99, Digest: validDigest, Reason: "x", IssuedAt: now.Format(time.RFC3339), Expires: now.Add(time.Hour).Format(time.RFC3339)},
		{Schema: 1, Digest: "bad", Reason: "x", IssuedAt: now.Format(time.RFC3339), Expires: now.Add(time.Hour).Format(time.RFC3339)},
		{Schema: 1, Digest: validDigest, Reason: "   ", IssuedAt: now.Format(time.RFC3339), Expires: now.Add(time.Hour).Format(time.RFC3339)},
		{Schema: 1, Digest: validDigest, Reason: "x", IssuedAt: "bad", Expires: now.Add(time.Hour).Format(time.RFC3339)},
		{Schema: 1, Digest: validDigest, Reason: "x", IssuedAt: now.Format(time.RFC3339), Expires: "bad"},
		{Schema: 1, Digest: validDigest, Reason: "x", IssuedAt: now.Format(time.RFC3339), Expires: now.Add(-time.Hour).Format(time.RFC3339)},
		{Schema: 1, Digest: validDigest, Reason: "x", IssuedAt: now.Format(time.RFC3339), Expires: now.Add(MaxHoldDuration + time.Second).Format(time.RFC3339)},
	}
	for i, h := range badHolds {
		if err := h.Validate(); !errors.Is(err, ErrInvalidHold) {
			t.Fatalf("case %d: want ErrInvalidHold, got %v", i, err)
		}
	}

	maxHold := Hold{
		Schema:   CurrentHoldSchemaVersion,
		Digest:   validDigest,
		Reason:   "seven day cap",
		IssuedAt: now.Format(time.RFC3339),
		Expires:  now.Add(MaxHoldDuration).Format(time.RFC3339),
	}
	if err := maxHold.Validate(); err != nil {
		t.Fatalf("7-day hold should validate: %v", err)
	}
	if !maxHold.IsActive(now) {
		t.Fatal("7-day hold should be active at now")
	}
	if maxHold.IsActive(now.Add(MaxHoldDuration)) {
		t.Fatal("7-day hold should not be active at expires")
	}

	rawTooLongEnv, err := json.Marshal(HoldEnvelope{Signed: badHolds[6]})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseHoldEnvelope(rawTooLongEnv); !errors.Is(err, ErrInvalidHold) {
		t.Fatalf("ParseHoldEnvelope 7d+1s: want ErrInvalidHold, got %v", err)
	}
	if err := VerifyHoldEnvelope(HoldEnvelope{Signed: badHolds[6]}, &emptyRoot.Signed); !errors.Is(err, ErrInvalidHold) {
		t.Fatalf("VerifyHoldEnvelope 7d+1s: want ErrInvalidHold, got %v", err)
	}

	skewOK := Hold{
		Schema:   CurrentHoldSchemaVersion,
		Digest:   validDigest,
		Reason:   "within skew",
		IssuedAt: now.Add(MaxHoldClockSkew).Format(time.RFC3339),
		Expires:  now.Add(MaxHoldClockSkew + time.Hour).Format(time.RFC3339),
	}
	if !skewOK.IsActive(now) {
		t.Fatal("hold with issued_at=now+5m should be active")
	}

	skewFuture := Hold{
		Schema:   CurrentHoldSchemaVersion,
		Digest:   validDigest,
		Reason:   "beyond skew",
		IssuedAt: now.Add(MaxHoldClockSkew + time.Second).Format(time.RFC3339),
		Expires:  now.Add(MaxHoldClockSkew + time.Hour).Format(time.RFC3339),
	}
	if skewFuture.IsActive(now) {
		t.Fatal("hold with issued_at=now+5m+1s should not be active")
	}
	if (Hold{IssuedAt: "bad", Expires: now.Add(time.Hour).Format(time.RFC3339)}).IsActive(now) {
		t.Fatal("hold with invalid issued_at should not be active")
	}
	if (Hold{IssuedAt: now.Format(time.RFC3339), Expires: "bad"}).IsActive(now) {
		t.Fatal("hold with invalid expires should not be active")
	}
}

func TestDiffRequirementsAndComponentMutations(t *testing.T) {
	a := release.Requirements{Updater: 1, Module: "1.0.0", CRDRevision: 1, ConfigSchema: 1, Kubernetes: "1.30", UpgradeFromSequence: 1}
	b := release.Requirements{Updater: 2, Module: "1.1.0", CRDRevision: 2, ConfigSchema: 2, Kubernetes: "1.31", UpgradeFromSequence: 2}
	lines := diffRequirements(a, b)
	if len(lines) != 6 {
		t.Fatalf("expected 6 requirement diffs, got %d: %v", len(lines), lines)
	}
	ch := &release.Chart{Name: "c", Version: "1.0.0", Digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	if got := diffComponentChart("x", nil, ch); len(got) != 1 || !strings.HasPrefix(got[0], "+") {
		t.Fatalf("unexpected added chart diff: %v", got)
	}
	if got := diffComponentChart("x", ch, nil); len(got) != 1 || !strings.HasPrefix(got[0], "-") {
		t.Fatalf("unexpected removed chart diff: %v", got)
	}
	if got := diffComponentChart("x", ch, ch); len(got) != 0 {
		t.Fatalf("unexpected unchanged chart diff: %v", got)
	}

	dir := t.TempDir()
	raw1 := sampleManifestBytes(t, "1.4.0", 10, release.KindFeature, "1111111111111111111111111111111111111111111111111111111111111111")
	raw2 := sampleManifestBytes(t, "1.5.0", 11, release.KindFeature, "2222222222222222222222222222222222222222222222222222222222222222")
	var m2 release.Manifest
	if err := json.Unmarshal(raw2, &m2); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	m2.Components = m2.Components[:1]
	m2.Components = append(m2.Components, release.Component{
		Name:      "agent",
		Module:    release.ModuleBase,
		Namespace: "compute",
		Images: []release.Image{
			{Name: "agent", Digest: "sha256:4444444444444444444444444444444444444444444444444444444444444444", Origin: release.OriginFirstParty},
		},
	})
	raw2Mod, _ := json.Marshal(m2)
	p1 := filepath.Join(dir, "1.json")
	p2 := filepath.Join(dir, "2.json")
	_ = os.WriteFile(p1, raw1, 0o600)
	_ = os.WriteFile(p2, raw2Mod, 0o600)

	rep, err := DiffReleases(DiffOptions{FromPath: p1, ToPath: p2})
	if err != nil {
		t.Fatalf("DiffReleases: %v", err)
	}
	out := rep.Format()
	if !strings.Contains(out, "- component trino removed") || !strings.Contains(out, "+ image agent/agent") {
		t.Fatalf("unexpected diff output:\n%s", out)
	}
}

func TestCLIRotateRevokeKeyAndGeneratePIV(t *testing.T) {
	f := newStagingFixture(t)
	tmp := t.TempDir()
	polFile, pubFile, _ := f.sigsumLog.writeFiles(t, tmp)

	extraSerial := uint32(30001)
	f.pivBackend.add("Yubico YubiKey T4", newFakePIVCard(t, extraSerial, "123456"))
	t4Spec := "piv:serial=30001,slot=9c,pin=123456"

	deps := CLIDeps{
		SignerOpener: f.opener,
		PIV:          f.pivBackend,
		Sigsum:       f.sigsumLog,
		Now:          func() time.Time { return f.now },
	}

	outPub := filepath.Join(tmp, "t4.pub.pem")
	outAtt := filepath.Join(tmp, "t4.att.pem")
	code, out, errOut := runCLIForTest(t, deps,
		"key", "generate-piv",
		"--slot", "9c",
		"--serial", "30001",
		"--out-pub", outPub,
		"--out-attestation", outAtt,
	)
	if code != exitOK || !strings.Contains(out, "Generated PIV ECDSA P-256 key") {
		t.Fatalf("key generate-piv failed code=%d out=%q err=%q", code, out, errOut)
	}

	code, _, errOut = runCLIForTest(t, deps,
		"root", "init",
		"--repo", f.repoDir,
		"--root-key", f.rootSpecs[0],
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
	if code != exitOK {
		t.Fatalf("root init failed code=%d err=%q", code, errOut)
	}

	t3Key, err := f.opener.LoadPublicKey(f.targSpecs[2])
	if err != nil {
		t.Fatalf("load T3 pubkey: %v", err)
	}
	t3ID, _ := t3Key.ID()

	code, out, errOut = runCLIForTest(t, deps,
		"root", "rotate",
		"--repo", f.repoDir,
		"--add-key", "targets:"+t4Spec,
		"--remove-key", "targets:"+t3ID,
		"--threshold", "targets:2",
		"--sign-key", f.rootSpecs[0],
		"--sign-key", f.rootSpecs[2],
	)
	if code != exitOK || !strings.Contains(out, "(v2)") {
		t.Fatalf("root rotate with key swap failed code=%d out=%q err=%q", code, out, errOut)
	}

	t4Key, _ := f.opener.LoadPublicKey(t4Spec)
	t4ID, _ := t4Key.ID()
	code, out, errOut = runCLIForTest(t, deps,
		"root", "revoke",
		"--repo", f.repoDir,
		"--role", "targets",
		"--key-id", t4ID,
		"--sign-key", f.rootSpecs[1],
		"--sign-key", f.rootSpecs[2],
	)
	if code != exitOK || !strings.Contains(out, "(v3)") {
		t.Fatalf("root revoke key failed code=%d out=%q err=%q", code, out, errOut)
	}

	if _, err := parseRoleKeySpecs(f.opener, []string{"bad"}); err == nil {
		t.Fatal("expected parseRoleKeySpecs error")
	}
	if _, err := parseRoleValueSpecs([]string{"bad"}); err == nil {
		t.Fatal("expected parseRoleValueSpecs error")
	}
	if _, err := parseRoleThresholdSpecs([]string{"bad"}); err == nil {
		t.Fatal("expected parseRoleThresholdSpecs error")
	}
	if _, err := parseRoleThresholdSpecs([]string{"targets:notanint"}); err == nil {
		t.Fatal("expected parseRoleThresholdSpecs int error")
	}
	if code, _, _ := runCLIForTest(t, deps, "key"); code != exitUsage {
		t.Fatalf("key no args: want %d got %d", exitUsage, code)
	}
	if code, _, _ := runCLIForTest(t, deps, "key", "bogus"); code != exitUsage {
		t.Fatalf("key bogus: want %d got %d", exitUsage, code)
	}
}

func TestAddSecondSecurityReleaseAndPolicyOverride(t *testing.T) {
	f := newStagingFixture(t)
	tmp := t.TempDir()
	polFile, pubFile, privFile := f.sigsumLog.writeFiles(t, tmp)
	deps := CLIDeps{
		SignerOpener: f.opener,
		PIV:          f.pivBackend,
		Sigsum:       f.sigsumLog,
		Now:          func() time.Time { return f.now },
	}
	if code, _, errOut := runCLIForTest(t, deps,
		"root", "init",
		"--repo", f.repoDir,
		"--root-key", f.rootSpecs[0], "--root-key", f.rootSpecs[1], "--root-key", f.rootSpecs[2],
		"--targets-key", f.targSpecs[0], "--targets-key", f.targSpecs[1], "--targets-key", f.targSpecs[2],
		"--snapshot-key", f.snapFile, "--timestamp-key", f.tsFile,
		"--sigsum-policy", polFile, "--sigsum-submit-key", pubFile,
		"--sign-key", f.rootSpecs[0], "--sign-key", f.rootSpecs[1],
	); code != exitOK {
		t.Fatalf("root init failed: %s", errOut)
	}
	m1 := filepath.Join(tmp, "1.4.0.json")
	m2 := filepath.Join(tmp, "1.4.1.json")
	_ = os.WriteFile(m1, sampleManifestBytes(t, "1.4.0", 10, release.KindFeature, "1111111111111111111111111111111111111111111111111111111111111111"), 0o600)
	_ = os.WriteFile(m2, sampleManifestBytes(t, "1.4.1", 11, release.KindSecurity, "2222222222222222222222222222222222222222222222222222222222222222"), 0o600)

	if code, _, errOut := runCLIForTest(t, deps, "add-release", "--repo", f.repoDir, "--manifest", m1, "--sigsum-submit-key", privFile, "--sign-key", f.targSpecs[0], "--sign-key", f.targSpecs[1]); code != exitOK {
		t.Fatalf("add 1.4.0 failed: %s", errOut)
	}
	if code, _, errOut := runCLIForTest(t, deps, "add-release", "--repo", f.repoDir, "--manifest", m2, "--sigsum-submit-key", privFile, "--sigsum-policy", polFile, "--sign-key", f.targSpecs[0], "--sign-key", f.targSpecs[1]); code != exitOK {
		t.Fatalf("add 1.4.1 security failed: %s", errOut)
	}
	if code, _, errOut := runCLIForTest(t, deps, "diff", "--repo", f.repoDir); code != exitOK {
		t.Fatalf("diff 2-release repo failed: %s", errOut)
	}
}
