package symptom

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func (o *softwareKeyOperator) revocationsPath() string {
	return filepath.Join(o.repoDir, "revocations.json")
}

func (o *softwareKeyOperator) readRevocations() []byte {
	o.t.Helper()
	raw, err := os.ReadFile(o.revocationsPath())
	if err != nil {
		o.t.Fatalf("read revocations.json: %v", err)
	}
	return raw
}

func (o *softwareKeyOperator) revoke(digestChar string, signers ...string) {
	o.t.Helper()
	args := []string{
		"root", "revoke", "--repo", o.repoDir,
		"--digest", "sha256:" + strings.Repeat(digestChar, 64),
		"--min-replacement-sequence", "11", "--reason", "defect",
	}
	for _, signer := range signers {
		args = append(args, "--sign-key", o.key(signer))
	}
	o.mustRun(args...)
}

func (o *softwareKeyOperator) signOnline(role string) []string {
	return []string{"sign", role, "--repo", o.repoDir, "--key", o.key("online")}
}

func TestReleaseCLICannotPublishARevocationWithoutASnapshotThatCoversIt(t *testing.T) {
	o := newSoftwareKeyOperator(t)
	o.publishWithSoftwareKeys("staging")
	beforeRevocation := o.readRevocations()
	verify := []string{"verify", "--repo", o.repoDir}

	o.revoke("a", "r1", "r2")
	o.mustRefuse("sign a new snapshot first", o.signOnline("timestamp")...)
	o.mustRefuse("revocations.json v2 is not covered", verify...)

	o.mustRun(o.signOnline("snapshot")...)
	o.mustRun(o.signOnline("timestamp")...)
	o.mustRun(verify...)

	if err := os.WriteFile(o.revocationsPath(), beforeRevocation, 0o600); err != nil {
		t.Fatalf("put the older revocations.json back: %v", err)
	}
	o.mustRefuse("revocations.json v1 is older", o.signOnline("snapshot")...)
	o.mustRefuse("revocations.json v1 is not covered", o.signOnline("timestamp")...)
	o.mustRefuse("revocations.json v1 is not covered", verify...)
}

func TestReleaseCLIRefusesASnapshotOfAHalfSignedRevocationList(t *testing.T) {
	o := newSoftwareKeyOperator(t)
	o.publishWithSoftwareKeys("staging")

	o.revoke("a", "r1")
	o.mustRefuse("insufficient valid signatures", o.signOnline("snapshot")...)

	o.mustRun("sign", "revocations", "--repo", o.repoDir, "--key", o.key("r2"))
	o.mustRun(o.signOnline("snapshot")...)
	o.mustRun(o.signOnline("timestamp")...)
	o.mustRun("verify", "--repo", o.repoDir)
}

func TestReleaseCLICannotPublishASecondListUnderAPublishedVersionThatDropsTheRevocation(t *testing.T) {
	o := newSoftwareKeyOperator(t)
	o.publishWithSoftwareKeys("staging")
	beforeRevocation := o.readRevocations()
	refresh := []string{"root", "revoke", "--refresh", "--repo", o.repoDir, "--sign-key", o.key("r1"), "--sign-key", o.key("r2")}
	publishedCopy := filepath.Join(o.repoDir, "metadata", "2.revocations.json")

	o.revoke("a", "r1", "r2")
	o.mustRun(o.signOnline("snapshot")...)
	o.mustRun(o.signOnline("timestamp")...)
	published := o.readRevocations()

	if err := os.WriteFile(o.revocationsPath(), beforeRevocation, 0o600); err != nil {
		t.Fatalf("put the older revocations.json back: %v", err)
	}
	o.mustRun(refresh...)
	o.mustRefuse("copy metadata/2.revocations.json over revocations.json", o.signOnline("snapshot")...)
	o.mustRefuse("revocations.json v2 is not covered", o.signOnline("timestamp")...)

	kept, err := os.ReadFile(publishedCopy)
	if err != nil || string(kept) != string(published) {
		t.Fatalf("published copy = %q, err = %v, want it kept as %q", kept, err, published)
	}
	if err := os.WriteFile(o.revocationsPath(), published, 0o600); err != nil {
		t.Fatalf("follow the advice: %v", err)
	}
	o.mustRun(refresh...)
	o.mustRun(o.signOnline("snapshot")...)
	o.mustRun(o.signOnline("timestamp")...)
	o.mustRun("verify", "--repo", o.repoDir)
	if list := string(o.readRevocations()); !strings.Contains(list, strings.Repeat("a", 64)) {
		t.Fatalf("revocations.json = %s, want the revocation kept", list)
	}
}
