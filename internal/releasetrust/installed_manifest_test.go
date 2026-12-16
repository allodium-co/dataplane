package releasetrust

import (
	"context"
	"io"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
)

func TestIsPatch(t *testing.T) {
	cases := []struct {
		installed, candidate string
		want                 bool
	}{
		{"1.2.3", "1.2.6", true},
		{"0.4.1", "0.4.2", true},
		{"1.2.5", "1.3.1", false},
		{"0.4.1", "0.5.0", false},
		{"1.2.5", "2.2.6", false},
		{"1.2.5", "1.2.4", false},
		{"1.2.5", "1.2.5", false},
		{"1.2.5-rc.1", "1.2.6", false},
		{"1.2.5", "1.2.6-rc.1", false},
		{"1.2.5-rc.1", "1.2.5", false},
	}
	for _, tc := range cases {
		t.Run(tc.installed+" to "+tc.candidate, func(t *testing.T) {
			installed, err := ParseSemVer(tc.installed)
			if err != nil {
				t.Fatal(err)
			}
			candidate, err := ParseSemVer(tc.candidate)
			if err != nil {
				t.Fatal(err)
			}
			if got := IsPatch(installed, candidate); got != tc.want {
				t.Errorf("IsPatch = %v, want %v", got, tc.want)
			}
		})
	}
}

type repoWithoutManifest struct {
	Repository
	version string
	err     error
}

func (r repoWithoutManifest) Fetch(ctx context.Context, path string, limit int64) ([]byte, error) {
	if strings.HasSuffix(path, "."+r.version+".json") {
		return nil, r.err
	}
	return r.Repository.Fetch(ctx, path, limit)
}

func TestResultCarriesTheInstalledManifest(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	const otherDigest = release.Digest("sha256:0000000000000000000000000000000000000000000000000000000000000000")
	cases := map[string]struct {
		installedUpdater int
		revoke           bool
		hold             bool
		dropProof        bool
		withoutCandidate bool
		request          func(req *Request, installed release.Target)
		fetchErr         error
		want             bool
		wantReason       Reason
	}{
		"no digest given":       {want: true},
		"same digest":           {request: func(req *Request, installed release.Target) { req.RunningDigest = installed.Digest() }, want: true},
		"revoked":               {revoke: true, want: true},
		"held":                  {hold: true, want: true},
		"without its log proof": {dropProof: true, want: true},
		"other digest":          {request: func(req *Request, _ release.Target) { req.RunningDigest = otherDigest }},
		"not on the feed":       {request: func(req *Request, _ release.Target) { req.RunningVersion = "1.2.4" }},
		"fresh install":         {request: func(req *Request, _ release.Target) { req.RunningVersion = "" }},
		"needs a later updater": {installedUpdater: UpdaterVersion + 1},
		"missing file":          {fetchErr: fs.ErrNotExist},
		"no candidate":          {withoutCandidate: true},
		"unreachable feed":      {fetchErr: io.ErrUnexpectedEOF, wantReason: ReasonRepositoryUnavailable},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			repo := newUnitRepo(t, now)
			installed := unitManifest(release.ChannelStable, "1.2.5", 5)
			installed.Requires.Updater = max(1, tc.installedUpdater)
			target := repo.publish(installed, true)
			if !tc.withoutCandidate {
				repo.publish(unitManifest(release.ChannelStable, "1.2.6", 6), true)
			}
			if tc.revoke {
				repo.writeRevocations(revocationOf(target, now), repo.rootKeys[:2])
			}
			if tc.hold {
				repo.placeListedHold(target.Digest(), signedHold(t, repo, target.Digest(), now))
				repo.resignOnline(repo.targetKeys[:2])
			}
			if tc.dropProof {
				delete(repo.files, "targets/"+target.Custom.SigsumProof)
			}
			req := Request{
				PinnedRoot:     repo.pinnedRoot,
				Channel:        release.ChannelStable,
				RunningVersion: "1.2.5",
				Now:            func() time.Time { return now },
			}
			if tc.request != nil {
				tc.request(&req, target)
			}
			feed := repo.fsRepo()
			if tc.fetchErr != nil {
				feed = repoWithoutManifest{Repository: feed, version: "1.2.5", err: tc.fetchErr}
			}
			res, err := Verify(t.Context(), feed, req)
			if reason, _ := ReasonOf(err); reason != tc.wantReason {
				t.Fatalf("Verify = %v, want reason %q", err, tc.wantReason)
			}
			if got := res.InstalledManifest != nil; got != tc.want {
				t.Fatalf("installed manifest loaded = %v, want %v", got, tc.want)
			}
			if tc.want && res.InstalledManifest.Version != "1.2.5" {
				t.Errorf("installed manifest is %s, want 1.2.5", res.InstalledManifest.Version)
			}
		})
	}
}

func revocationOf(target release.Target, now time.Time) release.RevocationList {
	return release.RevocationList{
		Schema:  release.CurrentSchemaVersion,
		Version: 2,
		Expires: now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
		Revoked: []release.Revocation{{
			Digest:                 target.Digest(),
			Version:                target.Custom.Version,
			Sequence:               target.Custom.Sequence,
			MinReplacementSequence: target.Custom.Sequence + 1,
			Reason:                 "regression",
			RevokedAt:              now.Format(time.RFC3339),
		}},
	}
}

func signedHold(t *testing.T, repo *unitRepo, digest release.Digest, now time.Time) []byte {
	t.Helper()
	raw, err := SignHold(Hold{
		Schema:   release.CurrentSchemaVersion,
		Digest:   digest,
		Reason:   "pause",
		IssuedAt: now.Add(-time.Hour).Format(time.RFC3339),
		Expires:  now.Add(time.Hour).Format(time.RFC3339),
	}, repo.targetKeys[0].signer)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
