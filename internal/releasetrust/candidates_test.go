package releasetrust

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
)

type channelRelease struct {
	version  string
	sequence int64
}

func TestCandidatesFollowTheRunningRelease(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	const unseenDigest = release.Digest("sha256:0000000000000000000000000000000000000000000000000000000000000000")
	twoMinors := []channelRelease{{"1.2.5", 10}, {"1.2.6", 11}, {"1.3.0", 12}, {"1.3.1", 13}, {"1.2.7", 14}}
	cases := map[string]struct {
		feed        []channelRelease
		running     string
		runningSeq  int64
		digestOf    string
		digest      release.Digest
		minSequence int64
		approved    []string
		revoked     []string
		replacement int64
		seen        string
		seenSeq     int64
		target      string
		want        []string
		wantRefused []string
		wantReason  Reason
		wantDetail  string
	}{
		"newest patch and newest other version":             {feed: twoMinors, running: "1.2.5", want: []string{"1.2.7", "1.3.1"}},
		"an approved release besides them":                  {feed: twoMinors, running: "1.2.5", approved: []string{"1.3.0", "1.3.1"}, want: []string{"1.2.7", "1.3.1", "1.3.0"}},
		"sequence known, version pruned":                    {feed: twoMinors, running: "1.2.4", runningSeq: 13, want: []string{"1.2.7"}},
		"an approved release the floor excludes":            {feed: twoMinors, running: "1.2.7", approved: []string{"1.3.0"}},
		"an approved lower version":                         {feed: []channelRelease{{"1.3.1", 10}, {"1.2.7", 14}}, running: "1.3.1", approved: []string{"1.2.7"}},
		"below the minimum sequence":                        {feed: twoMinors, running: "1.2.5", minSequence: 14, want: []string{"1.2.7"}},
		"the same version with a higher sequence":           {feed: []channelRelease{{"1.2.5", 12}}, running: "1.2.5", runningSeq: 10, want: []string{"1.2.5"}},
		"the same version signed under another root":        {feed: []channelRelease{{"1.2.5", 12}}, running: "1.2.5", digest: unseenDigest, want: []string{"1.2.5"}},
		"the running version, sequence only on the feed":    {feed: []channelRelease{{"1.2.5", 12}}, running: "1.2.5"},
		"prereleases are never patches":                     {feed: []channelRelease{{"0.0.0-base.5", 10}, {"0.0.0-dev.6", 11}, {"0.0.0-dev.7", 12}}, running: "0.0.0-base.5", want: []string{"0.0.0-dev.7"}},
		"a revoked release does not hide the next":          {feed: twoMinors, running: "1.2.5", revoked: []string{"1.3.1"}, want: []string{"1.2.7", "1.3.0"}, wantRefused: []string{"1.3.1"}},
		"nothing running":                                   {feed: twoMinors, approved: []string{"1.3.0"}, want: []string{"1.2.7", "1.3.0"}},
		"nothing running, newest revoked":                   {feed: twoMinors, revoked: []string{"1.2.7"}, want: []string{"1.3.1"}, wantRefused: []string{"1.2.7"}},
		"the running release revoked by digest":             {feed: twoMinors, running: "1.2.5", digestOf: "1.2.5", revoked: []string{"1.2.5"}, replacement: 12, want: []string{"1.2.7", "1.3.1"}},
		"the running release revoked, lower version only":   {feed: []channelRelease{{"1.2.7", 14}, {"1.3.1", 13}}, running: "1.3.1", revoked: []string{"1.3.1"}, replacement: 1, wantReason: ReasonRollback},
		"the running release revoked, replaced below it":    {feed: []channelRelease{{"1.3.1", 99}, {"1.3.2", 13}}, running: "1.3.1", revoked: []string{"1.3.1"}, replacement: 13, want: []string{"1.3.2"}},
		"the last seen release revoked, its successor due":  {feed: twoMinors, running: "1.2.5", seen: "1.2.7", seenSeq: 14, revoked: []string{"1.2.7"}, replacement: 20, want: []string{"1.2.6", "1.3.1"}, wantRefused: []string{"1.2.7"}},
		"a feed behind the last seen release":               {feed: twoMinors, running: "1.2.5", seenSeq: 15, wantReason: ReasonRollback, wantDetail: "channel max sequence 14 is below floor 15"},
		"a feed behind the running release":                 {feed: twoMinors, running: "1.3.2", runningSeq: 16, wantReason: ReasonRollback, wantDetail: "channel max sequence 14 is below floor 16"},
		"pinned, feed behind the last seen release":         {feed: twoMinors, running: "1.2.5", seenSeq: 15, target: "1.2.6", wantReason: ReasonRollback, wantDetail: "channel max sequence 14 is below floor 15"},
		"pinned below the last seen release":                {feed: twoMinors, running: "1.2.5", seen: "1.2.7", seenSeq: 14, target: "1.2.6", want: []string{"1.2.6"}},
		"pinned to the running release":                     {feed: twoMinors, running: "1.2.7", target: "1.2.7", want: []string{"1.2.7"}},
		"pinned to the running digest":                      {feed: twoMinors, running: "1.2.7", runningSeq: 14, digestOf: "1.2.7", target: "1.2.7", want: []string{"1.2.7"}},
		"pinned to the running version with another digest": {feed: twoMinors, running: "1.2.7", runningSeq: 14, digest: unseenDigest, target: "1.2.7", wantReason: ReasonRollback, wantDetail: "does not follow the running release"},
		"pinned to a lower version":                         {feed: twoMinors, running: "1.3.0", target: "1.2.7", wantReason: ReasonRollback, wantDetail: "older than running version 1.3.0"},
		"pinned to a lower sequence":                        {feed: twoMinors, running: "1.2.7", target: "1.3.1", wantReason: ReasonRollback, wantDetail: "sequence 13 is below floor 14"},
		"pinned to a lower version, running one revoked":    {feed: twoMinors, running: "1.3.0", revoked: []string{"1.3.0"}, replacement: 13, target: "1.2.7", wantReason: ReasonRollback},
		"pinned with nothing running":                       {feed: twoMinors, seen: "1.2.7", seenSeq: 14, target: "1.2.6", want: []string{"1.2.6"}},
		"pinned on a channel without releases":              {feed: twoMinors, target: "1.9.9", wantReason: ReasonNoRelease},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			repo := newUnitRepo(t, now)
			targets := make(map[string]release.Target)
			for _, r := range tc.feed {
				targets[r.version] = repo.publish(unitManifest(release.ChannelStable, r.version, r.sequence), true)
			}
			req := Request{
				PinnedRoot:      repo.pinnedRoot,
				Channel:         release.ChannelStable,
				RunningVersion:  tc.running,
				RunningSequence: tc.runningSeq,
				RunningDigest:   tc.digest,
				MinSequence:     tc.minSequence,
				State:           State{LastSeenSequence: tc.seenSeq, LastSeenDigest: unseenDigest},
				Now:             func() time.Time { return now },
			}
			if tc.seen != "" {
				req.State.LastSeenDigest = targets[tc.seen].Digest()
			}
			if tc.digestOf != "" {
				req.RunningDigest = targets[tc.digestOf].Digest()
			}
			if tc.target != "" {
				req.TargetPath = "releases/stable/" + tc.target + ".json"
			}
			for _, version := range tc.approved {
				req.Approved = append(req.Approved, targets[version].Digest())
			}
			for _, version := range tc.revoked {
				list := revocationOf(targets[version], now)
				if tc.replacement > 0 {
					list.Revoked[0].MinReplacementSequence = tc.replacement
				}
				repo.writeRevocations(list, repo.rootKeys[:2])
			}

			res, err := Verify(t.Context(), repo.fsRepo(), req)
			if reason, _ := ReasonOf(err); reason != tc.wantReason {
				t.Fatalf("Verify = %v, want reason %q", err, tc.wantReason)
			}
			if err != nil {
				if !strings.Contains(err.Error(), tc.wantDetail) {
					t.Errorf("Verify = %v, want it to say %q", err, tc.wantDetail)
				}
				return
			}
			var got, refused []string
			for _, cand := range res.Candidates {
				got = append(got, cand.Manifest.Version)
			}
			for _, refusal := range res.Refusals {
				refused = append(refused, refusal.Target.Custom.Version)
			}
			if !slices.Equal(got, tc.want) || !slices.Equal(refused, tc.wantRefused) {
				t.Errorf("candidates = %v, refused %v, want %v and %v", got, refused, tc.want, tc.wantRefused)
			}
			newest := slices.MaxFunc(tc.feed, func(a, b channelRelease) int { return int(a.sequence - b.sequence) })
			if res.State.LastSeenSequence != newest.sequence || res.State.LastSeenDigest != targets[newest.version].Digest() {
				t.Errorf("last seen = %d %s, want the channel's newest %s", res.State.LastSeenSequence, res.State.LastSeenDigest, newest.version)
			}
		})
	}
}
