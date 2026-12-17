package releaseapplier

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const dbPath = statefulSetsPath + "/db"

func (h *harness) approveAs(version, digest string) {
	h.t.Helper()
	name := releaseverifier.ReleaseApprovalObjectName(version)
	h.api.put(h.t, approvalsPath+"/"+name, releaseverifier.ReleaseApproval{
		Metadata: releaseverifier.ObjectMeta{Name: name},
		Spec:     releaseverifier.ReleaseApprovalSpec{Version: version, Digest: digest, PinnedRootFingerprint: string(release.DigestBytes(h.cfg.PinnedRoot))},
	})
}

func (h *harness) marker(path string) string {
	live, _ := h.api.object(path)
	return text(live, "metadata", "annotations", NoReturnAnnotation)
}

func (h *harness) origin(path string) string {
	live, _ := h.api.object(path)
	return text(live, "metadata", "annotations", OriginAnnotation)
}

func (h *harness) mark(path, marker string) {
	h.api.edit(path, func(object map[string]any) {
		setMetadataEntry(child(object, "metadata"), "annotations", NoReturnAnnotation, marker)
	})
}

func (h *harness) unmark(path string) {
	h.api.edit(path, func(object map[string]any) { delete(child(object, "metadata", "annotations"), NoReturnAnnotation) })
}

func (h *harness) wantMarkers(want map[string]string) {
	h.t.Helper()
	for path, marker := range want {
		if got := h.marker(path); got != marker {
			h.t.Errorf("%s carries marker %q, want %q", path, got, marker)
		}
	}
}

type contractingUpdate struct {
	*harness
	before PlatformStatus
	old    string
	next   string
}

func newContractingUpdate(t *testing.T, options ...releaseOption) contractingUpdate {
	t.Helper()
	h := newHarness(t)
	old := h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	before := h.status()
	next := h.publish("1.1.0", 2, append(options, withManifest(contracting))...)
	h.approveAs("1.1.0", next)
	h.api.forgetWrites()
	return contractingUpdate{harness: h, before: before, old: old, next: next}
}

func (u contractingUpdate) fail() {
	u.t.Helper()
	u.api.jobState = "Failed"
	u.wantFailed(ReasonJobFailed)
	u.api.jobState = "Complete"
	u.api.forgetWrites()
}

func (u contractingUpdate) pretendFailed(status *PlatformStatus) {
	status.Operation.PointOfNoReturn = ""
	status.Failure = &Failure{Version: "1.1.0", Digest: u.next, ConfigHash: status.Operation.ConfigHash, Reason: ReasonJobFailed, Message: "edited", FailedAt: u.before.Applied.AppliedAt}
}

func (u contractingUpdate) resumeOld(trigger Trigger) func(status *PlatformStatus) {
	applied := *u.before.Applied
	return func(status *PlatformStatus) {
		*status = u.before
		status.Operation = &Operation{
			ID: "edited", Trigger: trigger, Version: applied.Version, Sequence: applied.Sequence, Digest: applied.Digest, Channel: applied.Channel,
			RootFingerprint: applied.RootFingerprint, ConfigHash: applied.ConfigHash, StartedAt: applied.AppliedAt,
		}
	}
}

func (h *harness) wantStillRunning(version string) {
	h.t.Helper()
	live, _ := h.api.object(webPath)
	if running, _ := chartVersion(text(live, "metadata", "labels", chartLabel)); running != version {
		h.t.Errorf("web runs %s, want %s", running, version)
	}
}

func markerOf(version, digest string) string { return version + "@" + digest }

func TestMigrationsWithoutReturn(t *testing.T) {
	t.Parallel()
	manifest := release.Manifest{Migrations: []release.Migration{
		{ID: "0001", Class: release.MigrationExpand},
		{ID: "0002", Class: release.MigrationContract},
		{ID: "0003", Class: release.MigrationIrreversible},
	}}
	signed := &release.Manifest{Version: "1.0.0", Migrations: manifest.Migrations[:2]}
	old, other := digestOf("a"), digestOf("e")
	applied := &AppliedRelease{Version: "1.0.0", Digest: old}
	all, pending := []string{"0002", "0003"}, []string{"0003"}
	cases := map[string]struct {
		applied *AppliedRelease
		signed  *release.Manifest
		markers []string
		want    []string
	}{
		"every marker names the applied release": {applied, signed, []string{markerOf("1.0.0", old), markerOf("1.0.0", old)}, pending},
		"no marker":                              {applied, signed, nil, all},
		"a marker of another release":            {applied, signed, []string{markerOf("1.1.0", other)}, all},
		"one marker of another release":          {applied, signed, []string{markerOf("1.0.0", old), markerOf("1.1.0", other)}, all},
		"a marker that names both":               {applied, signed, []string{markerOf("1.0.0", old) + "," + markerOf("1.1.0", other)}, all},
		"a marker that cannot be read":           {applied, signed, []string{markerOf("1.0.0", old), "x"}, all},
		"a rebuild of the same version":          {applied, signed, []string{markerOf("1.0.0", other)}, all},
		"a digest the feed does not have":        {applied, nil, []string{markerOf("1.0.0", old)}, all},
		"an emptied record":                      {nil, nil, []string{markerOf("1.0.0", old)}, all},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &session{state: PlatformState{Status: PlatformStatus{Applied: tc.applied}}}
			var markers []noReturnMarker
			for _, marker := range tc.markers {
				read, _ := readNoReturnMarker(ownedObject{live: map[string]any{"metadata": map[string]any{"annotations": map[string]any{NoReturnAnnotation: marker}}}})
				markers = append(markers, read)
			}
			var got []string
			for _, migration := range migrationsWithoutReturn(manifest, s.installedBefore(markers, verifiedRelease{installedManifest: tc.signed})) {
				got = append(got, migration.ID)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("migrations = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMarkersThatLetARollbackThrough(t *testing.T) {
	t.Parallel()
	old, other := digestOf("a"), digestOf("e")
	cases := map[string]struct {
		marker  string
		allowed bool
	}{
		"the old release":                         {markerOf("1.0.0", old), true},
		"its digest under another version":        {markerOf("9.9.9", old), true},
		"another release":                         {markerOf("1.1.0", other), false},
		"an older release":                        {markerOf("0.9.0", other), false},
		"another digest under the same version":   {markerOf("1.0.0", other), false},
		"the old release and another":             {markerOf("1.0.0", old) + "," + markerOf("1.1.0", other), false},
		"nothing":                                 {"", false},
		"no version":                              {old, false},
		"no digest":                               {"1.0.0", false},
		"a digest that is cut off":                {markerOf("1.0.0", old[:20]), false},
		"the old release and something else":      {markerOf("1.0.0", old) + ",1.1.0", false},
		"a version that is none":                  {markerOf("latest", old), false},
		"the old release with more after the end": {markerOf("1.0.0", old) + "@" + other, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, path := range []string{webPath, migratePath} {
				h := newFailedUpdate(t)
				h.mark(path, strings.ReplaceAll(tc.marker, old, h.status().Applied.Digest))
				if tc.allowed {
					h.wantRolledBack()
					continue
				}
				h.wantFailed(ReasonPointOfNoReturn)
				h.wantNoPlatformWrites()
			}
		})
	}
}

func TestReleasesThatMarkersLetIn(t *testing.T) {
	t.Parallel()
	first, second, rebuilt := digestOf("1"), digestOf("2"), digestOf("f")
	both := []string{markerOf("1.1.0", first), markerOf("1.2.0", second)}
	cases := map[string]struct {
		markers []string
		version string
		digest  string
		allowed bool
	}{
		"no marker":                                 {nil, "1.0.0", digestOf("0"), true},
		"the marked release":                        {both[:1], "1.1.0", first, true},
		"an older one":                              {both[:1], "1.0.0", digestOf("0"), false},
		"a newer one":                               {both[:1], "1.1.1", digestOf("3"), true},
		"a rebuild of the same version":             {both[:1], "1.1.0", rebuilt, false},
		"the higher of two":                         {both, "1.2.0", second, true},
		"the lower of two":                          {both, "1.1.0", first, false},
		"an older one than both":                    {both, "1.0.0", digestOf("0"), false},
		"one above both":                            {both, "1.2.1", digestOf("3"), true},
		"the higher of two on one carrier":          {[]string{strings.Join(both, ",")}, "1.2.0", second, true},
		"the lower of two on one carrier":           {[]string{strings.Join(both, ",")}, "1.1.0", first, false},
		"one above an unreadable marker":            {[]string{"1.1.0"}, "9.0.0", digestOf("3"), false},
		"the marked one beside an unreadable entry": {[]string{both[0] + ",x"}, "1.1.0", first, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			for i, marker := range tc.markers {
				path := []string{dbPath, jobsPath + "/db"}[i]
				h.api.put(t, path, releaseWorkload("1.0.0", releaseverifier.OwnerLabelValue))
				h.mark(path, marker)
			}
			s := &session{Applier: h.applier}
			err := s.checkMarkersAllowInstall(t.Context(), verifiedRelease{manifest: release.Manifest{Version: tc.version}, digest: tc.digest})
			if (err == nil) != tc.allowed {
				t.Errorf("checkMarkersAllowInstall = %v, want allowed = %t", err, tc.allowed)
			}
		})
	}
}

func TestMigrationIsMarkedOnEveryWorkloadBeforeItsJobExists(t *testing.T) {
	t.Parallel()
	arrange := func(t *testing.T) contractingUpdate {
		t.Helper()
		u := newContractingUpdate(t, withManifest(migratingFirst))
		u.api.drop(migratePath)
		u.api.put(t, dbPath, releaseWorkload("1.0.0", releaseverifier.OwnerLabelValue))
		return u
	}
	t.Run("with the record first set by someone else", func(t *testing.T) {
		t.Parallel()
		u := arrange(t)
		u.crashOn(http.MethodPatch, webPath)
		u.editStatus(func(status *PlatformStatus) { status.Operation.PointOfNoReturn = "edited" })
		u.fail()
		marker := markerOf("1.1.0", u.next)
		u.wantMarkers(map[string]string{webPath: marker, dbPath: marker, migratePath: marker})
	})
	t.Run("a write that fails", func(t *testing.T) {
		t.Parallel()
		u := arrange(t)
		u.api.fail(http.MethodPatch, dbPath, http.StatusForbidden)
		u.wantBlocked(ReasonWriteRefused)
		u.wantWritten("POST "+jobsPath, false)
		u.wantMarkers(map[string]string{webPath: markerOf("1.1.0", u.next), dbPath: ""})
		if op := u.status().Operation; op.PointOfNoReturn != "" {
			t.Errorf("operation = %+v, want the workloads marked before the record", op)
		}
		u.api.heal()
		u.editStatus(u.pretendFailed)
		u.api.forgetWrites()
		u.wantFailed(ReasonPointOfNoReturn)
		u.wantNoPlatformWrites()
	})
	t.Run("a crash before the Job", func(t *testing.T) {
		t.Parallel()
		u := arrange(t)
		u.crashOn(http.MethodPost, jobsPath)
		if op := u.status().Operation; op.PointOfNoReturn != "0002-drop" {
			t.Errorf("operation = %+v, want the migration recorded too", op)
		}
		if _, found := u.api.object(migratePath); found {
			t.Fatal("control: the Job exists")
		}
		u.editStatus(u.pretendFailed)
		u.wantFailed(ReasonPointOfNoReturn)
		u.wantNoPlatformWrites()
	})
}

func TestAnnotationSomeoneElseAddsMeanwhileIsKept(t *testing.T) {
	t.Parallel()
	arrange := func(t *testing.T, conflicts int) (*session, ownedObject, *harness) {
		t.Helper()
		h := newHarness(t)
		h.api.put(t, dbPath, releaseWorkload("1.0.0", releaseverifier.OwnerLabelValue))
		s := &session{Applier: h.applier, renewedAt: h.clock.Now()}
		workloads, err := s.listOwned(t.Context(), statefulSetType)
		if err != nil || len(workloads) != 1 || child(workloads[0].live, "metadata", "annotations") != nil {
			t.Fatalf("control: workloads = %v, %v", workloads, err)
		}
		h.api.onRequest(func(verb, path string) {
			if verb == http.MethodPatch && path == dbPath && conflicts > 0 {
				conflicts--
				h.api.edit(dbPath, func(object map[string]any) {
					meta := child(object, "metadata")
					if conflicts == 0 {
						setMetadataEntry(meta, "annotations", "team", "data")
					}
				})
			}
		})
		return s, workloads[0], h
	}
	t.Run("added", func(t *testing.T) {
		t.Parallel()
		s, db, h := arrange(t, markerAttempts-1)
		if err := s.writeMarker(t.Context(), db, "x"); err != nil {
			t.Fatal(err)
		}
		live, _ := h.api.object(dbPath)
		if text(live, "metadata", "annotations", "team") != "data" || h.marker(dbPath) != "x" {
			t.Errorf("annotations = %v, want both", child(live, "metadata", "annotations"))
		}
	})
	t.Run("not for ever", func(t *testing.T) {
		t.Parallel()
		s, db, _ := arrange(t, markerAttempts+1)
		if err := s.writeMarker(t.Context(), db, "x"); !isConflict(err) {
			t.Errorf("writeMarker = %v, want the conflict", err)
		}
	})
	t.Run("a workload that is gone is an error", func(t *testing.T) {
		t.Parallel()
		s, db, h := arrange(t, 1)
		gone := false
		h.api.onRequest(func(verb, path string) {
			switch {
			case verb == http.MethodPatch && path == dbPath:
				h.api.edit(dbPath, func(map[string]any) {})
				gone = true
			case gone && path == dbPath:
				h.api.drop(dbPath)
			}
		})
		if err := s.writeMarker(t.Context(), db, "x"); err == nil {
			t.Error("a marker that was not written counts as written")
		}
	})
}

func TestEditedOperationDoesNotLoseTheMarkerWithTheJob(t *testing.T) {
	t.Parallel()
	u := newContractingUpdate(t)
	u.fail()
	u.editStatus(func(status *PlatformStatus) {
		status.Operation.ID, status.Operation.PointOfNoReturn, status.Failure = "other", "", nil
	})
	deleted, edited := false, false
	u.api.onRequest(func(verb, path string) {
		switch {
		case verb == http.MethodDelete && path == migratePath:
			deleted = true
		case deleted && !edited && path == migratePath:
			edited = true
			u.editStatus(u.pretendFailed)
		}
	})
	_ = u.tickError()
	if _, found := u.api.object(migratePath); !edited || found {
		t.Fatalf("control: edited = %t, Job exists = %t, want the marked Job gone", edited, found)
	}
	u.api.onRequest(nil)
	u.api.forgetWrites()
	u.wantFailed(ReasonPointOfNoReturn)
	u.wantNoPlatformWrites()
}

func TestRecordEditedToShowTheUpdateAsFinishedStillMarksItsMigration(t *testing.T) {
	t.Parallel()
	u := newContractingUpdate(t)
	u.approveAs("1.0.0", u.old)
	u.crashOn(http.MethodDelete, migratePath)
	u.wantMarkers(map[string]string{webPath: markerOf("1.0.0", u.old), migratePath: ""})
	u.wantStillRunning("1.1.0")
	u.editStatus(func(status *PlatformStatus) {
		finished := *u.before.Applied
		finished.Version, finished.Sequence, finished.Digest, finished.ConfigHash = "1.1.0", 2, u.next, digestOf("9")
		status.Applied, status.Operation, status.Failure = &finished, nil, nil
	})
	u.wantApplied("1.1.0")
	marker := markerOf("1.1.0", u.next)
	u.wantMarkers(map[string]string{webPath: marker, migratePath: marker})
	u.api.drop(releasePath("1.1.0"))
	u.editStatus(u.resumeOld(TriggerFacts))
	u.wantBlocked(ReasonPointOfNoReturn)
	u.wantStillRunning("1.1.0")
}

func TestEditedRecordDoesNotInstallTheOldReleaseOverAMigration(t *testing.T) {
	t.Parallel()
	attacks := map[string]func(u contractingUpdate) func(status *PlatformStatus){
		"resumed as a settings change": func(u contractingUpdate) func(*PlatformStatus) { return u.resumeOld(TriggerFacts) },
		"resumed as a release":         func(u contractingUpdate) func(*PlatformStatus) { return u.resumeOld(TriggerRelease) },
		"offered over an older one": func(u contractingUpdate) func(*PlatformStatus) {
			return func(status *PlatformStatus) {
				*status = u.before
				applied := *u.before.Applied
				applied.Version, applied.Sequence, applied.Digest = "0.9.0", 0, digestOf("e")
				status.Applied, status.Floors = &applied, slices.Clone(status.Floors)
				status.Floors[0].Sequence, status.Floors[0].Digest = applied.Sequence, applied.Digest
			}
		},
		"offered to an emptied record": func(contractingUpdate) func(*PlatformStatus) {
			return func(status *PlatformStatus) { *status = PlatformStatus{Phase: PhaseIdle} }
		},
	}
	stages := map[string]struct {
		running string
		reach   func(u contractingUpdate)
		options []releaseOption
	}{
		"after it failed before any workload changed": {"1.0.0", contractingUpdate.fail, []releaseOption{withManifest(migratingFirst)}},
		"after it failed":    {"1.1.0", contractingUpdate.fail, nil},
		"after it completed": {"1.1.0", func(u contractingUpdate) { u.wantApplied("1.1.0") }, nil},
	}
	for attack, edit := range attacks {
		for name, stage := range stages {
			t.Run(attack+" "+name, func(t *testing.T) {
				t.Parallel()
				u := newContractingUpdate(t, stage.options...)
				u.approveAs("1.0.0", u.old)
				stage.reach(u)
				u.api.drop(releasePath("1.1.0"))
				u.editStatus(edit(u))
				u.api.forgetWrites()
				for range 2 {
					u.wantBlocked(ReasonPointOfNoReturn)
				}
				u.wantWritten("POST "+jobsPath, false)
				u.wantStillRunning(stage.running)
				u.wantMarkers(map[string]string{webPath: markerOf("1.1.0", u.next)})
			})
		}
	}
}

func TestPruningAMarkedWorkloadKeepsItsMarker(t *testing.T) {
	t.Parallel()
	onlyAPI := withTemplates(func(templates map[string]string) {
		templates["api"] = strings.Replace(templates["web"], "name: web\n", "name: api\n", 1)
		delete(templates, "web")
	})
	apiPath := deploymentsPath + "/api"
	u := newContractingUpdate(t)
	u.fail()
	u.publish("1.2.0", 3, onlyAPI)
	u.mark(migratePath, markerOf("1.0.5", digestOf("e")))
	u.crashOn(http.MethodDelete, webPath)
	if _, found := u.api.object(webPath); !found {
		t.Fatal("control: web is pruned already")
	}
	if got := u.marker(apiPath); !strings.Contains(got, markerOf("1.1.0", u.next)) {
		t.Errorf("the workload that stays carries %q, want the marker of the one that goes", got)
	}
	u.api.drop(webPath)
	u.api.drop(migratePath)
	u.editStatus(func(status *PlatformStatus) {
		status.Operation.PointOfNoReturn = ""
		status.Failure = &Failure{Version: status.Operation.Version, Digest: status.Operation.Digest, ConfigHash: status.Operation.ConfigHash, Reason: ReasonJobFailed, Message: "edited", FailedAt: u.before.Applied.AppliedAt}
	})
	u.wantFailed(ReasonPointOfNoReturn)
	u.editStatus(func(status *PlatformStatus) { status.Failure = nil })
	done := u.wantApplied("1.2.0").Applied
	u.wantMarkers(map[string]string{apiPath: markerOf("1.2.0", done.Digest)})
}

func TestDifferentMarkersAreCopiedTogether(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	old, next := markerOf("1.0.0", digestOf("a")), markerOf("1.1.0", digestOf("b"))
	for name, marker := range map[string]string{"web": old, "api": "", "worker": next} {
		workload := releaseWorkload("1.0.0", releaseverifier.OwnerLabelValue)
		child(workload, "metadata")["name"] = name
		h.api.put(t, deploymentsPath+"/"+name, workload)
		if marker != "" {
			h.mark(deploymentsPath+"/"+name, marker)
		}
	}
	s := &session{Applier: h.applier, renewedAt: h.clock.Now()}
	for range 2 {
		if err := s.copyMarkersToEveryWorkload(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	both := old + "," + next
	h.wantMarkers(map[string]string{webPath: both, deploymentsPath + "/api": both, deploymentsPath + "/worker": both})
}

func TestCompletionMarksEveryWorkloadAndTheJobsThatWereMarked(t *testing.T) {
	t.Parallel()
	t.Run("an update, a settings change and a later update", func(t *testing.T) {
		t.Parallel()
		u := newContractingUpdate(t)
		u.wantApplied("1.1.0")
		marker := markerOf("1.1.0", u.next)
		u.wantMarkers(map[string]string{webPath: marker, migratePath: marker})
		u.writeFacts("two.example.com", installconfig.HandoffReadyValue)
		u.wantApplied("1.1.0")
		u.wantMarkers(map[string]string{webPath: marker})
		digest := u.publish("1.2.0", 3)
		u.wantApplied("1.2.0")
		u.wantMarkers(map[string]string{webPath: markerOf("1.2.0", digest), migratePath: ""})
	})
	t.Run("without a migration", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		first := h.publish("1.0.0", 1)
		h.wantApplied("1.0.0")
		h.wantMarkers(map[string]string{webPath: markerOf("1.0.0", first), migratePath: ""})
		second := h.publish("1.1.0", 2)
		h.wantApplied("1.1.0")
		h.wantMarkers(map[string]string{webPath: markerOf("1.1.0", second), migratePath: ""})
	})
	t.Run("an adoption", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.installWithHelm()
		h.api.edit(webPath, func(object map[string]any) {
			setMetadataEntry(child(object, "metadata"), "labels", chartLabel, "app-1.0.0")
		})
		h.mark(webPath, markerOf("0.9.0", digestOf("e")))
		applied := h.wantApplied("1.0.0").Applied
		h.wantMarkers(map[string]string{webPath: markerOf("1.0.0", applied.Digest), migratePath: ""})
	})
	t.Run("a rollback", func(t *testing.T) {
		t.Parallel()
		h := newFailedUpdate(t)
		digest := h.status().Applied.Digest
		h.mark(webPath, markerOf("0.9.0", digest))
		h.wantRolledBack()
		h.wantMarkers(map[string]string{webPath: markerOf("1.0.0", digest)})
	})
}

func TestMarkedJobThatExpiresDuringTheRewriteDoesNotBlockTheUpdate(t *testing.T) {
	t.Parallel()
	u := newContractingUpdate(t)
	u.wantApplied("1.1.0")
	next := u.publish("1.2.0", 3)
	job, _ := u.api.object(migratePath)
	expiring := mergeObjects(nil, job)
	child(expiring, "metadata")["name"] = "expiring"
	u.api.put(t, jobsPath+"/expiring", expiring)
	expired := false
	u.api.onRequest(func(verb, path string) {
		if verb == http.MethodPatch && path == jobsPath+"/expiring" {
			expired = true
			u.api.drop(path)
		}
	})
	u.wantApplied("1.2.0")
	if !expired {
		t.Error("control: the Job was not marked again, so it did not expire meanwhile")
	}
	u.wantMarkers(map[string]string{webPath: markerOf("1.2.0", next)})
}

func TestCompletedMigrationDoesNotStopTheReturnToItsOwnRelease(t *testing.T) {
	t.Parallel()
	u := newContractingUpdate(t)
	u.wantApplied("1.1.0")
	u.failUpdate("1.2.0", 3, withManifest(contracting))
	if status := u.tick(); status.Reason != ReasonRolledBack || status.Applied.Version != "1.1.0" {
		t.Errorf("status = %s/%s %q, want 1.2.0 rolled back to 1.1.0", status.Phase, status.Reason, status.Message)
	}
}

func TestFailedMigrationDoesNotStopTheRetryOfItsOwnRelease(t *testing.T) {
	t.Parallel()
	u := newContractingUpdate(t)
	u.fail()
	u.wantFailed(ReasonPointOfNoReturn)
	u.api.edit(statePath, func(object map[string]any) {
		setMetadataEntry(child(object, "metadata"), "annotations", RetryAnnotation, "1")
	})
	u.wantApplied("1.1.0")
}

func TestUpdateThatCrashedWhileItReplacedAMarkerMayResume(t *testing.T) {
	t.Parallel()
	u := newContractingUpdate(t)
	u.api.put(t, dbPath, releaseWorkload("1.0.0", releaseverifier.OwnerLabelValue))
	u.fail()
	next := u.publish("1.2.0", 3, withManifest(contracting))
	u.approveAs("1.2.0", next)
	u.crashOn(http.MethodPatch, dbPath)
	u.wantMarkers(map[string]string{webPath: markerOf("1.2.0", next), dbPath: markerOf("1.1.0", u.next)})
	u.relabelDB("1.2.0")
	u.wantApplied("1.2.0")
	u.wantMarkers(map[string]string{webPath: markerOf("1.2.0", next), dbPath: markerOf("1.2.0", next)})
}

func (h *harness) relabelDB(version string) {
	h.api.edit(dbPath, func(object map[string]any) { child(object, "metadata", "labels")[chartLabel] = "my-db-" + version })
}

func TestCompletionBesideAnotherVersionAddsItsMark(t *testing.T) {
	t.Parallel()
	u := newContractingUpdate(t)
	u.wantApplied("1.1.0")
	u.api.put(t, dbPath, releaseWorkload("1.1.0", releaseverifier.OwnerLabelValue))
	next := u.publish("1.2.0", 3)
	u.wantApplied("1.2.0")
	both := markerOf("1.1.0", u.next) + "," + markerOf("1.2.0", next)
	u.wantMarkers(map[string]string{webPath: both, dbPath: both})
	u.relabelDB("1.2.0")
	u.writeFacts("two.example.com", installconfig.HandoffReadyValue)
	u.wantApplied("1.2.0")
	u.wantMarkers(map[string]string{webPath: markerOf("1.2.0", next), dbPath: markerOf("1.2.0", next)})
}

func TestCompletionIsNotRecordedWhenItCannotAddItsMark(t *testing.T) {
	t.Parallel()
	u := newContractingUpdate(t)
	u.wantApplied("1.1.0")
	u.api.put(t, dbPath, releaseWorkload("1.1.0", releaseverifier.OwnerLabelValue))
	next := u.publish("1.2.0", 3)
	added := markerOf("1.2.0", next)
	u.api.onRequest(func(verb, path string) {
		if verb == http.MethodPatch && (strings.Contains(u.marker(webPath), added) || strings.Contains(u.marker(dbPath), added)) {
			u.api.fail(verb, path, http.StatusServiceUnavailable)
		}
	})
	_ = u.tickError()
	u.api.onRequest(nil)
	if strings.Contains(u.marker(webPath), added) == strings.Contains(u.marker(dbPath), added) {
		t.Fatalf("control: web carries %q and db %q, want the new mark on only one", u.marker(webPath), u.marker(dbPath))
	}
	if status := u.status(); status.Applied.Version != "1.1.0" || status.Operation == nil {
		t.Errorf("applied = %+v operation = %+v, want 1.2.0 still under way", status.Applied, status.Operation)
	}
	u.api.heal()
	u.wantApplied("1.2.0")
	both := markerOf("1.1.0", u.next) + "," + markerOf("1.2.0", next)
	u.wantMarkers(map[string]string{webPath: both, dbPath: both})
}

func TestCrashAroundTheRewriteNeverOpensAWayBack(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		verb, path string
		originLeft bool
	}{
		"after it, before the origin is removed":  {http.MethodPatch, webPath, true},
		"after both, before the release is saved": {http.MethodPut, statePath + "/status", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := newContractingUpdate(t)
			u.wantApplied("1.1.0")
			before := u.status()
			next := u.publish("1.2.0", 3)
			u.api.onRequest(func(verb, path string) {
				if verb == tc.verb && path == tc.path && u.marker(webPath) == markerOf("1.2.0", next) && u.origin(webPath) != "" == tc.originLeft {
					u.api.fail(tc.verb, tc.path, http.StatusServiceUnavailable)
				}
			})
			_ = u.tickError()
			u.api.onRequest(nil)
			u.api.heal()
			u.wantMarkers(map[string]string{webPath: markerOf("1.2.0", next)})
			if left := u.origin(webPath) != ""; left != tc.originLeft {
				t.Fatalf("control: origin left = %t, want %t", left, tc.originLeft)
			}
			if status := u.status(); status.Applied.Version != "1.1.0" || status.Operation == nil {
				t.Fatalf("control: applied = %+v operation = %+v, want 1.2.0 not recorded", status.Applied, status.Operation)
			}
			interrupted := u.status()
			u.editStatus(func(status *PlatformStatus) {
				status.Failure = &Failure{Version: "1.2.0", Digest: next, ConfigHash: before.Applied.ConfigHash, Reason: ReasonJobFailed, Message: "edited", FailedAt: before.Applied.AppliedAt}
			})
			u.api.forgetWrites()
			u.tick()
			u.wantNoPlatformWrites()
			u.wantStillRunning("1.2.0")
			u.editStatus(func(status *PlatformStatus) { *status = interrupted })
			u.wantApplied("1.2.0")
			u.wantMarkers(map[string]string{webPath: markerOf("1.2.0", next)})
		})
	}
}

func TestOlderReleaseOverAMarkerNeedsItsNameAndItsApproval(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		policy   releaseverifier.UpdatePolicy
		version  string
		approved bool
		marker   string
		allowed  bool
	}{
		"named and approved":            {releaseverifier.UpdatePolicyManual, "1.0.0", true, "", true},
		"named only":                    {releaseverifier.UpdatePolicyManual, "1.0.0", false, "", false},
		"approved under another policy": {releaseverifier.UpdatePolicyAuto, "1.0.0", true, "", false},
		"approved, another one named":   {releaseverifier.UpdatePolicyManual, "1.0.1", true, "", false},
		"an unreadable marker":          {releaseverifier.UpdatePolicyManual, "1.0.0", true, "unreadable", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := newContractingUpdate(t)
			u.wantApplied("1.1.0")
			if tc.marker != "" {
				u.mark(webPath, tc.marker)
			}
			if tc.approved {
				u.approveAs("1.0.0", u.old)
			}
			u.reconfigure(tc.policy, tc.version)
			s := &session{Applier: u.applier}
			err := s.checkMarkersAllowInstall(t.Context(), verifiedRelease{manifest: release.Manifest{Version: "1.0.0"}, digest: u.old})
			if (err == nil) != tc.allowed {
				t.Errorf("checkMarkersAllowInstall = %v, want allowed = %t", err, tc.allowed)
			}
			if tc.marker != "" && err != nil && !strings.Contains(err.Error(), "an administrator has to remove the annotation") {
				t.Errorf("message = %v, want the way out", err)
			}
		})
	}
	t.Run("an honest record refuses it first", func(t *testing.T) {
		t.Parallel()
		u := newContractingUpdate(t)
		u.wantApplied("1.1.0")
		u.approveAs("1.0.0", u.old)
		u.reconfigure(releaseverifier.UpdatePolicyManual, "1.0.0")
		u.api.forgetWrites()
		if status := u.wantBlocked("rollback"); !strings.Contains(status.Message, "older than running version 1.1.0") {
			t.Errorf("message = %q", status.Message)
		}
		u.wantNoPlatformWrites()
	})
}

func TestFinishedReleaseIsNotAppliedAgain(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		release []releaseOption
		arrange func(h *harness)
	}{
		"a release without workloads": {[]releaseOption{withTemplates(func(templates map[string]string) { delete(templates, "web") })}, func(*harness) {}},
		"a workload without the mark beside a marked one": {nil, func(h *harness) {
			h.api.put(h.t, dbPath, releaseWorkload("1.0.0", releaseverifier.OwnerLabelValue))
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.publish("1.0.0", 1, tc.release...)
			h.wantApplied("1.0.0")
			tc.arrange(h)
			h.api.forgetWrites()
			h.wantApplied("1.0.0")
			h.wantNoPlatformWrites()
		})
	}
}

func TestHalfInstalledReleaseIsNotAppliedAgainBeforeItIsPromoted(t *testing.T) {
	t.Parallel()
	for name, hidden := range map[string]bool{"its start is shown": false, "its start is hidden": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := newEditedUpdate(t, updateShapes()["both workloads stay"])
			if hidden {
				u.edit(hideTheStart().edit)
			}
			u.crashDuring("apply-app", http.MethodPatch, webPath)
			if web, api := u.version(webPath), u.version(secondWebPath); web != "1.0.0" || api != "1.1.0" {
				t.Fatalf("control: web runs %s and api %s, want the update cut short between them", web, api)
			}
			if shown := u.origin(secondWebPath) != ""; shown == hidden {
				t.Fatalf("control: start shown = %t", shown)
			}
			u.edit(recorded(all(fromNext)))
			u.approveAs("1.1.0", u.next.Digest)
			u.forgetPromotions()
			u.api.drop(releasePath("1.0.0"))
			u.api.drop(releasePath("1.1.0"))
			u.api.forgetWrites()
			for range 3 {
				u.wantBlocked(ReasonNotPromoted)
				u.clock.advance(10 * time.Minute)
			}
			u.wantNoPlatformWrites()
			u.recordPromotion(u.next.Sequence, u.next.Digest)
			u.wantApplied("1.1.0")
			mark := markerOf("1.1.0", u.next.Digest)
			u.wantMarkers(map[string]string{webPath: mark, secondWebPath: mark})
		})
	}
}

func TestCompletionRecordsTheSignedRelease(t *testing.T) {
	t.Parallel()
	u := newContractingUpdate(t)
	u.crashOn(http.MethodPatch, webPath)
	u.editStatus(func(status *PlatformStatus) {
		status.Operation.Sequence, status.Operation.Channel = 99, "beta"
	})
	status := u.wantApplied("1.1.0")
	if applied := status.Applied; applied.Sequence != 2 || applied.Channel != string(release.ChannelStable) || status.Floors[0].Sequence != 2 {
		t.Errorf("applied = %+v floors = %+v, want what the feed signed for 1.1.0", applied, status.Floors)
	}
}

func withOnly(name string) releaseOption {
	return withTemplates(func(templates map[string]string) {
		templates[name] = strings.Replace(templates["web"], "name: web\n", "name: "+name+"\n", 1)
		delete(templates, "web")
	})
}

func (h *harness) skipToPruneAndCrashAfterIt() {
	h.t.Helper()
	h.editStatus(func(status *PlatformStatus) { status.Operation.StepIndex = pruneStepIndex })
	h.api.onRequest(func(verb, path string) {
		if verb == http.MethodDelete && path == webPath {
			h.api.fail(http.MethodPut, statePath+"/status", http.StatusServiceUnavailable)
		}
	})
	ctx, cancel := context.WithTimeout(h.t.Context(), 20*time.Second)
	defer cancel()
	_, _ = h.applier.Tick(ctx)
	h.api.onRequest(nil)
	h.api.heal()
}

func (h *harness) emptyTheRecord() {
	h.editStatus(func(status *PlatformStatus) { *status = PlatformStatus{Phase: PhaseIdle} })
}

func TestSkippedStepsDoNotPruneTheLastMark(t *testing.T) {
	t.Parallel()
	t.Run("of a completed release", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.publish("1.0.0", 1)
		h.wantApplied("1.0.0")
		completed := h.publish("1.1.0", 2)
		h.wantApplied("1.1.0")
		h.publish("1.2.0", 3, withOnly("front"))
		h.crashOn(http.MethodPatch, deploymentsPath+"/front")
		h.skipToPruneAndCrashAfterIt()
		h.wantMarkers(map[string]string{webPath: markerOf("1.1.0", completed)})
		h.emptyTheRecord()
		h.api.drop(releasePath("1.1.0"))
		h.api.drop(releasePath("1.2.0"))
		for range 2 {
			h.wantBlocked(ReasonPointOfNoReturn)
		}
		h.wantStillRunning("1.1.0")
	})
	t.Run("of a migration whose Job expires", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.approve(h.publish("1.0.0", 1))
		h.wantApplied("1.0.0")
		next := h.publish("1.1.0", 2, withOnly("front"), withManifest(contracting))
		h.approveAs("1.1.0", next)
		h.crashOn(http.MethodPatch, deploymentsPath+"/front")
		h.editStatus(func(status *PlatformStatus) { status.Operation.StepIndex = 1 })
		h.api.drop(migratePath)
		h.crashOn(http.MethodPost, jobsPath)
		h.wantMarkers(map[string]string{webPath: markerOf("1.1.0", next)})
		h.skipToPruneAndCrashAfterIt()
		h.emptyTheRecord()
		h.api.drop(releasePath("1.1.0"))
		h.api.forgetWrites()
		for range 2 {
			h.wantBlocked(ReasonPointOfNoReturn)
		}
		h.wantNoPlatformWrites()
	})
}

func TestUpdateGoesOnAfterAPruneThatMissedAWorkload(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.publish("1.0.0", 1)
	h.wantApplied("1.0.0")
	digest := h.publish("1.1.0", 2, withOnly("front"))
	h.crashOn(http.MethodPatch, deploymentsPath+"/front")
	h.editStatus(func(status *PlatformStatus) { status.Operation.StepIndex = pruneStepIndex })
	status := h.wantBlocked(ReasonOperationIncomplete)
	if !strings.Contains(status.Message, "front") || !strings.Contains(status.Message, "again") {
		t.Errorf("message = %q, want it to name the missing workload and what happens next", status.Message)
	}
	h.wantWritten("DELETE "+webPath, false)
	h.wantApplied("1.1.0")
	h.wantMarkers(map[string]string{deploymentsPath + "/front": markerOf("1.1.0", digest)})
	if _, found := h.api.object(webPath); found {
		t.Error("web is still there, want it removed once front exists")
	}
}

func TestReleaseWithoutItsWorkloadsIsNotFinished(t *testing.T) {
	t.Parallel()
	t.Run("claimed before the first write of a first install", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		digest := h.publish("1.0.0", 1)
		h.crashOn(http.MethodPatch, settingsPath)
		root := string(release.DigestBytes(h.cfg.PinnedRoot))
		h.editStatus(func(status *PlatformStatus) {
			status.Applied = &AppliedRelease{Version: "1.0.0", Sequence: 1, Digest: digest, Channel: "stable", RootFingerprint: root, ConfigHash: status.Operation.ConfigHash, AppliedAt: longAgo}
			status.Operation = nil
			status.Floors = []Floor{{RootFingerprint: root, ActiveRootFingerprint: root, Sequence: 1, Digest: digest}}
		})
		for range 2 {
			h.wantBlocked(ReasonApprovalMissing)
		}
		h.wantNoPlatformWrites()
		h.approve(digest)
		h.wantApplied("1.0.0")
		h.wantMarkers(map[string]string{webPath: markerOf("1.0.0", digest)})
	})
	t.Run("in a feed that cannot be read", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.publish("1.0.0", 1)
		h.wantApplied("1.0.0")
		h.api.drop(webPath)
		h.restart()
		h.feed.unreachable = true
		if status := h.tick(); status.Phase == PhaseIdle {
			t.Errorf("status = %s/%s, want nothing settled while no workload exists", status.Phase, status.Reason)
		}
	})
	t.Run("which it never had", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.publish("1.0.0", 1, withTemplates(func(templates map[string]string) { delete(templates, "web") }))
		h.wantApplied("1.0.0")
		h.restart()
		h.api.forgetWrites()
		h.wantApplied("1.0.0")
		h.wantNoPlatformWrites()
	})
}

func TestNothingIsPrunedWhileANewWorkloadLacksTheMark(t *testing.T) {
	t.Parallel()
	const computeSets, storageDeployments = "/apis/apps/v1/namespaces/tenant-compute/statefulsets", "/apis/apps/v1/namespaces/tenant-storage/deployments"
	mark, another := markerOf("1.0.0", digestOf("a")), markerOf("1.0.0", digestOf("b"))
	ours := releaseverifier.OwnerLabelValue
	type workload struct{ path, owner, mark string }
	cases := map[string]struct {
		live []workload
		kept bool
	}{
		"both carry it":                      {[]workload{{webPath, ours, mark}, {secondWebPath, ours, mark}}, true},
		"the first is missing":               {[]workload{{secondWebPath, ours, mark}}, false},
		"the second is missing":              {[]workload{{webPath, ours, mark}}, false},
		"the second lacks it":                {[]workload{{webPath, ours, mark}, {secondWebPath, ours, ""}}, false},
		"the second carries another":         {[]workload{{webPath, ours, mark}, {secondWebPath, ours, another}}, false},
		"the second has another kind":        {[]workload{{webPath, ours, mark}, {computeSets + "/api", ours, mark}}, false},
		"the second is in another place":     {[]workload{{webPath, ours, mark}, {storageDeployments + "/api", ours, mark}}, false},
		"the second belongs to someone else": {[]workload{{webPath, ours, mark}, {secondWebPath, "someone", mark}}, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			for _, live := range append(tc.live, workload{dbPath, ours, mark}) {
				object := releaseWorkload("1.0.0", live.owner)
				child(object, "metadata")["name"] = live.path[strings.LastIndex(live.path, "/")+1:]
				h.api.put(t, live.path, object)
				if live.mark != "" {
					h.mark(live.path, live.mark)
				}
			}
			s := &session{Applier: h.applier}
			s.state.Status.Operation = &Operation{Version: "1.0.0", StepIndex: pruneStepIndex, StepName: pruneStepName}
			rendered := []releaseverifier.RenderedObject{
				{APIVersion: "apps/v1", Kind: "Deployment", Namespace: computeNamespace, Name: "web"},
				{APIVersion: "apps/v1", Kind: "Deployment", Namespace: computeNamespace, Name: "api"},
			}
			err := s.startOverUnlessKept(t.Context(), rendered)
			if kept := err == nil; kept != tc.kept {
				t.Errorf("startOverUnlessKept = %v, want kept = %t", err, tc.kept)
			}
			step, name := pruneStepIndex, pruneStepName
			if !tc.kept {
				step, name = 0, ""
			}
			if op := s.state.Status.Operation; op.StepIndex != step || op.StepName != name {
				t.Errorf("step = %d %q, want %d %q", op.StepIndex, op.StepName, step, name)
			}
		})
	}
}
