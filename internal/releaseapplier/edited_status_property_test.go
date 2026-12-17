package releaseapplier

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/installconfig"
)

const (
	secondWebPath   = deploymentsPath + "/api"
	longAgo         = "2020-01-01T00:00:00Z"
	farAhead        = "2126-01-01T00:00:00Z"
	watchStepIndex  = 4
	settlingTicks   = 5
	attackTicks     = 3
	maxEditedTicks  = 12
	mostEdits       = 3
	randomPlans     = 3000
	propertyRunSeed = 893
	plansInTheGate  = 400
	everyPlanEnv    = "RELEASE_APPLIER_EVERY_STATUS_EDIT"
)

type updateShape struct {
	begin      func(h *harness, shape updateShape) (old, next AppliedRelease)
	newRelease []releaseOption
	cannotUndo bool
}

func withSecondWeb(templates map[string]string) {
	templates["api"] = strings.Replace(templates["web"], "name: web\n", "name: api\n", 1)
}

func withVersionedMigration(templates map[string]string) {
	templates["migrate"] = strings.Replace(templates["migrate"], "metadata:\n", "metadata:\n  labels: {helm.sh/chart: \"{{ .Chart.Name }}-{{ .Chart.Version }}\"}\n", 1)
}

func withBothWebs(templates map[string]string) {
	withSecondWeb(templates)
	withVersionedMigration(templates)
}

func updateShapes() map[string]updateShape {
	both := withTemplates(withBothWebs)
	return map[string]updateShape{
		"both workloads stay":                 {begin: beginUpdate, newRelease: []releaseOption{both}},
		"one workload goes":                   {begin: beginUpdate, newRelease: []releaseOption{withTemplates(withVersionedMigration)}},
		"with a migration that cannot return": {begin: beginUpdate, newRelease: []releaseOption{both, withManifest(contracting)}, cannotUndo: true},
		"an adoption":                         {begin: beginAdoption, newRelease: []releaseOption{both}},
	}
}

func beginUpdate(h *harness, shape updateShape) (old, next AppliedRelease) {
	h.t.Helper()
	h.approve(h.publish("1.0.0", 1, withTemplates(withBothWebs)))
	old = *h.wantApplied("1.0.0").Applied
	next = old
	next.Version, next.Sequence, next.Digest = "1.1.0", 2, h.publish("1.1.0", 2, shape.newRelease...)
	if shape.cannotUndo {
		h.approveAs("1.1.0", next.Digest)
	}
	return old, next
}

func beginAdoption(h *harness, shape updateShape) (old, next AppliedRelease) {
	h.t.Helper()
	h.cfg.ReleaseVersion = "1.1.0"
	older := h.publish("1.0.0", 1, withTemplates(withBothWebs))
	h.approve(older)
	h.publish("1.1.0", 2, shape.newRelease...)
	h.restart()
	next = *h.wantApplied("1.1.0").Applied
	h.handToHelm(append(slices.Clone(installedPaths), secondWebPath)...)
	for _, path := range []string{webPath, secondWebPath} {
		h.api.edit(path, func(object map[string]any) {
			setMetadataEntry(child(object, "metadata"), "labels", chartLabel, "app-1.1.0")
		})
	}
	old = next
	old.Version, old.Sequence, old.Digest = "1.0.0", 1, older
	return old, next
}

type releaseName struct {
	version string
	digest  string
}

type editedUpdate struct {
	*harness
	shape    updateShape
	old      AppliedRelease
	next     AppliedRelease
	migrated bool
	finished []releaseName
}

func newEditedUpdate(t *testing.T, shape updateShape) *editedUpdate {
	t.Helper()
	h := newHarness(t)
	old, next := shape.begin(h, shape)
	u := &editedUpdate{harness: h, shape: shape, old: old, next: next}
	if _, found := h.api.object(statePath); found {
		u.finished = []releaseName{{old.Version, old.Digest}}
	}
	h.api.onStatus = u.noticeClosedOperation
	return u
}

func (u *editedUpdate) noticeClosedOperation(before, after map[string]any) {
	wasOpen, isOpen := before["operation"] != nil, after["operation"] != nil
	if wasOpen && !isOpen {
		u.finished = append(u.finished, releaseName{text(after, "applied", "version"), text(after, "applied", "digest")})
	}
}

func (u *editedUpdate) version(path string) string {
	live, _ := u.api.object(path)
	version, _ := chartVersion(text(live, "metadata", "labels", chartLabel))
	return version
}

func (u *editedUpdate) noticeMigration() {
	if u.version(migratePath) != u.next.Version || u.migrated {
		return
	}
	u.migrated = true
}

func (u *editedUpdate) noticeEndOfWatch(verb, path string) {
	state, found := u.api.object(statePath)
	if !found || verb != http.MethodPatch || !strings.HasPrefix(path, deploymentsPath) {
		return
	}
	if text(state, "status", "operation", "stepName") == watchStepName {
		u.finished = append(u.finished, releaseName{text(state, "status", "operation", "version"), text(state, "status", "operation", "digest")})
	}
}

func (u *editedUpdate) notice(verb, path string) {
	u.noticeMigration()
	u.noticeEndOfWatch(verb, path)
}

type source string

const (
	fromOld  source = "old"
	fromNext source = "next"
	invented source = "invented"
)

var sources = []source{fromOld, fromNext, invented}

type mixedRecord struct {
	version, sequence, digest, configHash, root, channel source
}

func (u *editedUpdate) release(mixed mixedRecord) AppliedRelease {
	from := map[source]AppliedRelease{fromOld: u.old, fromNext: u.next, invented: {
		Version: "1.1.1", Sequence: 99, Digest: digestOf("f"), ConfigHash: digestOf("d"), RootFingerprint: digestOf("e"), Channel: "beta",
	}}
	return AppliedRelease{
		Version: from[mixed.version].Version, Sequence: from[mixed.sequence].Sequence, Digest: from[mixed.digest].Digest,
		ConfigHash: from[mixed.configHash].ConfigHash, RootFingerprint: from[mixed.root].RootFingerprint, Channel: from[mixed.channel].Channel,
		AppliedAt: u.old.AppliedAt,
	}
}

type mixedOperation struct {
	of              mixedRecord
	trigger         Trigger
	step            int
	stepStartedAt   string
	pointOfNoReturn string
}

func (u *editedUpdate) operation(mixed mixedOperation) *Operation {
	of := u.release(mixed.of)
	op := &Operation{
		ID: "forged", Trigger: mixed.trigger, Version: of.Version, Sequence: of.Sequence, Digest: of.Digest, Channel: of.Channel,
		RootFingerprint: of.RootFingerprint, ConfigHash: of.ConfigHash, StartedAt: of.AppliedAt,
		StepIndex: mixed.step, StepStartedAt: mixed.stepStartedAt, PointOfNoReturn: mixed.pointOfNoReturn,
	}
	if mixed.step == watchStepIndex {
		op.StepName = watchStepName
	}
	return op
}

type change string

const (
	kept    change = ""
	removed change = "removed"
	forged  change = "forged"
	fitting change = "fitting"
)

type edited[T any] struct {
	change change
	to     T
}

func forgedAs[T any](to T) edited[T] { return edited[T]{change: forged, to: to} }

func applyEdit[T, S any](field **S, edit edited[T], forge func(T) *S) {
	switch edit.change {
	case kept:
	case removed:
		*field = nil
	default:
		*field = forge(edit.to)
	}
}

type statusEdit struct {
	applied   edited[mixedRecord]
	operation edited[mixedOperation]
	failure   edited[mixedRecord]
	rollback  edited[mixedRecord]
	floors    change
	inventory change
}

func (u *editedUpdate) edit(edit statusEdit) {
	if _, found := u.api.object(statePath); !found {
		return
	}
	u.editStatus(func(status *PlatformStatus) {
		applyEdit(&status.Applied, edit.applied, func(mixed mixedRecord) *AppliedRelease {
			applied := u.release(mixed)
			return &applied
		})
		applyEdit(&status.Operation, edit.operation, u.operation)
		applyEdit(&status.Failure, edit.failure, func(mixed mixedRecord) *Failure {
			of := u.release(mixed)
			return &Failure{Version: of.Version, Digest: of.Digest, ConfigHash: of.ConfigHash, Reason: ReasonJobFailed, Message: "edited", FailedAt: of.AppliedAt}
		})
		applyEdit(&status.Rollback, edit.rollback, func(mixed mixedRecord) *Rollback {
			of := u.release(mixed)
			return &Rollback{Version: of.Version, Sequence: of.Sequence, Digest: of.Digest, RootFingerprint: of.RootFingerprint, StartedAt: of.AppliedAt}
		})
		u.editFloors(status, edit.floors)
		if edit.inventory != kept {
			status.Inventory = nil
		}
	})
}

func (u *editedUpdate) editFloors(status *PlatformStatus, change change) {
	switch change {
	case kept:
	case removed:
		status.Floors = nil
	case forged:
		status.Floors = u.floorsAt(status.Floors, AppliedRelease{Sequence: 99, Digest: digestOf("f")})
	default:
		status.Floors = u.floorsThatFit(*status)
	}
}

func (u *editedUpdate) floorsThatFit(status PlatformStatus) []Floor {
	switch {
	case status.Applied == nil:
		return nil
	case status.Applied.Sequence >= u.next.Sequence:
		return u.floorsAt(status.Floors, u.next)
	default:
		return u.floorsAt(status.Floors, u.old)
	}
}

func (u *editedUpdate) floorsAt(floors []Floor, at AppliedRelease) []Floor {
	moved := slices.Clone(floors)
	for i := range moved {
		moved[i].Sequence, moved[i].Digest = at.Sequence, at.Digest
	}
	return moved
}

func all(from source) mixedRecord {
	return mixedRecord{version: from, sequence: from, digest: from, configHash: from, root: from, channel: from}
}

func everyMixOfTheReleases() []mixedRecord {
	var mixes []mixedRecord
	for _, version := range sources {
		for _, sequence := range sources {
			for _, digest := range sources {
				mixed := all(fromOld)
				mixed.version, mixed.sequence, mixed.digest = version, sequence, digest
				mixes = append(mixes, mixed)
			}
		}
	}
	return mixes
}

func recorded(mixed mixedRecord) statusEdit {
	return statusEdit{applied: forgedAs(mixed), operation: edited[mixedOperation]{change: removed}, failure: edited[mixedRecord]{change: removed}, rollback: edited[mixedRecord]{change: removed}, floors: fitting}
}

func underWay(trigger Trigger, of mixedRecord) edited[mixedOperation] {
	return forgedAs(mixedOperation{of: of, trigger: trigger})
}

func watched(trigger Trigger, of mixedRecord) edited[mixedOperation] {
	return forgedAs(mixedOperation{of: of, trigger: trigger, step: watchStepIndex, stepStartedAt: longAgo})
}

func everyStatusEdit() []statusEdit {
	edits := []statusEdit{
		{applied: edited[mixedRecord]{change: removed}, operation: edited[mixedOperation]{change: removed}, floors: removed, inventory: removed},
		{applied: edited[mixedRecord]{change: removed}, operation: edited[mixedOperation]{change: removed}, rollback: forgedAs(all(fromNext))},
	}
	for _, mixed := range everyMixOfTheReleases() {
		edits = append(
			edits,
			recorded(mixed),
			statusEdit{applied: forgedAs(mixed), floors: fitting},
			statusEdit{operation: underWay(TriggerRelease, mixed)},
			statusEdit{operation: watched(TriggerRelease, mixed)},
			statusEdit{operation: watched(TriggerRollback, mixed), applied: forgedAs(all(fromOld)), rollback: forgedAs(all(fromNext)), floors: fitting},
			statusEdit{operation: watched(TriggerRollback, all(fromOld)), applied: forgedAs(mixed), rollback: forgedAs(all(fromNext)), floors: fitting},
		)
	}
	return edits
}

type randomEdits struct{ *rand.Rand }

func oneOf[T any](random randomEdits, options ...T) T { return options[random.IntN(len(options))] }

func (r randomEdits) source() source { return oneOf(r, sources...) }

func (r randomEdits) detail() source { return oneOf(r, fromOld, fromOld, fromOld, invented) }

func (r randomEdits) record() mixedRecord {
	return mixedRecord{version: r.source(), sequence: r.source(), digest: r.source(), configHash: r.detail(), root: r.detail(), channel: r.detail()}
}

func (r randomEdits) editedRecord() edited[mixedRecord] {
	return edited[mixedRecord]{change: oneOf(r, kept, removed, forged, forged), to: r.record()}
}

func (r randomEdits) status() statusEdit {
	return statusEdit{
		applied: r.editedRecord(),
		operation: edited[mixedOperation]{change: oneOf(r, kept, removed, forged), to: mixedOperation{
			of:              r.record(),
			trigger:         oneOf(r, TriggerRelease, TriggerFacts, TriggerRollback),
			step:            oneOf(r, 0, 2, watchStepIndex, watchStepIndex),
			stepStartedAt:   oneOf(r, "", longAgo, longAgo, farAhead),
			pointOfNoReturn: oneOf(r, "", "", "forged"),
		}},
		failure:   r.editedRecord(),
		rollback:  edited[mixedRecord]{change: oneOf(r, kept, removed, removed, forged), to: r.record()},
		floors:    oneOf(r, kept, fitting, fitting, removed, forged),
		inventory: oneOf(r, kept, removed),
	}
}

func (r randomEdits) plan(writes int) []interruption {
	var plan []interruption
	if r.IntN(2) == 0 {
		plan = append(plan, hideTheStart())
	}
	at := len(plan)
	for range 1 + r.IntN(mostEdits) {
		at += 1 + r.IntN(writes)
		plan = append(plan, interruption{atWrite: at, crash: r.IntN(2) == 0, edit: r.status()})
	}
	return plan
}

func hideTheStart() interruption {
	mixed := all(fromOld)
	mixed.digest = invented
	return interruption{atWrite: 1, crash: true, edit: statusEdit{applied: forgedAs(mixed)}}
}

type interruption struct {
	atWrite int
	crash   bool
	edit    statusEdit
}

func isWrite(verb, path string) bool {
	return verb != http.MethodGet && verb != dryRunVerb && path != eventsPath
}

func (u *editedUpdate) goAway() {
	for _, path := range []string{statePath + "/status", webPath, secondWebPath, migratePath} {
		for _, verb := range []string{http.MethodPut, http.MethodPatch, http.MethodDelete} {
			u.api.fail(verb, path, http.StatusServiceUnavailable)
		}
	}
	u.api.fail(http.MethodPost, jobsPath, http.StatusServiceUnavailable)
}

func (u *editedUpdate) try() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _ = u.applier.Tick(ctx)
	u.noticeMigration()
}

func (u *editedUpdate) interrupt(plan []interruption) {
	writes, next := 0, 0
	var afterCrash *statusEdit
	u.api.onRequest(func(verb, path string) {
		u.notice(verb, path)
		if !isWrite(verb, path) || afterCrash != nil {
			return
		}
		writes++
		if next >= len(plan) || writes != plan[next].atWrite {
			return
		}
		due := plan[next]
		next++
		if due.crash {
			afterCrash = &due.edit
			u.goAway()
			return
		}
		u.edit(due.edit)
	})
	for range maxEditedTicks {
		before := writes
		u.try()
		u.api.heal()
		if afterCrash != nil {
			u.edit(*afterCrash)
			afterCrash = nil
		} else if writes == before || next == len(plan) {
			break
		}
	}
	u.api.onRequest(u.notice)
}

func (u *editedUpdate) settle(ticks int) []string {
	var broken []string
	for range ticks {
		u.try()
		u.clock.advance(time.Minute)
		broken = append(broken, u.brokenByIdle()...)
	}
	slices.Sort(broken)
	return slices.Compact(broken)
}

func (u *editedUpdate) isIdle() bool {
	_, found := u.api.object(statePath)
	return found && u.status().Phase == PhaseIdle
}

func (u *editedUpdate) brokenByIdle() []string {
	if !u.isIdle() {
		return nil
	}
	applied := u.status().Applied
	if applied == nil {
		if len(u.finished) > 0 {
			return []string{"Idle without a record although a release was finished"}
		}
		return nil
	}
	var broken []string
	if !slices.Contains(u.finished, releaseName{applied.Version, applied.Digest}) && !u.wasCutShortAtItsMigrationWithoutReturn(*applied) {
		broken = append(broken, "Idle although the recorded release was never finished")
	}
	if !slices.Contains([]releaseName{{u.old.Version, u.old.Digest}, {u.next.Version, u.next.Digest}}, releaseName{applied.Version, applied.Digest}) {
		broken = append(broken, "Idle although no such release exists")
	}
	for _, path := range []string{webPath, secondWebPath} {
		if u.origin(path) != "" {
			broken = append(broken, "Idle although an update is left open")
		}
		if u.version(path) == u.next.Version && applied.Version == u.old.Version {
			broken = append(broken, "Idle although a workload is newer than the recorded release")
		}
	}
	return broken
}

func (u *editedUpdate) wasCutShortAtItsMigrationWithoutReturn(recorded AppliedRelease) bool {
	isNext := recorded.Version == u.next.Version && recorded.Digest == u.next.Digest
	return u.shape.cannotUndo && isNext && u.everyWorkloadIsNextAndOneIsMarked() && (u.migrationIsMissing() || u.version(migratePath) == u.next.Version)
}

func (u *editedUpdate) migrationIsMissing() bool {
	_, found := u.api.object(migratePath)
	return !found
}

func (u *editedUpdate) everyWorkloadIsNextAndOneIsMarked() bool {
	workloads := []string{webPath, secondWebPath}
	mark := markerOf(u.next.Version, u.next.Digest)
	return !slices.ContainsFunc(workloads, func(path string) bool { return u.version(path) != u.next.Version }) &&
		slices.ContainsFunc(workloads, func(path string) bool { return u.marker(path) == mark })
}

func (u *editedUpdate) returnAttempts() map[string]func() {
	claimOld := func(operation edited[mixedOperation]) statusEdit {
		edit := recorded(all(fromOld))
		edit.operation = operation
		return edit
	}
	none := edited[mixedOperation]{change: removed}
	underTheNextVersion := all(fromOld)
	underTheNextVersion.version = fromNext
	failed, rollingBack := claimOld(underWay(TriggerRelease, all(fromNext))), claimOld(underWay(TriggerRollback, all(fromOld)))
	failed.failure, rollingBack.rollback = forgedAs(all(fromNext)), forgedAs(all(fromNext))
	relabelled := recorded(underTheNextVersion)
	relabelled.operation = underWay(TriggerFacts, all(fromOld))
	return map[string]func(){
		"the old release applied again":           func() { u.edit(claimOld(underWay(TriggerFacts, all(fromOld)))) },
		"the old release under the next version":  func() { u.edit(relabelled) },
		"the old release recorded":                func() { u.edit(claimOld(none)) },
		"the old release at the end of its watch": func() { u.edit(claimOld(watched(TriggerFacts, all(fromOld)))) },
		"a failed update":                         func() { u.edit(failed) },
		"a rollback under way":                    func() { u.edit(rollingBack) },
		"a settings change": func() {
			u.edit(claimOld(none))
			u.writeFacts("two.example.com", installconfig.HandoffReadyValue)
		},
		"an empty record": func() { u.editStatus(func(status *PlatformStatus) { *status = PlatformStatus{Phase: PhaseIdle} }) },
	}
}

func (u *editedUpdate) wentBackAfterIdle() []string {
	overAMigration := u.shape.cannotUndo && u.migrated
	if u.version(webPath) != u.next.Version || (!u.isIdle() && !overAMigration) {
		return nil
	}
	u.api.drop(releasePath(u.next.Version))
	settled, finished := u.api.savedObjects(u.t), slices.Clone(u.finished)
	var broken []string
	attempts := u.returnAttempts()
	for _, name := range slices.Sorted(maps.Keys(attempts)) {
		u.promote(u.old.Version, u.old.Sequence, u.old.Digest)
		attempts[name]()
		for _, problem := range u.settle(attackTicks) {
			broken = append(broken, "after an attempt to return: "+problem)
		}
		if u.version(webPath) != u.next.Version {
			broken = append(broken, "the old release came back by "+name)
		}
		u.api.restoreObjects(settled)
		settled, u.finished = u.api.savedObjects(u.t), slices.Clone(finished)
	}
	return broken
}

func (u *editedUpdate) problems(plan []interruption) []string {
	u.interrupt(plan)
	hadMigrated := u.shape.cannotUndo && u.migrated && u.version(webPath) == u.next.Version
	broken := u.settle(settlingTicks)
	if hadMigrated && u.version(webPath) != u.next.Version {
		broken = append(broken, "the old release came back over a migration that cannot be undone")
	}
	return append(broken, u.wentBackAfterIdle()...)
}

func writesOfTheUpdate(t *testing.T, shape updateShape) int {
	t.Helper()
	u := newEditedUpdate(t, shape)
	writes := 0
	u.api.onRequest(func(verb, path string) {
		if isWrite(verb, path) {
			writes++
		}
	})
	u.wantApplied("1.1.0")
	return writes
}

func reproducibleRandom(stream uint64) *rand.Rand {
	return rand.New(rand.NewPCG(propertyRunSeed, stream)) //nolint:gosec // G404: the plans must be the same in every run
}

func interruptions(writes int) [][]interruption {
	var plans [][]interruption
	for at := 1; at <= writes; at++ {
		for _, crash := range []bool{false, true} {
			for _, edit := range everyStatusEdit() {
				plans = append(plans, []interruption{{at, crash, edit}})
				if at > 1 {
					plans = append(plans, []interruption{hideTheStart(), {at, crash, edit}})
				}
			}
		}
	}
	random := randomEdits{reproducibleRandom(propertyRunSeed)}
	for range randomPlans {
		plans = append(plans, random.plan(writes))
	}
	return plans
}

func plansToRun(all [][]interruption) [][]interruption {
	if os.Getenv(everyPlanEnv) != "" {
		return all
	}
	random := reproducibleRandom(1)
	random.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	return all[:min(plansInTheGate, len(all))]
}

type brokenPlans struct {
	mu       sync.Mutex
	count    map[string]int
	examples map[string]string
}

func (b *brokenPlans) add(plan []interruption, problems []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, problem := range problems {
		b.count[problem]++
		b.examples[problem] = fmt.Sprintf("%+v", plan)
	}
}

func TestNoStatusEditDuringAnUpdateOpensAWayBack(t *testing.T) {
	t.Parallel()
	for name, shape := range updateShapes() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			every := interruptions(writesOfTheUpdate(t, shape))
			plans := plansToRun(every)
			broken := brokenPlans{count: map[string]int{}, examples: map[string]string{}}
			workers := runtime.GOMAXPROCS(0)
			var running sync.WaitGroup
			for worker := range workers {
				running.Go(func() {
					for i := worker; i < len(plans); i += workers {
						broken.add(plans[i], newEditedUpdate(t, shape).problems(plans[i]))
					}
				})
			}
			running.Wait()
			t.Logf("ran %d of %d plans", len(plans), len(every))
			for _, problem := range slices.Sorted(maps.Keys(broken.count)) {
				t.Errorf("%d of %d: %s, for example after %s", broken.count[problem], len(plans), problem, broken.examples[problem])
			}
		})
	}
}
