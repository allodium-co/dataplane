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
	watchStepIndex  = 4
	settlingTicks   = 5
	attackTicks     = 3
	maxEditedTicks  = 12
	pairsPerUpdate  = 300
	propertyRunSeed = 893
	plansInTheGate  = 400
	everyPlanEnv    = "RELEASE_APPLIER_EVERY_STATUS_EDIT"
)

type updateShape struct {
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
	return map[string]updateShape{
		"both workloads stay":                 {newRelease: []releaseOption{withTemplates(withBothWebs)}},
		"one workload goes":                   {newRelease: []releaseOption{withTemplates(withVersionedMigration)}},
		"with a migration that cannot return": {newRelease: []releaseOption{withTemplates(withBothWebs), withManifest(contracting)}, cannotUndo: true},
	}
}

type editedUpdate struct {
	*harness
	shape    updateShape
	old      AppliedRelease
	next     AppliedRelease
	migrated bool
}

func newEditedUpdate(t *testing.T, shape updateShape) *editedUpdate {
	t.Helper()
	h := newHarness(t)
	h.approve(h.publish("1.0.0", 1, withTemplates(withBothWebs)))
	old := *h.wantApplied("1.0.0").Applied
	next := old
	next.Version, next.Sequence, next.Digest = "1.1.0", 2, h.publish("1.1.0", 2, shape.newRelease...)
	if shape.cannotUndo {
		h.approveAs("1.1.0", next.Digest)
	}
	return &editedUpdate{harness: h, shape: shape, old: old, next: next}
}

func (u *editedUpdate) version(path string) string {
	live, _ := u.api.object(path)
	version, _ := chartVersion(text(live, "metadata", "labels", chartLabel))
	return version
}

func (u *editedUpdate) noticeMigration() {
	u.migrated = u.migrated || u.version(migratePath) == u.next.Version
}

type statusEdit struct {
	applied   string
	operation string
	inventory string
}

func (u *editedUpdate) claims() map[string]*AppliedRelease {
	oldWithNewSequence, oldWithFalseDigest, nextWithFalseDigest := u.old, u.old, u.next
	oldWithNewSequence.Sequence = u.next.Sequence
	oldWithFalseDigest.Digest, nextWithFalseDigest.Digest = digestOf("f"), digestOf("f")
	return map[string]*AppliedRelease{
		"none": nil, "old": &u.old, "next": &u.next,
		"old with the new sequence": &oldWithNewSequence, "old with a false digest": &oldWithFalseDigest, "next with a false digest": &nextWithFalseDigest,
	}
}

func forgedOperation(trigger Trigger, of AppliedRelease, step int) *Operation {
	op := &Operation{
		ID: "forged", Trigger: trigger, Version: of.Version, Sequence: of.Sequence, Digest: of.Digest, Channel: of.Channel,
		RootFingerprint: of.RootFingerprint, ConfigHash: of.ConfigHash, StartedAt: of.AppliedAt, StepIndex: step,
	}
	if step == watchStepIndex {
		op.StepName, op.StepStartedAt = watchStepName, longAgo
	}
	return op
}

func (u *editedUpdate) operations() map[string]func(status *PlatformStatus) {
	return map[string]func(status *PlatformStatus){
		"none":   func(*PlatformStatus) {},
		"update": func(status *PlatformStatus) { status.Operation = forgedOperation(TriggerRelease, u.next, 0) },
		"update watched": func(status *PlatformStatus) {
			status.Operation = forgedOperation(TriggerRelease, u.next, watchStepIndex)
		},
		"old again":   func(status *PlatformStatus) { status.Operation = forgedOperation(TriggerFacts, u.old, 0) },
		"old watched": func(status *PlatformStatus) { status.Operation = forgedOperation(TriggerFacts, u.old, watchStepIndex) },
		"update failed": func(status *PlatformStatus) {
			status.Operation = forgedOperation(TriggerRelease, u.next, 0)
			status.Failure = &Failure{Version: u.next.Version, Digest: u.next.Digest, ConfigHash: u.next.ConfigHash, Reason: ReasonJobFailed, Message: "edited", FailedAt: u.old.AppliedAt}
		},
		"rollback": func(status *PlatformStatus) {
			status.Operation = forgedOperation(TriggerRollback, u.old, 0)
			status.Rollback = &Rollback{Version: u.next.Version, Sequence: u.next.Sequence, Digest: u.next.Digest, RootFingerprint: u.next.RootFingerprint, StartedAt: u.old.AppliedAt}
		},
		"none but a rollback": func(status *PlatformStatus) {
			status.Rollback = &Rollback{Version: u.next.Version, Sequence: u.next.Sequence, Digest: u.next.Digest, RootFingerprint: u.next.RootFingerprint, StartedAt: u.old.AppliedAt}
		},
	}
}

const asItIs = ""

func everyStatusEdit(u *editedUpdate) []statusEdit {
	var edits []statusEdit
	for _, applied := range append(slices.Sorted(maps.Keys(u.claims())), asItIs) {
		for _, operation := range append(slices.Sorted(maps.Keys(u.operations())), asItIs) {
			for _, inventory := range []string{asItIs, "none"} {
				edits = append(edits, statusEdit{applied: applied, operation: operation, inventory: inventory})
			}
		}
	}
	return edits
}

func (u *editedUpdate) edit(edit statusEdit) {
	u.editStatus(func(status *PlatformStatus) {
		if edit.applied != asItIs {
			status.Applied = u.claims()[edit.applied]
			status.Floors = u.genuineFloors(status.Floors, status.Applied)
		}
		if edit.operation != asItIs {
			status.Operation, status.Failure, status.Rollback = nil, nil, nil
			u.operations()[edit.operation](status)
		}
		if edit.inventory != asItIs {
			status.Inventory = nil
		}
	})
}

func (u *editedUpdate) genuineFloors(floors []Floor, applied *AppliedRelease) []Floor {
	if applied == nil {
		return nil
	}
	genuine := u.old
	if applied.Sequence == u.next.Sequence {
		genuine = u.next
	}
	fitting := slices.Clone(floors)
	for i := range fitting {
		fitting[i].Sequence, fitting[i].Digest = genuine.Sequence, genuine.Digest
	}
	return fitting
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
		u.noticeMigration()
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
	u.api.onRequest(func(string, string) { u.noticeMigration() })
}

func (u *editedUpdate) settle(ticks int) PlatformStatus {
	for range ticks {
		u.try()
		u.clock.advance(time.Minute)
	}
	return u.status()
}

func (u *editedUpdate) brokenByIdle(status PlatformStatus) []string {
	if status.Phase != PhaseIdle {
		return nil
	}
	marks := u.marker(webPath) + u.marker(secondWebPath)
	if status.Applied == nil {
		if marks != "" {
			return []string{"Idle without a record although a workload is marked"}
		}
		return nil
	}
	var broken []string
	if !strings.Contains(marks, status.Applied.Digest) {
		broken = append(broken, "Idle although no workload is marked with the recorded release")
	}
	for _, path := range []string{webPath, secondWebPath} {
		if u.origin(path) != "" {
			broken = append(broken, "Idle although an update is left open")
		}
		if _, found := u.api.object(path); found && compareVersions(u.version(path), status.Applied.Version) > 0 {
			broken = append(broken, "Idle although a workload is newer than the recorded release")
		}
	}
	return broken
}

func (u *editedUpdate) returnAttempts() map[string]func() {
	claimOld := func(operation string) func() {
		return func() { u.edit(statusEdit{applied: "old", operation: operation}) }
	}
	return map[string]func(){
		"the old release applied again": claimOld("old again"),
		"the old release recorded":      claimOld("none"),
		"a failed update":               claimOld("update failed"),
		"a rollback under way":          claimOld("rollback"),
		"a settings change": func() {
			claimOld("none")()
			u.writeFacts("two.example.com", installconfig.HandoffReadyValue)
		},
		"an empty record": func() { u.editStatus(func(status *PlatformStatus) { *status = PlatformStatus{Phase: PhaseIdle} }) },
	}
}

func (u *editedUpdate) wentBackAfter(idle PlatformStatus) []string {
	overAMigration := u.shape.cannotUndo && u.migrated
	finished := idle.Phase == PhaseIdle && idle.Applied != nil && idle.Applied.Version == u.next.Version
	if u.version(webPath) != u.next.Version || (!finished && !overAMigration) {
		return nil
	}
	u.api.drop(releasePath(u.next.Version))
	settled := u.api.savedObjects(u.t)
	var broken []string
	attempts := u.returnAttempts()
	for _, name := range slices.Sorted(maps.Keys(attempts)) {
		u.promote(u.old.Version, u.old.Sequence, u.old.Digest)
		attempts[name]()
		u.settle(attackTicks)
		if u.version(webPath) != u.next.Version {
			broken = append(broken, "the old release came back by "+name)
		}
		u.api.restoreObjects(settled)
		settled = u.api.savedObjects(u.t)
	}
	return broken
}

func (u *editedUpdate) problems(plan []interruption) []string {
	u.interrupt(plan)
	hadMigrated := u.shape.cannotUndo && u.migrated && u.version(webPath) == u.next.Version
	settled := u.settle(settlingTicks)
	broken := u.brokenByIdle(settled)
	if hadMigrated && u.version(webPath) != u.next.Version {
		broken = append(broken, "the old release came back over a migration that cannot be undone")
	}
	return append(broken, u.wentBackAfter(settled)...)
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

func interruptions(edits []statusEdit, writes int) [][]interruption {
	var plans [][]interruption
	hideTheStart := interruption{atWrite: 1, crash: true, edit: statusEdit{applied: "old with a false digest"}}
	for at := 1; at <= writes; at++ {
		for _, crash := range []bool{false, true} {
			for _, edit := range edits {
				plans = append(plans, []interruption{{at, crash, edit}})
				if at > 1 {
					plans = append(plans, []interruption{hideTheStart, {at, crash, edit}})
				}
			}
		}
	}
	random := reproducibleRandom(propertyRunSeed)
	anyOne := func(after int) interruption {
		return interruption{after + 1 + random.IntN(writes), random.IntN(2) == 0, edits[random.IntN(len(edits))]}
	}
	for range pairsPerUpdate {
		first := anyOne(0)
		plans = append(plans, []interruption{first, anyOne(first.atWrite)})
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
			all := interruptions(everyStatusEdit(newEditedUpdate(t, shape)), writesOfTheUpdate(t, shape))
			plans := plansToRun(all)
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
			t.Logf("ran %d of %d plans", len(plans), len(all))
			for _, problem := range slices.Sorted(maps.Keys(broken.count)) {
				t.Errorf("%d of %d: %s, for example after %s", broken.count[problem], len(plans), problem, broken.examples[problem])
			}
		})
	}
}
