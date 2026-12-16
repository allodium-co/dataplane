package releaseapplier

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"slices"

	"github.com/allodium-co/dataplane/internal/releasetrust"
)

const (
	ResetFloorVariable    = "APPLIER_RESET_FLOOR_FOR_ROOT"
	FloorResetEventReason = "FloorReset"
	EventSource           = "release-applier"
)

type appliedHistory struct {
	floor   Floor
	applied *AppliedRelease
	carried []releasetrust.MetadataVersions
}

func (s *session) history() appliedHistory {
	status := s.state.Status
	if s.pinnedRootIsForeign() && !s.resetInEffect() {
		return appliedHistory{
			floor:   highestFloor(status.Floors),
			applied: status.Applied,
			carried: versionsOfEvery(status.FeedRecords),
		}
	}
	floor, _ := floorFor(status.Floors, s.pinned)
	history := appliedHistory{floor: floor}
	if appliedUnderRoot(status, s.pinned) {
		history.applied = status.Applied
	}
	return history
}

func highestFloor(floors []Floor) Floor {
	if len(floors) == 0 {
		return Floor{}
	}
	return slices.MaxFunc(floors, func(a, b Floor) int { return cmp.Compare(a.Sequence, b.Sequence) })
}

func (f Floor) knows(fingerprint string) bool {
	return fingerprint != "" && (f.RootFingerprint == fingerprint || f.ActiveRootFingerprint == fingerprint)
}

func floorFor(floors []Floor, pinned string) (Floor, bool) {
	var best Floor
	found := false
	for _, floor := range floors {
		if floor.knows(pinned) && (!found || floor.Sequence > best.Sequence) {
			best = floor
			found = true
		}
	}
	return best, found
}

func violatesActiveRootFloor(floors []Floor, pinned, active string, sequence int64, digest string) (Floor, bool) {
	for _, floor := range floors {
		if floor.knows(pinned) || !floor.knows(active) {
			continue
		}
		if floor.Sequence > sequence || (floor.Sequence == sequence && floor.Digest != digest) {
			return floor, true
		}
	}
	return Floor{}, false
}

func raiseFloor(floors []Floor, next Floor) []Floor {
	out := make([]Floor, 0, len(floors)+1)
	for _, floor := range floors {
		if floor.knows(next.RootFingerprint) || floor.knows(next.ActiveRootFingerprint) {
			floor.ActiveRootFingerprint = next.ActiveRootFingerprint
			floor.Sequence = next.Sequence
			floor.Digest = next.Digest
		}
		out = append(out, floor)
	}
	if slices.ContainsFunc(out, func(f Floor) bool { return f.RootFingerprint == next.RootFingerprint }) {
		return out
	}
	return append(out, next)
}

func (f Floor) notBelow(floors []Floor) Floor {
	for _, floor := range floors {
		related := floor.knows(f.RootFingerprint) || floor.knows(f.ActiveRootFingerprint)
		if related && floor.Sequence > f.Sequence {
			f.Sequence, f.Digest = floor.Sequence, floor.Digest
		}
	}
	return f
}

func (s *session) floorsFor(digest string) []Floor {
	status := s.state.Status
	returnsToApplied := status.Rollback != nil && status.Applied != nil && status.Applied.Digest == digest
	if !returnsToApplied {
		return status.Floors
	}
	return slices.DeleteFunc(slices.Clone(status.Floors), func(floor Floor) bool { return floor.Digest == status.Rollback.Digest })
}

func trackActiveRoot(floors []Floor, pinned, active string) []Floor {
	out := slices.Clone(floors)
	for i := range out {
		if out[i].knows(pinned) {
			out[i].ActiveRootFingerprint = active
		}
	}
	return out
}

func appliedUnderRoot(status PlatformStatus, pinned string) bool {
	if status.Applied == nil {
		return false
	}
	root := status.Applied.RootFingerprint
	return root == pinned || slices.ContainsFunc(status.Floors, func(f Floor) bool {
		return f.RootFingerprint == root && f.knows(pinned)
	})
}

func (s *session) pinnedRootIsForeign() bool {
	status := s.state.Status
	if slices.ContainsFunc(status.Floors, func(floor Floor) bool { return floor.RootFingerprint == s.pinned }) {
		return false
	}
	return slices.ContainsFunc(status.Floors, func(floor Floor) bool { return !floor.knows(s.pinned) }) ||
		slices.ContainsFunc(status.FeedRecords, func(record FeedRecord) bool { return !record.knows(s.pinned) })
}

func (s *session) resetInEffect() bool {
	return s.cfg.ResetFloorForRoot == s.pinned && s.pinnedRootIsForeign()
}

func (s *session) unneededResetNotice() string {
	if s.cfg.ResetFloorForRoot == "" || s.resetInEffect() {
		return ""
	}
	return ResetFloorVariable + " is set but not needed and should be removed"
}

func (s *session) foreignRootHint() string {
	if !s.pinnedRootIsForeign() || s.resetInEffect() {
		return ""
	}
	return fmt.Sprintf("no release was applied under the pinned root yet. If it is a rotation of an earlier root, what was recorded must stay: the feed is serving older data, or an unrelated root was pinned in between (see docs/RELEASE-SIGNING.md). Only for an unrelated root with its own releases, set %s=%s", ResetFloorVariable, s.pinned)
}

func (s *session) floorLiftedByReset() Floor {
	return highestFloor(slices.DeleteFunc(slices.Clone(s.state.Status.Floors), func(floor Floor) bool {
		return floor.knows(s.pinned)
	}))
}

func liftedByReset(floor Floor) string {
	lifted := "the feed versions recorded for roots not known to lead to it"
	if floor.RootFingerprint == "" {
		return lifted
	}
	return fmt.Sprintf("%s and the floor at sequence %d recorded for root %s", lifted, floor.Sequence, floor.RootFingerprint)
}

func (s *session) announceReset(ctx context.Context) {
	if s.resetAnnounced || !s.resetInEffect() {
		return
	}
	s.resetAnnounced = true
	floor := s.floorLiftedByReset()
	slog.Warn("release applier ignores its floor for a new pinned root", "floor_sequence", floor.Sequence, "floor_root", floor.RootFingerprint, "pinned_root", s.pinned)
	if s.deps.Events == nil {
		return
	}
	message := fmt.Sprintf("%s is in effect for pinned root %s: %s do not hold", ResetFloorVariable, s.pinned, liftedByReset(floor))
	if err := s.deps.Events.Record(ctx, "Warning", FloorResetEventReason, PlatformStateObjectName, message); err != nil {
		slog.Warn("release applier could not record the floor reset event", "err", err)
	}
}
