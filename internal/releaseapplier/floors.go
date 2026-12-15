package releaseapplier

import "slices"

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
