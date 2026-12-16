package releaseapplier

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	patchDropsOwnerLabel = "a cluster policy removes the label " + releaseverifier.OwnerLabelKey + " on update"
	takeOverIsInvalid    = "the API server rejects the take-over as invalid, as it does when a cluster policy changes an immutable field on update"
)

func (s *session) policyProblems(ctx context.Context, obj releaseverifier.RenderedObject, live map[string]any) ([]string, error) {
	key := renderedKey(obj)
	change, err := takeOverOperations(obj.Object, live)
	if err != nil {
		return nil, fmt.Errorf("take over %s: %w", key, err)
	}
	patched, err := s.deps.Cluster.PatchDryRun(ctx, key, change)
	if err != nil {
		return refusedDryRunProblems(key, err)
	}
	changes, err := changesBeyondTakeOver(live, patched)
	if len(changes) > 0 && text(live, "metadata", "resourceVersion") != text(patched, "metadata", "resourceVersion") {
		return nil, &WriteRefusedError{Action: "dry-run patch", Object: key.String(), Status: http.StatusConflict, Message: "the object changed while it was checked"}
	}
	return changes, err
}

func refusedDryRunProblems(key objectKey, err error) ([]string, error) {
	expired := key.resource() == jobType && isRefusedWith(err, http.StatusNotFound)
	switch {
	case expired:
		return nil, nil
	case isRefusedWith(err, http.StatusUnprocessableEntity):
		return []string{takeOverIsInvalid}, nil
	default:
		return nil, err
	}
}

func changesBeyondTakeOver(live, patched map[string]any) ([]string, error) {
	if !isUpdaterOwned(patched) {
		return []string{patchDropsOwnerLabel}, nil
	}
	before, err := withoutTakeOverMarks(live)
	if err != nil {
		return nil, err
	}
	after, err := withoutTakeOverMarks(patched)
	if err != nil || reflect.DeepEqual(before, after) {
		return nil, err
	}
	return []string{"a cluster policy changes " + nameAFew(changedPaths(before, after)) + " on update"}, nil
}

func withoutTakeOverMarks(object map[string]any) (map[string]any, error) {
	out, err := cloneObject(object)
	if err != nil {
		return nil, err
	}
	delete(out, "status")
	meta := child(out, "metadata")
	for _, field := range []string{"managedFields", "resourceVersion", "generation"} {
		delete(meta, field)
	}
	labels := child(meta, "labels")
	delete(labels, releaseverifier.OwnerLabelKey)
	if len(labels) == 0 {
		delete(meta, "labels")
	}
	return out, nil
}

func changedPaths(before, after map[string]any) []string {
	var paths []string
	for _, diff := range append(releaseverifier.DiffObjectFields(before, after), releaseverifier.DiffObjectFields(after, before)...) {
		paths = append(paths, diff.Path)
	}
	if len(paths) == 0 {
		paths = changedKeys("metadata.", child(before, "metadata"), child(after, "metadata"))
	}
	if len(paths) == 0 {
		paths = changedKeys("", before, after)
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}

func changedKeys(prefix string, before, after map[string]any) []string {
	union := make(map[string]any, len(after))
	maps.Copy(union, before)
	maps.Copy(union, after)
	var changed []string
	for key := range union {
		if !reflect.DeepEqual(before[key], after[key]) {
			changed = append(changed, prefix+key)
		}
	}
	return changed
}
