package releaseapplier

import (
	"cmp"
	"context"
	"net/http"
	"strings"
)

const markerAttempts = 5

func (s *session) writeMarker(ctx context.Context, carrier ownedObject, marker string) error {
	var err error
	live := carrier.live
	for range markerAttempts {
		if err := s.renewIfDue(ctx); err != nil {
			return err
		}
		err = s.deps.Cluster.Patch(ctx, carrier.key, addAnnotation(live, NoReturnAnnotation, marker))
		if !isConflict(err) {
			return err
		}
		next, found, readErr := s.getLive(ctx, carrier.key)
		if readErr != nil || !found {
			return cmp.Or(readErr, err)
		}
		live = next
	}
	return err
}

func (s *session) removeAnnotation(ctx context.Context, object ownedObject, name string) error {
	if err := s.renewIfDue(ctx); err != nil {
		return err
	}
	err := s.deps.Cluster.Patch(ctx, object.key, []patchOperation{{Op: "remove", Path: annotationPointer(name)}})
	if isRefusedWith(err, http.StatusNotFound) {
		return nil
	}
	return err
}

func addAnnotation(live map[string]any, name, value string) []patchOperation {
	if child(live, "metadata", "annotations") != nil {
		return []patchOperation{{Op: "add", Path: annotationPointer(name), Value: value}}
	}
	return []patchOperation{
		unchangedSinceRead(live),
		{Op: "add", Path: "/metadata/annotations", Value: map[string]string{name: value}},
	}
}

func annotationPointer(name string) string {
	return "/metadata/annotations/" + strings.ReplaceAll(name, "/", "~1")
}
