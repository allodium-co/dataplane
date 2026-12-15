package releaseapplier

import (
	"encoding/json"
	"fmt"
	"maps"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func child(m map[string]any, path ...string) map[string]any {
	for _, key := range path {
		m, _ = m[key].(map[string]any)
	}
	return m
}

func text(m map[string]any, path ...string) string {
	last := len(path) - 1
	s, _ := child(m, path[:last]...)[path[last]].(string)
	return s
}

func items(m map[string]any, path ...string) []map[string]any {
	last := len(path) - 1
	raw, _ := child(m, path[:last]...)[path[last]].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, entry := range raw {
		item, _ := entry.(map[string]any)
		out = append(out, item)
	}
	return out
}

func number(m map[string]any, fallback int64, path ...string) int64 {
	last := len(path) - 1
	switch v := child(m, path[:last]...)[path[last]].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case int:
		return int64(v)
	default:
		return fallback
	}
}

func cloneObject(object map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(object)
	if err != nil {
		return nil, fmt.Errorf("encode rendered object: %w", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode rendered object: %w", err)
	}
	return out, nil
}

func writePayload(object map[string]any) (map[string]any, error) {
	out, err := cloneObject(object)
	if err != nil {
		return nil, err
	}
	delete(out, "status")
	meta := child(out, "metadata")
	delete(meta, "creationTimestamp")
	setMetadataEntry(meta, "labels", releaseverifier.OwnerLabelKey, releaseverifier.OwnerLabelValue)
	return out, nil
}

func setMetadataEntry(meta map[string]any, field, key, value string) {
	entries := maps.Clone(child(meta, field))
	if entries == nil {
		entries = make(map[string]any, 1)
	}
	entries[key] = value
	meta[field] = entries
}

func isUpdaterOwned(live map[string]any) bool {
	return text(live, "metadata", "labels", releaseverifier.OwnerLabelKey) == releaseverifier.OwnerLabelValue
}

func isHelmOwned(live map[string]any) bool {
	return text(live, "metadata", "annotations", helmReleaseAnnotation) != ""
}

func isScalable(key objectKey) bool {
	return key.resource() == deploymentType || key.resource() == statefulSetType
}

func replicasHeldByScaler(live map[string]any) bool {
	for _, entry := range items(live, "metadata", "managedFields") {
		if text(entry, "subresource") != "scale" || text(entry, "manager") == FieldManager {
			continue
		}
		if _, owned := child(entry, "fieldsV1", "f:spec")["f:replicas"]; owned {
			return true
		}
	}
	return false
}
