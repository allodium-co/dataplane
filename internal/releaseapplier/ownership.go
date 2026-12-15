package releaseapplier

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
	"sigs.k8s.io/structured-merge-diff/v6/fieldpath"
)

const (
	applyOperation          = "Apply"
	restartedAtAnnotation   = "kubectl.kubernetes.io/restartedAt"
	ownerLabelPointerSuffix = "allodium.io~1owner"
)

var (
	metadataElement = fieldpath.FieldNameElement("metadata")
	statusElement   = fieldpath.FieldNameElement("status")
	restartMarkPath = fieldpath.MakePathOrDie("spec", "template", "metadata", "annotations", restartedAtAnnotation)
)

func isOwnApplyEntry(entry map[string]any) bool {
	return text(entry, "manager") == FieldManager &&
		text(entry, "operation") == applyOperation &&
		text(entry, "subresource") == ""
}

func isClaimed(live map[string]any) bool {
	if !isUpdaterOwned(live) {
		return false
	}
	for _, entry := range items(live, "metadata", "managedFields") {
		if isOwnApplyEntry(entry) {
			return true
		}
	}
	return false
}

func takeOverPatch(rendered, live map[string]any) ([]patchOperation, error) {
	payload, err := writePayload(rendered)
	if err != nil {
		return nil, err
	}
	managedFields, err := transferOwnership(items(live, "metadata", "managedFields"), text(live, "apiVersion"), payload)
	if err != nil {
		return nil, err
	}
	return []patchOperation{
		{Op: "replace", Path: "/metadata/resourceVersion", Value: text(live, "metadata", "resourceVersion")},
		{Op: "replace", Path: "/metadata/managedFields", Value: managedFields},
		ownerLabelOperation(live),
	}, nil
}

func ownerLabelOperation(live map[string]any) patchOperation {
	if child(live, "metadata", "labels") == nil {
		return patchOperation{Op: "add", Path: "/metadata/labels", Value: map[string]string{releaseverifier.OwnerLabelKey: releaseverifier.OwnerLabelValue}}
	}
	return patchOperation{Op: "add", Path: "/metadata/labels/" + ownerLabelPointerSuffix, Value: releaseverifier.OwnerLabelValue}
}

func transferOwnership(entries []map[string]any, apiVersion string, payload map[string]any) ([]map[string]any, error) {
	rendered := renderedMetadataFields(payload)
	taken := fieldpath.NewSet()
	var out []map[string]any
	for _, entry := range entries {
		if text(entry, "subresource") != "" || text(entry, "apiVersion") != apiVersion {
			out = append(out, entry)
			continue
		}
		fields, err := readFields(entry)
		if err != nil {
			return nil, err
		}
		staying := fieldpath.NewSet()
		if !isOwnApplyEntry(entry) {
			staying = fieldsLeftToTheirWriter(fields, rendered)
		}
		taken = taken.Union(fields.Difference(staying))
		if staying.Empty() {
			continue
		}
		if entry, err = withFields(entry, staying); err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	own, err := withFields(map[string]any{
		"manager":    FieldManager,
		"operation":  applyOperation,
		"apiVersion": apiVersion,
		"fieldsType": "FieldsV1",
	}, taken)
	return append(out, own), err
}

func renderedMetadataFields(payload map[string]any) *fieldpath.Set {
	out := fieldpath.NewSet()
	for _, field := range []string{"labels", "annotations"} {
		for key := range child(payload, "metadata", field) {
			out.Insert(fieldpath.MakePathOrDie("metadata", field, key))
		}
	}
	return out
}

func fieldsLeftToTheirWriter(fields, rendered *fieldpath.Set) *fieldpath.Set {
	out := fieldpath.NewSet()
	for path := range fields.All() {
		if isLeftToItsWriter(path, rendered) {
			out.Insert(path.Copy())
		}
	}
	return out
}

func isLeftToItsWriter(path fieldpath.Path, rendered *fieldpath.Set) bool {
	switch {
	case path[0].Equals(statusElement):
		return true
	case path[0].Equals(metadataElement):
		return !rendered.Has(path)
	default:
		return path.Equals(restartMarkPath)
	}
}

func readFields(entry map[string]any) (*fieldpath.Set, error) {
	raw, err := json.Marshal(child(entry, "fieldsV1"))
	if err != nil {
		return nil, fmt.Errorf("encode the fields of manager %s: %w", text(entry, "manager"), err)
	}
	fields := fieldpath.NewSet()
	if err := fields.FromJSON(bytes.NewReader(raw)); err != nil {
		return nil, fmt.Errorf("read the fields of manager %s: %w", text(entry, "manager"), err)
	}
	return fields, nil
}

func withFields(entry map[string]any, fields *fieldpath.Set) (map[string]any, error) {
	raw, err := fields.ToJSON()
	if err != nil {
		return nil, fmt.Errorf("encode the fields of manager %s: %w", text(entry, "manager"), err)
	}
	out := maps.Clone(entry)
	out["fieldsV1"] = json.RawMessage(raw)
	return out, nil
}
