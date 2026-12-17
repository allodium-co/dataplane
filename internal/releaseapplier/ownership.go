package releaseapplier

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
	"sigs.k8s.io/structured-merge-diff/v6/fieldpath"
	"sigs.k8s.io/structured-merge-diff/v6/value"
)

const (
	applyOperation          = "Apply"
	scaleSubresource        = "scale"
	restartedAtAnnotation   = "kubectl.kubernetes.io/restartedAt"
	renewedCertAnnotation   = "allodium.co/tls-sha256"
	ownerLabelPointerSuffix = "allodium.io~1owner"
)

var (
	metadataElement = fieldpath.FieldNameElement("metadata")
	statusElement   = fieldpath.FieldNameElement("status")

	restartMarks     = []string{restartedAtAnnotation, renewedCertAnnotation}
	restartMarkPaths = podTemplateAnnotationPaths(restartMarks)
)

func podTemplateAnnotationPaths(keys []string) *fieldpath.Set {
	out := fieldpath.NewSet()
	for _, key := range keys {
		out.Insert(fieldpath.MakePathOrDie("spec", "template", "metadata", "annotations", key))
	}
	return out
}

func isOwnApplyEntry(entry map[string]any) bool {
	return text(entry, "manager") == FieldManager &&
		text(entry, "operation") == applyOperation &&
		text(entry, "subresource") == ""
}

func isClaimed(rendered, live map[string]any) (bool, error) {
	entries := items(live, "metadata", "managedFields")
	if !isUpdaterOwned(live) || !slices.ContainsFunc(entries, isOwnApplyEntry) {
		return false, nil
	}
	othersHoldContent, err := isContentHeldByOthers(entries, text(live, "apiVersion"), rendered)
	return err == nil && !othersHoldContent, err
}

func isContentHeldByOthers(entries []map[string]any, apiVersion string, rendered map[string]any) (bool, error) {
	for _, entry := range entries {
		if text(entry, "manager") == FieldManager || !isTransferable(entry, apiVersion) {
			continue
		}
		fields, err := readFields(entry)
		if err != nil {
			return false, err
		}
		if !fields.Difference(fieldsLeftToTheirWriter(fields, renderedMetadataFields(rendered))).Empty() {
			return true, nil
		}
	}
	return false, nil
}

func isTransferable(entry map[string]any, apiVersion string) bool {
	return text(entry, "subresource") == "" && text(entry, "apiVersion") == apiVersion
}

func takeOverPatch(rendered, live map[string]any) ([]patchOperation, error) {
	change, err := takeOverOperations(rendered, live)
	if err != nil {
		return nil, err
	}
	return append([]patchOperation{unchangedSinceRead(live)}, change...), nil
}

func unchangedSinceRead(live map[string]any) patchOperation {
	return patchOperation{Op: "replace", Path: "/metadata/resourceVersion", Value: text(live, "metadata", "resourceVersion")}
}

func takeOverOperations(rendered, live map[string]any) ([]patchOperation, error) {
	payload, err := writePayload(rendered)
	if err != nil {
		return nil, err
	}
	managedFields, err := transferOwnership(items(live, "metadata", "managedFields"), text(live, "apiVersion"), payload)
	if err != nil {
		return nil, err
	}
	return []patchOperation{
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
		if !isTransferable(entry, apiVersion) {
			out = append(out, entry)
			continue
		}
		moving, staying, err := splitFields(entry, rendered)
		if err != nil {
			return nil, err
		}
		taken = taken.Union(moving)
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

func splitFields(entry map[string]any, rendered *fieldpath.Set) (moving, staying *fieldpath.Set, err error) {
	fields, err := readFields(entry)
	if err != nil {
		return nil, nil, err
	}
	staying = fieldpath.NewSet()
	if !isOwnApplyEntry(entry) {
		staying = fieldsLeftToTheirWriter(fields, rendered)
	}
	return fields.Difference(staying), staying, nil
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
		return restartMarkPaths.Has(path)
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

func ownershipGaps(rendered, created, live map[string]any) ([]string, error) {
	required, err := renderedLeaves(rendered, created)
	if err != nil {
		return nil, err
	}
	held, err := fieldsHeldAfterTakeOver(rendered, live)
	if err != nil {
		return nil, err
	}
	var lacking []string
	for path := range required.Difference(held).All() {
		lacking = append(lacking, strings.TrimPrefix(path.String(), "."))
	}
	if len(lacking) == 0 {
		return nil, nil
	}
	return []string{fmt.Sprintf("its ownership record lacks %d field(s), such as %s", len(lacking), lacking[0])}, nil
}

func renderedLeaves(rendered, created map[string]any) (*fieldpath.Set, error) {
	out := fieldpath.NewSet()
	for _, entry := range items(created, "metadata", "managedFields") {
		fields, err := readFields(entry)
		if err != nil {
			return nil, err
		}
		for path := range fields.Leaves().All() {
			if hasPath(rendered, path) {
				out.Insert(path.Copy())
			}
		}
	}
	return out, nil
}

func fieldsHeldAfterTakeOver(rendered, live map[string]any) (*fieldpath.Set, error) {
	metadataFields := renderedMetadataFields(rendered)
	held := fieldpath.NewSet()
	for _, entry := range items(live, "metadata", "managedFields") {
		fields, err := fieldsHeldThrough(entry, text(live, "apiVersion"), metadataFields)
		if err != nil {
			return nil, err
		}
		held = held.Union(fields)
	}
	return held, nil
}

func fieldsHeldThrough(entry map[string]any, apiVersion string, rendered *fieldpath.Set) (*fieldpath.Set, error) {
	if text(entry, "subresource") == scaleSubresource {
		return readFields(entry)
	}
	if !isTransferable(entry, apiVersion) {
		return fieldpath.NewSet(), nil
	}
	moving, _, err := splitFields(entry, rendered)
	return moving, err
}

func hasPath(node any, path fieldpath.Path) bool {
	if len(path) == 0 {
		return true
	}
	element, rest := path[0], path[1:]
	switch {
	case element.FieldName != nil:
		fields, _ := node.(map[string]any)
		next, found := fields[*element.FieldName]
		return found && hasPath(next, rest)
	case element.Key != nil:
		entries, _ := node.([]any)
		return slices.ContainsFunc(entries, func(entry any) bool { return matchesKey(entry, *element.Key) && hasPath(entry, rest) })
	default:
		return true
	}
}

func matchesKey(entry any, key value.FieldList) bool {
	fields, isObject := entry.(map[string]any)
	return isObject && !slices.ContainsFunc(key, func(field value.Field) bool {
		written, found := fields[field.Name]
		return found && !value.Equals(value.NewValueInterface(written), field.Value)
	})
}
