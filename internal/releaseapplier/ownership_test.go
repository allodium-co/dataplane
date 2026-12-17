package releaseapplier

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"github.com/allodium-co/dataplane/internal/initsecrets"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func parseJSON[T any](t *testing.T, raw string) T {
	t.Helper()
	var out T
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("parse %s: %v", raw, err)
	}
	return out
}

func TestTransferOwnership(t *testing.T) {
	t.Parallel()
	const owned = `{"manager":"allodium-updater","operation":"Apply","apiVersion":"apps/v1","fieldsType":"FieldsV1","fieldsV1":`
	cases := []struct {
		name    string
		entries string
		want    string
	}{
		{
			"Helm keeps its annotations and gives up what the release renders",
			`[{"manager":"helm","operation":"Update","apiVersion":"apps/v1","time":"t","fieldsV1":{
				"f:metadata":{"f:annotations":{".":{},"f:meta.helm.sh/release-name":{}},"f:labels":{".":{},"f:app":{},"f:team":{}}},
				"f:spec":{"f:replicas":{}},"f:status":{"f:phase":{}}}}]`,
			`[{"manager":"helm","operation":"Update","apiVersion":"apps/v1","time":"t","fieldsV1":{
				"f:metadata":{"f:annotations":{".":{},"f:meta.helm.sh/release-name":{}},"f:labels":{".":{},"f:team":{}}},"f:status":{"f:phase":{}}}},` +
				owned + `{"f:metadata":{"f:labels":{"f:app":{}}},"f:spec":{"f:replicas":{}}}}]`,
		},
		{
			"a writer left with nothing is dropped",
			`[{"manager":"edit","operation":"Update","apiVersion":"apps/v1","fieldsV1":{"f:data":{"f:k":{}}}}]`,
			`[` + owned + `{"f:data":{"f:k":{}}}}]`,
		},
		{
			"a restart mark stays with whoever restarted",
			`[{"manager":"rollout","operation":"Update","apiVersion":"apps/v1","fieldsV1":{"f:spec":{"f:template":{"f:metadata":{"f:annotations":{".":{},"f:kubectl.kubernetes.io/restartedAt":{}}}}}}}]`,
			`[{"manager":"rollout","operation":"Update","apiVersion":"apps/v1","fieldsV1":{"f:spec":{"f:template":{"f:metadata":{"f:annotations":{"f:kubectl.kubernetes.io/restartedAt":{}}}}}}},` +
				owned + `{"f:spec":{"f:template":{"f:metadata":{"f:annotations":{}}}}}}]`,
		},
		{
			"the mark of a renewed certificate stays with the Job that made it",
			`[{"manager":"job","operation":"Update","apiVersion":"apps/v1","fieldsV1":{"f:spec":{"f:template":{"f:metadata":{"f:annotations":{"f:allodium.co/tls-sha256":{}}}}}}}]`,
			`[{"manager":"job","operation":"Update","apiVersion":"apps/v1","fieldsV1":{"f:spec":{"f:template":{"f:metadata":{"f:annotations":{"f:allodium.co/tls-sha256":{}}}}}}},` +
				owned + `{}}]`,
		},
		{
			"subresources and other API versions are untouched",
			`[{"manager":"hpa","operation":"Update","subresource":"scale","apiVersion":"apps/v1","fieldsV1":{"f:spec":{"f:replicas":{}}}},
			  {"manager":"old","operation":"Update","apiVersion":"apps/v1beta1","fieldsV1":{"f:spec":{"f:x":{}}}}]`,
			`[{"manager":"hpa","operation":"Update","subresource":"scale","apiVersion":"apps/v1","fieldsV1":{"f:spec":{"f:replicas":{}}}},
			  {"manager":"old","operation":"Update","apiVersion":"apps/v1beta1","fieldsV1":{"f:spec":{"f:x":{}}}},` + owned + `{}}]`,
		},
		{
			"an earlier Apply entry of the updater is merged whole",
			`[{"manager":"allodium-updater","operation":"Apply","apiVersion":"apps/v1","fieldsV1":{"f:metadata":{"f:labels":{"f:dropped":{}}}}},
			  {"manager":"helm","operation":"Update","apiVersion":"apps/v1","fieldsV1":{"f:spec":{"f:a":{}}}}]`,
			`[` + owned + `{"f:metadata":{"f:labels":{"f:dropped":{}}},"f:spec":{"f:a":{}}}}]`,
		},
	}
	payload := map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := transferOwnership(parseJSON[[]map[string]any](t, tc.entries), "apps/v1", payload)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(parseJSON[[]any](t, string(raw)), parseJSON[[]any](t, tc.want)) {
				t.Errorf("managedFields = %s, want %s", raw, tc.want)
			}
		})
	}
}

func TestUnreadableOwnershipIsNotTakenOver(t *testing.T) {
	t.Parallel()
	for name, fields := range map[string]any{"malformed": map[string]any{"bogus": map[string]any{}}, "unencodable": map[string]any{"f:a": func() {}}} {
		live := map[string]any{"metadata": map[string]any{"managedFields": []any{map[string]any{"manager": "x", "fieldsV1": fields}}}}
		if patch, err := takeOverPatch(map[string]any{"metadata": map[string]any{}}, live); err == nil {
			t.Errorf("%s: patch = %v, want an error", name, patch)
		}
	}
	if patch, err := takeOverPatch(map[string]any{"f": func() {}}, nil); err == nil {
		t.Errorf("unencodable release object: patch = %v, want an error", patch)
	}
}

func TestTakeOverPatchOnlyTouchesMetadata(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		metadata string
		label    patchOperation
	}{
		"without labels": {`{"resourceVersion":"7"}`, patchOperation{"add", "/metadata/labels", map[string]string{releaseverifier.OwnerLabelKey: releaseverifier.OwnerLabelValue}}},
		"with labels":    {`{"resourceVersion":"7","labels":{"a":"b"}}`, patchOperation{"add", "/metadata/labels/allodium.io~1owner", releaseverifier.OwnerLabelValue}},
	} {
		patch, err := takeOverPatch(map[string]any{"metadata": map[string]any{}}, map[string]any{"metadata": parseJSON[map[string]any](t, tc.metadata)})
		if err != nil || len(patch) != 3 {
			t.Fatalf("%s: patch = %v, %v", name, patch, err)
		}
		if !reflect.DeepEqual(patch[0], patchOperation{"replace", "/metadata/resourceVersion", "7"}) || patch[1].Path != "/metadata/managedFields" || !reflect.DeepEqual(patch[2], tc.label) {
			t.Errorf("%s: patch = %v", name, patch)
		}
	}
}

func TestIsClaimed(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		owner   string
		entry   map[string]any
		claimed bool
	}{
		"label and Apply entry": {releaseverifier.OwnerLabelValue, map[string]any{"manager": FieldManager, "operation": "Apply"}, true},
		"no label":              {"", map[string]any{"manager": FieldManager, "operation": "Apply"}, false},
		"Update entry":          {releaseverifier.OwnerLabelValue, map[string]any{"manager": FieldManager, "operation": "Update"}, false},
		"another manager":       {releaseverifier.OwnerLabelValue, map[string]any{"manager": "x", "operation": "Apply"}, false},
		"a subresource":         {releaseverifier.OwnerLabelValue, map[string]any{"manager": FieldManager, "operation": "Apply", "subresource": "scale"}, false},
	} {
		live := map[string]any{"metadata": map[string]any{"labels": map[string]any{releaseverifier.OwnerLabelKey: tc.owner}, "managedFields": []any{tc.entry}}}
		if got, err := isClaimed(nil, live); err != nil || got != tc.claimed {
			t.Errorf("%s: isClaimed = %t, %v, want %t", name, got, err, tc.claimed)
		}
	}
}

func TestAClaimedObjectIsTakenOverAgainOnceSomeoneElseHoldsItsContent(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		other   string
		claimed bool
		fails   bool
	}{
		"content":              {`{"manager":"kubectl-edit","apiVersion":"v1","fieldsV1":{"f:data":{"f:k":{}}}}`, false, false},
		"a foreign annotation": {`{"manager":"team","apiVersion":"v1","fieldsV1":{"f:metadata":{"f:annotations":{"f:team":{}}}}}`, true, false},
		"a subresource":        {`{"manager":"hpa","apiVersion":"v1","subresource":"scale","fieldsV1":{"f:spec":{"f:replicas":{}}}}`, true, false},
		"our own label":        {`{"manager":"allodium-updater","operation":"Update","apiVersion":"v1","fieldsV1":{"f:metadata":{"f:labels":{"f:allodium.io/owner":{}}}}}`, true, false},
		"unreadable fields":    {`{"manager":"odd","apiVersion":"v1","fieldsV1":{"k:nonsense":{}}}`, false, true},
	} {
		live := parseJSON[map[string]any](t, `{"apiVersion":"v1","metadata":{"labels":{"allodium.io/owner":"updater"},"managedFields":[
			{"manager":"allodium-updater","operation":"Apply","apiVersion":"v1"},`+tc.other+`]}}`)
		if got, err := isClaimed(nil, live); got != tc.claimed || (err != nil) != tc.fails {
			t.Errorf("%s: isClaimed = %t, %v, want %t", name, got, err, tc.claimed)
		}
	}
}

func TestRestartMarksIncludeTheOneTheCertificateJobWrites(t *testing.T) {
	t.Parallel()
	if !slices.Contains(restartMarks, initsecrets.TLSSHA256Annotation) {
		t.Errorf("restart marks %v lack %s", restartMarks, initsecrets.TLSSHA256Annotation)
	}
}
