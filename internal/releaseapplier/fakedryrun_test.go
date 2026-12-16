package releaseapplier

import (
	"encoding/json"
	"net/http"
	"strings"
)

func patched(live map[string]any, raw []byte) map[string]any {
	var operations []patchOperation
	_ = json.Unmarshal(raw, &operations)
	next := mergeObjects(nil, live)
	for _, operation := range operations {
		keys := strings.Split(strings.TrimPrefix(operation.Path, "/"), "/")
		last := len(keys) - 1
		parent, name := child(next, keys[:last]...), strings.ReplaceAll(keys[last], "~1", "/")
		if operation.Op == "remove" {
			delete(parent, name)
			continue
		}
		parent[name] = operation.Value
	}
	return next
}

func (a *fakeAPI) dryRunPatch(w http.ResponseWriter, path string, raw []byte) {
	live, exists := a.objects[path]
	if !exists {
		respondStatus(w, http.StatusNotFound, "not found")
		return
	}
	next := patched(live, raw)
	if a.onUpdate != nil {
		a.onUpdate(path, next)
	}
	respond(w, http.StatusOK, next)
}

func (a *fakeAPI) changeOnUpdate(path string, change func(object map[string]any)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.onUpdate = func(updated string, object map[string]any) {
		if updated == path {
			change(object)
		}
	}
}
