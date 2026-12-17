package releaseapplier

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/allodium-co/dataplane/internal/k8sclient"
)

const dryRunVerb = "DRY-RUN"

type apiWrite struct {
	verb string
	path string
	body map[string]any
}

type fakeAPI struct {
	mu       sync.Mutex
	objects  map[string]map[string]any
	writes   []apiWrite
	version  int
	jobState string
	rollout  bool
	failures map[string]int
	before   func(verb, path string)
	onUpdate func(path string, object map[string]any)
	onStatus func(before, after map[string]any)
	pruned   string
}

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	api := &fakeAPI{
		objects:  make(map[string]map[string]any),
		failures: make(map[string]int),
		jobState: "Complete",
		rollout:  true,
	}
	return api
}

func (a *fakeAPI) listen(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(a.serve))
	t.Cleanup(srv.Close)
	return srv.URL
}

func (a *fakeAPI) savedObjects(t *testing.T) map[string]map[string]any {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	raw, err := json.Marshal(a.objects)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]map[string]any
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	return saved
}

func (a *fakeAPI) restoreObjects(saved map[string]map[string]any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.objects = saved
}

func (a *fakeAPI) client() *k8sclient.Client {
	return k8sclient.NewWithBaseURL("http://fake-api", "", &http.Client{Transport: a})
}

func (a *fakeAPI) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body == nil {
		req.Body = http.NoBody
	}
	defer func() { _ = req.Body.Close() }()
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	recorder := httptest.NewRecorder()
	a.serve(recorder, req)
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	return recorder.Result(), nil
}

func (a *fakeAPI) serve(w http.ResponseWriter, req *http.Request) {
	verb, path := req.Method, req.URL.Path
	if req.URL.Query().Get("dryRun") == "All" {
		verb = dryRunVerb
	}
	a.mu.Lock()
	before := a.before
	a.mu.Unlock()
	if before != nil {
		before(verb, path)
	}
	raw, _ := io.ReadAll(req.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)

	a.mu.Lock()
	defer a.mu.Unlock()
	if verb != http.MethodGet && verb != dryRunVerb {
		a.writes = append(a.writes, apiWrite{verb: verb, path: path, body: body})
	}
	if code, ok := a.failures[verb+" "+path]; ok {
		respondStatus(w, code, "injected failure")
		return
	}
	switch verb {
	case http.MethodGet:
		a.get(w, path, req.URL.Query().Get("fieldSelector"))
	case http.MethodPost:
		a.create(w, path+"/"+cmp.Or(text(body, "metadata", "name"), a.generatedName(body)), body)
	case dryRunVerb:
		if req.Method == http.MethodPatch {
			a.dryRunPatch(w, path, raw)
			return
		}
		respond(w, http.StatusCreated, body)
	case http.MethodPatch:
		if req.Header.Get("Content-Type") == "application/json-patch+json" {
			a.patchMetadata(w, path, raw)
			return
		}
		a.apply(w, strings.TrimSuffix(path, "/status"), body)
	case http.MethodPut:
		a.replaceStatus(w, strings.TrimSuffix(path, "/status"), body)
	case http.MethodDelete:
		a.remove(w, path, text(body, "preconditions", "uid"))
	}
}

func (a *fakeAPI) generatedName(body map[string]any) string {
	return text(body, "metadata", "generateName") + strconv.Itoa(a.version+1)
}

func respond(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func respondStatus(w http.ResponseWriter, code int, message string) {
	respond(w, code, map[string]any{"kind": "Status", "message": message, "code": code})
}

func (a *fakeAPI) get(w http.ResponseWriter, path, fieldSelector string) {
	if object, ok := a.objects[path]; ok {
		respond(w, http.StatusOK, object)
		return
	}
	segments := strings.Split(strings.Trim(path, "/"), "/")
	if slices.Index(segments, "namespaces") != len(segments)-3 {
		respondStatus(w, http.StatusNotFound, "not found")
		return
	}
	list := []any{}
	for _, itemPath := range slices.Sorted(maps.Keys(a.objects)) {
		if strings.HasPrefix(itemPath, path+"/") && hasFields(a.objects[itemPath], fieldSelector) {
			list = append(list, a.objects[itemPath])
		}
	}
	respond(w, http.StatusOK, map[string]any{"items": list})
}

func hasFields(object map[string]any, selector string) bool {
	for requirement := range strings.SplitSeq(selector, ",") {
		field, want, _ := strings.Cut(requirement, "=")
		if field != "" && text(object, strings.Split(field, ".")...) != want {
			return false
		}
	}
	return true
}

func (a *fakeAPI) postedEvents(reason string) []map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	var posted []map[string]any
	for _, write := range a.writes {
		if write.verb == http.MethodPost && write.path == eventsPath && text(write.body, "reason") == reason {
			posted = append(posted, write.body)
		}
	}
	return posted
}

func (a *fakeAPI) create(w http.ResponseWriter, path string, body map[string]any) {
	if _, exists := a.objects[path]; exists {
		respondStatus(w, http.StatusConflict, "already exists")
		return
	}
	delete(body, "status")
	respond(w, http.StatusCreated, a.store(path, body))
}

func (a *fakeAPI) apply(w http.ResponseWriter, path string, body map[string]any) {
	live, exists := a.objects[path]
	if !exists {
		respond(w, http.StatusCreated, a.store(path, body))
		return
	}
	respond(w, http.StatusOK, a.store(path, mergeObjects(live, body)))
}

func (a *fakeAPI) patchMetadata(w http.ResponseWriter, path string, raw []byte) {
	live, exists := a.objects[path]
	if !exists {
		respondStatus(w, http.StatusNotFound, "not found")
		return
	}
	next := patched(live, raw)
	if text(live, "metadata", "resourceVersion") != text(next, "metadata", "resourceVersion") {
		respondStatus(w, http.StatusConflict, "the object has been modified")
		return
	}
	respond(w, http.StatusOK, a.store(path, next))
}

func (a *fakeAPI) replaceStatus(w http.ResponseWriter, path string, body map[string]any) {
	live, exists := a.objects[path]
	if !exists {
		respondStatus(w, http.StatusNotFound, "not found")
		return
	}
	if text(live, "metadata", "resourceVersion") != text(body, "metadata", "resourceVersion") {
		respondStatus(w, http.StatusConflict, "the object has been modified")
		return
	}
	next := maps.Clone(live)
	status := child(body, "status")
	prunedPath := strings.Split(a.pruned, ".")
	last := len(prunedPath) - 1
	delete(child(status, prunedPath[:last]...), prunedPath[last])
	next["status"] = status
	if a.onStatus != nil {
		a.onStatus(child(live, "status"), status)
	}
	respond(w, http.StatusOK, a.store(path, next))
}

func (a *fakeAPI) remove(w http.ResponseWriter, path, uid string) {
	live, exists := a.objects[path]
	if !exists {
		respondStatus(w, http.StatusNotFound, "not found")
		return
	}
	if uid != text(live, "metadata", "uid") {
		respondStatus(w, http.StatusConflict, "uid precondition failed")
		return
	}
	delete(a.objects, path)
	respondStatus(w, http.StatusOK, "deleted")
}

func (a *fakeAPI) store(path string, object map[string]any) map[string]any {
	a.version++
	object = mergeObjects(nil, object)
	meta, ok := object["metadata"].(map[string]any)
	if !ok {
		meta = map[string]any{}
		object["metadata"] = meta
	}
	previous := a.objects[path]
	meta["resourceVersion"] = strconv.Itoa(a.version)
	if previous == nil {
		meta["uid"] = fmt.Sprintf("uid-%d", a.version)
		meta["generation"] = float64(1)
	} else if !reflect.DeepEqual(previous["spec"], object["spec"]) {
		meta["generation"] = float64(number(previous, 1, "metadata", "generation") + 1)
	}
	a.objects[path] = object
	a.settle(path, object)
	return object
}

func (a *fakeAPI) settle(path string, object map[string]any) {
	switch {
	case strings.Contains(path, "/jobs/") && object["status"] == nil && a.jobState != "":
		object["status"] = jobStatus(a.jobState)
	case strings.Contains(path, "/deployments/") && a.rollout:
		replicas := number(object, 1, "spec", "replicas")
		object["status"] = rolledOut(number(object, 1, "metadata", "generation"), replicas)
	}
}

func jobStatus(condition string) map[string]any {
	return map[string]any{"conditions": []any{
		map[string]any{"type": condition, "status": "True", "message": "job says " + condition},
	}}
}

func rolledOut(generation, replicas int64) map[string]any {
	return map[string]any{
		"observedGeneration": float64(generation),
		"replicas":           float64(replicas),
		"updatedReplicas":    float64(replicas),
		"readyReplicas":      float64(replicas),
		"availableReplicas":  float64(replicas),
	}
}

func mergeObjects(base, overlay map[string]any) map[string]any {
	out := maps.Clone(base)
	if out == nil {
		out = make(map[string]any, len(overlay))
	}
	for key, value := range overlay {
		nested, isMap := value.(map[string]any)
		if !isMap {
			out[key] = value
			continue
		}
		current, _ := out[key].(map[string]any)
		out[key] = mergeObjects(current, nested)
	}
	return out
}

func (a *fakeAPI) put(t *testing.T, path string, object any) {
	t.Helper()
	raw, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.store(path, decoded)
}

func (a *fakeAPI) edit(path string, change func(object map[string]any)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	object := mergeObjects(nil, a.objects[path])
	change(object)
	a.version++
	child(object, "metadata")["resourceVersion"] = strconv.Itoa(a.version)
	a.objects[path] = object
}

func (a *fakeAPI) drop(path string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.objects, path)
}

func (a *fakeAPI) object(path string) (map[string]any, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	object, ok := a.objects[path]
	return object, ok
}

func (a *fakeAPI) fail(verb, path string, code int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.failures[verb+" "+path] = code
}

func (a *fakeAPI) heal() {
	a.mu.Lock()
	defer a.mu.Unlock()
	clear(a.failures)
}

func (a *fakeAPI) onRequest(hook func(verb, path string)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.before = hook
}

func (a *fakeAPI) platformWrites() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, write := range a.writes {
		if !strings.Contains(write.path, "/"+PlatformStateResource) && write.path != eventsPath {
			out = append(out, write.verb+" "+write.path)
		}
	}
	return out
}

func (a *fakeAPI) countWrites(verb, path string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	count := 0
	for _, write := range a.writes {
		if write.verb == verb && write.path == path {
			count++
		}
	}
	return count
}

func (a *fakeAPI) applies(path string) []map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	var bodies []map[string]any
	for _, write := range a.writes {
		if write.verb == http.MethodPatch && write.path == path && write.body != nil {
			bodies = append(bodies, write.body)
		}
	}
	return bodies
}

func (a *fakeAPI) lastBody(verb, path string) map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, write := range slices.Backward(a.writes) {
		if write.verb == verb && write.path == path {
			return write.body
		}
	}
	return nil
}

func (a *fakeAPI) forgetWrites() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.writes = nil
}
