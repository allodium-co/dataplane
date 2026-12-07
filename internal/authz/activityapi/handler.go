// Package activityapi serves the agent what only the gateway knows: the
// record of tool session activity, which the agent stops a tool session
// that has been idle too long on, and whether a Spark cluster may start.
// Only the gateway sees a tool session's requests, so only it can say when
// the last one was; and only it reads the rule store, so only it can say
// whether any row or column rule exists.
//
// The endpoints have no authentication of their own: the NetworkPolicy
// admits the agent alone to their port. What they serve is session IDs and
// times and one boolean, never a subject, a path, a rule or anything else
// about the requests or the rules.
package activityapi

import (
	"context"
	"encoding/json"
	"net/http"
)

// Path is the tool session activity's path. The agent's reader requests it.
const Path = "/v1/tool-activity"

// AdmissionPath is the Spark admission's path. The agent requests it before
// it starts a Spark cluster.
const AdmissionPath = "/v1/spark-admission"

// Source returns, per tool session ID, the last activity in Unix seconds.
// *app.Checker satisfies it.
type Source interface {
	ToolActivity() map[string]int64
}

// Admission reports whether a Spark cluster may start now. Its error means
// it cannot tell, which is never a yes.
type Admission interface {
	SparkAdmission(ctx context.Context) (bool, error)
}

type activityJSON struct {
	Sessions map[string]int64 `json:"sessions"`
}

type admissionJSON struct {
	Allowed bool `json:"allowed"`
}

// NewHandler serves GET Path from src: 200 with
// {"sessions":{"<session id>":<unix seconds>}}, and GET AdmissionPath from
// adm: 200 with {"allowed":<bool>}, or 503 with no body when adm cannot
// tell. Any other method on either path gets 405 and any other path 404.
// Unlike a ServeMux GET pattern it refuses HEAD too, so each endpoint
// answers exactly one request shape.
func NewHandler(src Source, adm Admission) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path != Path && r.URL.Path != AdmissionPath:
			http.NotFound(w, r)
		case r.Method != http.MethodGet:
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		case r.URL.Path == AdmissionPath:
			writeAdmission(r.Context(), w, adm)
		default:
			writeActivity(w, src.ToolActivity())
		}
	})
}

// writeActivity writes sessions as the 200 body. A nil map is written as
// an empty object, so a reader never has to tell null from no sessions.
func writeActivity(w http.ResponseWriter, sessions map[string]int64) {
	if sessions == nil {
		sessions = map[string]int64{}
	}
	body, _ := json.Marshal(activityJSON{Sessions: sessions}) // a map of strings to ints always marshals
	writeJSON(w, body)
}

// writeAdmission writes adm's answer as the 200 body. When adm cannot tell
// it answers 503 without saying why: the agent refuses the start on any
// answer but a clear yes, and why the rule store could not be read is the
// gateway's to log, not the agent's to learn.
func writeAdmission(ctx context.Context, w http.ResponseWriter, adm Admission) {
	allowed, err := adm.SparkAdmission(ctx)
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	body, _ := json.Marshal(admissionJSON{Allowed: allowed}) // one bool always marshals
	writeJSON(w, body)
}

func writeJSON(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}
