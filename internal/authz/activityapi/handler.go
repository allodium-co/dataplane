// Package activityapi serves the gateway's record of tool session activity
// to the agent, which stops a tool session that has been idle too long.
// Only the gateway sees a tool session's requests, so only it can say when
// the last one was.
//
// The endpoint has no authentication of its own: the NetworkPolicy admits
// the agent alone to its port. What it serves is session IDs and times,
// never a subject, a path or anything else about the requests.
package activityapi

import (
	"encoding/json"
	"net/http"
)

// Path is the one path served. The agent's reader requests it.
const Path = "/v1/tool-activity"

// Source returns, per tool session ID, the last activity in Unix seconds.
// *app.Checker satisfies it.
type Source interface {
	ToolActivity() map[string]int64
}

type activityJSON struct {
	Sessions map[string]int64 `json:"sessions"`
}

// NewHandler serves GET Path from src: 200 with
// {"sessions":{"<session id>":<unix seconds>}}. Any other method on Path
// gets 405 and any other path 404. Unlike a ServeMux GET pattern it
// refuses HEAD too, so the endpoint answers exactly one request shape.
func NewHandler(src Source) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path != Path:
			http.NotFound(w, r)
		case r.Method != http.MethodGet:
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}
