// Package activityapi serves the agent what only the gateway knows: the
// record of tool session activity, which the agent stops a tool session
// that has been idle too long on, whether a Spark cluster may start, and
// the machine path's status, which the agent reports to the control plane.
// Only the gateway sees a tool session's requests, so only it can say when
// the last one was; only it reads the rule store, so only it can say
// whether any row or column rule exists; and only it holds the key it
// authenticates to the IdP with as each service account and sees each
// service account's requests.
//
// The endpoints have no authentication of their own: the NetworkPolicy
// admits the agent alone to their port. What they serve is session IDs and
// times, one boolean, the public half of the gateway's signing key, and
// each service account's client ID with the time and client IP of its last
// accepted request; never a subject, a path, a rule, a secret, a hash, a
// token, a private key or anything else about the requests or the rules.
package activityapi

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/allodium-co/contract/clusterspec"
)

// Path is the tool session activity's path. The agent's reader requests it.
const Path = "/v1/tool-activity"

// AdmissionPath is the Spark admission's path. The agent requests it before
// it starts a Spark cluster.
const AdmissionPath = "/v1/spark-admission"

// MachinePath is the machine path's status. The agent polls it to report
// the gateway's public keys and service accounts' last use.
const MachinePath = "/v1/machine-status"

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

// MachineStatus reports the machine path's state: the public key set the
// control plane registers on every service account's client, nil while the
// machine path is off, and when each service account was last used.
type MachineStatus interface {
	MachineStatus() (*clusterspec.JWKS, []clusterspec.ServiceAccountStatus)
}

// machineJSON is what the agent decodes with the same contract types. With
// no keys the field is left out, and the agent keeps reporting the last keys
// it read, so a gateway restart does not make the control plane's registered
// keys flap.
type machineJSON struct {
	Keys            *clusterspec.JWKS                  `json:"keys,omitempty"`
	ServiceAccounts []clusterspec.ServiceAccountStatus `json:"serviceAccounts"`
}

type activityJSON struct {
	Sessions map[string]int64 `json:"sessions"`
}

type admissionJSON struct {
	Allowed bool `json:"allowed"`
}

// NewHandler serves GET Path from src: 200 with
// {"sessions":{"<session id>":<unix seconds>}}; GET AdmissionPath from adm:
// 200 with {"allowed":<bool>}, or 503 with no body when adm cannot tell;
// and GET MachinePath from ms: 200 with
// {"keys":<JWKS>,"serviceAccounts":[<status>...]}, keys left out while the
// machine path is off. Any other method on any of them gets 405 and any
// other path 404. Unlike a ServeMux GET pattern it refuses HEAD too, so
// each endpoint answers exactly one request shape.
func NewHandler(src Source, adm Admission, ms MachineStatus) http.Handler {
	routes := map[string]http.HandlerFunc{
		Path:          func(w http.ResponseWriter, _ *http.Request) { writeActivity(w, src.ToolActivity()) },
		AdmissionPath: func(w http.ResponseWriter, r *http.Request) { writeAdmission(r.Context(), w, adm) },
		MachinePath:   func(w http.ResponseWriter, _ *http.Request) { writeMachine(w, ms) },
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route, ok := routes[r.URL.Path]
		switch {
		case !ok:
			http.NotFound(w, r)
		case r.Method != http.MethodGet:
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		default:
			route(w, r)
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

// writeMachine writes ms's status as the 200 body. No service accounts are
// written as an empty list, never null. A status that does not marshal,
// which only a last-use time outside years 0-9999 could cause, answers 500
// without a body rather than half a status.
func writeMachine(w http.ResponseWriter, ms MachineStatus) {
	keys, accounts := ms.MachineStatus()
	if accounts == nil {
		accounts = []clusterspec.ServiceAccountStatus{}
	}
	body, err := json.Marshal(machineJSON{Keys: keys, ServiceAccounts: accounts})
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	writeJSON(w, body)
}

func writeJSON(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}
