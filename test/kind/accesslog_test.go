package kind

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// accessLogFields are the only keys an auth-proxy access-log line may have:
// the request's outcome and timing, the caller's preferred_username and sub,
// and the login-provenance claims. Any other key is a claim, a header or the
// token the log must not carry.
var accessLogFields = []string{
	"start_time", "response_code", "response_flags", "duration_ms",
	"preferred_username", "sub", "idp_alias", "amr",
}

// accessLogTimeout is how long the check waits for the caller's line: Envoy
// flushes its stdout access log on an interval, not per request.
const accessLogTimeout = 30 * time.Second

// checkAccessLogNamesCaller is the check that the driver's auth-proxy
// records who called: after probeAll's valid requests its access log holds a
// line naming the token's preferred_username and sub. Spark Connect takes
// its user_id from the client, which chooses it freely, so this line is the
// only truthful record of who used the cluster. No line may carry a token
// or a key outside accessLogFields.
//
// A token is recognised by its header segment, which is the same for every
// token the tenant's key signs (the same alg, kid and typ, marshalled in key
// order); the claims and signature differ from one probe to the next, since
// each token is stamped with the time it was signed.
func (h *harness) checkAccessLogNamesCaller(t *testing.T, pod string) {
	valid := h.tenant.sign(t, validClaims)
	tokenHeader, _, ok := strings.Cut(valid, ".")
	if !ok {
		t.Fatalf("signed token %q is not a compact JWT", valid)
	}

	var raw string
	var lines []map[string]any
	var bad []string
	deadline := time.Now().Add(accessLogTimeout)
	for {
		raw = h.authProxyLog(t, pod)
		lines, bad = accessLogLines(t, raw)
		if namesCaller(lines) || time.Now().After(deadline) {
			break
		}
		time.Sleep(acceptInterval)
	}
	if strings.Contains(raw, tokenHeader) || strings.Contains(raw, "Bearer ") {
		t.Errorf("the auth-proxy logged a caller's token")
	}
	for _, b := range bad {
		t.Errorf("auth-proxy line is not a JSON access-log entry: %s", b)
	}
	for _, l := range lines {
		for k := range l {
			if !slices.Contains(accessLogFields, k) {
				t.Errorf("access-log line has field %q, which is not one the auth-proxy may log: %v", k, l)
			}
		}
	}
	if !namesCaller(lines) {
		t.Fatalf("no access-log line names the caller (preferred_username %q, sub %q) within %s; lines: %v", checkUsername, checkSubject, accessLogTimeout, lines)
	}
	t.Logf("access log names the caller: preferred_username %q, sub %q", checkUsername, checkSubject)
}

// authProxyLog is everything the driver's auth-proxy container has logged.
func (h *harness) authProxyLog(t *testing.T, pod string) string {
	t.Helper()
	opts := &corev1.PodLogOptions{Container: authProxyContainer}
	out, err := h.c.kube.CoreV1().Pods(h.ns).GetLogs(pod, opts).DoRaw(t.Context())
	if err != nil {
		t.Fatalf("read the auth-proxy's log in %s: %v", pod, err)
	}
	return string(out)
}

// accessLogLines are the access-log lines in an auth-proxy log, the ones
// that open a JSON object, and those of them that do not parse. Envoy's own
// diagnostics are bracketed text.
func accessLogLines(t *testing.T, raw string) (lines []map[string]any, bad []string) {
	t.Helper()
	sc := bufio.NewScanner(strings.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 || b[0] != '{' {
			continue
		}
		var l map[string]any
		if err := json.Unmarshal(b, &l); err != nil {
			bad = append(bad, fmt.Sprintf("%v: %s", err, b))
			continue
		}
		lines = append(lines, l)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan the auth-proxy's log: %v", err)
	}
	return lines, bad
}

// namesCaller reports whether a line names the check's caller.
func namesCaller(lines []map[string]any) bool {
	return slices.ContainsFunc(lines, func(l map[string]any) bool {
		return fmt.Sprint(l["preferred_username"]) == checkUsername && fmt.Sprint(l["sub"]) == checkSubject
	})
}
