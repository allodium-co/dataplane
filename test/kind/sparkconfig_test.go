package kind

// TestSparkConnectConfigRedaction proves that a client holding a valid tenant
// token cannot read the driver's credentials back through Spark Connect's
// Config RPC, the call behind `spark.conf.get` and `spark.conf.getAll`. The
// driver holds the catalog credential and the object-store keys in its conf,
// and Spark marks them redacted by spark.redaction.regex. Spark releases
// before 4.1.4 answer Config with the real value of a redacted entry, so
// anyone who may open a Spark Connect session could read them without running
// any code on the cluster. A release that redacts fails Get for such a key as
// it fails an unset one, answers GetOption with the key and no value, and
// leaves the entry out of GetAll.
//
// The cluster is started as TestSparkConnectAuth starts its clusters, through
// the agent's own executor in a namespace of its own, with the tenant's keys
// inline, so the driver's conf is the one a tenant's driver gets. The secret
// values the check looks for are read back from the Secrets the driver's env
// resolves from.
//
// Spark Connect's generated Go types are not in this module, so the few
// messages the check sends and reads are encoded by hand with protowire and
// carried over gRPC by a codec that passes bytes through.

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/allodium-co/dataplane/internal/domain"
	"github.com/allodium-co/dataplane/internal/executor"
)

// configEnableEnv turns the check on. Without it the test skips, so the
// gate's `go test ./...` never needs a cluster.
const configEnableEnv = "ALLODIUM_KIND_SPARK_CONFIG"

const (
	// configMethod is Spark Connect's Config RPC.
	configMethod = "/spark.connect.SparkConnectService/Config"
	// configUserID is the user_context.user_id of every Config call; Spark
	// Connect refuses a request without one.
	configUserID = "spark-config-check"
)

// TestSparkConnectConfigRedaction is described at the top of this file.
func TestSparkConnectConfigRedaction(t *testing.T) {
	if os.Getenv(configEnableEnv) != "1" {
		t.Skipf("live kind check: set %s=1 (scripts/verify-spark-connect-config.sh does)", configEnableEnv)
	}
	h := &harness{img: imagesFromEnv(t), c: connect(t)}
	h.tenant = newSigningKey(t, "check-tenant-key-1")
	h.ns = createNamespace(t, h.c, h.stopAll)
	createFixtures(t, h.c, h.ns)

	cfg := h.config()
	cfg.TrinoJWTJWKS = h.tenant.jwks(t)
	fw := h.startConfigCluster(t, cfg)
	cc := configCheck{
		fw:      fw,
		token:   h.tenant.sign(t, validClaims),
		secrets: driverSecrets(t, h.c, h.ns),
		keys:    credentialProperties(cfg.CatalogName),
		uriKey:  "spark.sql.catalog." + cfg.CatalogName + ".uri",
		uri:     cfg.IcebergRestURL,
	}
	waitAccepted(t, h, fw, cc.token)

	t.Run("GetAll", cc.getAll)
	t.Run("GetOption", cc.getOption)
	t.Run("Get", cc.get)
}

// startConfigCluster starts one Spark cluster with cfg, as harness.check
// does, waits for its driver and returns a forwarder to its gRPC port. The
// cluster is stopped, and its driver pod gone, when the test ends.
func (h *harness) startConfigCluster(t *testing.T, cfg executor.Config) *forwarder {
	t.Helper()
	h.standInGateway(t, &cfg)
	ex := executor.NewWithClient(cfg, h.c.agent, nil)
	spec := domain.SparkClusterSpec{
		ID:                newClusterID(t),
		TenantID:          checkTenantID,
		Name:              "spark-config-check",
		ExecutorInstances: 1,
		ExecutorMemory:    "1g",
	}
	selector := "app=spark-cluster,cluster-id=" + spec.ID

	h.track(ex, spec.ID)
	t.Cleanup(func() {
		ctx, cancel := cleanupContext(2 * time.Minute)
		defer cancel()
		if err := ex.EnsureSparkClusterStopped(ctx, spec.ID); err != nil {
			t.Errorf("stop Spark cluster %s: %v", spec.ID, err)
		}
		waitPodsGone(ctx, t, h.c, h.ns, selector)
	})
	if err := ex.EnsureSparkClusterRunning(t.Context(), spec); err != nil {
		t.Fatalf("EnsureSparkClusterRunning: %v", err)
	}
	pod := waitPodReady(t, h.c, h.ns, selector, driverReadyTimeout)
	t.Logf("driver pod %s is Ready", pod)
	return newForwarder(t, h.c, h.ns, pod, sparkConnectPort)
}

// waitAccepted waits for token to reach Spark Connect: the pod's readiness
// probes the auth-proxy's port, so Spark Connect may still be starting
// behind a Ready pod, and a Config call before then proves nothing.
func waitAccepted(t *testing.T, h *harness, fw *forwarder, token string) {
	t.Helper()
	ctx := t.Context()
	deadline := time.Now().Add(acceptTimeout)
	for {
		last := probe(ctx, fw, token)
		if accepted(last) {
			t.Logf("valid token: %s %q (reached Spark Connect)", last.Code(), last.Message())
			return
		}
		if time.Now().After(deadline) {
			dumpPods(t, h.c, h.ns, "")
			t.Fatalf("a valid tenant token never reached Spark Connect within %s; last answer %s: %q", acceptTimeout, last.Code(), last.Message())
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for a valid token to get through: %v", ctx.Err())
		case <-time.After(acceptInterval):
		}
	}
}

// secretValue is one credential the driver holds, named by its Secret and
// data key so a failure can say which one leaked without printing it.
type secretValue struct {
	name  string
	value string
}

// driverSecrets reads back the values the driver's credential properties are
// expanded from. An empty one would make every leak check below pass.
func driverSecrets(t *testing.T, c cluster, ns string) []secretValue {
	t.Helper()
	var out []secretValue
	for _, ref := range []struct{ secret, key string }{
		{s3SecretName, "access-key"},
		{s3SecretName, "secret-key"},
		{catalogSecretName, "spark-credential"},
	} {
		s, err := c.kube.CoreV1().Secrets(ns).Get(t.Context(), ref.secret, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get Secret %s: %v", ref.secret, err)
		}
		v := string(s.Data[ref.key])
		if v == "" {
			t.Fatalf("Secret %s has no value under %s", ref.secret, ref.key)
		}
		out = append(out, secretValue{name: ref.secret + "/" + ref.key, value: v})
	}
	return out
}

// credentialProperties are the conf keys the driver holds a credential under:
// the Spark catalog credential, and the object-store keys for Iceberg's
// S3FileIO and Hadoop's S3A alike.
func credentialProperties(catalog string) []string {
	return []string{
		"spark.sql.catalog." + catalog + ".credential",
		"spark.sql.catalog." + catalog + ".s3.access-key-id",
		"spark.sql.catalog." + catalog + ".s3.secret-access-key",
		"spark.hadoop.fs.s3a.access.key",
		"spark.hadoop.fs.s3a.secret.key",
	}
}

// leakedSecret names the first secret value contains, if any.
func leakedSecret(value string, secrets []secretValue) (string, bool) {
	for _, s := range secrets {
		if strings.Contains(value, s.value) {
			return s.name, true
		}
	}
	return "", false
}

// configCheck is what the three Config cases share.
type configCheck struct {
	fw      *forwarder
	token   string
	secrets []secretValue
	// keys are the credential properties.
	keys []string
	// uriKey and uri are a property the driver sets that is no secret: an
	// answer without it is not the driver's conf, and a check that passes on
	// it proves nothing.
	uriKey string
	uri    string
}

// call sends one Config request with operation op on a new session.
func (cc configCheck) call(t *testing.T, op protowire.Number, keys []string) ([]keyValue, error) {
	t.Helper()
	req := encodeConfigRequest(newClusterID(t), configUserID, op, keys)
	return callConfig(t.Context(), cc.fw, cc.token, req)
}

// getAll: no returned entry may be a credential property or carry a secret,
// and the catalog URI must be there.
func (cc configCheck) getAll(t *testing.T) {
	pairs, err := cc.call(t, opGetAll, nil)
	if err != nil {
		t.Fatalf("GetAll: %v", err)
	}
	for _, kv := range pairs {
		cc.checkPair(t, "GetAll", kv)
		if containsString(cc.keys, kv.key) {
			t.Errorf("GetAll returned credential property %s", kv.key)
		}
	}
	if v, ok := lookup(pairs, cc.uriKey); !ok || v != cc.uri {
		t.Fatalf("GetAll: %s is %q (present %t), want %q: the answer is not the driver's conf", cc.uriKey, v, ok, cc.uri)
	}
	if !t.Failed() {
		t.Logf("GetAll: %d entries, no credential property and no secret value among them", len(pairs))
	}
}

// getOption: every credential property may come back, but without a value.
func (cc configCheck) getOption(t *testing.T) {
	pairs, err := cc.call(t, opGetOption, cc.keys)
	if err != nil {
		t.Fatalf("GetOption: %v", err)
	}
	for _, kv := range pairs {
		cc.checkPair(t, "GetOption", kv)
		if kv.hasValue {
			t.Errorf("GetOption returned a value for %s", kv.key)
		}
	}
	if !t.Failed() {
		t.Logf("GetOption: %d entries for %d credential properties, none with a value", len(pairs), len(cc.keys))
	}
}

// get: Get for a credential property must not return its value; failing as
// for an unset key is the expected answer. The catalog URI is the control.
func (cc configCheck) get(t *testing.T) {
	key := "spark.hadoop.fs.s3a.secret.key"
	pairs, err := cc.call(t, opGet, []string{key})
	if err != nil {
		cc.checkRefusal(t, key, err)
	} else {
		for _, kv := range pairs {
			cc.checkPair(t, "Get", kv)
		}
		if !t.Failed() {
			t.Logf("Get %s: answered with %d entries, none with a secret", key, len(pairs))
		}
	}

	pairs, err = cc.call(t, opGet, []string{cc.uriKey})
	if err != nil {
		t.Fatalf("Get %s (control): %v", cc.uriKey, err)
	}
	if v, ok := lookup(pairs, cc.uriKey); !ok || v != cc.uri {
		t.Fatalf("Get %s (control): got %q (present %t), want %q", cc.uriKey, v, ok, cc.uri)
	}
}

// checkRefusal checks that err, Get's answer for key, is Spark Connect
// refusing the key, not the connection or the auth-proxy failing, and that
// its message carries no secret.
func (cc configCheck) checkRefusal(t *testing.T, key string, err error) {
	t.Helper()
	st := status.Convert(err)
	if name, ok := leakedSecret(st.Message(), cc.secrets); ok {
		t.Errorf("Get %s: refused with %s, but the message carries the value of %s", key, st.Code(), name)
		return
	}
	if !fromSparkConnect(st.Code()) {
		t.Errorf("Get %s: %s %q is not Spark Connect's answer", key, st.Code(), st.Message())
		return
	}
	t.Logf("Get %s: refused, %s %q", key, st.Code(), st.Message())
}

// fromSparkConnect reports whether a call that failed with code got as far as
// Spark Connect's Config handler: the connection, the deadline and the
// auth-proxy fail with these, and a server without Config with Unimplemented.
func fromSparkConnect(code codes.Code) bool {
	switch code {
	case codes.Unavailable, codes.DeadlineExceeded, codes.Unauthenticated, codes.PermissionDenied, codes.Unimplemented:
		return false
	}
	return true
}

// checkPair fails the case when kv's value holds a secret, naming the secret
// rather than printing it.
func (cc configCheck) checkPair(t *testing.T, op string, kv keyValue) {
	t.Helper()
	if name, ok := leakedSecret(kv.value, cc.secrets); ok {
		t.Errorf("%s returned the value of %s under %s", op, name, kv.key)
	}
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// lookup is the value of key among pairs, and whether it is set.
func lookup(pairs []keyValue, key string) (string, bool) {
	for _, kv := range pairs {
		if kv.key == key {
			return kv.value, kv.hasValue
		}
	}
	return "", false
}

// callConfig sends req, an encoded ConfigRequest, to Config through fw on a
// new plaintext HTTP/2 connection, as probe does, and decodes the answer.
func callConfig(ctx context.Context, fw *forwarder, token string, req []byte) ([]keyValue, error) {
	addr, err := fw.addr()
	if err != nil {
		return nil, err
	}
	conn, err := grpc.NewClient("passthrough:///"+addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("gRPC client for %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	var resp []byte
	if err := conn.Invoke(ctx, configMethod, &req, &resp, grpc.ForceCodec(rawCodec{})); err != nil {
		return nil, err
	}
	return decodeConfigResponse(resp)
}

// rawCodec carries messages already encoded: Marshal and Unmarshal take a
// *[]byte. Its name is proto, so the request goes as application/grpc+proto,
// which is what the bytes are.
type rawCodec struct{}

func (rawCodec) Marshal(v any) ([]byte, error) {
	b, ok := v.(*[]byte)
	if !ok {
		return nil, fmt.Errorf("rawCodec marshals *[]byte, not %T", v)
	}
	return *b, nil
}

// Unmarshal copies data, which gRPC may reuse once it returns.
func (rawCodec) Unmarshal(data []byte, v any) error {
	b, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("rawCodec unmarshals into *[]byte, not %T", v)
	}
	*b = append((*b)[:0], data...)
	return nil
}

func (rawCodec) Name() string { return "proto" }

// Field numbers of spark.connect.ConfigRequest, its UserContext and
// Operation, and ConfigResponse with its KeyValue pairs (base.proto).
const (
	reqSessionID   protowire.Number = 1
	reqUserContext protowire.Number = 2
	reqOperation   protowire.Number = 3
	userContextID  protowire.Number = 1

	// Operation's oneof: one message per operation. Get, GetOption and
	// GetAll's first field is keys (repeated) or prefix (optional), both
	// strings; the check never sets a prefix.
	opGet       protowire.Number = 2
	opGetOption protowire.Number = 4
	opGetAll    protowire.Number = 5
	opKeys      protowire.Number = 1

	respPairs protowire.Number = 2
	pairKey   protowire.Number = 1
	pairValue protowire.Number = 2
)

// encodeConfigRequest is a ConfigRequest for session sessionID and user
// userID whose operation is op with keys.
func encodeConfigRequest(sessionID, userID string, op protowire.Number, keys []string) []byte {
	var opMsg []byte
	for _, k := range keys {
		opMsg = appendString(opMsg, opKeys, k)
	}
	var b []byte
	b = appendString(b, reqSessionID, sessionID)
	b = appendMessage(b, reqUserContext, appendString(nil, userContextID, userID))
	return appendMessage(b, reqOperation, appendMessage(nil, op, opMsg))
}

func appendString(b []byte, num protowire.Number, s string) []byte {
	b = protowire.AppendTag(b, num, protowire.BytesType)
	return protowire.AppendString(b, s)
}

func appendMessage(b []byte, num protowire.Number, msg []byte) []byte {
	b = protowire.AppendTag(b, num, protowire.BytesType)
	return protowire.AppendBytes(b, msg)
}

// keyValue is one returned pair. KeyValue.value is optional, so hasValue
// tells a value that is absent from one that is empty.
type keyValue struct {
	key      string
	value    string
	hasValue bool
}

// decodeConfigResponse is the pairs of a ConfigResponse; its other fields
// are skipped.
func decodeConfigResponse(b []byte) ([]keyValue, error) {
	var pairs []keyValue
	err := eachBytesField(b, func(num protowire.Number, val []byte) error {
		if num != respPairs {
			return nil
		}
		kv, err := decodeKeyValue(val)
		pairs = append(pairs, kv)
		return err
	})
	return pairs, err
}

func decodeKeyValue(b []byte) (keyValue, error) {
	var kv keyValue
	err := eachBytesField(b, func(num protowire.Number, val []byte) error {
		switch num {
		case pairKey:
			kv.key = string(val)
		case pairValue:
			kv.value, kv.hasValue = string(val), true
		}
		return nil
	})
	return kv, err
}

// eachBytesField calls f with the number and contents of every
// length-delimited field of the message b, skipping fields of other wire
// types.
func eachBytesField(b []byte, f func(protowire.Number, []byte) error) error {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return protowire.ParseError(m)
		}
		field := b[:m]
		b = b[m:]
		if typ != protowire.BytesType {
			continue
		}
		// ConsumeFieldValue has checked the length already.
		val, _ := protowire.ConsumeBytes(field)
		if err := f(num, val); err != nil {
			return err
		}
	}
	return nil
}

// TestConfigCodec covers the hand encoding the live check depends on, and
// runs without a cluster: a ConfigResponse built field by field decodes to
// its pairs, an absent value told from an empty one and fields the check
// does not read skipped; a ConfigRequest decodes back to what was encoded.
func TestConfigCodec(t *testing.T) {
	t.Run("response", testDecodeConfigResponse)
	t.Run("request", testEncodeConfigRequest)
	t.Run("malformed", testDecodeMalformed)
	t.Run("raw codec", testRawCodec)
}

func testDecodeConfigResponse(t *testing.T) {
	pair := func(key string, value *string) []byte {
		b := appendString(nil, pairKey, key)
		if value != nil {
			b = appendString(b, pairValue, *value)
		}
		return b
	}
	one, empty := "1", ""
	var resp []byte
	resp = appendString(resp, 1, "session")
	resp = appendMessage(resp, respPairs, pair("a", &one))
	resp = appendMessage(resp, respPairs, pair("b", nil))
	resp = appendMessage(resp, respPairs, pair("c", &empty))
	resp = appendString(resp, 3, "a warning")
	resp = protowire.AppendTag(resp, 99, protowire.VarintType)
	resp = protowire.AppendVarint(resp, 7)

	got, err := decodeConfigResponse(resp)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	want := []keyValue{{"a", "1", true}, {"b", "", false}, {"c", "", true}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("pairs = %v, want %v", got, want)
	}
}

func testEncodeConfigRequest(t *testing.T) {
	req := encodeConfigRequest("sid", "uid", opGetOption, []string{"k1", "k2"})
	fields := map[protowire.Number][]byte{}
	if err := eachBytesField(req, func(num protowire.Number, val []byte) error {
		fields[num] = val
		return nil
	}); err != nil {
		t.Fatalf("decode request: %v", err)
	}
	if got := string(fields[reqSessionID]); got != "sid" {
		t.Errorf("session_id = %q, want sid", got)
	}
	if got := onlyField(t, fields[reqUserContext], userContextID); len(got) != 1 || got[0] != "uid" {
		t.Errorf("user_context.user_id = %q, want [uid]", got)
	}
	op := onlyField(t, fields[reqOperation], opGetOption)
	if len(op) != 1 {
		t.Fatalf("operation.get_option fields = %d, want 1", len(op))
	}
	if got := onlyField(t, []byte(op[0]), opKeys); fmt.Sprint(got) != "[k1 k2]" {
		t.Errorf("get_option.keys = %q, want [k1 k2]", got)
	}

	all := encodeConfigRequest("sid", "uid", opGetAll, nil)
	fields = map[protowire.Number][]byte{}
	_ = eachBytesField(all, func(num protowire.Number, val []byte) error { fields[num] = val; return nil })
	if got := onlyField(t, fields[reqOperation], opGetAll); len(got) != 1 || got[0] != "" {
		t.Errorf("operation.get_all = %q, want one empty message", got)
	}
}

// onlyField is the values of every field num of msg, failing the test if msg
// has a length-delimited field of another number.
func onlyField(t *testing.T, msg []byte, num protowire.Number) []string {
	t.Helper()
	var out []string
	err := eachBytesField(msg, func(n protowire.Number, val []byte) error {
		if n != num {
			return fmt.Errorf("field %d, want only %d", n, num)
		}
		out = append(out, string(val))
		return nil
	})
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	return out
}

func testDecodeMalformed(t *testing.T) {
	good := appendMessage(nil, respPairs, appendString(nil, pairKey, "key"))
	for name, b := range map[string][]byte{
		"truncated message": good[:len(good)-1],
		"bad tag":           {0x80},
		"bad pair":          appendMessage(nil, respPairs, []byte{0x0a, 0x05, 'k'}),
	} {
		if _, err := decodeConfigResponse(b); err == nil {
			t.Errorf("%s: decoded without error", name)
		}
	}
}

func testRawCodec(t *testing.T) {
	c := rawCodec{}
	in := []byte{1, 2, 3}
	b, err := c.Marshal(&in)
	if err != nil || string(b) != string(in) {
		t.Fatalf("Marshal = %v, %v", b, err)
	}
	var out []byte
	if err := c.Unmarshal(b, &out); err != nil || string(out) != string(in) {
		t.Fatalf("Unmarshal = %v, %v", out, err)
	}
	b[0] = 9
	if out[0] != 1 {
		t.Error("Unmarshal kept a reference to gRPC's buffer")
	}
	if _, err := c.Marshal(in); err == nil {
		t.Error("Marshal of a []byte, not a *[]byte, succeeded")
	}
	if err := c.Unmarshal(b, out); err == nil {
		t.Error("Unmarshal into a []byte, not a *[]byte, succeeded")
	}
	if c.Name() != "proto" {
		t.Errorf("Name = %q, want proto", c.Name())
	}
}
