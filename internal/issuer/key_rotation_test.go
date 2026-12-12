package issuer

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/signing"
)

type memSecretStore struct {
	mu               sync.Mutex
	secrets          map[string]SecretRecord
	rev              int
	failNextUpdateAs error
	failNextCreateAs error
}

func newMemSecretStore() *memSecretStore {
	return &memSecretStore{secrets: map[string]SecretRecord{}}
}

func memSecretKey(ns, name string) string { return ns + "/" + name }

func (s *memSecretStore) GetSecret(_ context.Context, namespace, name string) (SecretRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.secrets[memSecretKey(namespace, name)]
	if !ok {
		return SecretRecord{}, ErrSecretNotFound
	}
	return cloneSecretRecord(rec), nil
}

func (s *memSecretStore) CreateSecret(_ context.Context, rec SecretRecord) (SecretRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failNextCreateAs != nil {
		err := s.failNextCreateAs
		s.failNextCreateAs = nil
		return SecretRecord{}, err
	}
	key := memSecretKey(rec.Namespace, rec.Name)
	if _, exists := s.secrets[key]; exists {
		return SecretRecord{}, ErrSecretConflict
	}
	s.rev++
	stored := cloneSecretRecord(rec)
	stored.ResourceVersion = strconv.Itoa(s.rev)
	s.secrets[key] = stored
	return cloneSecretRecord(stored), nil
}

func (s *memSecretStore) UpdateSecret(_ context.Context, rec SecretRecord) (SecretRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failNextUpdateAs != nil {
		err := s.failNextUpdateAs
		s.failNextUpdateAs = nil
		return SecretRecord{}, err
	}
	key := memSecretKey(rec.Namespace, rec.Name)
	cur, ok := s.secrets[key]
	if !ok {
		return SecretRecord{}, ErrSecretNotFound
	}
	if rec.ResourceVersion != cur.ResourceVersion {
		return SecretRecord{}, ErrSecretConflict
	}
	s.rev++
	stored := cloneSecretRecord(rec)
	stored.ResourceVersion = strconv.Itoa(s.rev)
	s.secrets[key] = stored
	return cloneSecretRecord(stored), nil
}

func cloneSecretRecord(rec SecretRecord) SecretRecord {
	out := rec
	out.Data = cloneSecretData(rec.Data)
	return out
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock(t time.Time) *testClock {
	return &testClock{now: t.UTC()}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func mustWriteDirFromSecret(t *testing.T, dir string, data map[string][]byte) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range data {
		if err := os.WriteFile(filepath.Join(dir, k), v, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSigningKeyManagerEnsureFreshAndIdempotent(t *testing.T) {
	store := newMemSecretStore()
	clk := newTestClock(time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC))
	var logBuf bytes.Buffer
	mgr, err := NewSigningKeyManager(store, SigningKeyManagerConfig{
		Namespace:   "tenant-a-issuer",
		SecretName:  DefaultSigningKeySecretName,
		AdoptSecret: LegacySigningKeySecretName,
		Now:         clk.Now,
		Logger:      slog.New(slog.NewJSONHandler(&logBuf, nil)),
	})
	if err != nil {
		t.Fatalf("NewSigningKeyManager: %v", err)
	}

	res, err := mgr.Ensure(t.Context())
	if err != nil {
		t.Fatalf("Ensure fresh: %v", err)
	}
	if res.Action != string(RotationStepInit) || !res.Changed || res.State.Phase != RotationPhaseIdle || res.State.ActiveKID == "" {
		t.Fatalf("unexpected fresh Ensure result: %+v", res)
	}
	if !strings.Contains(logBuf.String(), `"step":"init"`) || !strings.Contains(logBuf.String(), res.State.ActiveKID) {
		t.Fatalf("missing init audit log: %s", logBuf.String())
	}

	clk.Advance(time.Hour)
	again, err := mgr.Ensure(t.Context())
	if err != nil {
		t.Fatalf("Ensure rerun: %v", err)
	}
	if again.Action != "noop" || again.Changed || again.State.ActiveKID != res.State.ActiveKID {
		t.Fatalf("Ensure rerun changed key: %+v", again)
	}
}

func TestSigningKeyManagerAdoptsLegacyHelmSecretVerbatim(t *testing.T) {
	store := newMemSecretStore()
	legacyKey, err := signing.GenerateP256Key()
	if err != nil {
		t.Fatal(err)
	}
	legacyPriv, err := legacyKey.MarshalPrivatePEM()
	if err != nil {
		t.Fatal(err)
	}
	extraKey, err := signing.GenerateP256Key()
	if err != nil {
		t.Fatal(err)
	}
	extraPub, err := extraKey.MarshalPublicPEM()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateSecret(t.Context(), SecretRecord{
		Name:      LegacySigningKeySecretName,
		Namespace: "tenant-a-issuer",
		Data: map[string][]byte{
			signing.DefaultActiveKeyFile: legacyPriv,
			"overlap.pub.pem":            extraPub,
			"unrelated.txt":              []byte("ignored"),
		},
	}); err != nil {
		t.Fatal(err)
	}

	clk := newTestClock(time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC))
	mgr, err := NewSigningKeyManager(store, SigningKeyManagerConfig{
		Namespace:   "tenant-a-issuer",
		SecretName:  DefaultSigningKeySecretName,
		AdoptSecret: LegacySigningKeySecretName,
		Now:         clk.Now,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := mgr.Ensure(t.Context())
	if err != nil {
		t.Fatalf("Ensure adopt: %v", err)
	}
	if res.Action != string(RotationStepAdopt) || !res.Changed || res.State.ActiveKID != legacyKey.KeyID() {
		t.Fatalf("unexpected adopt result: %+v", res)
	}
	adopted, err := store.GetSecret(t.Context(), "tenant-a-issuer", DefaultSigningKeySecretName)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(adopted.Data[signing.DefaultActiveKeyFile], legacyPriv) {
		t.Fatalf("adopted active.pem does not match legacy key verbatim")
	}
	if !bytes.Equal(adopted.Data["overlap.pub.pem"], extraPub) {
		t.Fatalf("adopted overlap.pub.pem missing or modified")
	}
	if _, hasUnrelated := adopted.Data["unrelated.txt"]; hasUnrelated {
		t.Fatalf("unrelated key copied during adoption")
	}
	if res.State.StepCounts[string(RotationStepAdopt)] != 1 {
		t.Fatalf("adopt count = %d, want 1", res.State.StepCounts[string(RotationStepAdopt)])
	}

	rerun, err := mgr.Ensure(t.Context())
	if err != nil || rerun.Changed || rerun.State.ActiveKID != legacyKey.KeyID() {
		t.Fatalf("rerun after adopt = (%+v, %v), want unchanged noop", rerun, err)
	}
}

func TestSigningKeyManagerFullRotationProcedureAndIdempotency(t *testing.T) {
	store := newMemSecretStore()
	clk := newTestClock(time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC))
	var logs bytes.Buffer
	mgr, err := NewSigningKeyManager(store, SigningKeyManagerConfig{
		Namespace:  "tenant-a-issuer",
		SecretName: DefaultSigningKeySecretName,
		Now:        clk.Now,
		Logger:     slog.New(slog.NewJSONHandler(&logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	initRes, err := mgr.Ensure(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	k1 := initRes.State.ActiveKID

	if _, err := mgr.Switch(t.Context(), DefaultRetireWait, false); err == nil {
		t.Fatal("Switch from idle must fail")
	}

	pubRes, err := mgr.Publish(t.Context(), DefaultPublishWait)
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if !pubRes.Changed || pubRes.State.Phase != RotationPhaseStaged || pubRes.State.ActiveKID != k1 || pubRes.State.NextKID == "" || pubRes.State.NextKID == k1 {
		t.Fatalf("unexpected publish result: %+v", pubRes)
	}
	k2 := pubRes.State.NextKID

	pubRerun, err := mgr.Publish(t.Context(), DefaultPublishWait)
	if err != nil || pubRerun.Changed || pubRerun.State.NextKID != k2 {
		t.Fatalf("Publish rerun = (%+v, %v), want noop keeping %s", pubRerun, err, k2)
	}

	if _, err := mgr.Retire(t.Context(), false); err == nil {
		t.Fatal("Retire from staged must fail")
	}

	clk.Advance(10 * time.Minute)
	var waitErr *WaitNotElapsedError
	if _, err := mgr.Switch(t.Context(), DefaultRetireWait, false); !errors.As(err, &waitErr) || waitErr.Step != RotationStepSwitch {
		t.Fatalf("early Switch err = %v, want WaitNotElapsedError for switch", err)
	}

	clk.Advance(10 * time.Minute)
	swRes, err := mgr.Switch(t.Context(), DefaultRetireWait, false)
	if err != nil {
		t.Fatalf("Switch: %v", err)
	}
	if !swRes.Changed || swRes.State.Phase != RotationPhaseSwitched || swRes.State.ActiveKID != k2 || swRes.State.PreviousKID != k1 {
		t.Fatalf("unexpected switch result: %+v", swRes)
	}
	secAfterSwitch, err := store.GetSecret(t.Context(), "tenant-a-issuer", DefaultSigningKeySecretName)
	if err != nil {
		t.Fatal(err)
	}
	if _, hasNextPriv := secAfterSwitch.Data[NextPrivateKeyFile]; hasNextPriv {
		t.Fatal("next.pem must be deleted after switch")
	}
	if _, hasNextPub := secAfterSwitch.Data[NextPublicKeyFile]; hasNextPub {
		t.Fatal("next.pub.pem must be deleted after switch")
	}
	if _, hasPrevPub := secAfterSwitch.Data[PreviousPublicKeyFile]; !hasPrevPub {
		t.Fatal("previous.pub.pem must exist after switch")
	}

	swRerun, err := mgr.Switch(t.Context(), DefaultRetireWait, false)
	if err != nil || swRerun.Changed || swRerun.State.ActiveKID != k2 {
		t.Fatalf("Switch rerun = (%+v, %v), want noop", swRerun, err)
	}

	if _, err := mgr.Publish(t.Context(), DefaultPublishWait); err == nil {
		t.Fatal("Publish while switched must fail before retire")
	}

	clk.Advance(30 * time.Minute)
	if _, err := mgr.Retire(t.Context(), false); !errors.As(err, &waitErr) || waitErr.Step != RotationStepRetire {
		t.Fatalf("early Retire err = %v, want WaitNotElapsedError for retire", err)
	}

	clk.Advance(45 * time.Minute)
	retRes, err := mgr.Retire(t.Context(), false)
	if err != nil {
		t.Fatalf("Retire: %v", err)
	}
	if !retRes.Changed || retRes.State.Phase != RotationPhaseIdle || retRes.State.ActiveKID != k2 || retRes.RetiredKID != k1 {
		t.Fatalf("unexpected retire result: %+v", retRes)
	}
	secAfterRetire, err := store.GetSecret(t.Context(), "tenant-a-issuer", DefaultSigningKeySecretName)
	if err != nil {
		t.Fatal(err)
	}
	if _, hasPrevPub := secAfterRetire.Data[PreviousPublicKeyFile]; hasPrevPub {
		t.Fatal("previous.pub.pem must be removed after retire")
	}

	retRerun, err := mgr.Retire(t.Context(), false)
	if err != nil || retRerun.Changed {
		t.Fatalf("Retire rerun = (%+v, %v), want noop", retRerun, err)
	}

	dir := t.TempDir()
	mustWriteDirFromSecret(t, dir, secAfterRetire.Data)
	ring, err := signing.LoadFileKeyRing(dir, signing.DefaultActiveKeyFile, nil)
	if err != nil {
		t.Fatalf("LoadFileKeyRing after retire: %v", err)
	}
	if ring.KeyID() != k2 || len(ring.PublicJWKS().Keys) != 1 {
		t.Fatalf("ring after retire: active=%s keys=%d, want active=%s keys=1", ring.KeyID(), len(ring.PublicJWKS().Keys), k2)
	}
}

func TestSigningKeyManagerCrashRecoveryAndIntermediateStates(t *testing.T) {
	store := newMemSecretStore()
	clk := newTestClock(time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC))
	mgr, err := NewSigningKeyManager(store, SigningKeyManagerConfig{
		Namespace:  "tenant-a-issuer",
		SecretName: DefaultSigningKeySecretName,
		Now:        clk.Now,
		Sleep: func(ctx context.Context, d time.Duration) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			clk.Advance(d)
			return nil
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := mgr.Ensure(t.Context()); err != nil {
		t.Fatal(err)
	}

	pubRes, err := mgr.Publish(t.Context(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	sec, err := store.GetSecret(t.Context(), "tenant-a-issuer", DefaultSigningKeySecretName)
	if err != nil {
		t.Fatal(err)
	}
	delete(sec.Data, NextPublicKeyFile)
	if _, err := store.UpdateSecret(t.Context(), sec); err != nil {
		t.Fatal(err)
	}
	repaired, err := mgr.Publish(t.Context(), 5*time.Minute)
	if err != nil || !repaired.Changed || repaired.State.NextKID != pubRes.State.NextKID {
		t.Fatalf("Publish repair = (%+v, %v), want repaired next.pub.pem for %s", repaired, err, pubRes.State.NextKID)
	}

	cancelCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := mgr.Run(cancelCtx, KeyRotationOptions{PublishWait: 5 * time.Minute, RetireWait: 10 * time.Minute}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Run = %v, want context.Canceled", err)
	}

	resumed, err := mgr.Run(t.Context(), KeyRotationOptions{PublishWait: 5 * time.Minute, RetireWait: 10 * time.Minute})
	if err != nil {
		t.Fatalf("resumed Run from staged: %v", err)
	}
	if resumed.State.Phase != RotationPhaseIdle || resumed.State.ActiveKID != pubRes.State.NextKID {
		t.Fatalf("unexpected resumed Run result: %+v", resumed)
	}

	sec, err = store.GetSecret(t.Context(), "tenant-a-issuer", DefaultSigningKeySecretName)
	if err != nil {
		t.Fatal(err)
	}
	sec.Data[PreviousPublicKeyFile] = []byte("stray")
	if _, err := store.UpdateSecret(t.Context(), sec); err != nil {
		t.Fatal(err)
	}
	cleaned, err := mgr.Retire(t.Context(), false)
	if err != nil || !cleaned.Changed {
		t.Fatalf("Retire stray cleanup = (%+v, %v), want changed=true", cleaned, err)
	}
}

func TestSigningKeyManagerAdvanceScheduleAndConflictRetry(t *testing.T) {
	store := newMemSecretStore()
	clk := newTestClock(time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC))
	mgr, err := NewSigningKeyManager(store, SigningKeyManagerConfig{
		Namespace:  "tenant-a-issuer",
		SecretName: DefaultSigningKeySecretName,
		Now:        clk.Now,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := mgr.Ensure(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	opts := KeyRotationOptions{
		MaxKeyAge:   24 * time.Hour,
		PublishWait: 20 * time.Minute,
		RetireWait:  75 * time.Minute,
	}

	r, err := mgr.Advance(t.Context(), opts)
	if err != nil || r.Action != "noop" || r.Changed {
		t.Fatalf("fresh key Advance = (%+v, %v), want noop", r, err)
	}

	clk.Advance(24 * time.Hour)
	store.failNextUpdateAs = ErrSecretConflict
	r, err = mgr.Advance(t.Context(), opts)
	if err != nil || r.Action != string(RotationStepPublish) || !r.Changed {
		t.Fatalf("aged key Advance after conflict = (%+v, %v), want publish", r, err)
	}
	k2 := r.State.NextKID

	clk.Advance(10 * time.Minute)
	r, err = mgr.Advance(t.Context(), opts)
	if err != nil || r.Action != "waiting" || r.Changed {
		t.Fatalf("mid-publish Advance = (%+v, %v), want waiting", r, err)
	}

	clk.Advance(10 * time.Minute)
	r, err = mgr.Advance(t.Context(), opts)
	if err != nil || r.Action != string(RotationStepSwitch) || !r.Changed || r.State.ActiveKID != k2 {
		t.Fatalf("ready-to-switch Advance = (%+v, %v), want switch to %s", r, err, k2)
	}

	clk.Advance(30 * time.Minute)
	r, err = mgr.Advance(t.Context(), opts)
	if err != nil || r.Action != "waiting" || r.Changed {
		t.Fatalf("mid-retire Advance = (%+v, %v), want waiting", r, err)
	}

	clk.Advance(45 * time.Minute)
	r, err = mgr.Advance(t.Context(), opts)
	if err != nil || r.Action != string(RotationStepRetire) || !r.Changed || r.RetiredKID != initRes.State.ActiveKID {
		t.Fatalf("ready-to-retire Advance = (%+v, %v), want retire %s", r, err, initRes.State.ActiveKID)
	}
}

func TestRotationStateObserverAndMetrics(t *testing.T) {
	dir := t.TempDir()
	var observed []KeyRotationState
	obs, initial, err := LoadRotationStateObserver(dir, func(s KeyRotationState) {
		observed = append(observed, s)
	})
	if err != nil {
		t.Fatalf("LoadRotationStateObserver empty dir: %v", err)
	}
	if initial != nil {
		t.Fatalf("expected nil initial state when rotation.json absent, got %+v", initial)
	}
	if changed, err := obs.Reload(); err != nil || changed {
		t.Fatalf("Reload without rotation.json = (%v, %v), want (false, nil)", changed, err)
	}

	ts := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	state := KeyRotationState{
		Phase:       RotationPhaseStaged,
		ActiveKID:   "kid-1",
		ActiveSince: ts.Format(time.RFC3339),
		NextKID:     "kid-2",
		StagedAt:    ts.Add(time.Minute).Format(time.RFC3339),
		LastStep:    RotationStepPublish,
		LastStepAt:  ts.Add(time.Minute).Format(time.RFC3339),
		StepCounts: map[string]uint64{
			string(RotationStepInit):    1,
			string(RotationStepPublish): 1,
		},
	}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, RotationStateFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if changed, err := obs.Reload(); err != nil || !changed {
		t.Fatalf("Reload after write = (%v, %v), want (true, nil)", changed, err)
	}
	if len(observed) != 1 || observed[0].Phase != RotationPhaseStaged {
		t.Fatalf("observed = %+v", observed)
	}
	if changed, err := obs.Reload(); err != nil || changed {
		t.Fatalf("unchanged Reload = (%v, %v), want (false, nil)", changed, err)
	}

	m := NewMetrics(2)
	m.RecordRotationState(state)
	var prom bytes.Buffer
	m.WritePrometheus(&prom)
	out := prom.String()
	for _, want := range []string{
		`allodium_issuer_key_rotation_steps_total{step="init"} 1`,
		`allodium_issuer_key_rotation_steps_total{step="publish"} 1`,
		`allodium_issuer_key_rotation_phase{phase="idle"} 0`,
		`allodium_issuer_key_rotation_phase{phase="staged"} 1`,
		`allodium_issuer_key_rotation_phase{phase="switched"} 0`,
		`allodium_issuer_key_rotation_active_key_since_timestamp_seconds ` + strconv.FormatInt(ts.Unix(), 10),
		`allodium_issuer_key_rotation_step_timestamp_seconds{step="publish"} ` + strconv.FormatInt(ts.Add(time.Minute).Unix(), 10),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics missing %q:\n%s", want, out)
		}
	}
}

func TestRotateKeyCLIAndKubeSecretsClient(t *testing.T) {
	store := newMemSecretStore()
	if code := runInitSigningKeyWithStore(t.Context(), store, SigningKeyManagerConfig{
		Namespace:  "tenant-a-issuer",
		SecretName: DefaultSigningKeySecretName,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}); code != 0 {
		t.Fatalf("runInitSigningKeyWithStore = %d, want 0", code)
	}

	env := map[string]string{
		"ISSUER_NAMESPACE":           "tenant-a-issuer",
		"ISSUER_SIGNING_KEY_SECRET":  DefaultSigningKeySecretName,
		"ISSUER_SIGNING_KEY_MANAGED": "true",
	}
	getenv := func(k string) string { return env[k] }
	builder := func(_ func(string) string, _, _ string) (SecretStore, error) { return store, nil }

	var stdout, stderr bytes.Buffer
	if code := runRotateKeyCLIWithBuilder(t.Context(), []string{"status"}, getenv, &stdout, &stderr, builder); code != 0 {
		t.Fatalf("rotate-key status = %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"phase": "idle"`) {
		t.Fatalf("unexpected status output: %s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runRotateKeyCLIWithBuilder(t.Context(), []string{"publish", "--publish-wait", "0s"}, getenv, &stdout, &stderr, builder); code != 0 {
		t.Fatalf("rotate-key publish = %d, stderr=%s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runRotateKeyCLIWithBuilder(t.Context(), []string{"switch", "--retire-wait", "0s"}, getenv, &stdout, &stderr, builder); code != 0 {
		t.Fatalf("rotate-key switch = %d, stderr=%s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runRotateKeyCLIWithBuilder(t.Context(), []string{"retire"}, getenv, &stdout, &stderr, builder); code != 0 {
		t.Fatalf("rotate-key retire = %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"action": "retire"`) {
		t.Fatalf("unexpected retire output: %s", stdout.String())
	}

	env["ISSUER_SIGNING_KEY_MANAGED"] = "false"
	stdout.Reset()
	stderr.Reset()
	if code := runRotateKeyCLIWithBuilder(t.Context(), []string{"publish"}, getenv, &stdout, &stderr, builder); code != 2 {
		t.Fatalf("external secret rotate-key = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "externally managed") {
		t.Fatalf("expected external-managed message, got: %s", stderr.String())
	}

	testKubeSecretsClientCRUD(t)
}

func testKubeSecretsClientCRUD(t *testing.T) {
	t.Helper()
	var mu sync.Mutex
	stored := map[string]k8sSecretObject{}
	rev := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			sec, ok := stored[r.URL.Path]
			if !ok {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(sec)
		case http.MethodPost:
			var sec k8sSecretObject
			if err := json.NewDecoder(r.Body).Decode(&sec); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			key := r.URL.Path + "/" + sec.Metadata.Name
			if _, exists := stored[key]; exists {
				http.Error(w, "conflict", http.StatusConflict)
				return
			}
			rev++
			sec.Metadata.ResourceVersion = strconv.Itoa(rev)
			stored[key] = sec
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(sec)
		case http.MethodPut:
			var sec k8sSecretObject
			if err := json.NewDecoder(r.Body).Decode(&sec); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			cur, ok := stored[r.URL.Path]
			if !ok {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			if sec.Metadata.ResourceVersion != cur.Metadata.ResourceVersion {
				http.Error(w, "conflict", http.StatusConflict)
				return
			}
			rev++
			sec.Metadata.ResourceVersion = strconv.Itoa(rev)
			stored[r.URL.Path] = sec
			_ = json.NewEncoder(w).Encode(sec)
		default:
			http.Error(w, "method", http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)

	tokFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokFile, []byte("test-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := NewKubeSecretsClient(KubeSecretsConfig{
		APIServer:  srv.URL,
		TokenFile:  tokFile,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewKubeSecretsClient: %v", err)
	}

	if _, err := client.GetSecret(t.Context(), "ns1", "s1"); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("GetSecret missing = %v, want ErrSecretNotFound", err)
	}
	created, err := client.CreateSecret(t.Context(), SecretRecord{
		Namespace: "ns1",
		Name:      "s1",
		Data:      map[string][]byte{"k": []byte("v1")},
	})
	if err != nil || created.ResourceVersion == "" {
		t.Fatalf("CreateSecret = (%+v, %v)", created, err)
	}
	if _, err := client.CreateSecret(t.Context(), SecretRecord{Namespace: "ns1", Name: "s1"}); !errors.Is(err, ErrSecretConflict) {
		t.Fatalf("duplicate CreateSecret = %v, want ErrSecretConflict", err)
	}
	created.Data["k"] = []byte("v2")
	updated, err := client.UpdateSecret(t.Context(), created)
	if err != nil || string(updated.Data["k"]) != "v2" {
		t.Fatalf("UpdateSecret = (%+v, %v)", updated, err)
	}
	if _, err := client.UpdateSecret(t.Context(), created); !errors.Is(err, ErrSecretConflict) {
		t.Fatalf("stale UpdateSecret = %v, want ErrSecretConflict", err)
	}
	fetched, err := client.GetSecret(t.Context(), "ns1", "s1")
	if err != nil || string(fetched.Data["k"]) != "v2" || base64.StdEncoding.EncodeToString(fetched.Data["k"]) == "" {
		t.Fatalf("GetSecret updated = (%+v, %v)", fetched, err)
	}
}

func TestRotationHelpersEdgeCases(t *testing.T) {
	if err := sleepWithContext(t.Context(), 0); err != nil {
		t.Fatalf("sleepWithContext(0) = %v", err)
	}
	if err := sleepWithContext(t.Context(), time.Millisecond); err != nil {
		t.Fatalf("sleepWithContext(1ms) = %v", err)
	}
	cctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := sleepWithContext(cctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled sleepWithContext = %v, want context.Canceled", err)
	}

	m := NewMetrics(1)
	ts := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	for i, step := range []KeyRotationStep{
		RotationStepInit,
		RotationStepAdopt,
		RotationStepPublish,
		RotationStepSwitch,
		RotationStepRetire,
	} {
		stepTS := ts.Add(time.Duration(i+1) * time.Minute)
		m.RecordRotationState(KeyRotationState{
			Phase:      RotationPhaseSwitched,
			LastStep:   step,
			LastStepAt: stepTS.Format(time.RFC3339),
			SwitchedAt: stepTS.Format(time.RFC3339),
			RetiredAt:  stepTS.Format(time.RFC3339),
			StepCounts: map[string]uint64{string(step): 1},
		})
	}
	m.RecordRotationState(KeyRotationState{Phase: RotationPhaseIdle, LastStep: RotationStepInit, LastStepAt: "not-a-time"})
	var prom bytes.Buffer
	m.WritePrometheus(&prom)
	for _, want := range []string{
		`allodium_issuer_key_rotation_step_timestamp_seconds{step="init"} `,
		`allodium_issuer_key_rotation_step_timestamp_seconds{step="adopt"} `,
		`allodium_issuer_key_rotation_step_timestamp_seconds{step="switch"} `,
		`allodium_issuer_key_rotation_step_timestamp_seconds{step="retire"} `,
	} {
		if !strings.Contains(prom.String(), want) {
			t.Errorf("metrics missing %q:\n%s", want, prom.String())
		}
	}

	store := newMemSecretStore()
	k, err := signing.GenerateP256Key()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := k.MarshalPrivatePEM()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateSecret(t.Context(), SecretRecord{
		Namespace: "ns1",
		Name:      DefaultSigningKeySecretName,
		Data:      map[string][]byte{signing.DefaultActiveKeyFile: priv},
	}); err != nil {
		t.Fatal(err)
	}
	mgr, err := NewSigningKeyManager(store, SigningKeyManagerConfig{
		Namespace: "ns1",
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	recRes, err := mgr.Ensure(t.Context())
	if err != nil || !recRes.Changed || recRes.State.ActiveKID != k.KeyID() {
		t.Fatalf("reconcile existing secret without rotation.json = (%+v, %v)", recRes, err)
	}

	if code := InitSigningKeyMain(t.Context(), []string{"--unknown-flag"}, func(string) string { return "" }); code != 2 {
		t.Fatalf("InitSigningKeyMain bad flag = %d, want 2", code)
	}
	if code := InitSigningKeyMain(t.Context(), []string{"--namespace", "ns1"}, func(string) string { return "" }); code != 1 {
		t.Fatalf("InitSigningKeyMain missing kube env = %d, want 1", code)
	}

	var stdout, stderr bytes.Buffer
	getenv := func(k string) string {
		if k == "ISSUER_NAMESPACE" {
			return "ns1"
		}
		return ""
	}
	builder := func(_ func(string) string, _, _ string) (SecretStore, error) { return store, nil }
	if code := runRotateKeyCLIWithBuilder(t.Context(), []string{"advance", "--max-age", "24h"}, getenv, &stdout, &stderr, builder); code != 0 {
		t.Fatalf("CLI advance = %d, stderr=%s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runRotateKeyCLIWithBuilder(t.Context(), []string{"run", "--publish-wait", "0s", "--retire-wait", "0s"}, getenv, &stdout, &stderr, builder); code != 0 {
		t.Fatalf("CLI run = %d, stderr=%s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runRotateKeyCLIWithBuilder(t.Context(), []string{"bogus"}, getenv, &stdout, &stderr, builder); code != 1 {
		t.Fatalf("CLI unknown action = %d, want 1", code)
	}
}

func TestSigningKeyManager_AdoptMalformedLegacySecretNamesLegacySecret(t *testing.T) {
	store := newMemSecretStore()
	if _, err := store.CreateSecret(t.Context(), SecretRecord{
		Namespace: "ns1",
		Name:      LegacySigningKeySecretName,
		Data:      map[string][]byte{},
	}); err != nil {
		t.Fatal(err)
	}
	mgr, err := NewSigningKeyManager(store, SigningKeyManagerConfig{
		Namespace:   "ns1",
		AdoptSecret: LegacySigningKeySecretName,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = mgr.Ensure(t.Context())
	if err == nil || !strings.Contains(err.Error(), "ns1/"+LegacySigningKeySecretName+" missing") {
		t.Fatalf("Ensure malformed legacy secret err = %v, want error naming %s", err, LegacySigningKeySecretName)
	}
	if _, err := mgr.parseActiveKey(SecretRecord{Data: map[string][]byte{}}); err == nil || !strings.Contains(err.Error(), "ns1/"+DefaultSigningKeySecretName+" missing") {
		t.Fatalf("parseActiveKey empty name err = %v, want fallback %s", err, DefaultSigningKeySecretName)
	}
}
