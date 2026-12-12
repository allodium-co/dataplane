package issuer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/allodium-co/dataplane/internal/signing"
)

const (
	DefaultSigningKeySecretName = "issuer-signing-keys"
	LegacySigningKeySecretName  = "issuer-signing-key"
	RotationStateFile           = "rotation.json"
	NextPrivateKeyFile          = "next.pem"
	NextPublicKeyFile           = "next.pub.pem"
	PreviousPublicKeyFile       = "previous.pub.pem"
	DefaultPublishWait          = 20 * time.Minute
	DefaultRetireWait           = 75 * time.Minute
	DefaultMaxKeyAge            = 90 * 24 * time.Hour
	maxConflictRetries          = 5
)

type SecretStore interface {
	GetSecret(ctx context.Context, namespace, name string) (SecretRecord, error)
	CreateSecret(ctx context.Context, rec SecretRecord) (SecretRecord, error)
	UpdateSecret(ctx context.Context, rec SecretRecord) (SecretRecord, error)
}

type KeyRotationPhase string

const (
	RotationPhaseIdle     KeyRotationPhase = "idle"
	RotationPhaseStaged   KeyRotationPhase = "staged"
	RotationPhaseSwitched KeyRotationPhase = "switched"
)

type KeyRotationStep string

const (
	RotationStepInit    KeyRotationStep = "init"
	RotationStepAdopt   KeyRotationStep = "adopt"
	RotationStepPublish KeyRotationStep = "publish"
	RotationStepSwitch  KeyRotationStep = "switch"
	RotationStepRetire  KeyRotationStep = "retire"
)

type KeyRotationState struct {
	Phase           KeyRotationPhase  `json:"phase"`
	ActiveKID       string            `json:"active_kid"`
	ActiveSince     string            `json:"active_since,omitempty"`
	NextKID         string            `json:"next_kid,omitempty"`
	PreviousKID     string            `json:"previous_kid,omitempty"`
	StagedAt        string            `json:"staged_at,omitempty"`
	SwitchNotBefore string            `json:"switch_not_before,omitempty"`
	SwitchedAt      string            `json:"switched_at,omitempty"`
	RetireNotBefore string            `json:"retire_not_before,omitempty"`
	RetiredAt       string            `json:"retired_at,omitempty"`
	LastStep        KeyRotationStep   `json:"last_step,omitempty"`
	LastStepAt      string            `json:"last_step_at,omitempty"`
	StepCounts      map[string]uint64 `json:"step_counts,omitempty"`
}

type WaitNotElapsedError struct {
	Step      KeyRotationStep
	NotBefore time.Time
	Remaining time.Duration
}

func (e *WaitNotElapsedError) Error() string {
	return fmt.Sprintf("issuer: rotation %s wait has not elapsed (%s remaining until %s)",
		e.Step, e.Remaining.Round(time.Second), e.NotBefore.UTC().Format(time.RFC3339))
}

type KeyRotationOptions struct {
	PublishWait time.Duration
	RetireWait  time.Duration
	MaxKeyAge   time.Duration
	Force       bool
}

type KeyRotationResult struct {
	Action     string           `json:"action"`
	Changed    bool             `json:"changed"`
	State      KeyRotationState `json:"state"`
	WaitUntil  string           `json:"wait_until,omitempty"`
	RetiredKID string           `json:"retired_kid,omitempty"`
}

type SigningKeyManagerConfig struct {
	Namespace     string
	SecretName    string
	ActiveKeyFile string
	AdoptSecret   string
	Now           func() time.Time
	Sleep         func(context.Context, time.Duration) error
	Logger        *slog.Logger
}

type SigningKeyManager struct {
	store         SecretStore
	namespace     string
	secretName    string
	activeKeyFile string
	adoptSecret   string
	now           func() time.Time
	sleep         func(context.Context, time.Duration) error
	logger        *slog.Logger
}

func NewSigningKeyManager(store SecretStore, cfg SigningKeyManagerConfig) (*SigningKeyManager, error) {
	if store == nil {
		return nil, errors.New("issuer: signing key manager requires a secret store")
	}
	ns := strings.TrimSpace(cfg.Namespace)
	if ns == "" {
		return nil, errors.New("issuer: signing key manager requires namespace")
	}
	return newSigningKeyManagerWithDefaults(store, ns, cfg), nil
}

func newSigningKeyManagerWithDefaults(store SecretStore, ns string, cfg SigningKeyManagerConfig) *SigningKeyManager {
	secretName := strings.TrimSpace(cfg.SecretName)
	if secretName == "" {
		secretName = DefaultSigningKeySecretName
	}
	activeFile := strings.TrimSpace(cfg.ActiveKeyFile)
	if activeFile == "" {
		activeFile = signing.DefaultActiveKeyFile
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	sleepFn := cfg.Sleep
	if sleepFn == nil {
		sleepFn = sleepWithContext
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &SigningKeyManager{
		store:         store,
		namespace:     ns,
		secretName:    secretName,
		activeKeyFile: activeFile,
		adoptSecret:   strings.TrimSpace(cfg.AdoptSecret),
		now:           now,
		sleep:         sleepFn,
		logger:        logger,
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (m *SigningKeyManager) Ensure(ctx context.Context) (KeyRotationResult, error) {
	var res KeyRotationResult
	err := m.retryOnConflict(ctx, func() error {
		var stepErr error
		res, stepErr = m.ensureOnce(ctx)
		return stepErr
	})
	return res, err
}

func (m *SigningKeyManager) ensureOnce(ctx context.Context) (KeyRotationResult, error) {
	sec, err := m.store.GetSecret(ctx, m.namespace, m.secretName)
	if err == nil {
		return m.reconcileExistingSecret(ctx, sec)
	}
	if !errors.Is(err, ErrSecretNotFound) {
		return KeyRotationResult{}, err
	}
	if m.adoptSecret != "" && m.adoptSecret != m.secretName {
		adopted, ok, adoptErr := m.tryAdoptLegacySecret(ctx)
		if adoptErr != nil {
			return KeyRotationResult{}, adoptErr
		}
		if ok {
			return adopted, nil
		}
	}
	return m.createFreshSecret(ctx)
}

func (m *SigningKeyManager) reconcileExistingSecret(ctx context.Context, sec SecretRecord) (KeyRotationResult, error) {
	activeKey, err := m.parseActiveKey(sec)
	if err != nil {
		return KeyRotationResult{}, err
	}
	state, hasState, err := parseRotationState(sec.Data)
	if err != nil {
		return KeyRotationResult{}, err
	}
	if rotationStateMatchesActive(state, hasState, activeKey.KeyID()) {
		return KeyRotationResult{Action: "noop", Changed: false, State: state}, nil
	}
	now := m.now().UTC()
	state = initialRotationState(activeKey.KeyID(), RotationStepInit, now, state.StepCounts)
	updated, err := m.saveSecretState(ctx, sec, state)
	if err != nil {
		return KeyRotationResult{}, err
	}
	m.logStep(RotationStepInit, state, "")
	return KeyRotationResult{Action: string(RotationStepInit), Changed: true, State: updated}, nil
}

func rotationStateMatchesActive(state KeyRotationState, hasState bool, activeKID string) bool {
	return hasState && state.ActiveKID == activeKID && state.Phase != ""
}

func (m *SigningKeyManager) tryAdoptLegacySecret(ctx context.Context) (KeyRotationResult, bool, error) {
	legacy, err := m.store.GetSecret(ctx, m.namespace, m.adoptSecret)
	if errors.Is(err, ErrSecretNotFound) {
		return KeyRotationResult{}, false, nil
	}
	if err != nil {
		return KeyRotationResult{}, false, err
	}
	activeKey, err := m.parseActiveKey(legacy)
	if err != nil {
		return KeyRotationResult{}, false, fmt.Errorf("issuer: adopt legacy secret %s/%s: %w", m.namespace, m.adoptSecret, err)
	}
	now := m.now().UTC()
	state := initialRotationState(activeKey.KeyID(), RotationStepAdopt, now, nil)
	data := copyAdoptableKeyData(legacy.Data, m.activeKeyFile)
	stateBytes, err := marshalRotationState(state)
	if err != nil {
		return KeyRotationResult{}, false, err
	}
	data[RotationStateFile] = stateBytes
	if _, err := m.store.CreateSecret(ctx, m.newSecretRecord(data)); err != nil {
		return KeyRotationResult{}, false, err
	}
	m.logStep(RotationStepAdopt, state, "")
	return KeyRotationResult{Action: string(RotationStepAdopt), Changed: true, State: state}, true, nil
}

func copyAdoptableKeyData(src map[string][]byte, activeKeyFile string) map[string][]byte {
	dst := make(map[string][]byte, len(src)+1)
	for k, v := range src {
		if k == activeKeyFile || strings.HasSuffix(k, signing.PublicKeyFileSuffix) {
			dst[k] = bytes.Clone(v)
		}
	}
	return dst
}

func (m *SigningKeyManager) createFreshSecret(ctx context.Context) (KeyRotationResult, error) {
	key, err := signing.GenerateP256Key()
	if err != nil {
		return KeyRotationResult{}, fmt.Errorf("issuer: %w", err)
	}
	privPEM, err := key.MarshalPrivatePEM()
	if err != nil {
		return KeyRotationResult{}, fmt.Errorf("issuer: %w", err)
	}
	now := m.now().UTC()
	state := initialRotationState(key.KeyID(), RotationStepInit, now, nil)
	stateBytes, err := marshalRotationState(state)
	if err != nil {
		return KeyRotationResult{}, err
	}
	data := map[string][]byte{
		m.activeKeyFile:   privPEM,
		RotationStateFile: stateBytes,
	}
	if _, err := m.store.CreateSecret(ctx, m.newSecretRecord(data)); err != nil {
		return KeyRotationResult{}, err
	}
	m.logStep(RotationStepInit, state, "")
	return KeyRotationResult{Action: string(RotationStepInit), Changed: true, State: state}, nil
}

func (m *SigningKeyManager) newSecretRecord(data map[string][]byte) SecretRecord {
	return SecretRecord{
		Name:      m.secretName,
		Namespace: m.namespace,
		Labels: map[string]string{
			"app.kubernetes.io/name":       "allodium-issuer",
			"app.kubernetes.io/component":  "signing-key",
			"app.kubernetes.io/managed-by": managedByIssuerLabel,
		},
		Data: data,
	}
}

func (m *SigningKeyManager) Status(ctx context.Context) (KeyRotationState, error) {
	sec, err := m.store.GetSecret(ctx, m.namespace, m.secretName)
	if err != nil {
		return KeyRotationState{}, err
	}
	return m.readNormalizedState(sec)
}

func (m *SigningKeyManager) Publish(ctx context.Context, publishWait time.Duration) (KeyRotationResult, error) {
	if publishWait < 0 {
		return KeyRotationResult{}, errors.New("issuer: publish wait must not be negative")
	}
	var res KeyRotationResult
	err := m.retryOnConflict(ctx, func() error {
		var stepErr error
		res, stepErr = m.publishOnce(ctx, publishWait)
		return stepErr
	})
	return res, err
}

func (m *SigningKeyManager) publishOnce(ctx context.Context, publishWait time.Duration) (KeyRotationResult, error) {
	sec, err := m.store.GetSecret(ctx, m.namespace, m.secretName)
	if err != nil {
		return KeyRotationResult{}, err
	}
	state, err := m.readNormalizedState(sec)
	if err != nil {
		return KeyRotationResult{}, err
	}
	switch state.Phase {
	case RotationPhaseSwitched:
		return KeyRotationResult{}, fmt.Errorf("issuer: cannot publish next key while previous key %s is awaiting retirement; run retire first", state.PreviousKID)
	case RotationPhaseStaged:
		return m.ensureStagedKeyIntact(ctx, sec, state)
	case RotationPhaseIdle:
		return m.stageNewKey(ctx, sec, state, publishWait)
	default:
		return KeyRotationResult{}, fmt.Errorf("issuer: unknown rotation phase %q", state.Phase)
	}
}

func (m *SigningKeyManager) ensureStagedKeyIntact(ctx context.Context, sec SecretRecord, state KeyRotationState) (KeyRotationResult, error) {
	nextKey, err := signing.ParseP256PrivateKey(sec.Data[NextPrivateKeyFile])
	if err != nil {
		return KeyRotationResult{}, fmt.Errorf("issuer: staged %s is invalid: %w", NextPrivateKeyFile, err)
	}
	if stagedPublicKeyMatches(sec.Data, nextKey.KeyID(), state.NextKID) {
		return KeyRotationResult{Action: "noop", Changed: false, State: state, WaitUntil: state.SwitchNotBefore}, nil
	}
	pubPEM, err := nextKey.MarshalPublicPEM()
	if err != nil {
		return KeyRotationResult{}, fmt.Errorf("issuer: %w", err)
	}
	sec.Data = cloneSecretData(sec.Data)
	sec.Data[NextPublicKeyFile] = pubPEM
	state.NextKID = nextKey.KeyID()
	updated, err := m.saveSecretState(ctx, sec, state)
	if err != nil {
		return KeyRotationResult{}, err
	}
	m.logStep(RotationStepPublish, updated, "")
	return KeyRotationResult{Action: string(RotationStepPublish), Changed: true, State: updated, WaitUntil: updated.SwitchNotBefore}, nil
}

func stagedPublicKeyMatches(data map[string][]byte, keyID, stateNextKID string) bool {
	existingPub, ok := data[NextPublicKeyFile]
	if !ok || stateNextKID != keyID {
		return false
	}
	jwk, err := signing.ParseP256PublicKey(existingPub)
	return err == nil && jwk.KeyID == keyID
}

func (m *SigningKeyManager) stageNewKey(ctx context.Context, sec SecretRecord, state KeyRotationState, publishWait time.Duration) (KeyRotationResult, error) {
	activeKey, err := m.parseActiveKey(sec)
	if err != nil {
		return KeyRotationResult{}, err
	}
	nextKey, err := signing.GenerateP256Key()
	if err != nil {
		return KeyRotationResult{}, fmt.Errorf("issuer: %w", err)
	}
	nextPrivPEM, err := nextKey.MarshalPrivatePEM()
	if err != nil {
		return KeyRotationResult{}, fmt.Errorf("issuer: %w", err)
	}
	nextPubPEM, err := nextKey.MarshalPublicPEM()
	if err != nil {
		return KeyRotationResult{}, fmt.Errorf("issuer: %w", err)
	}
	now := m.now().UTC()
	nextState := state
	nextState.Phase = RotationPhaseStaged
	nextState.ActiveKID = activeKey.KeyID()
	nextState.NextKID = nextKey.KeyID()
	nextState.PreviousKID = ""
	nextState.StagedAt = now.Format(time.RFC3339)
	nextState.SwitchNotBefore = now.Add(publishWait).Format(time.RFC3339)
	nextState.LastStep = RotationStepPublish
	nextState.LastStepAt = now.Format(time.RFC3339)
	nextState.StepCounts = incrementStepCount(state.StepCounts, RotationStepPublish)

	sec.Data = cloneSecretData(sec.Data)
	sec.Data[NextPrivateKeyFile] = nextPrivPEM
	sec.Data[NextPublicKeyFile] = nextPubPEM
	delete(sec.Data, PreviousPublicKeyFile)

	updated, err := m.saveSecretState(ctx, sec, nextState)
	if err != nil {
		return KeyRotationResult{}, err
	}
	m.logStep(RotationStepPublish, updated, "")
	return KeyRotationResult{
		Action:    string(RotationStepPublish),
		Changed:   true,
		State:     updated,
		WaitUntil: updated.SwitchNotBefore,
	}, nil
}

func (m *SigningKeyManager) Switch(ctx context.Context, retireWait time.Duration, force bool) (KeyRotationResult, error) {
	if retireWait < 0 {
		return KeyRotationResult{}, errors.New("issuer: retire wait must not be negative")
	}
	var res KeyRotationResult
	err := m.retryOnConflict(ctx, func() error {
		var stepErr error
		res, stepErr = m.switchOnce(ctx, retireWait, force)
		return stepErr
	})
	return res, err
}

func (m *SigningKeyManager) switchOnce(ctx context.Context, retireWait time.Duration, force bool) (KeyRotationResult, error) {
	sec, err := m.store.GetSecret(ctx, m.namespace, m.secretName)
	if err != nil {
		return KeyRotationResult{}, err
	}
	state, err := m.readNormalizedState(sec)
	if err != nil {
		return KeyRotationResult{}, err
	}
	switch state.Phase {
	case RotationPhaseSwitched:
		return KeyRotationResult{Action: "noop", Changed: false, State: state, WaitUntil: state.RetireNotBefore}, nil
	case RotationPhaseIdle:
		return KeyRotationResult{}, errors.New("issuer: no staged next key to switch to; run publish first")
	case RotationPhaseStaged:
		return m.promoteStagedKey(ctx, sec, state, retireWait, force)
	default:
		return KeyRotationResult{}, fmt.Errorf("issuer: unknown rotation phase %q", state.Phase)
	}
}

func (m *SigningKeyManager) promoteStagedKey(
	ctx context.Context,
	sec SecretRecord,
	state KeyRotationState,
	retireWait time.Duration,
	force bool,
) (KeyRotationResult, error) {
	now := m.now().UTC()
	if err := checkWaitElapsed(RotationStepSwitch, state.SwitchNotBefore, now, force); err != nil {
		return KeyRotationResult{}, err
	}
	oldActive, err := m.parseActiveKey(sec)
	if err != nil {
		return KeyRotationResult{}, err
	}
	nextKey, err := signing.ParseP256PrivateKey(sec.Data[NextPrivateKeyFile])
	if err != nil {
		return KeyRotationResult{}, fmt.Errorf("issuer: staged %s is invalid: %w", NextPrivateKeyFile, err)
	}
	oldPubPEM, err := oldActive.MarshalPublicPEM()
	if err != nil {
		return KeyRotationResult{}, fmt.Errorf("issuer: %w", err)
	}
	nextPrivPEM := bytes.Clone(sec.Data[NextPrivateKeyFile])

	nextState := state
	nextState.Phase = RotationPhaseSwitched
	nextState.ActiveKID = nextKey.KeyID()
	nextState.ActiveSince = now.Format(time.RFC3339)
	nextState.NextKID = ""
	nextState.PreviousKID = oldActive.KeyID()
	nextState.SwitchedAt = now.Format(time.RFC3339)
	nextState.RetireNotBefore = now.Add(retireWait).Format(time.RFC3339)
	nextState.LastStep = RotationStepSwitch
	nextState.LastStepAt = now.Format(time.RFC3339)
	nextState.StepCounts = incrementStepCount(state.StepCounts, RotationStepSwitch)

	sec.Data = cloneSecretData(sec.Data)
	sec.Data[m.activeKeyFile] = nextPrivPEM
	sec.Data[PreviousPublicKeyFile] = oldPubPEM
	delete(sec.Data, NextPrivateKeyFile)
	delete(sec.Data, NextPublicKeyFile)

	updated, err := m.saveSecretState(ctx, sec, nextState)
	if err != nil {
		return KeyRotationResult{}, err
	}
	m.logStep(RotationStepSwitch, updated, "")
	return KeyRotationResult{
		Action:    string(RotationStepSwitch),
		Changed:   true,
		State:     updated,
		WaitUntil: updated.RetireNotBefore,
	}, nil
}

func (m *SigningKeyManager) Retire(ctx context.Context, force bool) (KeyRotationResult, error) {
	var res KeyRotationResult
	err := m.retryOnConflict(ctx, func() error {
		var stepErr error
		res, stepErr = m.retireOnce(ctx, force)
		return stepErr
	})
	return res, err
}

func (m *SigningKeyManager) retireOnce(ctx context.Context, force bool) (KeyRotationResult, error) {
	sec, err := m.store.GetSecret(ctx, m.namespace, m.secretName)
	if err != nil {
		return KeyRotationResult{}, err
	}
	state, err := m.readNormalizedState(sec)
	if err != nil {
		return KeyRotationResult{}, err
	}
	switch state.Phase {
	case RotationPhaseIdle:
		return m.cleanStrayPreviousKey(ctx, sec, state)
	case RotationPhaseStaged:
		return KeyRotationResult{}, fmt.Errorf("issuer: cannot retire before switching to staged key %s; run switch first", state.NextKID)
	case RotationPhaseSwitched:
		return m.removePreviousKey(ctx, sec, state, force)
	default:
		return KeyRotationResult{}, fmt.Errorf("issuer: unknown rotation phase %q", state.Phase)
	}
}

func (m *SigningKeyManager) cleanStrayPreviousKey(ctx context.Context, sec SecretRecord, state KeyRotationState) (KeyRotationResult, error) {
	if _, hasPrev := sec.Data[PreviousPublicKeyFile]; !hasPrev {
		return KeyRotationResult{Action: "noop", Changed: false, State: state}, nil
	}
	sec.Data = cloneSecretData(sec.Data)
	delete(sec.Data, PreviousPublicKeyFile)
	updated, err := m.saveSecretState(ctx, sec, state)
	if err != nil {
		return KeyRotationResult{}, err
	}
	return KeyRotationResult{Action: string(RotationStepRetire), Changed: true, State: updated}, nil
}

func (m *SigningKeyManager) removePreviousKey(ctx context.Context, sec SecretRecord, state KeyRotationState, force bool) (KeyRotationResult, error) {
	now := m.now().UTC()
	if err := checkWaitElapsed(RotationStepRetire, state.RetireNotBefore, now, force); err != nil {
		return KeyRotationResult{}, err
	}
	retiredKID := state.PreviousKID
	nextState := state
	nextState.Phase = RotationPhaseIdle
	nextState.PreviousKID = ""
	nextState.NextKID = ""
	nextState.RetiredAt = now.Format(time.RFC3339)
	nextState.LastStep = RotationStepRetire
	nextState.LastStepAt = now.Format(time.RFC3339)
	nextState.StepCounts = incrementStepCount(state.StepCounts, RotationStepRetire)

	sec.Data = cloneSecretData(sec.Data)
	delete(sec.Data, PreviousPublicKeyFile)

	updated, err := m.saveSecretState(ctx, sec, nextState)
	if err != nil {
		return KeyRotationResult{}, err
	}
	m.logStep(RotationStepRetire, updated, retiredKID)
	return KeyRotationResult{
		Action:     string(RotationStepRetire),
		Changed:    true,
		State:      updated,
		RetiredKID: retiredKID,
	}, nil
}

func (m *SigningKeyManager) Advance(ctx context.Context, opts KeyRotationOptions) (KeyRotationResult, error) {
	state, err := m.Status(ctx)
	if err != nil {
		return KeyRotationResult{}, err
	}
	now := m.now().UTC()
	switch state.Phase {
	case RotationPhaseIdle:
		return m.advanceFromIdle(ctx, state, now, opts)
	case RotationPhaseStaged:
		return m.advanceFromStaged(ctx, state, now, opts)
	case RotationPhaseSwitched:
		return m.advanceFromSwitched(ctx, state, now, opts)
	default:
		return KeyRotationResult{}, fmt.Errorf("issuer: unknown rotation phase %q", state.Phase)
	}
}

func (m *SigningKeyManager) advanceFromIdle(ctx context.Context, state KeyRotationState, now time.Time, opts KeyRotationOptions) (KeyRotationResult, error) {
	if !shouldStartRotation(state, now, opts.MaxKeyAge) {
		return KeyRotationResult{Action: "noop", Changed: false, State: state}, nil
	}
	return m.Publish(ctx, opts.PublishWait)
}

func (m *SigningKeyManager) advanceFromStaged(ctx context.Context, state KeyRotationState, now time.Time, opts KeyRotationOptions) (KeyRotationResult, error) {
	if waitErr := checkWaitElapsed(RotationStepSwitch, state.SwitchNotBefore, now, opts.Force); waitErr != nil {
		return KeyRotationResult{Action: "waiting", Changed: false, State: state, WaitUntil: state.SwitchNotBefore}, nil
	}
	return m.Switch(ctx, opts.RetireWait, opts.Force)
}

func (m *SigningKeyManager) advanceFromSwitched(ctx context.Context, state KeyRotationState, now time.Time, opts KeyRotationOptions) (KeyRotationResult, error) {
	if waitErr := checkWaitElapsed(RotationStepRetire, state.RetireNotBefore, now, opts.Force); waitErr != nil {
		return KeyRotationResult{Action: "waiting", Changed: false, State: state, WaitUntil: state.RetireNotBefore}, nil
	}
	return m.Retire(ctx, opts.Force)
}

func shouldStartRotation(state KeyRotationState, now time.Time, maxKeyAge time.Duration) bool {
	if maxKeyAge <= 0 {
		return true
	}
	since, err := time.Parse(time.RFC3339, state.ActiveSince)
	if err != nil {
		return true
	}
	return !now.Before(since.Add(maxKeyAge))
}

func (m *SigningKeyManager) Run(ctx context.Context, opts KeyRotationOptions) (KeyRotationResult, error) {
	state, err := m.Status(ctx)
	if err != nil {
		return KeyRotationResult{}, err
	}
	state, err = m.runPublishStage(ctx, state, opts)
	if err != nil {
		return KeyRotationResult{}, err
	}
	state, err = m.runSwitchStage(ctx, state, opts)
	if err != nil {
		return KeyRotationResult{}, err
	}
	return m.runRetireStage(ctx, state, opts)
}

func (m *SigningKeyManager) runPublishStage(ctx context.Context, state KeyRotationState, opts KeyRotationOptions) (KeyRotationState, error) {
	if state.Phase != RotationPhaseIdle {
		return state, nil
	}
	res, err := m.Publish(ctx, opts.PublishWait)
	return res.State, err
}

func (m *SigningKeyManager) runSwitchStage(ctx context.Context, state KeyRotationState, opts KeyRotationOptions) (KeyRotationState, error) {
	if state.Phase != RotationPhaseStaged {
		return state, nil
	}
	if err := m.waitUntil(ctx, state.SwitchNotBefore, opts.Force); err != nil {
		return KeyRotationState{}, err
	}
	res, err := m.Switch(ctx, opts.RetireWait, opts.Force)
	return res.State, err
}

func (m *SigningKeyManager) runRetireStage(ctx context.Context, state KeyRotationState, opts KeyRotationOptions) (KeyRotationResult, error) {
	if state.Phase != RotationPhaseSwitched {
		return KeyRotationResult{Action: "noop", Changed: false, State: state}, nil
	}
	if err := m.waitUntil(ctx, state.RetireNotBefore, opts.Force); err != nil {
		return KeyRotationResult{}, err
	}
	return m.Retire(ctx, opts.Force)
}

func (m *SigningKeyManager) waitUntil(ctx context.Context, rawDeadline string, force bool) error {
	if force || rawDeadline == "" {
		return nil
	}
	deadline, err := time.Parse(time.RFC3339, rawDeadline)
	if err != nil {
		return fmt.Errorf("issuer: invalid wait deadline %q: %w", rawDeadline, err)
	}
	rem := deadline.Sub(m.now().UTC())
	if rem <= 0 {
		return nil
	}
	return m.sleep(ctx, rem)
}

func (m *SigningKeyManager) retryOnConflict(ctx context.Context, fn func() error) error {
	var err error
	for range maxConflictRetries {
		err = fn()
		if !errors.Is(err, ErrSecretConflict) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return fmt.Errorf("issuer: signing key update conflicted after %d attempts: %w", maxConflictRetries, err)
}

func (m *SigningKeyManager) parseActiveKey(sec SecretRecord) (*signing.P256Key, error) {
	name := sec.Name
	if name == "" {
		name = m.secretName
	}
	raw, ok := sec.Data[m.activeKeyFile]
	if !ok || len(raw) == 0 {
		return nil, fmt.Errorf("issuer: secret %s/%s missing %s", m.namespace, name, m.activeKeyFile)
	}
	key, err := signing.ParseP256PrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("issuer: secret %s/%s %s: %w", m.namespace, name, m.activeKeyFile, err)
	}
	return key, nil
}

func (m *SigningKeyManager) readNormalizedState(sec SecretRecord) (KeyRotationState, error) {
	activeKey, err := m.parseActiveKey(sec)
	if err != nil {
		return KeyRotationState{}, err
	}
	state, hasState, err := parseRotationState(sec.Data)
	if err != nil {
		return KeyRotationState{}, err
	}
	if !hasState || state.Phase == "" {
		state = KeyRotationState{
			Phase:     RotationPhaseIdle,
			ActiveKID: activeKey.KeyID(),
		}
	}
	if state.ActiveKID == "" {
		state.ActiveKID = activeKey.KeyID()
	}
	return state, nil
}

func (m *SigningKeyManager) saveSecretState(ctx context.Context, sec SecretRecord, state KeyRotationState) (KeyRotationState, error) {
	raw, err := marshalRotationState(state)
	if err != nil {
		return KeyRotationState{}, err
	}
	sec.Data = cloneSecretData(sec.Data)
	sec.Data[RotationStateFile] = raw
	if _, err := m.store.UpdateSecret(ctx, sec); err != nil {
		return KeyRotationState{}, err
	}
	return state, nil
}

func (m *SigningKeyManager) logStep(step KeyRotationStep, state KeyRotationState, retiredKID string) {
	level := slog.LevelWarn
	if step == RotationStepInit || step == RotationStepAdopt {
		level = slog.LevelInfo
	}
	m.logger.Log(context.Background(), level, "issuer: signing key rotation step",
		"step", string(step),
		"phase", string(state.Phase),
		"active_kid", state.ActiveKID,
		"next_kid", state.NextKID,
		"previous_kid", state.PreviousKID,
		"retired_kid", retiredKID,
		"at", state.LastStepAt,
		"switch_not_before", state.SwitchNotBefore,
		"retire_not_before", state.RetireNotBefore,
	)
}

func initialRotationState(activeKID string, step KeyRotationStep, now time.Time, prevCounts map[string]uint64) KeyRotationState {
	ts := now.Format(time.RFC3339)
	return KeyRotationState{
		Phase:       RotationPhaseIdle,
		ActiveKID:   activeKID,
		ActiveSince: ts,
		LastStep:    step,
		LastStepAt:  ts,
		StepCounts:  incrementStepCount(prevCounts, step),
	}
}

func incrementStepCount(prev map[string]uint64, step KeyRotationStep) map[string]uint64 {
	next := make(map[string]uint64, len(prev)+1)
	maps.Copy(next, prev)
	next[string(step)]++
	return next
}

func checkWaitElapsed(step KeyRotationStep, rawDeadline string, now time.Time, force bool) error {
	if force || rawDeadline == "" {
		return nil
	}
	deadline, err := time.Parse(time.RFC3339, rawDeadline)
	if err != nil {
		return fmt.Errorf("issuer: invalid %s deadline %q: %w", step, rawDeadline, err)
	}
	if now.Before(deadline) {
		return &WaitNotElapsedError{
			Step:      step,
			NotBefore: deadline,
			Remaining: deadline.Sub(now),
		}
	}
	return nil
}

func parseRotationState(data map[string][]byte) (KeyRotationState, bool, error) {
	raw, ok := data[RotationStateFile]
	if !ok || len(bytes.TrimSpace(raw)) == 0 {
		return KeyRotationState{}, false, nil
	}
	var state KeyRotationState
	if err := json.Unmarshal(raw, &state); err != nil {
		return KeyRotationState{}, false, fmt.Errorf("issuer: decode %s: %w", RotationStateFile, err)
	}
	return state, true, nil
}

func marshalRotationState(state KeyRotationState) ([]byte, error) {
	b, err := json.Marshal(state)
	if err != nil {
		return nil, fmt.Errorf("issuer: encode %s: %w", RotationStateFile, err)
	}
	return b, nil
}

func cloneSecretData(src map[string][]byte) map[string][]byte {
	dst := make(map[string][]byte, len(src)+1)
	for k, v := range src {
		dst[k] = bytes.Clone(v)
	}
	return dst
}

type RotationStateObserver struct {
	path     string
	onChange func(KeyRotationState)
	mu       sync.Mutex
	lastRaw  []byte
}

func LoadRotationStateObserver(dir string, onChange func(KeyRotationState)) (*RotationStateObserver, *KeyRotationState, error) {
	obs := &RotationStateObserver{
		path:     filepath.Join(dir, RotationStateFile),
		onChange: onChange,
	}
	raw, state, found, err := obs.read()
	if err != nil {
		return nil, nil, err
	}
	if found {
		obs.lastRaw = raw
		return obs, &state, nil
	}
	return obs, nil, nil
}

func (o *RotationStateObserver) Reload() (bool, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	raw, state, found, err := o.read()
	if err != nil {
		return false, err
	}
	if !found || bytes.Equal(raw, o.lastRaw) {
		return false, nil
	}
	o.lastRaw = raw
	if o.onChange != nil {
		o.onChange(state)
	}
	return true, nil
}

func (o *RotationStateObserver) read() ([]byte, KeyRotationState, bool, error) {
	raw, err := os.ReadFile(o.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, KeyRotationState{}, false, nil
	}
	if err != nil {
		return nil, KeyRotationState{}, false, fmt.Errorf("issuer: read %s: %w", o.path, err)
	}
	var state KeyRotationState
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, KeyRotationState{}, false, fmt.Errorf("issuer: parse %s: %w", o.path, err)
	}
	return raw, state, true, nil
}
