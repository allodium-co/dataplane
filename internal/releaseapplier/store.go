package releaseapplier

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/allodium-co/dataplane/internal/k8sclient"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

var (
	ErrStateConflict    = errors.New("platform state was changed by another writer")
	ErrStateInvalid     = errors.New("platform state was refused as invalid")
	ErrStateUndecodable = errors.New("platform state cannot be decoded")
)

type StateStore interface {
	Get(ctx context.Context) (PlatformState, bool, error)
	Create(ctx context.Context) (PlatformState, error)
	ReplaceStatus(ctx context.Context, state PlatformState) (PlatformState, error)
	ReportPhase(ctx context.Context, phase Phase, reason, message string) error
}

type K8sStateStore struct {
	client    *k8sclient.Client
	namespace string
}

func NewK8sStateStore(client *k8sclient.Client, namespace string) *K8sStateStore {
	return &K8sStateStore{client: client, namespace: namespace}
}

func (s *K8sStateStore) collectionPath() string {
	return "/apis/" + releaseverifier.APIVersion + "/namespaces/" + url.PathEscape(s.namespace) + "/" + PlatformStateResource
}

func (s *K8sStateStore) itemPath() string {
	return s.collectionPath() + "/" + PlatformStateObjectName
}

func (s *K8sStateStore) Get(ctx context.Context) (PlatformState, bool, error) {
	body, status, err := s.client.Get(ctx, s.itemPath())
	if err != nil {
		return PlatformState{}, false, fmt.Errorf("get platform state: %w", err)
	}
	if status == http.StatusNotFound {
		return PlatformState{}, false, nil
	}
	state, err := decodeState("get", body, status)
	return state, err == nil, err
}

func (s *K8sStateStore) Create(ctx context.Context) (PlatformState, error) {
	raw, err := json.Marshal(map[string]any{
		"apiVersion": releaseverifier.APIVersion,
		"kind":       PlatformStateKind,
		"metadata":   ObjectMeta{Name: PlatformStateObjectName, Namespace: s.namespace},
	})
	if err != nil {
		return PlatformState{}, fmt.Errorf("marshal platform state: %w", err)
	}
	body, status, err := s.client.PostWithResponse(ctx, s.collectionPath(), raw)
	if err != nil {
		return PlatformState{}, fmt.Errorf("create platform state: %w", err)
	}
	return decodeState("create", body, status)
}

func (s *K8sStateStore) ReplaceStatus(ctx context.Context, state PlatformState) (PlatformState, error) {
	if state.Metadata.ResourceVersion == "" {
		return PlatformState{}, errors.New("platform state resourceVersion is required")
	}
	state.APIVersion = releaseverifier.APIVersion
	state.Kind = PlatformStateKind
	raw, err := json.Marshal(state)
	if err != nil {
		return PlatformState{}, fmt.Errorf("marshal platform state status: %w", err)
	}
	body, status, err := s.client.PutWithResponse(ctx, s.itemPath()+"/status", raw)
	if err != nil {
		return PlatformState{}, fmt.Errorf("replace platform state status: %w", err)
	}
	return decodeState("replace status of", body, status)
}

func (s *K8sStateStore) ReportPhase(ctx context.Context, phase Phase, reason, message string) error {
	raw, err := json.Marshal(map[string]any{
		"status": map[string]any{"phase": phase, "reason": reason, "message": message},
	})
	if err != nil {
		return fmt.Errorf("marshal platform state phase: %w", err)
	}
	if err := s.client.Patch(ctx, s.itemPath()+"/status", raw); err != nil {
		return fmt.Errorf("report platform state phase: %w", err)
	}
	return nil
}

func decodeState(action string, body []byte, status int) (PlatformState, error) {
	if status == http.StatusConflict {
		return PlatformState{}, fmt.Errorf("%s platform state: %w", action, ErrStateConflict)
	}
	if status == http.StatusUnprocessableEntity {
		return PlatformState{}, fmt.Errorf("%s platform state: %w: %s", action, ErrStateInvalid, apiMessage(body))
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return PlatformState{}, fmt.Errorf("%s platform state: HTTP %d: %s", action, status, apiMessage(body))
	}
	var state PlatformState
	if err := json.Unmarshal(body, &state); err != nil {
		return state, fmt.Errorf("%w: %w", ErrStateUndecodable, err)
	}
	return state, nil
}
