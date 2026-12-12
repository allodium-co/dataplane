package executor

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/allodium-co/contract/clusterspec"
	"github.com/allodium-co/dataplane/internal/domain"
)

const (
	podPhaseFailed    = "Failed"
	podPhaseSucceeded = "Succeeded"
)

// ToolSessionPhase is the phase of a session's pod: stopped when there is no
// pod, running once it is Ready, error once it has ended or when its Service
// is missing, and starting otherwise. The message says which. A pod with
// restartPolicy Always only ends when the node removes it, such as on
// eviction, never by the tool crashing, and an ended pod is never restarted
// in place: the reconciler stops the session so the next pass recreates it.
// A pod without its Service is the same case: the pod is created first, so a
// Service create that failed, or an agent replaced between the two, leaves a
// pod nothing routes to, which would otherwise read as running forever.
func (e *Executor) ToolSessionPhase(ctx context.Context, id string) (domain.Phase, string, error) {
	name, err := toolSessionName(id)
	if err != nil {
		return clusterspec.PhaseError, "", err
	}
	body, status, err := e.k8s.Get(ctx, e.namespacePath("pods")+"/"+name)
	if err != nil {
		return clusterspec.PhaseError, "", fmt.Errorf("GET tool session pod %s: %w", name, err)
	}
	if status == http.StatusNotFound {
		return clusterspec.PhaseStopped, "", nil
	}
	if status != http.StatusOK {
		return clusterspec.PhaseError, "", fmt.Errorf("GET tool session pod %s: HTTP %d", name, status)
	}
	var p pod
	if err := json.Unmarshal(body, &p); err != nil {
		return clusterspec.PhaseError, "", fmt.Errorf("decode tool session pod %s: %w", name, err)
	}
	phase, message := toolPodPhase(p)
	if phase == clusterspec.PhaseError {
		return phase, message, nil
	}
	return e.requireToolService(ctx, name, phase)
}

const toolServiceMissing = "the session's Service is missing"

// requireToolService returns phase when the session's Service exists, and
// PhaseError with toolServiceMissing when it does not.
func (e *Executor) requireToolService(ctx context.Context, name string, phase domain.Phase) (domain.Phase, string, error) {
	_, status, err := e.k8s.Get(ctx, e.namespacePath("services")+"/"+name)
	if err != nil {
		return clusterspec.PhaseError, "", fmt.Errorf("GET tool session service %s: %w", name, err)
	}
	switch status {
	case http.StatusOK:
		return phase, "", nil
	case http.StatusNotFound:
		return clusterspec.PhaseError, toolServiceMissing, nil
	}
	return clusterspec.PhaseError, "", fmt.Errorf("GET tool session service %s: HTTP %d", name, status)
}

// toolPodPhase reads a pod's phase. The message names only the pod phase and
// the kubelet's reason, never anything the tool itself wrote.
func toolPodPhase(p pod) (domain.Phase, string) {
	if p.Status.Phase == podPhaseFailed || p.Status.Phase == podPhaseSucceeded {
		msg := "the pod ended (" + p.Status.Phase
		if p.Status.Reason != "" {
			msg += "/" + p.Status.Reason
		}
		return clusterspec.PhaseError, msg + ")"
	}
	if p.Metadata.DeletionTimestamp == nil && p.ready() {
		return clusterspec.PhaseRunning, ""
	}
	return clusterspec.PhaseStarting, ""
}

// EnsureToolSessionRunning creates a session's volume if the user has none,
// then its pod and Service. The spec is validated and resolved against the
// catalog, and the gateway and any identity settings checked for, before any
// Kubernetes call, so a session that cannot run leaves nothing behind.
func (e *Executor) EnsureToolSessionRunning(ctx context.Context, s domain.ToolSessionSpec) error {
	if err := s.Validate(); err != nil {
		return fmt.Errorf("invalid tool session spec: %w", err)
	}
	tool, err := e.cfg.ToolCatalog.Resolve(s)
	if err != nil {
		return err
	}
	if e.cfg.GatewayDomain == "" {
		return errors.New("tool sessions need the gateway, which is off (GATEWAY_DOMAIN is not set)")
	}
	if err := e.cfg.checkToolIdentity(tool); err != nil {
		return err
	}
	return e.createToolSessionResources(ctx, s, tool)
}

// checkToolIdentity refuses a tool with an identity when the agent lacks any
// setting its kernel signs in with: without them the identity container
// would start and never sign anyone in.
func (c Config) checkToolIdentity(tool domain.ResolvedTool) error {
	if tool.Entry.Identity == nil {
		return nil
	}
	var missing []string
	for _, v := range []struct{ env, value string }{
		{"WORKSPACE_ID", c.WorkspaceID},
		{"TRINO_JWT_ISSUER", c.TrinoJWTIssuer},
		{"TRINO_JWT_AUDIENCE", c.TrinoJWTAudience},
	} {
		if v.value == "" {
			missing = append(missing, v.env)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("tool %q signs its kernel in, which needs %s set on the agent", tool.Key, strings.Join(missing, ", "))
	}
	return nil
}

func (c Config) gatewayDomains() domain.GatewayDomains {
	return domain.GatewayDomains{Dataplane: c.GatewayDomain, Tools: cmp.Or(c.ToolsDomain, c.GatewayDomain)}
}

// toolPodContext is what a tool pod takes from the agent's configuration.
func (c Config) toolPodContext() domain.ToolPodContext {
	caName := strings.TrimSpace(c.TrinoJWTJWKSCASecretName)
	caKey := ""
	if caName != "" {
		caKey = strings.TrimSpace(c.TrinoJWTJWKSCASecretKey)
		if caKey == "" {
			caKey = defaultJWKSCASecretKey
		}
	}
	return domain.ToolPodContext{
		Namespace:          c.Namespace,
		GatewayDomain:      c.GatewayDomain,
		ToolsDomain:        c.gatewayDomains().Tools,
		WorkspaceID:        c.WorkspaceID,
		Issuer:             c.TrinoJWTIssuer,
		Audience:           c.TrinoJWTAudience,
		IssuerCASecretName: caName,
		IssuerCASecretKey:  caKey,
		ImagePullSecrets:   c.ImagePullSecrets,
	}
}

// createToolSessionResources creates the pod before the Service, and
// EnsureToolSessionStopped deletes them the other way round, so a Service
// never outlives its pod: ToolSessionIDs finds sessions by their pods, and a
// Service left alone would keep a gateway route nothing could remove.
func (e *Executor) createToolSessionResources(ctx context.Context, s domain.ToolSessionSpec, tool domain.ResolvedTool) error {
	volume := domain.ToolVolumeName(s.Tool, s.OwnerSub)
	if err := e.checkToolVolumeFree(ctx, s.ID, volume); err != nil {
		return err
	}
	if err := e.ensureToolVolume(ctx, volume, domain.RenderToolVolumeClaim(s, tool, e.cfg.Namespace)); err != nil {
		return fmt.Errorf("volume: %w", err)
	}
	name := domain.ToolSessionName(s.ID)
	toolPod := domain.RenderToolPod(s, tool, e.cfg.toolPodContext())
	if err := e.applyResource(ctx, e.namespacePath("pods"), name, toolPod); err != nil {
		return fmt.Errorf("pod: %w", err)
	}
	svc := domain.RenderToolService(s, tool, e.cfg.Namespace)
	if err := e.applyResource(ctx, e.namespacePath("services"), name, svc); err != nil {
		return fmt.Errorf("service: %w", err)
	}
	return nil
}

// checkToolVolumeFree refuses to start a session while another session's pod
// uses the same volume. The volume is ReadWriteOnce, so the new pod would at
// best wait, and at worst two sessions of one user would write one working
// copy at once.
func (e *Executor) checkToolVolumeFree(ctx context.Context, id, volume string) error {
	pods, err := e.listToolPods(ctx, domain.ToolSessionSelector+","+domain.ToolSessionLabelVolume+"="+volume)
	if err != nil {
		return err
	}
	for _, p := range pods {
		if other := p.Metadata.Labels[domain.ToolSessionLabelID]; other != id {
			return fmt.Errorf("the user's %s volume is in use by tool session %s; stop that session first", p.Metadata.Labels[domain.ToolSessionLabelTool], other)
		}
	}
	return nil
}

// ensureToolVolume creates the volume only when it does not exist. It never
// deletes or replaces one, since the volume holds the user's work, and so it
// does not go through applyResource, which replaces on conflict.
func (e *Executor) ensureToolVolume(ctx context.Context, name string, claim map[string]any) error {
	_, status, err := e.k8s.Get(ctx, e.namespacePath("persistentvolumeclaims")+"/"+name)
	if err != nil {
		return fmt.Errorf("GET %s: %w", name, err)
	}
	switch status {
	case http.StatusOK:
		return nil
	case http.StatusNotFound:
		return e.createToolVolume(ctx, claim)
	}
	return fmt.Errorf("GET %s: HTTP %d", name, status)
}

// createToolVolume POSTs the claim. A conflict means another reconcile
// created it first, which is the outcome wanted.
func (e *Executor) createToolVolume(ctx context.Context, claim map[string]any) error {
	data, err := json.Marshal(claim)
	if err != nil {
		return err
	}
	path := e.namespacePath("persistentvolumeclaims")
	status, err := e.k8s.Post(ctx, path, data)
	if err != nil {
		return err
	}
	if status >= 400 && status != http.StatusConflict {
		return fmt.Errorf("POST %s returned %d", path, status)
	}
	return nil
}

// EnsureToolSessionStopped deletes a session's Service, then its pod. The
// user's volume is kept for their next session. A failed Service delete
// leaves the pod, so the next pass still finds the session and retries.
func (e *Executor) EnsureToolSessionStopped(ctx context.Context, id string) error {
	name, err := toolSessionName(id)
	if err != nil {
		return err
	}
	if err := e.k8s.Delete(ctx, e.namespacePath("services")+"/"+name); err != nil {
		return fmt.Errorf("service: %w", err)
	}
	if err := e.k8s.Delete(ctx, e.namespacePath("pods")+"/"+name); err != nil {
		return fmt.Errorf("pod: %w", err)
	}
	return nil
}

// ToolSessionIDs is the session ID of every tool session pod, ready or not,
// so a session removed from the spec is stopped whatever state it is in.
func (e *Executor) ToolSessionIDs(ctx context.Context) []string {
	pods, err := e.listToolPods(ctx, domain.ToolSessionSelector)
	if err != nil {
		slog.Warn("tool sessions: cannot list pods", "err", err)
		return nil
	}
	var ids []string
	for _, p := range pods {
		if id := p.Metadata.Labels[domain.ToolSessionLabelID]; id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

func (e *Executor) listToolPods(ctx context.Context, selector string) ([]pod, error) {
	body, status, err := e.k8s.Get(ctx, e.namespacePath("pods")+"?labelSelector="+selector)
	if err != nil {
		return nil, fmt.Errorf("list tool session pods: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list tool session pods: HTTP %d", status)
	}
	var list podList
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode tool session pods: %w", err)
	}
	return list.Items, nil
}

// toolSessionName is the pod and Service name of session id, refusing an ID
// the contract would not accept so it can never shape a request path.
func toolSessionName(id string) (string, error) {
	if !clusterspec.ValidToolSessionID(id) {
		return "", fmt.Errorf("invalid tool session ID %q", id)
	}
	return domain.ToolSessionName(id), nil
}

// namespacePath is the path of a core resource collection in the agent's
// namespace.
func (e *Executor) namespacePath(resource string) string {
	return "/api/v1/namespaces/" + e.cfg.Namespace + "/" + resource
}
