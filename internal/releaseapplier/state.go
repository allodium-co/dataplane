package releaseapplier

import (
	"time"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	PlatformStateKind       = "PlatformState"
	PlatformStateResource   = releaseverifier.PlatformStateResource
	PlatformStateObjectName = releaseverifier.PlatformStateObjectName
	RetryAnnotation         = "lakehouse.allodium.dev/retry"
)

type Phase string

const (
	PhaseIdle     Phase = "Idle"
	PhaseApplying Phase = "Applying"
	PhaseBlocked  Phase = "Blocked"
	PhaseFailed   Phase = "Failed"
)

type Trigger string

const (
	TriggerRelease Trigger = "release"
	TriggerFacts   Trigger = "facts"

	TriggerRollback Trigger = "rollback"
)

type ObjectMeta struct {
	Name            string            `json:"name"`
	Namespace       string            `json:"namespace,omitempty"`
	ResourceVersion string            `json:"resourceVersion,omitempty"`
	Annotations     map[string]string `json:"annotations,omitempty"`
}

type PlatformState struct {
	APIVersion string         `json:"apiVersion"`
	Kind       string         `json:"kind"`
	Metadata   ObjectMeta     `json:"metadata"`
	Status     PlatformStatus `json:"status"`
}

type PlatformStatus struct {
	Phase           Phase            `json:"phase"`
	Reason          string           `json:"reason,omitempty"`
	Message         string           `json:"message,omitempty"`
	Target          *Target          `json:"target,omitempty"`
	LastCheckedAt   string           `json:"lastCheckedAt,omitempty"`
	Lock            *Lock            `json:"lock,omitempty"`
	Floors          []Floor          `json:"floors,omitempty"`
	FeedRecords     []FeedRecord     `json:"feedRecords,omitempty"`
	Applied         *AppliedRelease  `json:"applied,omitempty"`
	PreviousApplied *AppliedRelease  `json:"previousApplied,omitempty"`
	Operation       *Operation       `json:"operation,omitempty"`
	Failure         *Failure         `json:"failure,omitempty"`
	Rollback        *Rollback        `json:"rollback,omitempty"`
	Inventory       []InventoryEntry `json:"inventory,omitempty"`
	Drift           *Drift           `json:"drift,omitempty"`
}

type Target struct {
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

type Lock struct {
	Holder    string `json:"holder"`
	RenewedAt string `json:"renewedAt"`
}

type Floor struct {
	RootFingerprint       string `json:"rootFingerprint"`
	ActiveRootFingerprint string `json:"activeRootFingerprint"`
	Sequence              int64  `json:"sequence"`
	Digest                string `json:"digest"`
}

type FeedRecord struct {
	RootFingerprint       string        `json:"rootFingerprint"`
	ActiveRootFingerprint string        `json:"activeRootFingerprint"`
	RootVersion           int64         `json:"rootVersion"`
	TimestampVersions     []RoleVersion `json:"timestampVersions,omitzero"`
	SnapshotVersions      []RoleVersion `json:"snapshotVersions,omitzero"`
	TargetsVersion        int64         `json:"targetsVersion"`
	RevocationsVersion    int64         `json:"revocationsVersion"`
}

type RoleVersion struct {
	Version int64    `json:"version"`
	Keys    []string `json:"keys"`
}

type AppliedRelease struct {
	Version         string `json:"version"`
	Sequence        int64  `json:"sequence"`
	Digest          string `json:"digest"`
	Channel         string `json:"channel"`
	RootFingerprint string `json:"rootFingerprint"`
	ConfigHash      string `json:"configHash"`
	AppliedAt       string `json:"appliedAt"`
}

type Operation struct {
	ID                string   `json:"id"`
	Trigger           Trigger  `json:"trigger"`
	Version           string   `json:"version"`
	Sequence          int64    `json:"sequence"`
	Digest            string   `json:"digest"`
	Channel           string   `json:"channel"`
	RootFingerprint   string   `json:"rootFingerprint"`
	ConfigHash        string   `json:"configHash"`
	StartedAt         string   `json:"startedAt"`
	StepIndex         int      `json:"stepIndex"`
	StepName          string   `json:"stepName,omitempty"`
	StepStartedAt     string   `json:"stepStartedAt,omitempty"`
	BlockedReason     string   `json:"blockedReason,omitempty"`
	LastBlockedUID    string   `json:"lastBlockedUID,omitempty"`
	RunningCompute    []string `json:"runningCompute,omitempty"`
	AgentReconciledAt string   `json:"agentReconciledAt,omitempty"`
	PointOfNoReturn   string   `json:"pointOfNoReturn,omitempty"`
}

type Failure struct {
	Version    string `json:"version"`
	Digest     string `json:"digest"`
	ConfigHash string `json:"configHash"`
	Step       string `json:"step"`
	Reason     string `json:"reason"`
	Message    string `json:"message,omitempty"`
	FailedAt   string `json:"failedAt"`
	RetryToken string `json:"retryToken,omitempty"`
}

type Rollback struct {
	Version         string `json:"version"`
	Sequence        int64  `json:"sequence"`
	Digest          string `json:"digest"`
	RootFingerprint string `json:"rootFingerprint"`
	Reason          string `json:"reason,omitempty"`
	Message         string `json:"message,omitempty"`
	StartedAt       string `json:"startedAt"`
}

type InventoryEntry struct {
	Component  string `json:"component"`
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace"`
	Name       string `json:"name"`
}

type Drift struct {
	CheckedAt    string                       `json:"checkedAt"`
	Version      string                       `json:"version"`
	Drifted      bool                         `json:"drifted"`
	DriftedCount int                          `json:"driftedCount"`
	Objects      []releaseverifier.ObjectDiff `json:"objects,omitempty"`
}

type objectKey struct {
	apiVersion string
	kind       string
	namespace  string
	name       string
}

func (e InventoryEntry) key() objectKey {
	return objectKey{apiVersion: e.APIVersion, kind: e.Kind, namespace: e.Namespace, name: e.Name}
}

func renderedKey(obj releaseverifier.RenderedObject) objectKey {
	return objectKey{apiVersion: obj.APIVersion, kind: obj.Kind, namespace: obj.Namespace, name: obj.Name}
}

func (k objectKey) String() string {
	return k.kind + " " + k.namespace + "/" + k.name
}

func inventoryOf(objects []releaseverifier.RenderedObject) []InventoryEntry {
	out := make([]InventoryEntry, 0, len(objects))
	for _, obj := range objects {
		out = append(out, InventoryEntry{
			Component:  obj.Component,
			APIVersion: obj.APIVersion,
			Kind:       obj.Kind,
			Namespace:  obj.Namespace,
			Name:       obj.Name,
		})
	}
	return out
}

func unionInventory(current, added []InventoryEntry) []InventoryEntry {
	addedKeys := inventoryKeys(added)
	out := make([]InventoryEntry, 0, len(current)+len(added))
	for _, entry := range current {
		if _, replaced := addedKeys[entry.key()]; !replaced {
			out = append(out, entry)
		}
	}
	return append(out, added...)
}

func inventoryKeys(entries []InventoryEntry) map[objectKey]struct{} {
	keys := make(map[objectKey]struct{}, len(entries))
	for _, entry := range entries {
		keys[entry.key()] = struct{}{}
	}
	return keys
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

func parseTime(raw string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, raw)
	return t, err == nil
}
