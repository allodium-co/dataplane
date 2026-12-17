package releaseverifier

import "strings"

const (
	APIGroup                 = "lakehouse.allodium.dev"
	APIVersion               = "lakehouse.allodium.dev/v1alpha1"
	ReleaseKind              = "Release"
	ReleaseResource          = "releases"
	ReleaseApprovalKind      = "ReleaseApproval"
	ReleaseApprovalResource  = "releaseapprovals"
	CurrentReleaseObjectName = "current"
	ImageAllowListKind       = "ImageAllowList"
	ImageAllowListResource   = "imageallowlists"
	AllowListObjectName      = "image-digest-allowlist"

	OwnerLabelKey   = "allodium.io/owner"
	OwnerLabelValue = "updater"

	releaseObjectPrefix = "release-"

	maxDNS1123SubdomainLen = 253
)

type Phase string

const (
	PhaseCurrent   Phase = "Current"
	PhaseAvailable Phase = "Available"
	PhaseRefused   Phase = "Refused"
	PhaseStale     Phase = "Stale"
	PhaseBlocked   Phase = "Blocked"
	PhaseReplaced  Phase = "Replaced"
)

type CheckStatus string

const (
	CheckPassed  CheckStatus = "passed"
	CheckFailed  CheckStatus = "failed"
	CheckWarn    CheckStatus = "warn"
	CheckSkipped CheckStatus = "skipped"
)

type DiffAction string

const (
	DiffActionCreate    DiffAction = "create"
	DiffActionUpdate    DiffAction = "update"
	DiffActionUnchanged DiffAction = "unchanged"
)

type AdoptionState string

const (
	AdoptionNew       AdoptionState = "new"
	AdoptionAdoptable AdoptionState = "adoptable"
	AdoptionDrifted   AdoptionState = "drifted"
	AdoptionManaged   AdoptionState = "managed"
)

type ObjectMeta struct {
	Name              string `json:"name"`
	Namespace         string `json:"namespace,omitempty"`
	CreationTimestamp string `json:"creationTimestamp,omitempty"`
	ResourceVersion   string `json:"resourceVersion,omitempty"`
}

type Release struct {
	APIVersion string        `json:"apiVersion"`
	Kind       string        `json:"kind"`
	Metadata   ObjectMeta    `json:"metadata"`
	Spec       ReleaseSpec   `json:"spec"`
	Status     ReleaseStatus `json:"status,omitempty"`
}

type ReleaseList struct {
	Items []Release `json:"items"`
}

type ReleaseSpec struct {
	Channel  string `json:"channel"`
	Version  string `json:"version,omitempty"`
	Sequence int64  `json:"sequence,omitempty"`
	Digest   string `json:"digest,omitempty"`
}

type ImageAllowList struct {
	APIVersion string             `json:"apiVersion"`
	Kind       string             `json:"kind"`
	Metadata   ObjectMeta         `json:"metadata"`
	Spec       ImageAllowListSpec `json:"spec"`
}

type ImageAllowListSpec struct {
	BaselineVersion string              `json:"baselineVersion,omitempty"`
	Baseline        map[string][]string `json:"baseline,omitzero"`
	Components      map[string][]string `json:"components,omitempty"`
	Verified        map[string][]string `json:"verified,omitempty"`
	Extra           []string            `json:"extra,omitempty"`

	VerifiedReleases map[string]VerifiedRelease `json:"verifiedReleases,omitempty"`
}

type VerifiedRelease struct {
	PinnedRootFingerprint string              `json:"pinnedRootFingerprint"`
	Sequence              int64               `json:"sequence"`
	Images                map[string][]string `json:"images"`
}

type ReleaseApproval struct {
	APIVersion string              `json:"apiVersion"`
	Kind       string              `json:"kind"`
	Metadata   ObjectMeta          `json:"metadata"`
	Spec       ReleaseApprovalSpec `json:"spec"`
}

type ReleaseApprovalList struct {
	Items []ReleaseApproval `json:"items"`
}

type ReleaseApprovalSpec struct {
	Version     string `json:"version"`
	Digest      string `json:"digest"`
	SkipSoak    bool   `json:"skipSoak,omitempty"`
	Reason      string `json:"reason,omitempty"`
	Cosignature string `json:"cosignature,omitempty"`

	PinnedRootFingerprint string `json:"pinnedRootFingerprint"`
}

type PolicyGateStatus struct {
	Policy         string   `json:"policy"`
	Ring           string   `json:"ring,omitempty"`
	Promoted       bool     `json:"promoted"`
	SoakSatisfied  bool     `json:"soakSatisfied"`
	Approved       bool     `json:"approved"`
	Cosigned       bool     `json:"cosigned"`
	SkipSoak       bool     `json:"skipSoak,omitempty"`
	ApprovalName   string   `json:"approvalName,omitempty"`
	RingDelayHours int      `json:"ringDelayHours,omitempty"`
	SoakEndsAt     string   `json:"soakEndsAt,omitempty"`
	ClockSkewed    bool     `json:"clockSkewed,omitempty"`
	WaitingFor     []string `json:"waitingFor,omitempty"`
}

type ReleaseStatus struct {
	Phase              Phase                 `json:"phase"`
	Verified           bool                  `json:"verified"`
	Stale              bool                  `json:"stale"`
	Version            string                `json:"version,omitempty"`
	Sequence           int64                 `json:"sequence,omitempty"`
	Channel            string                `json:"channel,omitempty"`
	Digest             string                `json:"digest,omitempty"`
	RootVersion        int64                 `json:"rootVersion,omitempty"`
	RootFingerprint    string                `json:"rootFingerprint,omitempty"`
	Reason             string                `json:"reason,omitempty"`
	Message            string                `json:"message,omitempty"`
	ReplacedBy         string                `json:"replacedBy,omitempty"`
	FirstVerifiedAt    string                `json:"firstVerifiedAt,omitempty"`
	LastCheckedAt      string                `json:"lastCheckedAt,omitempty"`
	LastSuccessAt      string                `json:"lastSuccessAt,omitempty"`
	TimestampExpiresAt string                `json:"timestampExpiresAt,omitempty"`
	Conditions         []Condition           `json:"conditions,omitempty"`
	Warnings           []VerificationWarning `json:"warnings,omitempty"`
	Hold               *HoldInfo             `json:"hold,omitempty"`
	Checks             []VerificationCheck   `json:"checks,omitempty"`
	Requirements       *RequirementsStatus   `json:"requirements,omitempty"`
	Gate               *PolicyGateStatus     `json:"gate,omitempty"`
	Plan               *PlanStatus           `json:"plan,omitempty"`
	Diff               *DiffStatus           `json:"diff,omitempty"`
	Drift              *DriftStatus          `json:"drift,omitempty"`

	PinnedRootFingerprint string `json:"pinnedRootFingerprint,omitempty"`
}

type ConditionStatus string

const (
	ConditionTrue  ConditionStatus = "True"
	ConditionFalse ConditionStatus = "False"
)

type Condition struct {
	Type               string          `json:"type"`
	Status             ConditionStatus `json:"status"`
	Reason             string          `json:"reason"`
	Message            string          `json:"message,omitempty"`
	LastTransitionTime string          `json:"lastTransitionTime"`
}

type VerificationWarning struct {
	Reason string `json:"reason"`
	Detail string `json:"detail,omitempty"`
}

type HoldInfo struct {
	Digest   string `json:"digest"`
	Reason   string `json:"reason"`
	IssuedAt string `json:"issuedAt"`
	Expires  string `json:"expires"`
}

type VerificationCheck struct {
	Name   string      `json:"name"`
	Status CheckStatus `json:"status"`
	Reason string      `json:"reason,omitempty"`
	Detail string      `json:"detail,omitempty"`
}

type RequirementsStatus struct {
	Met                 bool     `json:"met"`
	Updater             int      `json:"updater,omitempty"`
	Module              string   `json:"module,omitempty"`
	CRDRevision         int      `json:"crdRevision,omitempty"`
	ConfigSchema        int      `json:"configSchema,omitempty"`
	Kubernetes          string   `json:"kubernetes,omitempty"`
	UpgradeFromSequence int64    `json:"upgradeFromSequence,omitempty"`
	BlockedBy           []string `json:"blockedBy,omitempty"`
}

type PlanStatus struct {
	Disruption string          `json:"disruption,omitempty"`
	Steps      []PlanStep      `json:"steps,omitempty"`
	Migrations []PlanMigration `json:"migrations,omitempty"`
}

type PlanStep struct {
	Name           string `json:"name"`
	Kind           string `json:"kind"`
	Component      string `json:"component"`
	Job            string `json:"job,omitempty"`
	TimeoutSeconds int    `json:"timeoutSeconds,omitempty"`
}

type PlanMigration struct {
	ID                  string `json:"id"`
	Component           string `json:"component"`
	Database            string `json:"database,omitempty"`
	Job                 string `json:"job"`
	Class               string `json:"class"`
	RequiresFromVersion string `json:"requiresFromVersion,omitempty"`
}

type DiffStatus struct {
	RenderedCount  int          `json:"renderedCount"`
	CreatedCount   int          `json:"createdCount"`
	ModifiedCount  int          `json:"modifiedCount"`
	UnchangedCount int          `json:"unchangedCount"`
	AdoptableCount int          `json:"adoptableCount"`
	DriftedCount   int          `json:"driftedCount"`
	Objects        []ObjectDiff `json:"objects,omitempty"`
}

type DriftStatus struct {
	Drifted        bool         `json:"drifted"`
	DriftedCount   int          `json:"driftedCount"`
	AdoptableCount int          `json:"adoptableCount"`
	CheckedVersion string       `json:"checkedVersion,omitempty"`
	Objects        []ObjectDiff `json:"objects,omitempty"`
}

type ObjectDiff struct {
	Component   string        `json:"component,omitempty"`
	APIVersion  string        `json:"apiVersion"`
	Kind        string        `json:"kind"`
	Namespace   string        `json:"namespace,omitempty"`
	Name        string        `json:"name"`
	Action      DiffAction    `json:"action"`
	Adoption    AdoptionState `json:"adoption"`
	HelmRelease string        `json:"helmRelease,omitempty"`
	Changes     []FieldDiff   `json:"changes,omitempty"`
}

type FieldDiff struct {
	Path    string `json:"path"`
	Live    string `json:"live,omitempty"`
	Desired string `json:"desired,omitempty"`
}

func ReleaseObjectName(version string) string {
	return prefixedObjectName(releaseObjectPrefix, version)
}

func ReleaseApprovalObjectName(version string) string {
	return prefixedObjectName("approval-", version)
}

func FeedStatusObjectName(channel string) string {
	return prefixedObjectName("feed-", channel)
}

func prefixedObjectName(prefix, raw string) string {
	sanitized := sanitizeDNS1123(raw)
	if sanitized == "" {
		sanitized = "unknown"
	}
	name := prefix + sanitized
	if len(name) > maxDNS1123SubdomainLen {
		name = strings.TrimRight(name[:maxDNS1123SubdomainLen], "-.")
	}
	return name
}

func sanitizeDNS1123(raw string) string {
	parts := strings.Split(strings.ToLower(raw), ".")
	labels := make([]string, 0, len(parts))
	for _, part := range parts {
		if label := sanitizeDNS1123Label(part); label != "" {
			labels = append(labels, label)
		}
	}
	return strings.Join(labels, ".")
}

func sanitizeDNS1123Label(s string) string {
	mapped := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		return '-'
	}, s)
	return strings.Trim(mapped, "-")
}
