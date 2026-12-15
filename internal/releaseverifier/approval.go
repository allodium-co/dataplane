package releaseverifier

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/k8sclient"
)

var ErrApprovalAlreadyExists = errors.New("release approval already exists")

type ReleaseApprovalStore interface {
	Get(ctx context.Context, name string) (ReleaseApproval, bool, error)
	List(ctx context.Context) ([]ReleaseApproval, error)
	Create(ctx context.Context, approval ReleaseApproval) (ReleaseApproval, error)
}

type K8sReleaseApprovalStore struct {
	client    *k8sclient.Client
	namespace string
}

func NewK8sReleaseApprovalStore(client *k8sclient.Client, namespace string) *K8sReleaseApprovalStore {
	return &K8sReleaseApprovalStore{
		client:    client,
		namespace: namespace,
	}
}

func (s *K8sReleaseApprovalStore) collectionPath() string {
	return "/apis/" + APIVersion + "/namespaces/" + url.PathEscape(s.namespace) + "/" + ReleaseApprovalResource
}

func (s *K8sReleaseApprovalStore) itemPath(name string) string {
	return s.collectionPath() + "/" + url.PathEscape(name)
}

func (s *K8sReleaseApprovalStore) Get(ctx context.Context, name string) (ReleaseApproval, bool, error) {
	if name == "" {
		return ReleaseApproval{}, false, errors.New("release approval name is required")
	}
	body, status, err := s.client.Get(ctx, s.itemPath(name))
	if err != nil {
		return ReleaseApproval{}, false, fmt.Errorf("get release approval %s: %w", name, err)
	}
	if status == http.StatusNotFound {
		return ReleaseApproval{}, false, nil
	}
	if status != http.StatusOK {
		return ReleaseApproval{}, false, fmt.Errorf("get release approval %s: HTTP %d", name, status)
	}
	return decodeReleaseApproval(name, body)
}

func decodeReleaseApproval(name string, body []byte) (ReleaseApproval, bool, error) {
	var approval ReleaseApproval
	if err := json.Unmarshal(body, &approval); err != nil {
		return ReleaseApproval{}, false, fmt.Errorf("decode release approval %s: %w", name, err)
	}
	return approval, true, nil
}

func (s *K8sReleaseApprovalStore) List(ctx context.Context) ([]ReleaseApproval, error) {
	body, status, err := s.client.Get(ctx, s.collectionPath())
	if err != nil {
		return nil, fmt.Errorf("list release approvals: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list release approvals: HTTP %d", status)
	}
	var list ReleaseApprovalList
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode release approval list: %w", err)
	}
	slices.SortFunc(list.Items, func(a, b ReleaseApproval) int {
		return cmp.Compare(a.Metadata.Name, b.Metadata.Name)
	})
	return list.Items, nil
}

func (s *K8sReleaseApprovalStore) Create(ctx context.Context, approval ReleaseApproval) (ReleaseApproval, error) {
	if approval.Metadata.Name == "" {
		return ReleaseApproval{}, errors.New("release approval metadata.name is required")
	}
	approval.APIVersion = APIVersion
	approval.Kind = ReleaseApprovalKind
	approval.Metadata.Namespace = s.namespace

	raw, err := json.Marshal(approval)
	if err != nil {
		return ReleaseApproval{}, fmt.Errorf("marshal release approval %s: %w", approval.Metadata.Name, err)
	}
	status, err := s.client.Post(ctx, s.collectionPath(), raw)
	if err != nil {
		return ReleaseApproval{}, fmt.Errorf("create release approval %s: %w", approval.Metadata.Name, err)
	}
	if err := checkCreateApprovalStatus(approval.Metadata.Name, status); err != nil {
		return ReleaseApproval{}, err
	}
	return approval, nil
}

func checkCreateApprovalStatus(name string, status int) error {
	if status == http.StatusConflict {
		return fmt.Errorf("create release approval %s: %w", name, ErrApprovalAlreadyExists)
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return fmt.Errorf("create release approval %s: HTTP %d", name, status)
	}
	return nil
}

func ApprovalsUnderPinnedRoot(approvals []ReleaseApproval, pinnedFingerprint string) []ReleaseApproval {
	return slices.DeleteFunc(slices.Clone(approvals), func(a ReleaseApproval) bool {
		return a.Spec.PinnedRootFingerprint != pinnedFingerprint
	})
}

func FindMatchingApproval(approvals []ReleaseApproval, digest release.Digest) (ReleaseApproval, bool) {
	if digest == "" {
		return ReleaseApproval{}, false
	}
	var best ReleaseApproval
	var found bool
	want := string(digest)
	for _, a := range approvals {
		if a.Spec.Digest != want {
			continue
		}
		if !found || approvalBetter(a, best) {
			best = a
			found = true
		}
	}
	return best, found
}

func approvalBetter(candidate, current ReleaseApproval) bool {
	if candidate.Spec.SkipSoak != current.Spec.SkipSoak {
		return candidate.Spec.SkipSoak
	}
	return candidate.Metadata.Name < current.Metadata.Name
}

type ApproveOptions struct {
	Version  string
	SkipSoak bool
	Reason   string
	Soak     time.Duration
	SoakSet  bool
	Now      func() time.Time
}

type ApproveResult struct {
	Approval        ReleaseApproval
	FirstVerifiedAt string
	SoakEndsAt      string
	SoakRemaining   time.Duration
	SoakKnown       bool
	Held            bool
	HoldReason      string
}

func ApproveRelease(
	ctx context.Context,
	releases ReleaseStore,
	approvals ReleaseApprovalStore,
	opts ApproveOptions,
) (ApproveResult, error) {
	opts, err := normalizeApproveOptions(opts)
	if err != nil {
		return ApproveResult{}, err
	}
	rel, err := loadVerifiedRelease(ctx, releases, opts.Version)
	if err != nil {
		return ApproveResult{}, err
	}
	name, err := resolveApprovalName(ctx, approvals, opts.Version, rel.Status, opts.SkipSoak)
	if err != nil {
		return ApproveResult{}, err
	}
	created, err := approvals.Create(ctx, ReleaseApproval{
		Metadata: ObjectMeta{Name: name},
		Spec: ReleaseApprovalSpec{
			Version:  opts.Version,
			Digest:   rel.Status.Digest,
			SkipSoak: opts.SkipSoak,
			Reason:   strings.TrimSpace(opts.Reason),

			PinnedRootFingerprint: rel.Status.PinnedRootFingerprint,
		},
	})
	if err != nil {
		return ApproveResult{}, err
	}
	return buildApproveResult(created, rel.Status, opts.Soak, opts.Now()), nil
}

func normalizeApproveOptions(opts ApproveOptions) (ApproveOptions, error) {
	opts.Version = strings.TrimSpace(opts.Version)
	if opts.Version == "" {
		return ApproveOptions{}, errors.New("release version is required")
	}
	if opts.Soak < 0 {
		return ApproveOptions{}, errors.New("soak duration must be non-negative")
	}
	if !opts.SoakSet && opts.Soak == 0 {
		opts.Soak = DefaultSoak
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return opts, nil
}

func loadVerifiedRelease(ctx context.Context, releases ReleaseStore, version string) (Release, error) {
	relName := ReleaseObjectName(version)
	rel, found, err := releases.Get(ctx, relName)
	if err != nil {
		return Release{}, fmt.Errorf("lookup release %s: %w", relName, err)
	}
	if !found {
		return Release{}, fmt.Errorf("release %s not found", relName)
	}
	if err := validateVerifiedRelease(rel, version); err != nil {
		return Release{}, err
	}
	return rel, nil
}

func validateVerifiedRelease(rel Release, version string) error {
	if rel.Status.Phase == PhaseReplaced {
		return replacedRefusal(rel)
	}
	if !rel.Status.Verified {
		return fmt.Errorf("release %s is not verified (phase=%s reason=%s)", rel.Metadata.Name, rel.Status.Phase, rel.Status.Reason)
	}
	if !isValidDigest(rel.Status.Digest) {
		return fmt.Errorf("release %s has invalid verified digest %q", rel.Metadata.Name, rel.Status.Digest)
	}
	if !isValidDigest(rel.Status.PinnedRootFingerprint) {
		return fmt.Errorf("release %s does not record the pinned root it was verified under; wait for the verifier's next check", rel.Metadata.Name)
	}
	if rel.Status.Version != "" && rel.Status.Version != version {
		return fmt.Errorf("release %s version %q does not match requested %q", rel.Metadata.Name, rel.Status.Version, version)
	}
	return nil
}

func resolveApprovalName(ctx context.Context, approvals ReleaseApprovalStore, version string, status ReleaseStatus, skipSoak bool) (string, error) {
	baseName := ReleaseApprovalObjectName(version)
	existing, found, err := approvals.Get(ctx, baseName)
	if err != nil {
		return "", fmt.Errorf("check existing release approval %s: %w", baseName, err)
	}
	if !found {
		return baseName, nil
	}
	if existing.Spec.PinnedRootFingerprint != status.PinnedRootFingerprint {
		return prefixedObjectName("approval-", version+"-"+shortFingerprint(status.PinnedRootFingerprint)), nil
	}
	if skipSoak && existing.Spec.Digest == status.Digest && !existing.Spec.SkipSoak {
		return prefixedObjectName("approval-", version+"-skip-soak"), nil
	}
	return baseName, nil
}

func shortFingerprint(fingerprint string) string {
	hash := strings.TrimPrefix(fingerprint, "sha256:")
	return hash[:min(12, len(hash))]
}

func buildApproveResult(created ReleaseApproval, status ReleaseStatus, soak time.Duration, now time.Time) ApproveResult {
	endsAt, rem, known := computeSoakWindow(status.FirstVerifiedAt, soak, now)
	res := ApproveResult{
		Approval:        created,
		FirstVerifiedAt: status.FirstVerifiedAt,
		SoakEndsAt:      endsAt,
		SoakRemaining:   rem,
		SoakKnown:       known,
	}
	if status.Hold != nil {
		res.Held = true
		res.HoldReason = status.Hold.Reason
	}
	return res
}

func computeSoakWindow(firstVerifiedAt string, soak time.Duration, now time.Time) (string, time.Duration, bool) {
	if firstVerifiedAt == "" {
		return "", 0, false
	}
	firstAt, err := time.Parse(time.RFC3339, firstVerifiedAt)
	if err != nil {
		return "", 0, false
	}
	endsAt := firstAt.UTC().Add(soak)
	rem := endsAt.Sub(now.UTC()).Truncate(time.Second)
	if rem < 0 {
		rem = 0
	}
	return endsAt.Format(time.RFC3339), rem, true
}
