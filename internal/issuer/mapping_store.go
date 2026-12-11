package issuer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/allodium-co/contract/tokenclaims"
)

const maxServiceAccountClientIDLen = 63

var (
	ErrForbiddenServiceAccountRole = errors.New("issuer mapping: service account role is forbidden")

	groupNamePattern              = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	reservedGroupNames            = []string{"service_admin", "ALL", "trino-catalog-reader", "spark-catalog-writer"}
	serviceAccountClientIDPattern = regexp.MustCompile(`^svc-[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
)

func ValidGroupName(name string) bool {
	return groupNamePattern.MatchString(name) && !slices.Contains(reservedGroupNames, name)
}

func ValidServiceAccountClientID(id string) bool {
	return len(id) <= maxServiceAccountClientIDLen && serviceAccountClientIDPattern.MatchString(id)
}

func IsForbiddenServiceAccountRole(r tokenclaims.Role) bool {
	return r == tokenclaims.RoleWorkspaceAdmin || r == tokenclaims.RoleCatalogAdmin
}

type MappingConfig struct {
	Groups               map[string]string                `json:"groups,omitempty"`
	RoleBindings         RoleBindingsConfig               `json:"role_bindings,omitempty"`
	CatalogAdminSubjects []string                         `json:"catalog_admin_subjects,omitempty"`
	ServiceAccounts      map[string]ServiceAccountBinding `json:"service_accounts,omitempty"`
}

type RoleBindingsConfig struct {
	ByGroup   map[string][]string `json:"by_group,omitempty"`
	BySubject map[string][]string `json:"by_subject,omitempty"`
}

type ServiceAccountBinding struct {
	Groups        []string `json:"groups,omitempty"`
	AllodiumRoles []string `json:"allodium_roles,omitempty"`
}

type MappingChange struct {
	Groups                int
	RoleBindingsByGroup   int
	RoleBindingsBySubject int
	CatalogAdminSubjects  int
	ServiceAccounts       int
}

type compiledMapping struct {
	groups               map[string]string
	rolesByGroup         map[string][]tokenclaims.Role
	rolesBySubject       map[string][]tokenclaims.Role
	catalogAdminSubjects map[string]struct{}
	serviceAccounts      map[string]MappedClaims
}

type FileMappingStore struct {
	path     string
	onChange func(MappingChange)

	mu      sync.Mutex
	rawHash [sha256.Size]byte
	snap    atomic.Pointer[compiledMapping]
}

var _ MappingStore = (*FileMappingStore)(nil)

func LoadFileMappingStore(path string, onChange func(MappingChange)) (*FileMappingStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("issuer mapping: file path is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("issuer mapping: read %s: %w", path, err)
	}
	compiled, err := parseMappingConfig(raw)
	if err != nil {
		return nil, err
	}
	store := &FileMappingStore{
		path:     path,
		onChange: onChange,
		rawHash:  sha256.Sum256(raw),
	}
	store.snap.Store(compiled)
	return store, nil
}

func (s *FileMappingStore) Reload() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := os.ReadFile(s.path)
	if err != nil {
		return false, fmt.Errorf("issuer mapping: read %s: %w", s.path, err)
	}
	hash := sha256.Sum256(raw)
	if hash == s.rawHash {
		return false, nil
	}
	compiled, err := parseMappingConfig(raw)
	if err != nil {
		return false, err
	}
	s.snap.Store(compiled)
	s.rawHash = hash
	if s.onChange != nil {
		s.onChange(compiled.summary())
	}
	return true, nil
}

func (s *FileMappingStore) MapUser(ctx context.Context, input IdentityInput) (MappedClaims, error) {
	if err := checkContext(ctx); err != nil {
		return MappedClaims{}, err
	}
	snap := s.snap.Load()
	return MappedClaims{
		Groups: mapUserGroups(snap, input.Groups),
		Roles:  mapUserRoles(snap, input),
	}, nil
}

func (s *FileMappingStore) MapServiceAccount(ctx context.Context, clientID string) (MappedClaims, error) {
	if err := checkContext(ctx); err != nil {
		return MappedClaims{}, err
	}
	if !ValidServiceAccountClientID(clientID) {
		return MappedClaims{}, ErrUnmappedServiceAccount
	}
	snap := s.snap.Load()
	claims, ok := snap.serviceAccounts[clientID]
	if !ok {
		return MappedClaims{}, ErrUnmappedServiceAccount
	}
	return MappedClaims{
		Groups: slices.Clone(claims.Groups),
		Roles:  slices.Clone(claims.Roles),
	}, nil
}

func IdentityInputFromUpstreamClaims(claims map[string]any, subjectClaim, groupsClaim string) IdentityInput {
	if subjectClaim == "" {
		subjectClaim = tokenclaims.ClaimSubject
	}
	if groupsClaim == "" {
		groupsClaim = tokenclaims.ClaimGroups
	}
	sub, _ := claims[subjectClaim].(string)
	return IdentityInput{
		Subject: sub,
		Groups:  extractStringSlice(claims[groupsClaim]),
	}
}

func extractStringSlice(raw any) []string {
	switch v := raw.(type) {
	case []string:
		return slices.Clone(v)
	case []any:
		return collectStrings(v)
	default:
		return nil
	}
}

func collectStrings(items []any) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func checkContext(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}

func mapUserGroups(snap *compiledMapping, idpGroups []string) []string {
	seen := make(map[string]struct{})
	for _, g := range idpGroups {
		if mapped, ok := snap.groups[g]; ok {
			seen[mapped] = struct{}{}
		}
	}
	return sortedStrings(seen)
}

func mapUserRoles(snap *compiledMapping, input IdentityInput) []tokenclaims.Role {
	seen := make(map[tokenclaims.Role]struct{})
	for _, g := range input.Groups {
		addRoles(seen, snap.rolesByGroup[g])
	}
	if input.Subject != "" {
		addRoles(seen, snap.rolesBySubject[input.Subject])
		if _, ok := snap.catalogAdminSubjects[input.Subject]; ok {
			seen[tokenclaims.RoleCatalogAdmin] = struct{}{}
		}
	}
	return sortedRoles(seen)
}

func addRoles(dst map[tokenclaims.Role]struct{}, roles []tokenclaims.Role) {
	for _, r := range roles {
		dst[r] = struct{}{}
	}
}

func sortedStrings(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

func sortedRoles(set map[tokenclaims.Role]struct{}) []tokenclaims.Role {
	if len(set) == 0 {
		return nil
	}
	out := make([]tokenclaims.Role, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	slices.Sort(out)
	return out
}

func (c *compiledMapping) summary() MappingChange {
	return MappingChange{
		Groups:                len(c.groups),
		RoleBindingsByGroup:   len(c.rolesByGroup),
		RoleBindingsBySubject: len(c.rolesBySubject),
		CatalogAdminSubjects:  len(c.catalogAdminSubjects),
		ServiceAccounts:       len(c.serviceAccounts),
	}
}

func parseMappingConfig(raw []byte) (*compiledMapping, error) {
	cfg, err := decodeMappingJSON(raw)
	if err != nil {
		return nil, err
	}
	return compileMapping(cfg)
}

func decodeMappingJSON(raw []byte) (MappingConfig, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return MappingConfig{}, errors.New("issuer mapping: config must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var cfg MappingConfig
	if err := dec.Decode(&cfg); err != nil {
		return MappingConfig{}, fmt.Errorf("issuer mapping: decode json: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return MappingConfig{}, errors.New("issuer mapping: unexpected trailing data after JSON object")
	}
	return cfg, nil
}

func compileMapping(cfg MappingConfig) (*compiledMapping, error) {
	groups, err := compileGroups(cfg.Groups)
	if err != nil {
		return nil, err
	}
	rolesByGroup, err := compileRoleBindings("role_bindings.by_group", cfg.RoleBindings.ByGroup)
	if err != nil {
		return nil, err
	}
	rolesBySubject, err := compileRoleBindings("role_bindings.by_subject", cfg.RoleBindings.BySubject)
	if err != nil {
		return nil, err
	}
	catalogAdmins, err := compileCatalogAdminSubjects(cfg.CatalogAdminSubjects)
	if err != nil {
		return nil, err
	}
	serviceAccounts, err := compileServiceAccounts(cfg.ServiceAccounts)
	if err != nil {
		return nil, err
	}
	return &compiledMapping{
		groups:               groups,
		rolesByGroup:         rolesByGroup,
		rolesBySubject:       rolesBySubject,
		catalogAdminSubjects: catalogAdmins,
		serviceAccounts:      serviceAccounts,
	}, nil
}

func compileGroups(in map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(in))
	for idpGroup, allodiumGroup := range in {
		if strings.TrimSpace(idpGroup) == "" {
			return nil, errors.New("issuer mapping: groups key must not be empty")
		}
		if !ValidGroupName(allodiumGroup) {
			return nil, fmt.Errorf("issuer mapping: invalid Allodium group name %q for IdP group %q", allodiumGroup, idpGroup)
		}
		out[idpGroup] = allodiumGroup
	}
	return out, nil
}

func compileRoleBindings(label string, in map[string][]string) (map[string][]tokenclaims.Role, error) {
	out := make(map[string][]tokenclaims.Role, len(in))
	for key, rawRoles := range in {
		if strings.TrimSpace(key) == "" {
			return nil, fmt.Errorf("issuer mapping: %s key must not be empty", label)
		}
		roles, err := compileRoles(fmt.Sprintf("%s[%q]", label, key), rawRoles, false)
		if err != nil {
			return nil, err
		}
		out[key] = roles
	}
	return out, nil
}

func compileRoles(label string, raw []string, forbidAdmin bool) ([]tokenclaims.Role, error) {
	seen := make(map[tokenclaims.Role]struct{}, len(raw))
	for _, r := range raw {
		role, err := tokenclaims.ParseRole(r)
		if err != nil {
			return nil, fmt.Errorf("issuer mapping: %s: %w", label, err)
		}
		if forbidAdmin && IsForbiddenServiceAccountRole(role) {
			return nil, fmt.Errorf("issuer mapping: %s: %w: %s", label, ErrForbiddenServiceAccountRole, role)
		}
		seen[role] = struct{}{}
	}
	return sortedRoles(seen), nil
}

func compileCatalogAdminSubjects(in []string) (map[string]struct{}, error) {
	out := make(map[string]struct{}, len(in))
	for _, sub := range in {
		if strings.TrimSpace(sub) == "" {
			return nil, errors.New("issuer mapping: catalog_admin_subjects entry must not be empty")
		}
		out[sub] = struct{}{}
	}
	return out, nil
}

func compileServiceAccounts(in map[string]ServiceAccountBinding) (map[string]MappedClaims, error) {
	out := make(map[string]MappedClaims, len(in))
	for clientID, binding := range in {
		if !ValidServiceAccountClientID(clientID) {
			return nil, fmt.Errorf("issuer mapping: invalid service account client id %q", clientID)
		}
		groups, err := compileServiceAccountGroups(clientID, binding.Groups)
		if err != nil {
			return nil, err
		}
		roles, err := compileRoles(fmt.Sprintf("service_accounts[%q]", clientID), binding.AllodiumRoles, true)
		if err != nil {
			return nil, err
		}
		out[clientID] = MappedClaims{Groups: groups, Roles: roles}
	}
	return out, nil
}

func compileServiceAccountGroups(clientID string, in []string) ([]string, error) {
	seen := make(map[string]struct{}, len(in))
	for _, g := range in {
		if !ValidGroupName(g) {
			return nil, fmt.Errorf("issuer mapping: service_accounts[%q]: invalid Allodium group name %q", clientID, g)
		}
		seen[g] = struct{}{}
	}
	return sortedStrings(seen), nil
}
