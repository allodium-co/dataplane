package issuer

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	IdPPresetGeneric = "generic"
	IdPPresetEntra   = "entra"
	IdPPresetOkta    = "okta"
	IdPPresetGoogle  = "google"

	defaultGroupsClaim = "groups"
)

var (
	ErrEntraGroupOverage     = errors.New("issuer: upstream ID token indicates Entra group overage; configure app-assigned groups or app roles")
	ErrEmptySubject          = errors.New("issuer: upstream ID token has empty subject claim")
	ErrEmptyUsername         = errors.New("issuer: upstream ID token has empty username claim")
	ErrUnverifiedEmail       = errors.New("issuer: upstream ID token email is not verified")
	ErrMalformedGroupsClaim  = errors.New("issuer: upstream ID token groups claim is malformed")
	ErrInvalidIdPPreset      = errors.New("issuer: unknown upstream IdP preset")
	ErrMissingHostedDomain   = errors.New("issuer: google preset requires hosted_domain")
	ErrInvalidHostedDomain   = errors.New("issuer: hosted_domain must be a valid lowercase DNS domain")
	ErrHostedDomainMismatch  = errors.New("issuer: upstream ID token hosted domain does not match configured hosted_domain")
	ErrReservedSubjectPrefix = errors.New("issuer: upstream ID token subject uses reserved break-glass prefix")
)

type ClaimExtractorConfig struct {
	Preset        string
	SubjectClaim  string
	UsernameClaim string
	GroupsClaim   string
	HostedDomain  string
}

type UpstreamIdentity struct {
	Subject           string
	PreferredUsername string
	Groups            []string
}

type ClaimExtractor struct {
	subjectClaim        string
	usernameClaims      []string
	groupsClaim         string
	hostedDomain        string
	requireVerifiedMail bool
}

func NewClaimExtractor(cfg ClaimExtractorConfig) (ClaimExtractor, error) {
	preset := strings.ToLower(strings.TrimSpace(cfg.Preset))
	if preset == "" {
		preset = IdPPresetGeneric
	}
	ext, err := presetDefaults(preset)
	if err != nil {
		return ClaimExtractor{}, err
	}
	if err := applyClaimOverrides(&ext, preset, cfg); err != nil {
		return ClaimExtractor{}, err
	}
	return ext, nil
}

func applyClaimOverrides(ext *ClaimExtractor, preset string, cfg ClaimExtractorConfig) error {
	if s := strings.TrimSpace(cfg.SubjectClaim); s != "" {
		ext.subjectClaim = s
	}
	if u := strings.TrimSpace(cfg.UsernameClaim); u != "" {
		ext.usernameClaims = []string{u}
		ext.requireVerifiedMail = preset == IdPPresetGoogle && u == "email"
	}
	if g := strings.TrimSpace(cfg.GroupsClaim); g != "" {
		ext.groupsClaim = g
	}
	return applyHostedDomain(ext, preset, cfg.HostedDomain)
}

func applyHostedDomain(ext *ClaimExtractor, preset, raw string) error {
	hd := strings.TrimSpace(raw)
	if preset == IdPPresetGoogle && hd == "" {
		return ErrMissingHostedDomain
	}
	if hd == "" {
		return nil
	}
	if !isValidHostedDomain(hd) {
		return fmt.Errorf("%w: %q", ErrInvalidHostedDomain, hd)
	}
	ext.hostedDomain = hd
	return nil
}

func isValidHostedDomain(domain string) bool {
	if len(domain) == 0 || len(domain) > 253 || !strings.Contains(domain, ".") {
		return false
	}
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if !isValidDNSLabel(label) {
			return false
		}
	}
	return true
}

const dnsLabelCharset = "abcdefghijklmnopqrstuvwxyz0123456789-"

func isValidDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := range len(label) {
		if strings.IndexByte(dnsLabelCharset, label[i]) < 0 {
			return false
		}
	}
	return true
}

func presetDefaults(preset string) (ClaimExtractor, error) {
	switch preset {
	case IdPPresetGeneric:
		return ClaimExtractor{
			subjectClaim:   "sub",
			usernameClaims: []string{"preferred_username"},
			groupsClaim:    defaultGroupsClaim,
		}, nil
	case IdPPresetEntra:
		return ClaimExtractor{
			subjectClaim:   "oid",
			usernameClaims: []string{"preferred_username", "upn"},
			groupsClaim:    defaultGroupsClaim,
		}, nil
	case IdPPresetOkta:
		return ClaimExtractor{
			subjectClaim:   "sub",
			usernameClaims: []string{"preferred_username", "email"},
			groupsClaim:    defaultGroupsClaim,
		}, nil
	case IdPPresetGoogle:
		return ClaimExtractor{
			subjectClaim:        "sub",
			usernameClaims:      []string{"email"},
			groupsClaim:         defaultGroupsClaim,
			requireVerifiedMail: true,
		}, nil
	default:
		return ClaimExtractor{}, fmt.Errorf("%w: %q", ErrInvalidIdPPreset, preset)
	}
}

func (e ClaimExtractor) Extract(rawPayload []byte) (UpstreamIdentity, error) {
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(rawPayload, &claims); err != nil {
		return UpstreamIdentity{}, fmt.Errorf("issuer: decode upstream ID token payload: %w", err)
	}
	if err := e.checkUpstreamGuards(claims); err != nil {
		return UpstreamIdentity{}, err
	}
	return e.extractIdentityClaims(claims)
}

func (e ClaimExtractor) checkUpstreamGuards(claims map[string]json.RawMessage) error {
	if hasEntraGroupOverage(claims, e.groupsClaim) {
		return ErrEntraGroupOverage
	}
	if e.hostedDomain != "" {
		if hd := readStringClaim(claims, "hd"); hd != e.hostedDomain {
			return fmt.Errorf("%w (got %q)", ErrHostedDomainMismatch, hd)
		}
	}
	return nil
}

func (e ClaimExtractor) extractIdentityClaims(claims map[string]json.RawMessage) (UpstreamIdentity, error) {
	subject := readStringClaim(claims, e.subjectClaim)
	if subject == "" {
		return UpstreamIdentity{}, fmt.Errorf("%w (%s)", ErrEmptySubject, e.subjectClaim)
	}
	if HasBreakGlassSubjectPrefix(subject) {
		return UpstreamIdentity{}, ErrReservedSubjectPrefix
	}
	username, err := e.extractUsername(claims)
	if err != nil {
		return UpstreamIdentity{}, err
	}
	groups, err := readGroupsClaim(claims, e.groupsClaim)
	if err != nil {
		return UpstreamIdentity{}, err
	}
	return UpstreamIdentity{
		Subject:           subject,
		PreferredUsername: username,
		Groups:            groups,
	}, nil
}

func (e ClaimExtractor) extractUsername(claims map[string]json.RawMessage) (string, error) {
	if e.requireVerifiedMail && !readTrueBoolClaim(claims, "email_verified") {
		return "", ErrUnverifiedEmail
	}
	for _, name := range e.usernameClaims {
		if v := readStringClaim(claims, name); v != "" {
			return v, nil
		}
	}
	return "", fmt.Errorf("%w (%s)", ErrEmptyUsername, strings.Join(e.usernameClaims, "/"))
}

func hasEntraGroupOverage(claims map[string]json.RawMessage, groupsClaim string) bool {
	if readTrueBoolClaim(claims, "hasgroups") {
		return true
	}
	raw, ok := claims["_claim_names"]
	if !ok {
		return false
	}
	var names map[string]any
	if err := json.Unmarshal(raw, &names); err != nil {
		return false
	}
	if _, found := names[defaultGroupsClaim]; found {
		return true
	}
	if groupsClaim != "" {
		_, found := names[groupsClaim]
		return found
	}
	return false
}

func readTrueBoolClaim(claims map[string]json.RawMessage, key string) bool {
	raw, ok := claims[key]
	if !ok {
		return false
	}
	var v bool
	return json.Unmarshal(raw, &v) == nil && v
}

func readStringClaim(claims map[string]json.RawMessage, key string) string {
	raw, ok := claims[key]
	if !ok {
		return ""
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return ""
	}
	return strings.TrimSpace(v)
}

func readGroupsClaim(claims map[string]json.RawMessage, key string) ([]string, error) {
	if key == "" {
		return nil, nil
	}
	raw, ok := claims[key]
	if !ok || strings.TrimSpace(string(raw)) == "null" {
		return nil, nil
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return filterNonEmpty([]string{single}), nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return nil, fmt.Errorf("%w (%s)", ErrMalformedGroupsClaim, key)
	}
	return filterNonEmpty(many), nil
}

func filterNonEmpty(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
