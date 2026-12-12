package issuer

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/allodium-co/contract/tokenclaims"
	"github.com/allodium-co/dataplane/internal/signing"
)

const (
	DefaultAccessTokenLifetime  = 5 * time.Minute
	DefaultMachineTokenLifetime = 65 * time.Minute
	jtiEntropyBytes             = 16
	serviceAccountSubPrefix     = "sa:"
	serviceAccountUserPrefix    = "service-account-"
)

type AccessTokenRequest struct {
	Issuer            string
	Subject           string
	WorkspaceID       string
	PreferredUsername string
	DPoPJKT           string
	AuthorizedParty   string
	Groups            []string
	Roles             []tokenclaims.Role
	Lifetime          time.Duration
	Now               time.Time
}

func SignDPoPAccessToken(ctx context.Context, signer signing.Signer, req AccessTokenRequest) (string, error) {
	if signer == nil {
		return "", errors.New("issuer: signer is required")
	}
	payload, err := buildDPoPPayload(req)
	if err != nil {
		return "", err
	}
	return signer.SignJWT(ctx, payload)
}

func buildDPoPPayload(req AccessTokenRequest) (tokenclaims.Payload, error) {
	if err := validateAccessTokenRequest(req); err != nil {
		return tokenclaims.Payload{}, err
	}
	aud := tokenclaims.Audience(req.WorkspaceID)
	if !tokenclaims.ValidAudience(aud) {
		return tokenclaims.Payload{}, fmt.Errorf("issuer: invalid workspace id %q", req.WorkspaceID)
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now()
	}
	lifetime := req.Lifetime
	if lifetime == 0 {
		lifetime = DefaultAccessTokenLifetime
	}
	return tokenclaims.Payload{
		Issuer:            req.Issuer,
		Subject:           req.Subject,
		Audience:          aud,
		Expiry:            now.Add(lifetime).Unix(),
		IssuedAt:          now.Unix(),
		JWTID:             randomJTI(),
		Type:              tokenclaims.TokenTypeDPoP,
		AuthorizedParty:   req.AuthorizedParty,
		Confirmation:      &tokenclaims.Confirmation{JKT: req.DPoPJKT},
		PreferredUsername: req.PreferredUsername,
		Groups:            slices.Clone(req.Groups),
		Roles:             slices.Clone(req.Roles),
	}, nil
}

func validateAccessTokenRequest(req AccessTokenRequest) error {
	required := []struct{ claim, val string }{
		{tokenclaims.ClaimIssuer, req.Issuer},
		{tokenclaims.ClaimSubject, req.Subject},
		{tokenclaims.ClaimAudience, req.WorkspaceID},
		{tokenclaims.ClaimPreferredUsername, req.PreferredUsername},
		{tokenclaims.ClaimConfirmationJKT, req.DPoPJKT},
	}
	for _, f := range required {
		if f.val == "" {
			return fmt.Errorf("issuer: missing required claim %s", f.claim)
		}
	}
	if req.Lifetime < 0 {
		return errors.New("issuer: token lifetime must not be negative")
	}
	for _, r := range req.Roles {
		if !r.Valid() {
			return fmt.Errorf("issuer: %w: %q", tokenclaims.ErrUnknownRole, r)
		}
	}
	return nil
}

func randomJTI() string {
	buf := make([]byte, jtiEntropyBytes)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

type MachineTokenRequest struct {
	Issuer      string
	WorkspaceID string
	ClientID    string
	Groups      []string
	Roles       []tokenclaims.Role
	Lifetime    time.Duration
	Now         time.Time
}

func SignMachineAccessToken(ctx context.Context, signer signing.Signer, req MachineTokenRequest) (string, error) {
	if signer == nil {
		return "", errors.New("issuer: signer is required")
	}
	payload, err := buildMachinePayload(req)
	if err != nil {
		return "", err
	}
	return signer.SignJWT(ctx, payload)
}

func buildMachinePayload(req MachineTokenRequest) (tokenclaims.Payload, error) {
	if err := validateMachineTokenRequest(req); err != nil {
		return tokenclaims.Payload{}, err
	}
	aud := tokenclaims.Audience(req.WorkspaceID)
	if !tokenclaims.ValidAudience(aud) {
		return tokenclaims.Payload{}, fmt.Errorf("issuer: invalid workspace id %q", req.WorkspaceID)
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now()
	}
	lifetime := req.Lifetime
	if lifetime == 0 {
		lifetime = DefaultMachineTokenLifetime
	}
	return tokenclaims.Payload{
		Issuer:            req.Issuer,
		Subject:           serviceAccountSubPrefix + req.ClientID,
		Audience:          aud,
		Expiry:            now.Add(lifetime).Unix(),
		IssuedAt:          now.Unix(),
		JWTID:             randomJTI(),
		Type:              tokenclaims.TokenTypeBearer,
		AuthorizedParty:   req.ClientID,
		PreferredUsername: serviceAccountUserPrefix + req.ClientID,
		Groups:            slices.Clone(req.Groups),
		Roles:             slices.Clone(req.Roles),
		Machine:           true,
	}, nil
}

func validateMachineTokenRequest(req MachineTokenRequest) error {
	if req.Issuer == "" {
		return fmt.Errorf("issuer: missing required claim %s", tokenclaims.ClaimIssuer)
	}
	if req.WorkspaceID == "" {
		return fmt.Errorf("issuer: missing required claim %s", tokenclaims.ClaimAudience)
	}
	if !ValidServiceAccountClientID(req.ClientID) {
		return fmt.Errorf("issuer: invalid service account client id %q", req.ClientID)
	}
	if req.Lifetime < 0 {
		return errors.New("issuer: token lifetime must not be negative")
	}
	return validateMachineTokenRoles(req.Roles)
}

func validateMachineTokenRoles(roles []tokenclaims.Role) error {
	for _, r := range roles {
		if !r.Valid() {
			return fmt.Errorf("issuer: %w: %q", tokenclaims.ErrUnknownRole, r)
		}
		if IsForbiddenServiceAccountRole(r) {
			return fmt.Errorf("issuer: %w: %s", ErrForbiddenServiceAccountRole, r)
		}
	}
	return nil
}
