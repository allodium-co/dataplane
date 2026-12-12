package issuer

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/allodium-co/contract/tokenclaims"
	"github.com/allodium-co/dataplane/internal/signing"
)

const (
	maxMachineRequestBytes  = 8 << 10
	machineErrInvalidClient = "invalid_client"
	machineErrAccessDenied  = "access_denied"
	machineErrServerError   = "server_error"
)

type MachineTokenServiceConfig struct {
	IssuerURL   string
	WorkspaceID string
	Lifetime    time.Duration
}

type MachineTokenService struct {
	issuerURL   string
	workspaceID string
	lifetime    time.Duration
	signer      signing.Signer
	mapping     MappingStore
	accounts    ServiceAccountStore
	auth        MachineAuthenticator
	now         func() time.Time
	logger      *slog.Logger
}

type machineTokenRequestBody struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	VerifyOnly   bool   `json:"verify_only,omitempty"`
}

type machineTokenResponseBody struct {
	AccessToken string `json:"access_token,omitempty"`
	TokenType   string `json:"token_type,omitempty"`
	ExpiresIn   int64  `json:"expires_in,omitempty"`
	Verified    bool   `json:"verified,omitempty"`
}

func NewMachineTokenService(
	cfg MachineTokenServiceConfig,
	signer signing.Signer,
	mapping MappingStore,
	accounts ServiceAccountStore,
	auth MachineAuthenticator,
	now func() time.Time,
	logger *slog.Logger,
) (*MachineTokenService, error) {
	if err := validateMachineServiceDeps(cfg, signer, mapping, accounts, auth); err != nil {
		return nil, err
	}
	lifetime := cfg.Lifetime
	if lifetime == 0 {
		lifetime = DefaultMachineTokenLifetime
	}
	if now == nil {
		now = time.Now
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &MachineTokenService{
		issuerURL:   cfg.IssuerURL,
		workspaceID: cfg.WorkspaceID,
		lifetime:    lifetime,
		signer:      signer,
		mapping:     mapping,
		accounts:    accounts,
		auth:        auth,
		now:         now,
		logger:      logger,
	}, nil
}

func validateMachineServiceDeps(
	cfg MachineTokenServiceConfig,
	signer signing.Signer,
	mapping MappingStore,
	accounts ServiceAccountStore,
	auth MachineAuthenticator,
) error {
	if cfg.IssuerURL == "" {
		return errors.New("issuer: machine token service requires IssuerURL")
	}
	if !tokenclaims.ValidAudience(tokenclaims.Audience(cfg.WorkspaceID)) {
		return errors.New("issuer: machine token service requires valid WorkspaceID")
	}
	if cfg.Lifetime < 0 {
		return errors.New("issuer: machine token lifetime must not be negative")
	}
	if signer == nil || mapping == nil || accounts == nil || auth == nil {
		return errors.New("issuer: machine token service requires signer, mapping, accounts and authenticator")
	}
	return nil
}

func (s *MachineTokenService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.authenticateCaller(w, r) {
		return
	}
	req, ok := decodeMachineTokenRequest(w, r)
	if !ok {
		return
	}
	claims, ok := s.authorizeServiceAccount(w, r, req)
	if !ok {
		return
	}
	if req.VerifyOnly {
		writeMachineJSON(w, http.StatusOK, machineTokenResponseBody{Verified: true})
		return
	}
	s.mintAndWrite(w, r, req.ClientID, claims)
}

func (s *MachineTokenService) authenticateCaller(w http.ResponseWriter, r *http.Request) bool {
	err := s.auth.Authenticate(r.Context(), r.Header.Get("Authorization"))
	switch {
	case err == nil:
		return true
	case errors.Is(err, ErrCallerTokenRefused):
		writeMachineJSON(w, http.StatusUnauthorized, map[string]string{"error": machineErrInvalidClient})
		return false
	default:
		writeMachineJSON(w, http.StatusServiceUnavailable, map[string]string{"error": oauthErrTemporarilyUnavail})
		return false
	}
}

func decodeMachineTokenRequest(w http.ResponseWriter, r *http.Request) (machineTokenRequestBody, bool) {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxMachineRequestBytes))
	dec.DisallowUnknownFields()
	var req machineTokenRequestBody
	if err := dec.Decode(&req); err != nil {
		writeMachineJSON(w, http.StatusBadRequest, map[string]string{"error": oauthErrInvalidRequest})
		return machineTokenRequestBody{}, false
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeMachineJSON(w, http.StatusBadRequest, map[string]string{"error": oauthErrInvalidRequest})
		return machineTokenRequestBody{}, false
	}
	if req.ClientID == "" || req.ClientSecret == "" {
		writeMachineJSON(w, http.StatusUnauthorized, map[string]string{"error": machineErrInvalidClient})
		return machineTokenRequestBody{}, false
	}
	return req, true
}

func (s *MachineTokenService) authorizeServiceAccount(w http.ResponseWriter, r *http.Request, req machineTokenRequestBody) (MappedClaims, bool) {
	if err := s.accounts.Verify(r.Context(), req.ClientID, req.ClientSecret, s.now()); err != nil {
		writeServiceAccountError(w, err)
		return MappedClaims{}, false
	}
	claims, err := s.mapping.MapServiceAccount(r.Context(), req.ClientID)
	if err != nil {
		writeMappingLookupError(w, err)
		return MappedClaims{}, false
	}
	if containsForbiddenSARole(claims.Roles) {
		writeMachineJSON(w, http.StatusForbidden, map[string]string{"error": machineErrAccessDenied})
		return MappedClaims{}, false
	}
	return claims, true
}

func writeServiceAccountError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrServiceAccountRefused) {
		writeMachineJSON(w, http.StatusUnauthorized, map[string]string{"error": machineErrInvalidClient})
		return
	}
	writeMachineJSON(w, http.StatusServiceUnavailable, map[string]string{"error": oauthErrTemporarilyUnavail})
}

func writeMappingLookupError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrUnmappedServiceAccount) {
		writeMachineJSON(w, http.StatusForbidden, map[string]string{"error": machineErrAccessDenied})
		return
	}
	writeMachineJSON(w, http.StatusServiceUnavailable, map[string]string{"error": oauthErrTemporarilyUnavail})
}

func containsForbiddenSARole(roles []tokenclaims.Role) bool {
	for _, r := range roles {
		if IsForbiddenServiceAccountRole(r) {
			return true
		}
	}
	return false
}

func (s *MachineTokenService) mintAndWrite(w http.ResponseWriter, r *http.Request, clientID string, claims MappedClaims) {
	token, err := SignMachineAccessToken(r.Context(), s.signer, MachineTokenRequest{
		Issuer:      s.issuerURL,
		WorkspaceID: s.workspaceID,
		ClientID:    clientID,
		Groups:      claims.Groups,
		Roles:       claims.Roles,
		Lifetime:    s.lifetime,
		Now:         s.now(),
	})
	if err != nil {
		s.logger.Error("issuer: sign machine token failed", "client_id", clientID, "err", err)
		writeMachineJSON(w, http.StatusInternalServerError, map[string]string{"error": machineErrServerError})
		return
	}
	writeMachineJSON(w, http.StatusOK, machineTokenResponseBody{
		AccessToken: token,
		TokenType:   tokenclaims.TokenTypeBearer,
		ExpiresIn:   int64(s.lifetime / time.Second),
	})
}

func writeMachineJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
