package issuer

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/allodium-co/contract/tokenclaims"
	"github.com/allodium-co/dataplane/internal/authz/domain"
	"github.com/allodium-co/dataplane/internal/signing"
)

const (
	PathOIDCCallback             = "/oidc/callback"
	txCookieName                 = "__Host-issuer-tx"
	workspaceCallbackPath        = "/auth/dataplane/callback"
	maxTokenFormBytes            = 16 << 10
	maxClientStateLength         = 512
	minPKCEVerifierLength        = 43
	maxPKCEVerifierLength        = 128
	defaultProofsPerSubject      = 300
	randomTokenBytes             = 32
	oauthErrInvalidRequest       = "invalid_request"
	oauthErrInvalidGrant         = "invalid_grant"
	oauthErrInvalidScope         = "invalid_scope"
	oauthErrUnauthorizedClient   = "unauthorized_client"
	oauthErrInvalidDPoPProof     = "invalid_dpop_proof"
	oauthErrUnsupportedGrantType = "unsupported_grant_type"
	oauthErrAccessDenied         = "access_denied"
	oauthErrTemporarilyUnavail   = "temporarily_unavailable"
	msgNoWorkspaceAccess         = "you have no access to this workspace"
	kernelCallbackHostPrefix     = "tools-callback."
	valkeyUnavailableRetryAfter  = time.Second
)

type ReplayClaimer interface {
	Claim(ctx context.Context, key, owner string, ttl time.Duration, limit int) (domain.ProofClaim, error)
}

type UpstreamAuthenticator interface {
	AuthorizationURL(ctx context.Context, redirectURI, state, nonce, pkceChallenge string) (string, error)
	ExchangeAndVerify(ctx context.Context, code, redirectURI, codeVerifier, expectedNonce string) (UpstreamIdentity, error)
}

type OAuthConfig struct {
	IssuerURL        string
	WorkspaceOrigin  string
	WorkspaceID      string
	ToolsDomain      string
	InternalTokenURL string
	ProofMaxAge      time.Duration
	ProofMaxFuture   time.Duration
	ProofsPerSubject int
	WorkspaceIdleTTL time.Duration
	KernelIdleTTL    time.Duration
	RefreshAbsTTL    time.Duration
	AccessTokenTTL   time.Duration
	Auditor          *BreakGlassAuditor
	Metrics          *Metrics
}

type OAuthService struct {
	cfg                   OAuthConfig
	workspaceCID          string
	kernelCID             string
	toolsDomain           string
	redirectURI           string
	callbackURI           string
	tokenEndpoint         string
	internalTokenEndpoint string
	signer                signing.Signer
	mapping               MappingStore
	store                 *SessionStore
	replay                ReplayClaimer
	upstream              UpstreamAuthenticator
	auditor               *BreakGlassAuditor
	metrics               *Metrics
	now                   func() time.Time
	logger                *slog.Logger
}

func NewOAuthService(
	cfg OAuthConfig,
	signer signing.Signer,
	mapping MappingStore,
	store *SessionStore,
	replayStore ReplayClaimer,
	upstream UpstreamAuthenticator,
	now func() time.Time,
	logger *slog.Logger,
) (*OAuthService, error) {
	if err := validateOAuthServiceDeps(cfg, signer, store, replayStore, upstream); err != nil {
		return nil, err
	}
	cfg = applyOAuthDefaults(cfg)
	if mapping == nil {
		mapping = DenyAllMappingStore{}
	}
	if now == nil {
		now = time.Now
	}
	if logger == nil {
		logger = slog.Default()
	}
	baseIssuer := strings.TrimRight(cfg.IssuerURL, "/")
	baseOrigin := strings.TrimRight(cfg.WorkspaceOrigin, "/")
	toolsDomain := strings.ToLower(strings.TrimSpace(cfg.ToolsDomain))
	internalTokenURL := strings.TrimRight(strings.TrimSpace(cfg.InternalTokenURL), "/")
	return &OAuthService{
		cfg:                   cfg,
		workspaceCID:          tokenclaims.Audience(cfg.WorkspaceID),
		kernelCID:             domain.KernelClientIDPrefix + cfg.WorkspaceID,
		toolsDomain:           toolsDomain,
		redirectURI:           baseOrigin + workspaceCallbackPath,
		callbackURI:           baseIssuer + PathOIDCCallback,
		tokenEndpoint:         baseIssuer + PathToken,
		internalTokenEndpoint: internalTokenURL,
		signer:                signer,
		mapping:               mapping,
		store:                 store,
		replay:                replayStore,
		upstream:              upstream,
		auditor:               cfg.Auditor,
		metrics:               cfg.Metrics,
		now:                   now,
		logger:                logger,
	}, nil
}

func validateOAuthServiceDeps(
	cfg OAuthConfig,
	signer signing.Signer,
	store *SessionStore,
	replayStore ReplayClaimer,
	_ UpstreamAuthenticator,
) error {
	if signer == nil || store == nil || replayStore == nil {
		return errors.New("issuer: oauth service requires signer, store and replay store")
	}
	if !tokenclaims.ValidAudience(tokenclaims.Audience(cfg.WorkspaceID)) {
		return errors.New("issuer: valid workspace_id is required for oauth service")
	}
	return validateKernelOAuthConfig(cfg.ToolsDomain, cfg.InternalTokenURL)
}

func validateKernelOAuthConfig(rawToolsDomain, rawInternalTokenURL string) error {
	if td := strings.TrimSpace(rawToolsDomain); td != "" && !isValidHostedDomain(td) {
		return errors.New("issuer: tools_domain must be a valid lowercase DNS domain")
	}
	if u := strings.TrimSpace(rawInternalTokenURL); u != "" {
		return validateInternalTokenURL(u)
	}
	return nil
}

func validateInternalTokenURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || !isHTTPSOrigin(u) {
		return errors.New("issuer: internal token URL must be an https:// URL")
	}
	if !hasNoURLQueryOrFragment(u) || u.Path != PathToken {
		return errors.New("issuer: internal token URL must end with /oauth/token with no query or fragment")
	}
	return nil
}

func isHTTPSOrigin(u *url.URL) bool {
	return u.Scheme == "https" && u.Host != "" && u.User == nil
}

func hasNoURLQueryOrFragment(u *url.URL) bool {
	return u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}
func applyOAuthDefaults(cfg OAuthConfig) OAuthConfig {
	if cfg.ProofMaxAge <= 0 {
		cfg.ProofMaxAge = DefaultProofMaxAge
	}
	if cfg.ProofMaxFuture <= 0 {
		cfg.ProofMaxFuture = DefaultProofMaxSkew
	}
	if cfg.ProofsPerSubject <= 0 {
		cfg.ProofsPerSubject = defaultProofsPerSubject
	}
	if cfg.WorkspaceIdleTTL <= 0 {
		cfg.WorkspaceIdleTTL = DefaultWorkspaceRefreshIdleTTL
	}
	if cfg.KernelIdleTTL <= 0 {
		cfg.KernelIdleTTL = DefaultKernelRefreshIdleTTL
	}
	if cfg.RefreshAbsTTL <= 0 {
		cfg.RefreshAbsTTL = DefaultRefreshAbsoluteTTL
	}
	if cfg.AccessTokenTTL <= 0 {
		cfg.AccessTokenTTL = DefaultAccessTokenLifetime
	}
	return cfg
}

func (s *OAuthService) HandleAuthorize(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	if s.upstream == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, oauthErrTemporarilyUnavail, "upstream identity provider is not configured")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeOAuthError(w, http.StatusMethodNotAllowed, oauthErrInvalidRequest, "method not allowed")
		return
	}
	params, errCode, errMsg := s.parseAuthorizeParams(r.URL.Query())
	if errCode != "" {
		writeOAuthError(w, http.StatusBadRequest, errCode, errMsg)
		return
	}
	s.startUpstreamSignIn(w, r, params)
}

type authorizeParams struct {
	clientID      string
	redirectURI   string
	state         string
	codeChallenge string
	dpopJKT       string
}

func (s *OAuthService) parseAuthorizeParams(q url.Values) (authorizeParams, string, string) {
	p := authorizeParams{
		clientID:      q.Get("client_id"),
		redirectURI:   q.Get("redirect_uri"),
		state:         q.Get("state"),
		codeChallenge: q.Get("code_challenge"),
		dpopJKT:       q.Get("dpop_jkt"),
	}
	if !s.isKnownClient(p.clientID) {
		return authorizeParams{}, oauthErrInvalidRequest, "unknown client_id"
	}
	if !s.isAllowedRedirectURI(p.clientID, p.redirectURI) {
		return authorizeParams{}, oauthErrInvalidRequest, "redirect_uri is not allowed"
	}
	if code, msg := s.validateRequestedScope(p.clientID, q); code != "" {
		return authorizeParams{}, code, msg
	}
	if q.Get("response_type") != "code" {
		return authorizeParams{}, oauthErrInvalidRequest, "response_type must be code"
	}
	if err := validateAuthorizeSecurityParams(p, q.Get("code_challenge_method")); err != nil {
		return authorizeParams{}, oauthErrInvalidRequest, err.Error()
	}
	return p, "", ""
}

func (s *OAuthService) isKnownClient(clientID string) bool {
	return clientID == s.workspaceCID || clientID == s.kernelCID
}

func (s *OAuthService) isAllowedRedirectURI(clientID, redirectURI string) bool {
	if clientID == s.workspaceCID {
		return redirectURI == s.redirectURI
	}
	return isAllowedKernelRedirectURI(redirectURI, s.toolsDomain)
}

func isAllowedKernelRedirectURI(raw, toolsDomain string) bool {
	if toolsDomain == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return false
	}
	if u.Host != kernelCallbackHostPrefix+toolsDomain {
		return false
	}
	return isCleanCallbackPath(u)
}

func isCleanCallbackPath(u *url.URL) bool {
	if !hasNoURLQueryOrFragment(u) || u.RawPath != "" {
		return false
	}
	if !strings.HasPrefix(u.Path, "/") || len(u.Path) <= 1 {
		return false
	}
	return !hasUnsafePathChars(u.Path) && path.Clean(u.Path) == u.Path
}

func hasUnsafePathChars(p string) bool {
	return strings.Contains(p, "..") || strings.Contains(p, "\\")
}

func (s *OAuthService) validateRequestedScope(clientID string, v url.Values) (string, string) {
	if strings.TrimSpace(v.Get("resource")) != "" || strings.TrimSpace(v.Get("audience")) != "" {
		return oauthErrInvalidScope, "resource and audience parameters are not allowed"
	}
	scope := strings.TrimSpace(v.Get("scope"))
	if scope == "" || scope == s.workspaceCID {
		return "", ""
	}
	if clientID == s.kernelCID {
		return oauthErrInvalidScope, "requested scope is not allowed for kernel client"
	}
	return oauthErrInvalidScope, "requested scope is not allowed"
}

func validateAuthorizeSecurityParams(p authorizeParams, method string) error {
	if !isValidClientState(p.state) {
		return errors.New("state is required and must be printable ASCII")
	}
	if method != "S256" || !isValidBase64URLDigest(p.codeChallenge) {
		return errors.New("PKCE S256 code_challenge is required")
	}
	if !isValidBase64URLDigest(p.dpopJKT) {
		return errors.New("valid dpop_jkt is required")
	}
	return nil
}

func (s *OAuthService) startUpstreamSignIn(w http.ResponseWriter, r *http.Request, p authorizeParams) {
	txID := randomToken()
	upstreamState := randomToken()
	upstreamNonce := randomToken()
	upstreamVerifier := randomToken()
	tx := AuthTransaction{
		TxIDHash:             sha256Hex(txID),
		ClientID:             p.clientID,
		RedirectURI:          p.redirectURI,
		ClientState:          p.state,
		ClientCodeChallenge:  p.codeChallenge,
		ClientDPoPJKT:        p.dpopJKT,
		UpstreamNonce:        upstreamNonce,
		UpstreamPKCEVerifier: upstreamVerifier,
		CreatedAtUnix:        s.now().Unix(),
	}
	authURL, err := s.upstream.AuthorizationURL(r.Context(), s.callbackURI, upstreamState, upstreamNonce, pkceChallengeS256(upstreamVerifier))
	if err != nil {
		s.logger.Error("issuer: upstream discovery failed", "err", err)
		writeOAuthError(w, http.StatusBadGateway, oauthErrTemporarilyUnavail, "upstream identity provider unavailable")
		return
	}
	if err := s.store.SaveTransaction(r.Context(), upstreamState, tx, defaultTxTTL); err != nil {
		s.logger.Error("issuer: save auth transaction failed", "err", err)
		s.recordValkeyDown()
		writeValkeyUnavailable(w, "session store unavailable")
		return
	}
	http.SetCookie(w, buildTxCookie(txID, int(defaultTxTTL/time.Second)))
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *OAuthService) HandleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	if s.upstream == nil {
		writeOAuthError(w, http.StatusServiceUnavailable, oauthErrTemporarilyUnavail, "upstream identity provider is not configured")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeOAuthError(w, http.StatusMethodNotAllowed, oauthErrInvalidRequest, "method not allowed")
		return
	}
	http.SetCookie(w, buildTxCookie("", -1))
	q := r.URL.Query()
	if s.handleUpstreamCallbackErrorParam(w, r.Context(), q) {
		return
	}
	tx, code, ok := s.validateCallbackTransaction(w, r, q)
	if !ok {
		return
	}
	identity, err := s.upstream.ExchangeAndVerify(r.Context(), code, s.callbackURI, tx.UpstreamPKCEVerifier, tx.UpstreamNonce)
	if err != nil {
		s.writeUpstreamCallbackError(w, r, err)
		return
	}
	if HasBreakGlassSubjectPrefix(identity.Subject) {
		s.refuseReservedUpstreamSubject(w, r, identity.Subject)
		return
	}
	if !s.authorizeMappedUser(w, r.Context(), tx.ClientID, identity.Subject, identity.Groups) {
		return
	}
	s.finishCallbackRedirect(w, r, tx, identity)
}

func (s *OAuthService) handleUpstreamCallbackErrorParam(w http.ResponseWriter, ctx context.Context, q url.Values) bool {
	if strings.TrimSpace(q.Get("error")) == "" {
		return false
	}
	if st := q.Get("state"); st != "" {
		_, _ = s.store.ConsumeTransaction(ctx, st)
	}
	writeOAuthError(w, http.StatusForbidden, oauthErrAccessDenied, "upstream identity provider refused sign-in")
	return true
}

func (s *OAuthService) authorizeMappedUser(w http.ResponseWriter, ctx context.Context, clientID, subject string, groups []string) bool {
	_, ok := s.evaluateMappingOrWriteError(w, ctx, clientID, subject, groups, nil)
	return ok
}

func (s *OAuthService) validateCallbackTransaction(w http.ResponseWriter, r *http.Request, q url.Values) (AuthTransaction, string, bool) {
	code, state, cookieVal, ok := extractCallbackInputs(r, q)
	if !ok {
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidRequest, "missing callback state, code or transaction cookie")
		return AuthTransaction{}, "", false
	}
	tx, ok := s.consumeCallbackTx(w, r.Context(), state)
	if !ok {
		return AuthTransaction{}, "", false
	}
	gotHash := sha256Hex(cookieVal)
	if subtle.ConstantTimeCompare([]byte(gotHash), []byte(tx.TxIDHash)) != 1 {
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidRequest, "transaction cookie mismatch")
		return AuthTransaction{}, "", false
	}
	return tx, code, true
}

func extractCallbackInputs(r *http.Request, q url.Values) (code, state, cookieVal string, ok bool) {
	code = strings.TrimSpace(q.Get("code"))
	state = strings.TrimSpace(q.Get("state"))
	cookie, err := r.Cookie(txCookieName)
	if err != nil {
		return "", "", "", false
	}
	cookieVal = strings.TrimSpace(cookie.Value)
	if code == "" || state == "" || cookieVal == "" {
		return "", "", "", false
	}
	return code, state, cookieVal, true
}

func (s *OAuthService) consumeCallbackTx(w http.ResponseWriter, ctx context.Context, state string) (AuthTransaction, bool) {
	tx, err := s.store.ConsumeTransaction(ctx, state)
	if errors.Is(err, ErrRecordNotFound) {
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidRequest, "invalid or expired state")
		return AuthTransaction{}, false
	}
	if err != nil {
		s.logger.Error("issuer: consume auth transaction failed", "err", err)
		s.recordValkeyDown()
		writeValkeyUnavailable(w, "session store unavailable")
		return AuthTransaction{}, false
	}
	return tx, true
}

func (s *OAuthService) writeUpstreamCallbackError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrReservedSubjectPrefix):
		s.refuseReservedUpstreamSubject(w, r, "")
	case errors.Is(err, ErrEntraGroupOverage):
		writeOAuthError(w, http.StatusForbidden, oauthErrAccessDenied, err.Error())
	case errors.Is(err, ErrEmptySubject), errors.Is(err, ErrEmptyUsername),
		errors.Is(err, ErrUnverifiedEmail), errors.Is(err, ErrMalformedGroupsClaim),
		errors.Is(err, ErrHostedDomainMismatch):
		writeOAuthError(w, http.StatusForbidden, oauthErrAccessDenied, err.Error())
	case errors.Is(err, ErrUpstreamNonceMismatch):
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidGrant, err.Error())
	default:
		s.logger.Warn("issuer: upstream callback failed", "err", err)
		writeOAuthError(w, http.StatusBadGateway, oauthErrTemporarilyUnavail, "upstream identity verification failed")
	}
}

func (s *OAuthService) refuseReservedUpstreamSubject(w http.ResponseWriter, r *http.Request, subject string) {
	s.auditBreakGlass(r.Context(), BreakGlassAuditEvent{
		Action:        BreakGlassActionRefused,
		Subject:       subject,
		RedeemingAddr: redeemingAddr(r),
		RefusalReason: "reserved_subject_prefix",
	})
	writeOAuthError(w, http.StatusForbidden, oauthErrAccessDenied, ErrReservedSubjectPrefix.Error())
}

func (s *OAuthService) finishCallbackRedirect(w http.ResponseWriter, r *http.Request, tx AuthTransaction, id UpstreamIdentity) {
	issuerCode := randomToken()
	rec := AuthCodeRecord{
		ClientID:          tx.ClientID,
		RedirectURI:       tx.RedirectURI,
		CodeChallenge:     tx.ClientCodeChallenge,
		DPoPJKT:           tx.ClientDPoPJKT,
		Subject:           id.Subject,
		PreferredUsername: id.PreferredUsername,
		UpstreamGroups:    id.Groups,
		IssuedAtUnix:      s.now().Unix(),
	}
	if err := s.store.SaveAuthCode(r.Context(), issuerCode, rec, defaultAuthCodeTTL); err != nil {
		s.logger.Error("issuer: save auth code failed", "err", err)
		s.recordValkeyDown()
		writeValkeyUnavailable(w, "session store unavailable")
		return
	}
	target, err := url.Parse(tx.RedirectURI)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, oauthErrTemporarilyUnavail, "invalid configured redirect_uri")
		return
	}
	q := target.Query()
	q.Set("code", issuerCode)
	q.Set("state", tx.ClientState)
	target.RawQuery = q.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound)
}

func (s *OAuthService) HandleToken(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	if !s.checkTokenRequest(w, r) {
		return
	}
	s.serveTokenGrant(w, r, s.workspaceCID, s.tokenEndpoint)
}

func (s *OAuthService) HandleInternalToken(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	if !s.checkInternalTokenRequest(w, r) {
		return
	}
	s.serveTokenGrant(w, r, s.kernelCID, s.internalTokenEndpoint)
}

func (s *OAuthService) serveTokenGrant(w http.ResponseWriter, r *http.Request, allowedClientID, expectedHTU string) {
	grant, ok := s.parseTokenGrantRequest(w, r, allowedClientID)
	if !ok {
		return
	}
	proof, ok := s.verifyAndClaimDPoP(w, r, expectedHTU)
	if !ok {
		return
	}
	s.executeTokenGrant(w, r, grant, proof)
}

type tokenGrantRequest struct {
	grantType    string
	authCode     authCodeGrantForm
	refreshToken string
	clientID     string
}

func (s *OAuthService) parseTokenGrantRequest(w http.ResponseWriter, r *http.Request, allowedClientID string) (tokenGrantRequest, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxTokenFormBytes)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidRequest, "invalid form body")
		return tokenGrantRequest{}, false
	}
	grant, ok := parseTokenGrantForm(w, r.PostForm)
	if !ok {
		return tokenGrantRequest{}, false
	}
	if !s.validateTokenGrantClientAndScope(w, grant, allowedClientID, r.PostForm) {
		return tokenGrantRequest{}, false
	}
	return grant, true
}

func parseTokenGrantForm(w http.ResponseWriter, v url.Values) (tokenGrantRequest, bool) {
	switch v.Get("grant_type") {
	case "authorization_code":
		return parseAuthCodeTokenGrant(w, v)
	case "refresh_token":
		return parseRefreshTokenGrant(w, v)
	default:
		writeOAuthError(w, http.StatusBadRequest, oauthErrUnsupportedGrantType, "grant_type must be authorization_code or refresh_token")
		return tokenGrantRequest{}, false
	}
}

func (s *OAuthService) validateTokenGrantClientAndScope(w http.ResponseWriter, grant tokenGrantRequest, allowedClientID string, v url.Values) bool {
	cid := grant.clientID
	if grant.grantType == "authorization_code" {
		cid = grant.authCode.clientID
	}
	if cid != allowedClientID {
		writeOAuthError(w, http.StatusBadRequest, oauthErrUnauthorizedClient, "client_id is not allowed on this token endpoint")
		return false
	}
	if code, msg := s.validateRequestedScope(cid, v); code != "" {
		writeOAuthError(w, http.StatusBadRequest, code, msg)
		return false
	}
	return true
}

func parseAuthCodeTokenGrant(w http.ResponseWriter, v url.Values) (tokenGrantRequest, bool) {
	f, ok := parseAuthCodeGrantForm(v)
	if !ok {
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidRequest, "code, code_verifier, client_id and redirect_uri are required")
		return tokenGrantRequest{}, false
	}
	return tokenGrantRequest{grantType: "authorization_code", authCode: f}, true
}

func parseRefreshTokenGrant(w http.ResponseWriter, v url.Values) (tokenGrantRequest, bool) {
	presented := strings.TrimSpace(v.Get("refresh_token"))
	clientID := strings.TrimSpace(v.Get("client_id"))
	if presented == "" || clientID == "" {
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidRequest, "refresh_token and client_id are required")
		return tokenGrantRequest{}, false
	}
	return tokenGrantRequest{grantType: "refresh_token", refreshToken: presented, clientID: clientID}, true
}

func (s *OAuthService) executeTokenGrant(w http.ResponseWriter, r *http.Request, grant tokenGrantRequest, proof TokenDPoPProof) {
	if grant.grantType == "authorization_code" {
		s.handleAuthCodeGrant(w, r, grant.authCode, proof)
		return
	}
	s.handleRefreshGrant(w, r, grant.refreshToken, grant.clientID, proof)
}

func (s *OAuthService) checkTokenRequest(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST, OPTIONS")
		writeOAuthError(w, http.StatusMethodNotAllowed, oauthErrInvalidRequest, "method not allowed")
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != s.cfg.WorkspaceOrigin {
		writeOAuthError(w, http.StatusForbidden, oauthErrAccessDenied, "origin is not allowed")
		return false
	}
	return true
}

func (s *OAuthService) checkInternalTokenRequest(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeOAuthError(w, http.StatusMethodNotAllowed, oauthErrInvalidRequest, "method not allowed")
		return false
	}
	if s.internalTokenEndpoint == "" {
		writeOAuthError(w, http.StatusServiceUnavailable, oauthErrTemporarilyUnavail, "internal token endpoint is not configured")
		return false
	}
	if r.Header.Get("Origin") != "" {
		writeOAuthError(w, http.StatusForbidden, oauthErrAccessDenied, "origin is not allowed")
		return false
	}
	return true
}

func (s *OAuthService) verifyAndClaimDPoP(w http.ResponseWriter, r *http.Request, expectedHTU string) (TokenDPoPProof, bool) {
	raw, err := ExtractSingleDPoPHeader(r.Header)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidDPoPProof, err.Error())
		return TokenDPoPProof{}, false
	}
	proof, err := VerifyTokenDPoPProof(raw, http.MethodPost, expectedHTU, s.cfg.ProofMaxAge, s.cfg.ProofMaxFuture, s.now())
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidDPoPProof, err.Error())
		return TokenDPoPProof{}, false
	}
	replayTTL := s.cfg.ProofMaxAge + s.cfg.ProofMaxFuture
	claim, err := s.replay.Claim(r.Context(), proof.ReplayKey(), proof.OwnerHash(), replayTTL, s.cfg.ProofsPerSubject)
	if err != nil {
		s.logger.Error("issuer: DPoP replay store error", "err", err)
		s.recordValkeyDown()
		writeValkeyUnavailable(w, "replay store unavailable")
		return TokenDPoPProof{}, false
	}
	if !acceptReplayClaim(w, claim) {
		return TokenDPoPProof{}, false
	}
	return proof, true
}

func acceptReplayClaim(w http.ResponseWriter, claim domain.ProofClaim) bool {
	switch claim.Outcome {
	case domain.ClaimFirstUse:
		return true
	case domain.ClaimReplayed:
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidDPoPProof, ErrDPoPReplayed.Error())
		return false
	case domain.ClaimOverQuota:
		setRetryAfter(w, claim.RetryAfter)
		writeOAuthError(w, http.StatusTooManyRequests, oauthErrTemporarilyUnavail, "DPoP proof quota exceeded")
		return false
	default:
		setRetryAfter(w, claim.RetryAfter)
		writeOAuthError(w, http.StatusServiceUnavailable, oauthErrTemporarilyUnavail, "replay store warming")
		return false
	}
}

type authCodeGrantForm struct {
	code        string
	verifier    string
	clientID    string
	redirectURI string
}

func parseAuthCodeGrantForm(v url.Values) (authCodeGrantForm, bool) {
	f := authCodeGrantForm{
		code:        strings.TrimSpace(v.Get("code")),
		verifier:    v.Get("code_verifier"),
		clientID:    v.Get("client_id"),
		redirectURI: v.Get("redirect_uri"),
	}
	if f.code == "" || f.verifier == "" || f.clientID == "" || f.redirectURI == "" {
		return authCodeGrantForm{}, false
	}
	return f, true
}

func (s *OAuthService) handleAuthCodeGrant(w http.ResponseWriter, r *http.Request, f authCodeGrantForm, proof TokenDPoPProof) {
	rec, ok := s.consumeAuthCode(w, r.Context(), f.code)
	if !ok {
		return
	}
	if !s.validateAuthCodeBinding(w, rec, f.clientID, f.redirectURI, f.verifier, proof.JKT) {
		return
	}
	s.issueInitialTokenPair(w, r, rec, proof.JKT)
}

func (s *OAuthService) consumeAuthCode(w http.ResponseWriter, ctx context.Context, code string) (AuthCodeRecord, bool) {
	rec, err := s.store.ConsumeAuthCode(ctx, code)
	if errors.Is(err, ErrRecordNotFound) {
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidGrant, "authorization code is invalid or expired")
		return AuthCodeRecord{}, false
	}
	if err != nil {
		s.logger.Error("issuer: consume auth code failed", "err", err)
		s.recordValkeyDown()
		writeValkeyUnavailable(w, "session store unavailable")
		return AuthCodeRecord{}, false
	}
	return rec, true
}

func (s *OAuthService) validateAuthCodeBinding(w http.ResponseWriter, rec AuthCodeRecord, clientID, redirectURI, verifier, jkt string) bool {
	if rec.ClientID != clientID || rec.RedirectURI != redirectURI {
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidGrant, "client_id or redirect_uri mismatch")
		return false
	}
	if !verifyPKCES256(verifier, rec.CodeChallenge) {
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidGrant, "PKCE code_verifier mismatch")
		return false
	}
	if subtle.ConstantTimeCompare([]byte(jkt), []byte(rec.DPoPJKT)) != 1 {
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidDPoPProof, ErrDPoPBinding.Error())
		return false
	}
	return true
}

func (s *OAuthService) issueInitialTokenPair(w http.ResponseWriter, r *http.Request, rec AuthCodeRecord, jkt string) {
	if rec.BreakGlass {
		s.issueBreakGlassInitialTokenPair(w, r, rec, jkt)
		return
	}
	id := RefreshIdentity{
		Subject:           rec.Subject,
		PreferredUsername: rec.PreferredUsername,
		UpstreamGroups:    rec.UpstreamGroups,
	}
	accessToken, ok := s.mintMappedAccessToken(w, r.Context(), rec.ClientID, jkt, id, nil)
	if !ok {
		return
	}
	refreshToken := randomToken()
	err := s.store.CreateRefreshFamily(r.Context(), refreshToken, RefreshFamilyParams{
		ClientID:    rec.ClientID,
		DPoPJKT:     jkt,
		Identity:    id,
		IdleTTL:     s.idleTTLForClient(rec.ClientID),
		AbsoluteTTL: s.cfg.RefreshAbsTTL,
		Now:         s.now(),
	})
	if err != nil {
		s.logger.Error("issuer: create refresh family failed", "err", err)
		s.recordValkeyDown()
		writeValkeyUnavailable(w, "session store unavailable")
		return
	}
	writeTokenResponse(w, accessToken, refreshToken, s.cfg.AccessTokenTTL)
}

func (s *OAuthService) issueBreakGlassInitialTokenPair(w http.ResponseWriter, r *http.Request, rec AuthCodeRecord, jkt string) {
	now := s.now()
	rem, ok := s.validateBreakGlassTokenGrant(w, r, rec.ClientID, rec.Subject, rec.BreakGlassCapUnix, now)
	if !ok {
		return
	}
	id := RefreshIdentity{
		Subject:           rec.Subject,
		PreferredUsername: rec.PreferredUsername,
		BreakGlass:        true,
		BreakGlassCapUnix: rec.BreakGlassCapUnix,
	}
	lifetime := min(s.cfg.AccessTokenTTL, rem)
	accessToken, ok := s.signAccessTokenWithLifetime(w, r.Context(), rec.ClientID, jkt, id, MappedClaims{Roles: BreakGlassRoles()}, lifetime)
	if !ok {
		return
	}
	refreshToken := randomToken()
	err := s.store.CreateRefreshFamily(r.Context(), refreshToken, RefreshFamilyParams{
		ClientID:    rec.ClientID,
		DPoPJKT:     jkt,
		Identity:    id,
		IdleTTL:     min(s.cfg.WorkspaceIdleTTL, rem),
		AbsoluteTTL: rem,
		Now:         now,
	})
	if err != nil {
		s.logger.Error("issuer: create break-glass refresh family failed", "err", err)
		s.recordValkeyDown()
		writeValkeyUnavailable(w, "session store unavailable")
		return
	}
	writeTokenResponse(w, accessToken, refreshToken, lifetime)
}

func (s *OAuthService) handleRefreshGrant(w http.ResponseWriter, r *http.Request, presented, clientID string, proof TokenDPoPProof) {
	now := s.now()
	id, err := s.store.PeekRefresh(r.Context(), presented, clientID, proof.JKT, now)
	if err != nil {
		s.writeRefreshError(w, err)
		return
	}
	if id.BreakGlass {
		s.handleBreakGlassRefreshGrant(w, r, presented, clientID, proof, id, now)
		return
	}
	mapped, ok := s.evaluateMappingOrWriteError(w, r.Context(), clientID, id.Subject, id.UpstreamGroups, func() {
		_ = s.store.RevokeRefreshFamily(r.Context(), presented)
	})
	if !ok {
		return
	}
	nextRefresh := randomToken()
	if _, err := s.store.RotateRefresh(r.Context(), presented, nextRefresh, clientID, proof.JKT, now); err != nil {
		s.writeRefreshError(w, err)
		return
	}
	accessToken, ok := s.signMappedAccessToken(w, r.Context(), clientID, proof.JKT, id, mapped)
	if !ok {
		return
	}
	writeTokenResponse(w, accessToken, nextRefresh, s.cfg.AccessTokenTTL)
}

func (s *OAuthService) handleBreakGlassRefreshGrant(
	w http.ResponseWriter,
	r *http.Request,
	presented, clientID string,
	proof TokenDPoPProof,
	id RefreshIdentity,
	now time.Time,
) {
	rem, ok := s.validateBreakGlassTokenGrant(w, r, clientID, id.Subject, id.BreakGlassCapUnix, now)
	if !ok {
		_ = s.store.RevokeRefreshFamily(r.Context(), presented)
		return
	}
	nextRefresh := randomToken()
	if _, err := s.store.RotateRefresh(r.Context(), presented, nextRefresh, clientID, proof.JKT, now); err != nil {
		s.writeRefreshError(w, err)
		return
	}
	lifetime := min(s.cfg.AccessTokenTTL, rem)
	accessToken, ok := s.signAccessTokenWithLifetime(w, r.Context(), clientID, proof.JKT, id, MappedClaims{Roles: BreakGlassRoles()}, lifetime)
	if !ok {
		return
	}
	writeTokenResponse(w, accessToken, nextRefresh, lifetime)
}

func (s *OAuthService) validateBreakGlassTokenGrant(
	w http.ResponseWriter,
	r *http.Request,
	clientID, subject string,
	capUnix int64,
	now time.Time,
) (time.Duration, bool) {
	if clientID != s.workspaceCID {
		s.auditBreakGlass(r.Context(), BreakGlassAuditEvent{
			Action:        BreakGlassActionRefused,
			Subject:       subject,
			RedeemingAddr: redeemingAddr(r),
			RefusalReason: "forbidden_client_id",
		})
		writeOAuthError(w, http.StatusForbidden, oauthErrAccessDenied, "break-glass sessions are limited to workspace sign-in")
		return 0, false
	}
	rem := time.Unix(capUnix, 0).Sub(now)
	if rem <= 0 {
		s.auditBreakGlass(r.Context(), BreakGlassAuditEvent{
			Action:        BreakGlassActionRefused,
			Subject:       subject,
			ExpiresAt:     time.Unix(capUnix, 0).UTC().Format(time.RFC3339),
			RedeemingAddr: redeemingAddr(r),
			RefusalReason: "session_expired",
		})
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidGrant, "break-glass session has expired")
		return 0, false
	}
	return rem, true
}

func (s *OAuthService) writeRefreshError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrRefreshJKTMismatch):
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidDPoPProof, ErrDPoPBinding.Error())
	case errors.Is(err, ErrRefreshReused):
		s.logger.Warn("issuer: refresh token reuse detected, family revoked")
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidGrant, "refresh token reused; session revoked")
	case errors.Is(err, ErrRefreshUnknown), errors.Is(err, ErrRefreshClientMismatch):
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidGrant, "refresh token is invalid or expired")
	default:
		s.logger.Error("issuer: rotate refresh failed", "err", err)
		s.recordValkeyDown()
		writeValkeyUnavailable(w, "session store unavailable")
	}
}

func (s *OAuthService) evaluateMappingOrWriteError(w http.ResponseWriter, ctx context.Context, clientID, subject string, groups []string, onUnmapped func()) (MappedClaims, bool) {
	mapped, err := s.mapping.MapUser(ctx, IdentityInput{
		Subject: subject,
		Groups:  groups,
	})
	if err != nil {
		s.logger.Error("issuer: mapping store failed", "err", err)
		writeOAuthError(w, http.StatusServiceUnavailable, oauthErrTemporarilyUnavail, "mapping evaluation failed")
		return MappedClaims{}, false
	}
	mapped = s.filterClaimsForClient(clientID, mapped)
	if !hasWorkspaceAccess(mapped) {
		if onUnmapped != nil {
			onUnmapped()
		}
		writeOAuthError(w, http.StatusForbidden, oauthErrAccessDenied, msgNoWorkspaceAccess)
		return MappedClaims{}, false
	}
	return mapped, true
}

func (s *OAuthService) filterClaimsForClient(clientID string, mapped MappedClaims) MappedClaims {
	if clientID != s.kernelCID {
		return mapped
	}
	return MappedClaims{
		Groups: mapped.Groups,
		Roles:  intersectKernelRoles(mapped.Roles),
	}
}

func intersectKernelRoles(roles []tokenclaims.Role) []tokenclaims.Role {
	var out []tokenclaims.Role
	for _, r := range roles {
		if r == tokenclaims.RoleComputeUser || r == tokenclaims.RoleWorkspaceViewer {
			out = append(out, r)
		}
	}
	return out
}

func hasWorkspaceAccess(mapped MappedClaims) bool {
	return len(mapped.Groups) > 0 || len(mapped.Roles) > 0
}

func (s *OAuthService) mintMappedAccessToken(w http.ResponseWriter, ctx context.Context, clientID, jkt string, id RefreshIdentity, onUnmapped func()) (string, bool) {
	mapped, ok := s.evaluateMappingOrWriteError(w, ctx, clientID, id.Subject, id.UpstreamGroups, onUnmapped)
	if !ok {
		return "", false
	}
	return s.signMappedAccessToken(w, ctx, clientID, jkt, id, mapped)
}

func (s *OAuthService) signMappedAccessToken(w http.ResponseWriter, ctx context.Context, clientID, jkt string, id RefreshIdentity, mapped MappedClaims) (string, bool) {
	effective := s.filterClaimsForClient(clientID, mapped)
	return s.signAccessTokenWithLifetime(w, ctx, clientID, jkt, id, effective, s.cfg.AccessTokenTTL)
}

func (s *OAuthService) signAccessTokenWithLifetime(w http.ResponseWriter, ctx context.Context, clientID, jkt string, id RefreshIdentity, mapped MappedClaims, lifetime time.Duration) (string, bool) {
	tok, err := SignDPoPAccessToken(ctx, s.signer, AccessTokenRequest{
		Issuer:            strings.TrimRight(s.cfg.IssuerURL, "/"),
		Subject:           id.Subject,
		WorkspaceID:       s.cfg.WorkspaceID,
		PreferredUsername: id.PreferredUsername,
		DPoPJKT:           jkt,
		AuthorizedParty:   clientID,
		Groups:            mapped.Groups,
		Roles:             mapped.Roles,
		Lifetime:          lifetime,
		Now:               s.now(),
	})
	if err != nil {
		s.logger.Error("issuer: sign access token failed", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, oauthErrTemporarilyUnavail, "token signing failed")
		return "", false
	}
	return tok, true
}

func (s *OAuthService) idleTTLForClient(clientID string) time.Duration {
	if clientID == s.kernelCID {
		return s.cfg.KernelIdleTTL
	}
	return s.cfg.WorkspaceIdleTTL
}

func pkceChallengeS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func verifyPKCES256(verifier, challenge string) bool {
	if !isValidPKCEVerifier(verifier) {
		return false
	}
	computed := pkceChallengeS256(verifier)
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

func isValidPKCEVerifier(v string) bool {
	if len(v) < minPKCEVerifierLength || len(v) > maxPKCEVerifierLength {
		return false
	}
	for i := range len(v) {
		if !isPKCEUnreserved(v[i]) {
			return false
		}
	}
	return true
}

const pkceUnreservedCharset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"

func isPKCEUnreserved(b byte) bool {
	return strings.IndexByte(pkceUnreservedCharset, b) >= 0
}

func isValidClientState(s string) bool {
	if len(s) == 0 || len(s) > maxClientStateLength {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func buildTxCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     txCookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
}

func setNoStoreHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func setRetryAfter(w http.ResponseWriter, d time.Duration) {
	secs := max(int64((d+time.Second-1)/time.Second), 1)
	w.Header().Set("Retry-After", strconv.FormatInt(secs, 10))
}

func writeTokenResponse(w http.ResponseWriter, accessToken, refreshToken string, lifetime time.Duration) {
	//nolint:gosec // G117: OAuth token endpoint response payload
	body, _ := json.Marshal(struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int64  `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
	}{
		AccessToken:  accessToken,
		TokenType:    tokenclaims.TokenTypeDPoP,
		ExpiresIn:    int64(lifetime / time.Second),
		RefreshToken: refreshToken,
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *OAuthService) recordValkeyDown() {
	if s.metrics != nil {
		s.metrics.SetValkeyUp(false)
	}
}

func writeValkeyUnavailable(w http.ResponseWriter, description string) {
	setRetryAfter(w, valkeyUnavailableRetryAfter)
	writeOAuthError(w, http.StatusServiceUnavailable, oauthErrTemporarilyUnavail, description)
}

func writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	body, _ := json.Marshal(struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description,omitempty"`
	}{
		Error:            code,
		ErrorDescription: description,
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
