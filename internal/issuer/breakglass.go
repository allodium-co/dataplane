package issuer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/allodium-co/contract/tokenclaims"
)

const (
	PathBreakGlass              = "/break-glass"
	PathInternalBreakGlass      = "/internal/break-glass"
	BreakGlassSubjectPrefix     = "break-glass:"
	BreakGlassLinkTTL           = 15 * time.Minute
	BreakGlassSessionCap        = time.Hour
	DefaultRefusalEventInterval = time.Minute
	maxBreakGlassFieldLen       = 256
	maxAdminRequestBytes        = 8 << 10
)

type BreakGlassAction string

const (
	BreakGlassActionMinted   BreakGlassAction = "minted"
	BreakGlassActionRedeemed BreakGlassAction = "redeemed"
	BreakGlassActionRefused  BreakGlassAction = "refused"
)

type BreakGlassAuditEvent struct {
	Action        BreakGlassAction
	InvocationID  string
	Subject       string
	Operator      string
	Reason        string
	Roles         []string
	ExpiresAt     string
	RedeemingAddr string
	RefusalReason string
	EventCount    int32
}

type RefusalEventLimiter interface {
	ClaimBreakGlassRefusalSlot(ctx context.Context, interval time.Duration, now time.Time) (int32, bool, error)
}

type BreakGlassAuditor struct {
	logger             *slog.Logger
	metrics            *Metrics
	events             EventRecorder
	limiter            RefusalEventLimiter
	refusalInterval    time.Duration
	now                func() time.Time
	mu                 sync.Mutex
	lastRefusalEvent   time.Time
	suppressedRefusals int32
}

func NewBreakGlassAuditor(logger *slog.Logger, metrics *Metrics, events EventRecorder) *BreakGlassAuditor {
	if logger == nil {
		logger = slog.Default()
	}
	return &BreakGlassAuditor{
		logger:          logger,
		metrics:         metrics,
		events:          events,
		refusalInterval: DefaultRefusalEventInterval,
		now:             time.Now,
	}
}

func (a *BreakGlassAuditor) WithRefusalEventWindow(interval time.Duration, now func() time.Time) *BreakGlassAuditor {
	if a == nil {
		return nil
	}
	if interval > 0 {
		a.refusalInterval = interval
	}
	if now != nil {
		a.now = now
	}
	return a
}

func (a *BreakGlassAuditor) WithRefusalEventLimiter(limiter RefusalEventLimiter) *BreakGlassAuditor {
	if a == nil {
		return nil
	}
	a.limiter = limiter
	return a
}

func (a *BreakGlassAuditor) Record(ctx context.Context, ev BreakGlassAuditEvent) {
	if a == nil {
		return
	}
	a.logger.Warn("issuer: break-glass audit",
		"audit", "break_glass",
		"action", string(ev.Action),
		"invocation_id", ev.InvocationID,
		"subject", ev.Subject,
		"operator", ev.Operator,
		"reason", ev.Reason,
		"roles", ev.Roles,
		"expires_at", ev.ExpiresAt,
		"redeeming_addr", ev.RedeemingAddr,
		"refusal_reason", ev.RefusalReason,
	)
	if a.metrics != nil {
		a.metrics.RecordBreakGlass(ev.Action)
	}
	a.recordK8sEvent(ctx, ev)
}

func (a *BreakGlassAuditor) recordK8sEvent(ctx context.Context, ev BreakGlassAuditEvent) {
	if a.events == nil {
		return
	}
	if ev.Action == BreakGlassActionRefused {
		count, emit := a.claimRefusalEventSlot(ctx)
		if !emit {
			return
		}
		ev.EventCount = count
	} else {
		ev.EventCount = 1
	}
	if err := a.events.RecordBreakGlassEvent(ctx, ev); err != nil {
		a.logger.Error("issuer: record break-glass kubernetes event failed", "action", string(ev.Action), "err", err)
	}
}

func (a *BreakGlassAuditor) claimRefusalEventSlot(ctx context.Context) (int32, bool) {
	if a.limiter != nil {
		count, emit, err := a.limiter.ClaimBreakGlassRefusalSlot(ctx, a.refusalInterval, a.now())
		if err == nil {
			return count, emit
		}
		a.logger.Warn("issuer: shared break-glass refusal limiter unavailable; falling back to local window", "err", err)
	}
	return a.claimLocalRefusalEventSlot()
}

func (a *BreakGlassAuditor) claimLocalRefusalEventSlot() (int32, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if !a.lastRefusalEvent.IsZero() && now.Sub(a.lastRefusalEvent) < a.refusalInterval {
		a.suppressedRefusals++
		return 0, false
	}
	count := 1 + a.suppressedRefusals
	a.suppressedRefusals = 0
	a.lastRefusalEvent = now
	return count, true
}

func BreakGlassRoles() []tokenclaims.Role {
	return tokenclaims.AllRoles()
}

func breakGlassRoleStrings() []string {
	roles := BreakGlassRoles()
	out := make([]string, len(roles))
	for i, r := range roles {
		out[i] = r.String()
	}
	return out
}

func HasBreakGlassSubjectPrefix(subject string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(subject)), BreakGlassSubjectPrefix)
}

type BreakGlassMintRequest struct {
	Operator string `json:"operator"`
	Reason   string `json:"reason"`
}

type BreakGlassMintResponse struct {
	URL          string   `json:"url"`
	InvocationID string   `json:"invocation_id"`
	Subject      string   `json:"subject"`
	Operator     string   `json:"operator"`
	Reason       string   `json:"reason"`
	Roles        []string `json:"roles"`
	ExpiresAt    string   `json:"expires_at"`
}

func (s *OAuthService) MintBreakGlass(ctx context.Context, operator, reason string) (BreakGlassMintResponse, error) {
	op, err := validateBreakGlassField("operator", operator)
	if err != nil {
		return BreakGlassMintResponse{}, err
	}
	rsn, err := validateBreakGlassField("reason", reason)
	if err != nil {
		return BreakGlassMintResponse{}, err
	}
	now := s.now().UTC()
	expiresAt := now.Add(BreakGlassLinkTTL)
	invocationID := randomHex(16)
	secret := randomToken()
	rec := BreakGlassRecord{
		InvocationID:  invocationID,
		Operator:      op,
		Reason:        rsn,
		CreatedAtUnix: now.Unix(),
		ExpiresAtUnix: expiresAt.Unix(),
	}
	if err := s.store.SaveBreakGlass(ctx, secret, rec, BreakGlassLinkTTL); err != nil {
		s.recordValkeyDown()
		return BreakGlassMintResponse{}, err
	}
	subject := BreakGlassSubjectPrefix + invocationID
	roles := breakGlassRoleStrings()
	expStr := expiresAt.Format(time.RFC3339)
	s.auditBreakGlass(ctx, BreakGlassAuditEvent{
		Action:       BreakGlassActionMinted,
		InvocationID: invocationID,
		Subject:      subject,
		Operator:     op,
		Reason:       rsn,
		Roles:        roles,
		ExpiresAt:    expStr,
	})
	return BreakGlassMintResponse{
		URL:          s.breakGlassURL(secret),
		InvocationID: invocationID,
		Subject:      subject,
		Operator:     op,
		Reason:       rsn,
		Roles:        roles,
		ExpiresAt:    expStr,
	}, nil
}

func (s *OAuthService) breakGlassURL(secret string) string {
	base := strings.TrimRight(s.cfg.IssuerURL, "/")
	q := url.Values{"token": {secret}}
	return base + PathBreakGlass + "?" + q.Encode()
}

func validateBreakGlassField(name, raw string) (string, error) {
	val := strings.TrimSpace(raw)
	if val == "" {
		return "", fmt.Errorf("issuer: break-glass %s is required", name)
	}
	if len(val) > maxBreakGlassFieldLen {
		return "", fmt.Errorf("issuer: break-glass %s exceeds %d bytes", name, maxBreakGlassFieldLen)
	}
	for i := range len(val) {
		if val[i] < 0x20 || val[i] == 0x7f {
			return "", fmt.Errorf("issuer: break-glass %s must not contain control characters", name)
		}
	}
	return val, nil
}

func (s *OAuthService) HandleBreakGlass(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	w.Header().Set("Referrer-Policy", "no-referrer")
	addr := redeemingAddr(r)
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		s.auditBreakGlass(r.Context(), BreakGlassAuditEvent{
			Action:        BreakGlassActionRefused,
			RedeemingAddr: addr,
			RefusalReason: "method_not_allowed",
		})
		writeOAuthError(w, http.StatusMethodNotAllowed, oauthErrInvalidRequest, "method not allowed")
		return
	}
	q := r.URL.Query()
	token := strings.TrimSpace(q.Get("token"))
	if token == "" {
		s.auditBreakGlass(r.Context(), BreakGlassAuditEvent{
			Action:        BreakGlassActionRefused,
			RedeemingAddr: addr,
			RefusalReason: "missing_token",
		})
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidRequest, "break-glass token is required")
		return
	}
	params, errCode, errMsg := s.parseAuthorizeParams(q)
	if errCode != "" {
		s.auditBreakGlass(r.Context(), BreakGlassAuditEvent{
			Action:        BreakGlassActionRefused,
			RedeemingAddr: addr,
			RefusalReason: "invalid_authorize_params",
		})
		writeOAuthError(w, http.StatusBadRequest, errCode, errMsg)
		return
	}
	if params.clientID != s.workspaceCID {
		s.auditBreakGlass(r.Context(), BreakGlassAuditEvent{
			Action:        BreakGlassActionRefused,
			RedeemingAddr: addr,
			RefusalReason: "forbidden_client_id",
		})
		writeOAuthError(w, http.StatusForbidden, oauthErrAccessDenied, "break-glass sessions are limited to workspace sign-in")
		return
	}
	s.redeemBreakGlass(w, r, token, params, addr)
}

func (s *OAuthService) redeemBreakGlass(w http.ResponseWriter, r *http.Request, token string, params authorizeParams, addr string) {
	rec, ok := s.consumeBreakGlassRecord(w, r.Context(), token, addr)
	if !ok {
		return
	}
	now := s.now().UTC()
	subject := BreakGlassSubjectPrefix + rec.InvocationID
	roles := breakGlassRoleStrings()
	if !now.Before(time.Unix(rec.ExpiresAtUnix, 0)) {
		s.auditBreakGlass(r.Context(), BreakGlassAuditEvent{
			Action:        BreakGlassActionRefused,
			InvocationID:  rec.InvocationID,
			Subject:       subject,
			Operator:      rec.Operator,
			Reason:        rec.Reason,
			Roles:         roles,
			ExpiresAt:     time.Unix(rec.ExpiresAtUnix, 0).UTC().Format(time.RFC3339),
			RedeemingAddr: addr,
			RefusalReason: "token_expired",
		})
		writeOAuthError(w, http.StatusForbidden, oauthErrAccessDenied, "break-glass link has expired")
		return
	}
	s.completeBreakGlassRedirect(w, r, rec, params, now, subject, roles, addr)
}

func (s *OAuthService) consumeBreakGlassRecord(w http.ResponseWriter, ctx context.Context, token, addr string) (BreakGlassRecord, bool) {
	rec, err := s.store.ConsumeBreakGlass(ctx, token)
	if errors.Is(err, ErrRecordNotFound) {
		s.auditBreakGlass(ctx, BreakGlassAuditEvent{
			Action:        BreakGlassActionRefused,
			RedeemingAddr: addr,
			RefusalReason: "invalid_or_expired_token",
		})
		writeOAuthError(w, http.StatusForbidden, oauthErrAccessDenied, "break-glass link is invalid or already used")
		return BreakGlassRecord{}, false
	}
	if err != nil {
		s.logger.Error("issuer: consume break-glass record failed", "err", err)
		s.recordValkeyDown()
		s.auditBreakGlass(ctx, BreakGlassAuditEvent{
			Action:        BreakGlassActionRefused,
			RedeemingAddr: addr,
			RefusalReason: "store_unavailable",
		})
		writeValkeyUnavailable(w, "session store unavailable")
		return BreakGlassRecord{}, false
	}
	return rec, true
}

func (s *OAuthService) completeBreakGlassRedirect(
	w http.ResponseWriter,
	r *http.Request,
	rec BreakGlassRecord,
	params authorizeParams,
	now time.Time,
	subject string,
	roles []string,
	addr string,
) {
	sessionCap := now.Add(BreakGlassSessionCap)
	issuerCode := randomToken()
	codeRec := AuthCodeRecord{
		ClientID:          params.clientID,
		RedirectURI:       params.redirectURI,
		CodeChallenge:     params.codeChallenge,
		DPoPJKT:           params.dpopJKT,
		Subject:           subject,
		PreferredUsername: subject,
		IssuedAtUnix:      now.Unix(),
		BreakGlass:        true,
		BreakGlassCapUnix: sessionCap.Unix(),
	}
	if err := s.store.SaveAuthCode(r.Context(), issuerCode, codeRec, defaultAuthCodeTTL); err != nil {
		s.logger.Error("issuer: save break-glass auth code failed", "err", err)
		s.recordValkeyDown()
		writeValkeyUnavailable(w, "session store unavailable")
		return
	}
	target, err := url.Parse(params.redirectURI)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, oauthErrTemporarilyUnavail, "invalid configured redirect_uri")
		return
	}
	s.auditBreakGlass(r.Context(), BreakGlassAuditEvent{
		Action:        BreakGlassActionRedeemed,
		InvocationID:  rec.InvocationID,
		Subject:       subject,
		Operator:      rec.Operator,
		Reason:        rec.Reason,
		Roles:         roles,
		ExpiresAt:     sessionCap.UTC().Format(time.RFC3339),
		RedeemingAddr: addr,
	})
	q := target.Query()
	q.Set("code", issuerCode)
	q.Set("state", params.state)
	target.RawQuery = q.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound)
}

func (s *OAuthService) auditBreakGlass(ctx context.Context, ev BreakGlassAuditEvent) {
	if s.auditor != nil {
		s.auditor.Record(ctx, ev)
	}
}

func NewAdminHandler(oauth *OAuthService) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(PathInternalBreakGlass, func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeOAuthError(w, http.StatusMethodNotAllowed, oauthErrInvalidRequest, "method not allowed")
			return
		}
		if oauth == nil {
			writeOAuthError(w, http.StatusServiceUnavailable, oauthErrTemporarilyUnavail, "issuer token service is not configured")
			return
		}
		handleAdminBreakGlassMint(w, r, oauth)
	})
	return mux
}

func handleAdminBreakGlassMint(w http.ResponseWriter, r *http.Request, oauth *OAuthService) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminRequestBytes)
	var req BreakGlassMintRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidRequest, "invalid JSON request body")
		return
	}
	resp, err := oauth.MintBreakGlass(r.Context(), req.Operator, req.Reason)
	if err != nil {
		writeAdminMintError(w, err)
		return
	}
	body, _ := json.Marshal(resp)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func writeAdminMintError(w http.ResponseWriter, err error) {
	if strings.Contains(err.Error(), "valkey") {
		writeValkeyUnavailable(w, "session store unavailable")
		return
	}
	writeOAuthError(w, http.StatusBadRequest, oauthErrInvalidRequest, err.Error())
}

func redeemingAddr(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		if last := strings.TrimSpace(parts[len(parts)-1]); last != "" {
			return last
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
