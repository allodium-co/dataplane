package issuer

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/allodium-co/dataplane/internal/authz/valkeytls"
)

const (
	storeOpTimeout                 = 500 * time.Millisecond
	storeDialTimeout               = time.Second
	storePoolSize                  = 32
	storeMinIdleConns              = 4
	defaultTxTTL                   = 5 * time.Minute
	defaultAuthCodeTTL             = 60 * time.Second
	DefaultWorkspaceRefreshIdleTTL = time.Hour
	DefaultKernelRefreshIdleTTL    = 4 * time.Hour
	DefaultRefreshAbsoluteTTL      = 12 * time.Hour
	storeKeyPrefix                 = "issuer:"
	txKeyNamespace                 = "tx:"
	codeKeyNamespace               = "code:"
	breakGlassKeyNamespace         = "bg:"
	refusalLimiterKeyName          = "bg:refusal_limiter"
	refusalLimiterMinTTL           = 24 * time.Hour
	readyProbeKeyName              = "readyz"
	refreshFamilyNamespace         = "rf:"
	refreshTokenNamespace          = "rt:"
)

var (
	ErrRecordNotFound        = errors.New("issuer: record not found or expired")
	ErrRefreshUnknown        = errors.New("issuer: refresh token is unknown or expired")
	ErrRefreshReused         = errors.New("issuer: refresh token reuse detected; family revoked")
	ErrRefreshClientMismatch = errors.New("issuer: refresh token client mismatch")
	ErrRefreshJKTMismatch    = errors.New("issuer: refresh token DPoP key mismatch")
)

const rotateRefreshLua = `
local fid = redis.call('GET', KEYS[1])
if not fid then
  return {1, ''}
end
local fkey = ARGV[1] .. fid
if redis.call('EXISTS', fkey) == 0 then
  return {1, ''}
end
local cur = redis.call('HGET', fkey, 'cur')
if cur ~= ARGV[2] then
  redis.call('DEL', fkey)
  return {2, ''}
end
if redis.call('HGET', fkey, 'cid') ~= ARGV[4] then
  return {3, ''}
end
if redis.call('HGET', fkey, 'jkt') ~= ARGV[5] then
  return {4, ''}
end
local abs = tonumber(redis.call('HGET', fkey, 'abs') or '0')
local now = tonumber(ARGV[6])
local rem = abs - now
if rem <= 0 then
  redis.call('DEL', fkey)
  return {1, ''}
end
local idle = tonumber(redis.call('HGET', fkey, 'idle') or '0')
local next_ttl = idle
if rem < next_ttl then
  next_ttl = rem
end
if next_ttl < 1 then
  next_ttl = 1
end
redis.call('HSET', fkey, 'cur', ARGV[3])
redis.call('EXPIRE', fkey, next_ttl)
redis.call('SET', KEYS[2], fid, 'EX', rem)
local data = redis.call('HGET', fkey, 'data') or ''
return {0, data}
`

const peekRefreshLua = `
local fid = redis.call('GET', KEYS[1])
if not fid then
  return {1, ''}
end
local fkey = ARGV[1] .. fid
if redis.call('EXISTS', fkey) == 0 then
  return {1, ''}
end
local cur = redis.call('HGET', fkey, 'cur')
if cur ~= ARGV[2] then
  redis.call('DEL', fkey)
  return {2, ''}
end
if redis.call('HGET', fkey, 'cid') ~= ARGV[3] then
  return {3, ''}
end
if redis.call('HGET', fkey, 'jkt') ~= ARGV[4] then
  return {4, ''}
end
local abs = tonumber(redis.call('HGET', fkey, 'abs') or '0')
local now = tonumber(ARGV[5])
if abs - now <= 0 then
  redis.call('DEL', fkey)
  return {1, ''}
end
local data = redis.call('HGET', fkey, 'data') or ''
return {0, data}
`

const claimRefusalSlotLua = `
local last = tonumber(redis.call('HGET', KEYS[1], 'last_ms') or '-1')
local now = tonumber(ARGV[1])
local interval = tonumber(ARGV[2])
local ttl = tonumber(ARGV[3])
if last >= 0 and (now - last) < interval then
  redis.call('HINCRBY', KEYS[1], 'suppressed', 1)
  redis.call('EXPIRE', KEYS[1], ttl)
  return {0, 0}
end
local sup = tonumber(redis.call('HGET', KEYS[1], 'suppressed') or '0')
redis.call('HSET', KEYS[1], 'last_ms', tostring(now), 'suppressed', '0')
redis.call('EXPIRE', KEYS[1], ttl)
return {1, 1 + sup}
`

var (
	peekRefreshScript      = redis.NewScript(peekRefreshLua)
	rotateRefreshScript    = redis.NewScript(rotateRefreshLua)
	claimRefusalSlotScript = redis.NewScript(claimRefusalSlotLua)
)

type AuthTransaction struct {
	TxIDHash             string `json:"tx_id_hash"`
	ClientID             string `json:"client_id"`
	RedirectURI          string `json:"redirect_uri"`
	ClientState          string `json:"client_state"`
	ClientCodeChallenge  string `json:"client_code_challenge"`
	ClientDPoPJKT        string `json:"client_dpop_jkt"`
	UpstreamNonce        string `json:"upstream_nonce"`
	UpstreamPKCEVerifier string `json:"upstream_pkce_verifier"`
	CreatedAtUnix        int64  `json:"created_at_unix"`
}

type AuthCodeRecord struct {
	ClientID          string   `json:"client_id"`
	RedirectURI       string   `json:"redirect_uri"`
	CodeChallenge     string   `json:"code_challenge"`
	DPoPJKT           string   `json:"dpop_jkt"`
	Subject           string   `json:"sub"`
	PreferredUsername string   `json:"preferred_username"`
	UpstreamGroups    []string `json:"upstream_groups,omitempty"`
	IssuedAtUnix      int64    `json:"issued_at_unix"`
	BreakGlass        bool     `json:"break_glass,omitempty"`
	BreakGlassCapUnix int64    `json:"break_glass_cap_unix,omitempty"`
}

type BreakGlassRecord struct {
	InvocationID  string `json:"invocation_id"`
	Operator      string `json:"operator"`
	Reason        string `json:"reason"`
	CreatedAtUnix int64  `json:"created_at_unix"`
	ExpiresAtUnix int64  `json:"expires_at_unix"`
}

type RefreshIdentity struct {
	Subject           string   `json:"sub"`
	PreferredUsername string   `json:"preferred_username"`
	UpstreamGroups    []string `json:"upstream_groups,omitempty"`
	BreakGlass        bool     `json:"break_glass,omitempty"`
	BreakGlassCapUnix int64    `json:"break_glass_cap_unix,omitempty"`
}

type RefreshFamilyParams struct {
	ClientID    string
	DPoPJKT     string
	Identity    RefreshIdentity
	IdleTTL     time.Duration
	AbsoluteTTL time.Duration
	Now         time.Time
}

type SessionStore struct {
	client *redis.Client
	prefix string
}

func NewSessionStore(addr, password string, dial valkeytls.Dial) *SessionStore {
	client := redis.NewClient(&redis.Options{
		Addr:                  addr,
		Password:              password,
		Dialer:                valkeytls.Checkable(dial),
		Protocol:              2,
		ContextTimeoutEnabled: true,
		DialTimeout:           storeDialTimeout,
		PoolSize:              storePoolSize,
		MinIdleConns:          storeMinIdleConns,
		MaxRetries:            -1,
	})
	return &SessionStore{client: client, prefix: storeKeyPrefix}
}

func (s *SessionStore) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, storeOpTimeout)
	defer cancel()
	if err := s.client.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("issuer: valkey ping: %w", err)
	}
	return nil
}

func (s *SessionStore) CheckReady(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, storeOpTimeout)
	defer cancel()
	if err := s.client.Exists(ctx, s.prefix+readyProbeKeyName).Err(); err != nil {
		return fmt.Errorf("issuer: valkey ready check: %w", err)
	}
	return nil
}

func (s *SessionStore) ClaimBreakGlassRefusalSlot(ctx context.Context, interval time.Duration, now time.Time) (int32, bool, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if interval <= 0 {
		interval = DefaultRefusalEventInterval
	}
	ttl := max(refusalLimiterMinTTL, interval*2)
	ctx, cancel := context.WithTimeout(ctx, storeOpTimeout)
	defer cancel()
	res, err := claimRefusalSlotScript.Run(ctx, s.client,
		[]string{s.prefix + refusalLimiterKeyName},
		now.UnixMilli(),
		interval.Milliseconds(),
		int64(ttl/time.Second),
	).Int64Slice()
	if err != nil {
		return 0, false, fmt.Errorf("issuer: claim refusal slot: %w", err)
	}
	if len(res) != 2 {
		return 0, false, errors.New("issuer: unexpected claim refusal slot reply length")
	}
	return clampInt32(res[1]), res[0] == 1, nil
}

func clampInt32(v int64) int32 {
	const maxInt32 = 1<<31 - 1
	if v <= 0 {
		return 0
	}
	if v > maxInt32 {
		return maxInt32
	}
	return int32(v)
}

func (s *SessionStore) Close() error {
	return s.client.Close()
}

func (s *SessionStore) SaveTransaction(ctx context.Context, state string, tx AuthTransaction, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = defaultTxTTL
	}
	return s.setJSON(ctx, s.txKey(state), tx, ttl)
}

func (s *SessionStore) ConsumeTransaction(ctx context.Context, state string) (AuthTransaction, error) {
	var tx AuthTransaction
	if err := s.getDelJSON(ctx, s.txKey(state), &tx); err != nil {
		return AuthTransaction{}, err
	}
	return tx, nil
}

func (s *SessionStore) SaveAuthCode(ctx context.Context, code string, rec AuthCodeRecord, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = defaultAuthCodeTTL
	}
	return s.setJSON(ctx, s.codeKey(code), rec, ttl)
}

func (s *SessionStore) ConsumeAuthCode(ctx context.Context, code string) (AuthCodeRecord, error) {
	var rec AuthCodeRecord
	if err := s.getDelJSON(ctx, s.codeKey(code), &rec); err != nil {
		return AuthCodeRecord{}, err
	}
	return rec, nil
}

func (s *SessionStore) SaveBreakGlass(ctx context.Context, secret string, rec BreakGlassRecord, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = BreakGlassLinkTTL
	}
	return s.setJSON(ctx, s.breakGlassKey(secret), rec, ttl)
}

func (s *SessionStore) ConsumeBreakGlass(ctx context.Context, secret string) (BreakGlassRecord, error) {
	var rec BreakGlassRecord
	if err := s.getDelJSON(ctx, s.breakGlassKey(secret), &rec); err != nil {
		return BreakGlassRecord{}, err
	}
	return rec, nil
}

func (s *SessionStore) CreateRefreshFamily(ctx context.Context, rawToken string, params RefreshFamilyParams) error {
	if rawToken == "" || params.ClientID == "" || params.DPoPJKT == "" {
		return errors.New("issuer: refresh family requires token, client_id and dpop_jkt")
	}
	idleTTL, absTTL := normalizeRefreshTTLs(params.IdleTTL, params.AbsoluteTTL)
	data, err := json.Marshal(params.Identity)
	if err != nil {
		return fmt.Errorf("issuer: marshal refresh identity: %w", err)
	}
	now := params.Now
	if now.IsZero() {
		now = time.Now()
	}
	familyID := randomHex(16)
	tokHash := sha256Hex(rawToken)
	familyKey := s.prefix + refreshFamilyNamespace + familyID
	firstTTL := min(idleTTL, absTTL)
	ctx, cancel := context.WithTimeout(ctx, storeOpTimeout)
	defer cancel()
	pipe := s.client.TxPipeline()
	pipe.HSet(ctx, familyKey,
		"cur", tokHash,
		"cid", params.ClientID,
		"jkt", params.DPoPJKT,
		"abs", strconv.FormatInt(now.Add(absTTL).Unix(), 10),
		"idle", strconv.FormatInt(int64(idleTTL/time.Second), 10),
		"data", string(data),
	)
	pipe.Expire(ctx, familyKey, firstTTL)
	pipe.Set(ctx, s.refreshTokenKey(tokHash), familyID, absTTL)
	if _, err := pipe.Exec(ctx); err != nil {
		return fmt.Errorf("issuer: create refresh family: %w", err)
	}
	return nil
}

func (s *SessionStore) PeekRefresh(ctx context.Context, presentedToken, clientID, dpopJKT string, now time.Time) (RefreshIdentity, error) {
	if presentedToken == "" {
		return RefreshIdentity{}, ErrRefreshUnknown
	}
	if now.IsZero() {
		now = time.Now()
	}
	presentedHash := sha256Hex(presentedToken)
	ctx, cancel := context.WithTimeout(ctx, storeOpTimeout)
	defer cancel()
	keys := []string{s.refreshTokenKey(presentedHash)}
	res, err := peekRefreshScript.Run(ctx, s.client, keys,
		s.prefix+refreshFamilyNamespace,
		presentedHash,
		clientID,
		dpopJKT,
		now.Unix(),
	).Slice()
	if err != nil {
		return RefreshIdentity{}, fmt.Errorf("issuer: peek refresh: %w", err)
	}
	return decodeRotateReply(res)
}

func (s *SessionStore) RotateRefresh(ctx context.Context, presentedToken, newToken, clientID, dpopJKT string, now time.Time) (RefreshIdentity, error) {
	if presentedToken == "" || newToken == "" {
		return RefreshIdentity{}, ErrRefreshUnknown
	}
	if now.IsZero() {
		now = time.Now()
	}
	presentedHash := sha256Hex(presentedToken)
	newHash := sha256Hex(newToken)
	ctx, cancel := context.WithTimeout(ctx, storeOpTimeout)
	defer cancel()
	keys := []string{s.refreshTokenKey(presentedHash), s.refreshTokenKey(newHash)}
	res, err := rotateRefreshScript.Run(ctx, s.client, keys,
		s.prefix+refreshFamilyNamespace,
		presentedHash,
		newHash,
		clientID,
		dpopJKT,
		now.Unix(),
	).Slice()
	if err != nil {
		return RefreshIdentity{}, fmt.Errorf("issuer: rotate refresh: %w", err)
	}
	return decodeRotateReply(res)
}

func (s *SessionStore) RevokeRefreshFamily(ctx context.Context, rawToken string) error {
	if rawToken == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, storeOpTimeout)
	defer cancel()
	fid, err := s.client.Get(ctx, s.refreshTokenKey(sha256Hex(rawToken))).Result()
	if errors.Is(err, redis.Nil) || fid == "" {
		return nil
	}
	if err != nil {
		return fmt.Errorf("issuer: lookup refresh family for revoke: %w", err)
	}
	if err := s.client.Del(ctx, s.prefix+refreshFamilyNamespace+fid).Err(); err != nil {
		return fmt.Errorf("issuer: revoke refresh family: %w", err)
	}
	return nil
}

func decodeRotateReply(res []any) (RefreshIdentity, error) {
	if len(res) != 2 {
		return RefreshIdentity{}, errors.New("issuer: unexpected rotate refresh reply length")
	}
	code, ok := res[0].(int64)
	if !ok {
		return RefreshIdentity{}, errors.New("issuer: unexpected rotate refresh status type")
	}
	if err := rotateStatusError(code); err != nil {
		return RefreshIdentity{}, err
	}
	raw, ok := res[1].(string)
	if !ok {
		return RefreshIdentity{}, errors.New("issuer: unexpected rotate refresh payload type")
	}
	var id RefreshIdentity
	if err := json.Unmarshal([]byte(raw), &id); err != nil {
		return RefreshIdentity{}, fmt.Errorf("issuer: decode refresh identity: %w", err)
	}
	return id, nil
}

func rotateStatusError(code int64) error {
	switch code {
	case 0:
		return nil
	case 1:
		return ErrRefreshUnknown
	case 2:
		return ErrRefreshReused
	case 3:
		return ErrRefreshClientMismatch
	case 4:
		return ErrRefreshJKTMismatch
	default:
		return fmt.Errorf("issuer: unknown rotate refresh status %d", code)
	}
}

func normalizeRefreshTTLs(idleTTL, absTTL time.Duration) (idle, abs time.Duration) {
	idle = idleTTL
	if idle <= 0 {
		idle = DefaultWorkspaceRefreshIdleTTL
	}
	abs = absTTL
	if abs <= 0 {
		abs = DefaultRefreshAbsoluteTTL
	}
	return idle, abs
}

func (s *SessionStore) setJSON(ctx context.Context, key string, value any, ttl time.Duration) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("issuer: marshal store value: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, storeOpTimeout)
	defer cancel()
	if err := s.client.Set(ctx, key, raw, ttl).Err(); err != nil {
		return fmt.Errorf("issuer: valkey set: %w", err)
	}
	return nil
}

func (s *SessionStore) getDelJSON(ctx context.Context, key string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, storeOpTimeout)
	defer cancel()
	raw, err := s.client.GetDel(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return ErrRecordNotFound
	}
	if err != nil {
		return fmt.Errorf("issuer: valkey getdel: %w", err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("issuer: decode store value: %w", err)
	}
	return nil
}

func (s *SessionStore) txKey(state string) string {
	return s.prefix + txKeyNamespace + sha256Hex(state)
}

func (s *SessionStore) codeKey(code string) string {
	return s.prefix + codeKeyNamespace + sha256Hex(code)
}

func (s *SessionStore) breakGlassKey(secret string) string {
	return s.prefix + breakGlassKeyNamespace + sha256Hex(secret)
}

func (s *SessionStore) refreshTokenKey(tokHash string) string {
	return s.prefix + refreshTokenNamespace + tokHash
}

func sha256Hex(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

func randomToken() string {
	buf := make([]byte, randomTokenBytes)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func randomHex(nBytes int) string {
	buf := make([]byte, nBytes)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}
