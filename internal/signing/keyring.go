package signing

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	jose "github.com/go-jose/go-jose/v4"
)

const (
	DefaultActiveKeyFile = "active.pem"
	PublicKeyFileSuffix  = ".pub.pem"
)

type KeySetChange struct {
	ActiveKID     string
	PublishedKIDs []string
	AddedKIDs     []string
	RemovedKIDs   []string
}

type ringSnapshot struct {
	active *P256Key
	jwks   jose.JSONWebKeySet
	kids   []string
}

type FileKeyRing struct {
	dir        string
	activeFile string
	onChange   func(KeySetChange)

	mu   sync.Mutex
	snap atomic.Pointer[ringSnapshot]
}

var _ Signer = (*FileKeyRing)(nil)

func LoadFileKeyRing(dir, activeFile string, onChange func(KeySetChange)) (*FileKeyRing, error) {
	if activeFile == "" {
		activeFile = DefaultActiveKeyFile
	}
	snap, err := readKeyRingDir(dir, activeFile)
	if err != nil {
		return nil, err
	}
	ring := &FileKeyRing{
		dir:        dir,
		activeFile: activeFile,
		onChange:   onChange,
	}
	ring.snap.Store(snap)
	return ring, nil
}

func (r *FileKeyRing) Reload() (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	next, err := readKeyRingDir(r.dir, r.activeFile)
	if err != nil {
		return false, err
	}
	prev := r.snap.Load()
	if prev != nil && prev.active.KeyID() == next.active.KeyID() && slices.Equal(prev.kids, next.kids) {
		return false, nil
	}
	r.snap.Store(next)
	if r.onChange != nil {
		r.onChange(diffKeySets(prev, next))
	}
	return true, nil
}

func (r *FileKeyRing) SignJWT(ctx context.Context, claims any) (string, error) {
	return r.snap.Load().active.SignJWT(ctx, claims)
}

func (r *FileKeyRing) KeyID() string {
	return r.snap.Load().active.KeyID()
}

func (r *FileKeyRing) PublicJWK() jose.JSONWebKey {
	return r.snap.Load().active.PublicJWK()
}

func (r *FileKeyRing) Alg() string {
	return r.snap.Load().active.Alg()
}

func (r *FileKeyRing) PublicJWKS() jose.JSONWebKeySet {
	snap := r.snap.Load()
	return jose.JSONWebKeySet{Keys: slices.Clone(snap.jwks.Keys)}
}

func (r *FileKeyRing) String() string {
	return "signing.FileKeyRing{active_kid:" + r.KeyID() + "}"
}

func (r *FileKeyRing) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, r.String())
}

func (r *FileKeyRing) LogValue() slog.Value {
	return slog.GroupValue(slog.String("active_kid", r.KeyID()))
}

func readKeyRingDir(dir, activeFile string) (*ringSnapshot, error) {
	activePath := filepath.Join(dir, activeFile)
	active, err := LoadP256PrivateKey(activePath)
	if err != nil {
		return nil, fmt.Errorf("issuer active signing key: %w", err)
	}
	extras, err := readExtraPublicKeys(dir, active.KeyID())
	if err != nil {
		return nil, err
	}
	return buildSnapshot(active, extras), nil
}

func readExtraPublicKeys(dir, activeKID string) ([]jose.JSONWebKey, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read signing key dir %s: %w", dir, err)
	}
	seen := map[string]struct{}{activeKID: {}}
	var extras []jose.JSONWebKey
	for _, entry := range entries {
		name := entry.Name()
		if !isExtraPublicKeyFile(name) {
			continue
		}
		jwk, err := LoadP256PublicKey(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("issuer extra public key: %w", err)
		}
		if _, dup := seen[jwk.KeyID]; dup {
			continue
		}
		seen[jwk.KeyID] = struct{}{}
		extras = append(extras, jwk.Public())
	}
	slices.SortFunc(extras, func(a, b jose.JSONWebKey) int {
		return strings.Compare(a.KeyID, b.KeyID)
	})
	return extras, nil
}

func isExtraPublicKeyFile(name string) bool {
	return !strings.HasPrefix(name, ".") && strings.HasSuffix(name, PublicKeyFileSuffix)
}

func buildSnapshot(active *P256Key, extras []jose.JSONWebKey) *ringSnapshot {
	keys := make([]jose.JSONWebKey, 0, 1+len(extras))
	keys = append(keys, active.PublicJWK())
	keys = append(keys, extras...)
	kids := make([]string, len(keys))
	for i, k := range keys {
		kids[i] = k.KeyID
	}
	return &ringSnapshot{
		active: active,
		jwks:   jose.JSONWebKeySet{Keys: keys},
		kids:   kids,
	}
}

func diffKeySets(prev, next *ringSnapshot) KeySetChange {
	var prevKIDs []string
	if prev != nil {
		prevKIDs = prev.kids
	}
	var added, removed []string
	for _, k := range next.kids {
		if !slices.Contains(prevKIDs, k) {
			added = append(added, k)
		}
	}
	for _, k := range prevKIDs {
		if !slices.Contains(next.kids, k) {
			removed = append(removed, k)
		}
	}
	return KeySetChange{
		ActiveKID:     next.active.KeyID(),
		PublishedKIDs: slices.Clone(next.kids),
		AddedKIDs:     added,
		RemovedKIDs:   removed,
	}
}
