package releasetrust

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

const (
	tufBaseURL          = "https://tuf.local"
	tufMetadataURL      = tufBaseURL + "/metadata"
	tufTargetsURL       = tufBaseURL + "/targets"
	defaultHTTPTimeout  = 30 * time.Second
	maxRevocationBytes  = 1 << 20
	maxManifestBytes    = 4 << 20
	maxHoldBytes        = 64 << 10
	maxHoldsIndexBytes  = 1 << 20
	maxSigsumProofBytes = 64 << 10
)

var (
	errResponseTooLarge = errors.New("repository response exceeds size limit")
	errRepositoryFetch  = errors.New("repository fetch failed")
)

type Repository interface {
	Fetch(ctx context.Context, relPath string, maxBytes int64) ([]byte, error)
}

type httpRepository struct {
	baseURL string
	client  *http.Client
}

func NewHTTPRepository(baseURL string, client *http.Client) (Repository, error) {
	u, err := parseRepoBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	return &httpRepository{
		baseURL: strings.TrimRight(u.String(), "/"),
		client:  client,
	}, nil
}

func parseRepoBaseURL(baseURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid repository base URL %q", baseURL)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("repository base URL %q must not include query or fragment", baseURL)
	}
	return u, nil
}

func (r *httpRepository) Fetch(ctx context.Context, relPath string, maxBytes int64) ([]byte, error) {
	cleaned, err := cleanRelPath(relPath)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.baseURL+"/"+escapeRelPath(cleaned), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errRepositoryFetch, err)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errRepositoryFetch, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%w: %s", fs.ErrNotExist, cleaned)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: HTTP %d for %s", errRepositoryFetch, resp.StatusCode, cleaned)
	}
	return readBounded(resp.Body, maxBytes)
}

type fsRepository struct {
	fsys fs.FS
}

func NewFSRepository(fsys fs.FS) Repository {
	return &fsRepository{fsys: fsys}
}

func (r *fsRepository) Fetch(ctx context.Context, relPath string, maxBytes int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cleaned, err := cleanRelPath(relPath)
	if err != nil {
		return nil, err
	}
	f, err := r.fsys.Open(cleaned)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return readBounded(f, maxBytes)
}

func readBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes < 1 || maxBytes == math.MaxInt64 {
		return nil, errors.New("maxBytes out of range")
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errRepositoryFetch, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: limit %d bytes", errResponseTooLarge, maxBytes)
	}
	return data, nil
}

func cleanRelPath(p string) (string, error) {
	if hasInvalidPathForm(p) || hasInvalidPathChars(p) || hasInvalidPathSegment(p) {
		return "", fmt.Errorf("invalid repository path %q", p)
	}
	return p, nil
}

func hasInvalidPathForm(p string) bool {
	return p == "" || strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/")
}

func hasInvalidPathChars(p string) bool {
	if strings.ContainsAny(p, "\\?#%") {
		return true
	}
	return strings.IndexFunc(p, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0
}

func escapeRelPath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

func hasInvalidPathSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

type memoryMetadataStore struct {
	mu   sync.RWMutex
	data map[string][]byte
}

func newMemoryMetadataStore() *memoryMetadataStore {
	return &memoryMetadataStore{
		data: make(map[string][]byte),
	}
}

func (s *memoryMetadataStore) seed(role string, raw []byte) {
	if len(raw) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[role] = append([]byte(nil), raw...)
}

func (s *memoryMetadataStore) get(role string) []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	raw, ok := s.data[role]
	if !ok {
		return nil
	}
	return append([]byte(nil), raw...)
}

func (s *memoryMetadataStore) stateAfter(prev State) State {
	next := prev
	next.Root = s.get(metadata.ROOT)
	next.Timestamp = s.get(metadata.TIMESTAMP)
	next.Snapshot = s.get(metadata.SNAPSHOT)
	next.Targets = s.get(metadata.TARGETS)
	return next
}

func (s *memoryMetadataStore) Load(ctx context.Context, role string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raw := s.get(role)
	if raw == nil {
		return nil, fs.ErrNotExist
	}
	return raw, nil
}

func (s *memoryMetadataStore) Persist(ctx context.Context, role string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if role == metadata.ROOT && dropsSnapshotKey(s.get(metadata.ROOT), data) {
		s.forget(metadata.TIMESTAMP)
	}
	s.seed(role, data)
	return nil
}

func (s *memoryMetadataStore) forget(role string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, role)
}

type repoFetcher struct {
	repo     Repository
	mu       sync.Mutex
	lastRole string
}

func (f *repoFetcher) DownloadFile(urlPath string, maxLength int64, _ time.Duration) ([]byte, error) {
	return f.DownloadFileContext(context.Background(), urlPath, maxLength)
}

func (f *repoFetcher) DownloadFileContext(ctx context.Context, urlPath string, maxLength int64) ([]byte, error) {
	relPath, ok := strings.CutPrefix(urlPath, tufBaseURL+"/")
	if !ok {
		return nil, fmt.Errorf("%w: unexpected TUF URL %q", errRepositoryFetch, urlPath)
	}
	f.recordRole(relPath)
	data, err := f.repo.Fetch(ctx, relPath, maxLength)
	if err != nil {
		return nil, translateFetchError(urlPath, err)
	}
	return data, nil
}

func (f *repoFetcher) recordRole(relPath string) {
	name, ok := strings.CutPrefix(relPath, "metadata/")
	if !ok {
		return
	}
	role := metadataRoleFromFilename(name)
	if role == "" {
		return
	}
	f.mu.Lock()
	f.lastRole = role
	f.mu.Unlock()
}

func (f *repoFetcher) getLastRole() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastRole
}

func metadataRoleFromFilename(name string) string {
	trimmed, ok := strings.CutSuffix(name, ".json")
	if !ok {
		return ""
	}
	if _, after, hasDot := strings.Cut(trimmed, "."); hasDot {
		return after
	}
	return trimmed
}

func translateFetchError(urlPath string, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return &metadata.ErrDownloadHTTP{
			StatusCode: http.StatusNotFound,
			URL:        urlPath,
		}
	}
	if errors.Is(err, errResponseTooLarge) {
		return &metadata.ErrDownloadLengthMismatch{Msg: err.Error()}
	}
	return err
}
