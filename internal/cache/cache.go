// Package cache persists the per-domain live-host list to disk so subsequent
// portscan runs against the same apex can skip the discover stage. One JSON
// file per domain under <os.UserCacheDir()>/portscan/. Writes are atomic via
// per-process tempfile + rename; freshness is read from the saved_at field
// in the file body, not file mtime, so backups or rsync cannot accidentally
// invalidate.
package cache

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// DefaultMaxAge is the freshness threshold main.go passes to Get. Exposed
// so callers (and tests) can override without recompile.
const DefaultMaxAge = 24 * time.Hour

// domainAllowed restricts cache keys to characters that appear in real DNS
// labels plus the dot separator. Any character outside this set causes
// sanitize to reject — there is no character that is both a legal DNS
// label byte and unsafe-on-filesystem, so this single rule covers both
// correctness and path-traversal safety.
var domainAllowed = regexp.MustCompile(`^[a-zA-Z0-9.-]+$`)

// rootDir is the directory under which per-domain caches live. Overridable
// from tests via setRootDir; production callers should not touch it.
var rootDir string

func init() {
	base, err := os.UserCacheDir()
	if err != nil {
		// os.UserCacheDir failure (e.g. unset HOME on Linux) means no
		// cache root. Get and Put both return an error in this state,
		// which main treats as cache-miss on read and as a stderr
		// warning on write.
		return
	}
	rootDir = filepath.Join(base, "portscan")
}

// Entry is the on-disk shape. Exported for documentation of the file
// format; not part of the runtime API surface.
type Entry struct {
	Domain  string    `json:"domain"`
	SavedAt time.Time `json:"saved_at"`
	Hosts   []string  `json:"hosts"`
}

// Get reads the cache entry for domain and returns its hosts if present
// and younger than maxAge. age is the wall-clock interval since the
// snapshot was written. Any error (missing, stale, corrupt,
// sanitize-reject, no cache root) yields hosts=nil and a non-nil err —
// the caller (main) treats all errors as cache miss.
func Get(domain string, maxAge time.Duration) (hosts []string, age time.Duration, err error) {
	path, err := pathFor(domain)
	if err != nil {
		return nil, 0, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	var entry Entry
	if err := json.Unmarshal(b, &entry); err != nil {
		return nil, 0, fmt.Errorf("cache decode: %w", err)
	}
	age = time.Since(entry.SavedAt)
	if age > maxAge {
		return nil, age, fmt.Errorf("cache stale: age %s exceeds max %s", age, maxAge)
	}
	return entry.Hosts, age, nil
}

// Put writes the cache entry for domain atomically. Per-process tempfile
// via os.CreateTemp ensures concurrent runs against the same domain do
// not collide on the temp path. Returns error on sanitize-reject, mkdir
// failure, or rename failure. main.go treats Put errors as best-effort:
// warn on stderr but do not exit non-zero.
func Put(domain string, hosts []string) error {
	path, err := pathFor(domain)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("cache mkdir: %w", err)
	}
	entry := Entry{Domain: domain, SavedAt: time.Now().UTC(), Hosts: hosts}
	body, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return fmt.Errorf("cache encode: %w", err)
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("cache create tmp: %w", err)
	}
	tmpPath := f.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if _, err := f.Write(body); err != nil {
		f.Close()
		cleanup()
		return fmt.Errorf("cache write tmp: %w", err)
	}
	if err := f.Close(); err != nil {
		cleanup()
		return fmt.Errorf("cache close tmp: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		cleanup()
		return fmt.Errorf("cache rename: %w", err)
	}
	return nil
}

// pathFor returns the cache file path for domain, or an error if sanitize
// rejects the input or the cache root is uninitialised.
func pathFor(domain string) (string, error) {
	clean, err := sanitize(domain)
	if err != nil {
		return "", err
	}
	if rootDir == "" {
		return "", errors.New("cache root unavailable (os.UserCacheDir failed)")
	}
	return filepath.Join(rootDir, clean+".json"), nil
}

// sanitize validates that domain is safe to use as a filename component.
// Returns the input unchanged on accept; returns error on any character
// outside the DNS-safe set, or any ".." substring.
func sanitize(domain string) (string, error) {
	if domain == "" {
		return "", errors.New("empty domain")
	}
	if !domainAllowed.MatchString(domain) {
		return "", fmt.Errorf("domain %q contains disallowed characters", domain)
	}
	// The regex allows '.' so it would accept the literal "..". Reject
	// any ".." substring outright — there is no legitimate DNS label
	// that needs it.
	if strings.Contains(domain, "..") {
		return "", fmt.Errorf("domain %q contains parent reference", domain)
	}
	return domain, nil
}

// setRootDir overrides the cache root. Test-only — do NOT call
// t.Parallel() in this package while using it; rootDir is package-global
// mutable state and parallel tests would race.
func setRootDir(dir string) { rootDir = dir }
