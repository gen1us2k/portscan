package cache

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// withTempRoot redirects the cache root to a t.TempDir for the duration
// of the test. Restores via t.Cleanup. Do NOT call t.Parallel() in this
// package — rootDir is package-global mutable state and parallel tests
// would race on setRootDir.
func withTempRoot(t *testing.T) string {
	t.Helper()
	prev := rootDir
	dir := filepath.Join(t.TempDir(), "portscan")
	setRootDir(dir)
	t.Cleanup(func() { setRootDir(prev) })
	return dir
}

func TestPutGet(t *testing.T) {
	withTempRoot(t)
	hosts := []string{"a.example.com", "b.example.com"}
	if err := Put("example.com", hosts); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, age, err := Get("example.com", time.Hour)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(got) != len(hosts) || got[0] != hosts[0] || got[1] != hosts[1] {
		t.Errorf("hosts mismatch: got %v, want %v", got, hosts)
	}
	if age < 0 || age > time.Second {
		t.Errorf("age out of expected window: %s", age)
	}
}

func TestGetStale(t *testing.T) {
	root := withTempRoot(t)
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	entry := Entry{
		Domain:  "example.com",
		SavedAt: time.Now().Add(-2 * time.Hour),
		Hosts:   []string{"a.example.com"},
	}
	body, _ := json.MarshalIndent(entry, "", "  ")
	if err := os.WriteFile(filepath.Join(root, "example.com.json"), body, 0o644); err != nil {
		t.Fatalf("seed cache: %v", err)
	}
	_, age, err := Get("example.com", time.Hour)
	if err == nil {
		t.Fatal("Get on stale cache: want error, got nil")
	}
	if age < time.Hour {
		t.Errorf("age %s should be >= 1h", age)
	}
}

func TestGetMissing(t *testing.T) {
	withTempRoot(t)
	_, _, err := Get("never-put.example.com", time.Hour)
	if err == nil {
		t.Fatal("Get on missing cache: want error, got nil")
	}
}

func TestGetCorrupt(t *testing.T) {
	root := withTempRoot(t)
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "example.com.json"), []byte("{not valid json"), 0o644); err != nil {
		t.Fatalf("seed cache: %v", err)
	}
	if _, _, err := Get("example.com", time.Hour); err == nil {
		t.Fatal("Get on corrupt cache: want error, got nil")
	}
}

func TestSanitizeDomain(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		wantErr bool
	}{
		{"plain", "example.com", false},
		{"subdomain", "api.example.com", false},
		{"hyphenated", "my-host.example.com", false},
		{"empty", "", true},
		{"slash", "evil/escape", true},
		{"backslash", "evil\\escape", true},
		{"parent ref", "..", true},
		{"embedded parent", "a/../b", true},
		{"space", "evil host", true},
		{"null byte", "evil\x00.com", true},
		{"uppercase ok", "EXAMPLE.com", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := sanitize(tt.in)
			if (err != nil) != tt.wantErr {
				t.Errorf("sanitize(%q) err=%v, wantErr=%v", tt.in, err, tt.wantErr)
			}
		})
	}
}
