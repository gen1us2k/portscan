package scan

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParsePorts(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    []int
		wantErr string
	}{
		{"single port", "80", []int{80}, ""},
		{"comma list", "22,80,443", []int{22, 80, 443}, ""},
		{"range", "20-22", []int{20, 21, 22}, ""},
		{"reversed range", "22-20", []int{20, 21, 22}, ""},
		{"mix + dedup", "80,79-81,80", []int{79, 80, 81}, ""},
		{"whitespace", " 22 , 80 ", []int{22, 80}, ""},
		{"empty parts ignored", "80,,443", []int{80, 443}, ""},
		{"bad port", "abc", nil, `bad port "abc"`},
		{"bad range", "1-abc", nil, `bad range "1-abc"`},
		{"port too high", "65536", nil, "port out of range: 65536"},
		{"port zero", "0", nil, "port out of range: 0"},
		{"range too high", "65534-65536", nil, "port out of range: 65536"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParsePorts(tt.in)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("want error containing %q, got %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParsePortsAlias(t *testing.T) {
	for _, alias := range []string{"all", "*"} {
		got, err := ParsePorts(alias)
		if err != nil {
			t.Fatalf("ParsePorts(%q) error: %v", alias, err)
		}
		if len(got) != 65535 {
			t.Errorf("ParsePorts(%q) length: got %d, want 65535", alias, len(got))
		}
	}
}

// TestDefaultPortsContents pins specific known entries in DefaultPorts.
// Catches silent reordering or partial loss during future edits. The
// length pin is a lower bound — DefaultPorts has grown past the original
// nmap top-100 baseline and may continue to grow.
func TestDefaultPortsContents(t *testing.T) {
	if len(DefaultPorts) < 100 {
		t.Errorf("DefaultPorts length: got %d, want >= 100", len(DefaultPorts))
	}
	if DefaultPorts[0] != 7 {
		t.Errorf("DefaultPorts[0]: got %d, want 7 (echo)", DefaultPorts[0])
	}
	wanted := []int{7, 21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 993, 8080, 8443, 49157}
	set := make(map[int]struct{}, len(DefaultPorts))
	for _, p := range DefaultPorts {
		set[p] = struct{}{}
	}
	for _, p := range wanted {
		if _, ok := set[p]; !ok {
			t.Errorf("DefaultPorts missing well-known port %d", p)
		}
	}
}

// TestHostLimiterCap verifies hostLimiter caps concurrency under -race.
// Lower-bound peak >= 2 ensures the test actually exercises contention.
func TestHostLimiterCap(t *testing.T) {
	const cap = 4
	l := newHostLimiter(cap)

	var (
		mu      sync.Mutex
		current int
		peak    int
	)

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.acquire("host-a")
			mu.Lock()
			current++
			if current > peak {
				peak = current
			}
			mu.Unlock()

			time.Sleep(2 * time.Millisecond)

			mu.Lock()
			current--
			mu.Unlock()
			l.release("host-a")
		}()
	}
	wg.Wait()

	if peak > cap {
		t.Errorf("peak concurrency %d exceeds cap %d", peak, cap)
	}
	if peak < 2 {
		t.Errorf("peak concurrency %d < 2 — test did not exercise contention; limiter may be a no-op", peak)
	}
}

func TestNewHostLimiterMinimum(t *testing.T) {
	l := newHostLimiter(0)
	if l.cap != 1 {
		t.Errorf("perHost=0 should clamp to 1, got %d", l.cap)
	}
	l2 := newHostLimiter(-5)
	if l2.cap != 1 {
		t.Errorf("perHost=-5 should clamp to 1, got %d", l2.cap)
	}
}

func TestIsHidden(t *testing.T) {
	tests := []struct {
		port int
		want bool
	}{
		{443, true},
		{8443, true},
		{80, false},
		{22, false},
		{8080, false},
		{0, false},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("port-%d", tt.port), func(t *testing.T) {
			if got := IsHidden(tt.port); got != tt.want {
				t.Errorf("IsHidden(%d) = %v, want %v", tt.port, got, tt.want)
			}
		})
	}
}
