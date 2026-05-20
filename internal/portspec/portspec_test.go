package portspec

import (
	"reflect"
	"sort"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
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
			got, err := Parse(tt.in)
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

func TestSelect(t *testing.T) {
	tests := []struct {
		name     string
		spec     string
		topN     int
		wantLen  int    // -1 = don't check
		wantErr  string // substring
		wantHead []int  // first N ports of result (sorted)
	}{
		{"both set rejected", "80", 100, -1, "mutually exclusive", nil},
		{"empty defaults to top-100", "", 0, 100, "", nil},
		{"top alias", "top:100", 0, 100, "", nil},
		{"all alias", "all", 0, 65535, "", []int{1, 2, 3}},
		{"star alias", "*", 0, 65535, "", []int{1, 2, 3}},
		{"top-1", "", 1, 1, "", []int{80}},
		{"top-10", "", 10, 10, "", []int{21, 22, 23}},
		{"invalid topN", "", 7, -1, "must be one of", nil},
		{"explicit spec", "22,443", 0, 2, "", []int{22, 443}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Select(tt.spec, tt.topN)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("want error containing %q, got %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantLen >= 0 && len(got) != tt.wantLen {
				t.Errorf("got len %d, want %d", len(got), tt.wantLen)
			}
			for i, p := range tt.wantHead {
				if got[i] != p {
					t.Errorf("head[%d]: got %d, want %d", i, got[i], p)
				}
			}
		})
	}
}

func TestTopSizes(t *testing.T) {
	cases := []struct {
		n    int
		want int
	}{
		{1, 1},
		{10, 10},
		{100, 100},
		{1000, 968}, // exact deduped count of nmapTop100 ∪ nmapTop1000.more
	}
	for _, tc := range cases {
		got, err := Top(tc.n)
		if err != nil {
			t.Fatalf("Top(%d) error: %v", tc.n, err)
		}
		if len(got) != tc.want {
			t.Errorf("Top(%d): got len %d, want %d", tc.n, len(got), tc.want)
		}
	}
}

func TestTopInvalid(t *testing.T) {
	_, err := Top(42)
	if err == nil || !strings.Contains(err.Error(), "must be one of") {
		t.Errorf("Top(42) should reject, got %v", err)
	}
}

// TestTop100Contents pins specific known entries in nmapTop100. Catches
// silent reordering or partial loss during future edits to topn.go.
func TestTop100Contents(t *testing.T) {
	t100, err := Top(100)
	if err != nil {
		t.Fatalf("Top(100) error: %v", err)
	}
	if t100[0] != 7 {
		t.Errorf("nmapTop100[0]: got %d, want 7 (echo)", t100[0])
	}
	wanted := []int{7, 21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 993, 8080, 8443, 49157}
	set := make(map[int]struct{}, len(t100))
	for _, p := range t100 {
		set[p] = struct{}{}
	}
	for _, p := range wanted {
		if _, ok := set[p]; !ok {
			t.Errorf("nmapTop100 missing well-known port %d", p)
		}
	}
}

// TestTop1000Sorted verifies the dedup IIFE produces a sorted output, which
// is a property callers may rely on.
func TestTop1000Sorted(t *testing.T) {
	t1000, err := Top(1000)
	if err != nil {
		t.Fatalf("Top(1000) error: %v", err)
	}
	if !sort.IntsAreSorted(t1000) {
		t.Error("Top(1000) is not sorted ascending")
	}
}
