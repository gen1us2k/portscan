package portspec

import (
	"reflect"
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

func TestParseAlias(t *testing.T) {
	for _, alias := range []string{"all", "*"} {
		got, err := Parse(alias)
		if err != nil {
			t.Fatalf("Parse(%q) error: %v", alias, err)
		}
		if len(got) != 65535 {
			t.Errorf("Parse(%q) length: got %d, want 65535", alias, len(got))
		}
	}
}

// TestNmapTop100Contents pins specific known entries in NmapTop100. Catches
// silent reordering or partial loss during future edits.
func TestNmapTop100Contents(t *testing.T) {
	if len(NmapTop100) != 100 {
		t.Errorf("NmapTop100 length: got %d, want 100", len(NmapTop100))
	}
	if NmapTop100[0] != 7 {
		t.Errorf("NmapTop100[0]: got %d, want 7 (echo)", NmapTop100[0])
	}
	wanted := []int{7, 21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 993, 8080, 8443, 49157}
	set := make(map[int]struct{}, len(NmapTop100))
	for _, p := range NmapTop100 {
		set[p] = struct{}{}
	}
	for _, p := range wanted {
		if _, ok := set[p]; !ok {
			t.Errorf("NmapTop100 missing well-known port %d", p)
		}
	}
}
