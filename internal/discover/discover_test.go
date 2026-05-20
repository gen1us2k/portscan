package discover

import "testing"

func TestNormalizeName(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "api.example.com", "api.example.com"},
		{"uppercase", "API.EXAMPLE.COM", "api.example.com"},
		{"trailing dot", "api.example.com.", "api.example.com"},
		{"wildcard prefix", "*.api.example.com", "api.example.com"},
		{"whitespace", "  api.example.com  ", "api.example.com"},
		{"embedded wildcard rejected", "api.*.example.com", ""},
		{"embedded space rejected", "api .example.com", ""},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := normalizeName(tt.in)
			if got != tt.want {
				t.Errorf("normalizeName(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}
