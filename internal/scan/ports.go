// Package scan parses port specifications and runs TCP-connect probes.
package scan

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// hiddenPorts holds the ports whose open-status is suppressed from reporting.
// Probes still run against these ports; main.go drops them from stdout and
// counts them separately as "hidden" instead of "open" in the summary.
// Unexported so external callers cannot mutate; the IsHidden predicate is
// the only API surface.
var hiddenPorts = []int{443, 8443, 9440}

// IsHidden reports whether port is in the reporting-suppression set.
// Linear scan; intentional given hiddenPorts is small (n=2 by default).
func IsHidden(port int) bool {
	for _, p := range hiddenPorts {
		if p == port {
			return true
		}
	}
	return false
}

// DefaultPorts is nmap's TCP top-100 by historical frequency; used as the
// fallback when no explicit port spec is provided.
var DefaultPorts = []int{
	7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135,
	139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548,
	554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433,
	1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986,
	4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000,
	6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8181, 8085, 8443, 8888, 9100, 9153, 9189, 9115, 9440, 9999, 10000,
	10001, 10002, 32768, 49152, 49153, 49154, 49155, 49156, 49157, 61779,
}

// ParsePorts turns a comma-separated port spec (with optional "lo-hi" ranges)
// into a sorted, de-duplicated list of ports. The literal alias "all" (or
// "*") expands to 1-65535.
func ParsePorts(spec string) ([]int, error) {
	if spec == "all" || spec == "*" {
		spec = "1-65535"
	}
	seen := make(map[int]struct{})
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if hi := strings.Index(part, "-"); hi >= 0 {
			lo, err1 := strconv.Atoi(strings.TrimSpace(part[:hi]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(part[hi+1:]))
			if err1 != nil || err2 != nil {
				return nil, fmt.Errorf("bad range %q", part)
			}
			if lo > hi {
				lo, hi = hi, lo
			}
			for p := lo; p <= hi; p++ {
				if p < 1 || p > 65535 {
					return nil, fmt.Errorf("port out of range: %d", p)
				}
				seen[p] = struct{}{}
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("bad port %q", part)
		}
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("port out of range: %d", p)
		}
		seen[p] = struct{}{}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}
