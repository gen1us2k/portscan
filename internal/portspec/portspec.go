// Package portspec parses port specifications ("1-1024", "22,80,443", "all",
// "top:100") and provides nmap's top-N port lists.
package portspec

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Select resolves user input — a port-spec string and/or a -top N request —
// into a concrete sorted list of ports. The two inputs are mutually exclusive;
// if both are empty, defaults to the nmap top-100.
func Select(spec string, topN int) ([]int, error) {
	if spec != "" && topN != 0 {
		return nil, fmt.Errorf("-ports and -top are mutually exclusive")
	}
	if topN != 0 {
		return Top(topN)
	}
	if spec == "" {
		spec = "top:100"
	}
	if spec == "top:100" {
		return Top(100)
	}
	if spec == "all" || spec == "*" {
		spec = "1-65535"
	}
	return Parse(spec)
}

// Parse turns a comma-separated port spec (with optional "lo-hi" ranges) into
// a sorted, de-duplicated list of ports.
func Parse(spec string) ([]int, error) {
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
