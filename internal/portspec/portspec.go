// Package portspec parses port specifications ("1-1024", "22,80,443", "all").
package portspec

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Parse turns a comma-separated port spec (with optional "lo-hi" ranges) into
// a sorted, de-duplicated list of ports. The literal alias "all" (or "*")
// expands to 1-65535.
func Parse(spec string) ([]int, error) {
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
