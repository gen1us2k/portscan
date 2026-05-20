// Package discover finds live hosts under an apex domain by enumerating
// subdomains from a public CT log and resolving each via DNS. Hosts that
// fail to resolve are dropped silently.
package discover

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	dnsWorkers   = 32
	dnsTimeout   = 3 * time.Second
	httpTimeout  = 30 * time.Second
	httpAttempts = 5
	httpBackoff  = time.Second
	userAgent    = "portscan-poc/0.1"
)

// Hosts enumerates subdomains via crt.sh, resolves each via DNS, and returns
// the hostnames that have an A/AAAA record. Returned list is sorted.
// Progress is reported on stderr.
func Hosts(ctx context.Context, domain string) ([]string, error) {
	fmt.Fprintf(os.Stderr, "enumerating %s via crt.sh ...\n", domain)
	names, err := enumerate(ctx, domain)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "crt.sh returned %d candidate name(s); resolving ...\n", len(names))

	live, dead := resolveAll(ctx, names)
	sort.Strings(live)
	fmt.Fprintf(os.Stderr, "resolved %d / %d (dropped %d unresolved)\n", len(live), len(names), dead)
	return live, nil
}

// --- CT enumeration (crt.sh only) -----------------------------------------

type crtEntry struct {
	NameValue string `json:"name_value"`
}

func enumerate(ctx context.Context, domain string) ([]string, error) {
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json&exclude=expired", domain)
	body, err := getWithRetry(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("crt.sh: %w", err)
	}
	defer body.Close()

	var entries []crtEntry
	if err := json.NewDecoder(body).Decode(&entries); err != nil {
		return nil, fmt.Errorf("crt.sh decode: %w", err)
	}

	suffix := "." + strings.ToLower(strings.TrimSuffix(domain, "."))
	apex := strings.TrimPrefix(suffix, ".")
	seen := make(map[string]struct{})
	for _, e := range entries {
		for _, raw := range strings.Split(e.NameValue, "\n") {
			n := normalizeName(raw)
			if n == "" {
				continue
			}
			if n != apex && !strings.HasSuffix(n, suffix) {
				continue
			}
			seen[n] = struct{}{}
		}
	}

	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

// normalizeName lowercases, strips wildcards, and drops trailing dot.
// Returns "" if the name still contains a wildcard or space after
// normalization (i.e. malformed).
func normalizeName(raw string) string {
	n := strings.ToLower(strings.TrimSpace(raw))
	n = strings.TrimSuffix(n, ".")
	n = strings.TrimPrefix(n, "*.")
	if strings.ContainsAny(n, "* ") {
		return ""
	}
	return n
}

func getWithRetry(ctx context.Context, url string) (io.ReadCloser, error) {
	client := &http.Client{Timeout: httpTimeout}
	backoff := httpBackoff

	var lastErr error
	for attempt := 1; attempt <= httpAttempts; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("Accept", "application/json")

		resp, err := client.Do(req)
		if err == nil && resp.StatusCode == http.StatusOK {
			return resp.Body, nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("HTTP %s", resp.Status)
			resp.Body.Close()
		}
		if attempt == httpAttempts {
			break
		}
		fmt.Fprintf(os.Stderr, "    attempt %d: %v; retrying in %s\n", attempt, lastErr, backoff)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
	}
	return nil, lastErr
}

// --- DNS resolution -------------------------------------------------------

func resolveAll(ctx context.Context, hosts []string) (live []string, dead int) {
	resolver := &net.Resolver{}
	type result struct {
		host string
		ok   bool
	}
	jobs := make(chan string)
	out := make(chan result, len(hosts))

	var wg sync.WaitGroup
	for i := 0; i < dnsWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range jobs {
				rctx, cancel := context.WithTimeout(ctx, dnsTimeout)
				ips, err := resolver.LookupIPAddr(rctx, h)
				cancel()
				out <- result{host: h, ok: err == nil && len(ips) > 0}
			}
		}()
	}

	go func() {
		defer close(jobs)
		for _, h := range hosts {
			select {
			case <-ctx.Done():
				return
			case jobs <- h:
			}
		}
	}()

	go func() {
		wg.Wait()
		close(out)
	}()

	live = make([]string, 0, len(hosts))
	for r := range out {
		if r.ok {
			live = append(live, r.host)
		}
	}
	dead = len(hosts) - len(live)
	return live, dead
}
