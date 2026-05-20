// Package ctenum enumerates subdomains for an apex domain by querying public
// Certificate Transparency log aggregators (crt.sh + CertSpotter).
package ctenum

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

// source is one CT-log API. Implementations are best-effort: returning an
// error lets Enumerate fall through to the next source.
type source func(ctx context.Context, domain string) ([]string, error)

// Enumerate runs each registered CT source in order and merges the results.
// As long as one source succeeds, the call succeeds. Errors are reported on
// stderr but don't abort enumeration.
func Enumerate(ctx context.Context, domain string) ([]string, error) {
	sources := []struct {
		name string
		fn   source
	}{
		{"crt.sh", fetchCrtSh},
		{"certspotter", fetchCertSpotter},
	}

	suffix := "." + strings.ToLower(strings.TrimSuffix(domain, "."))
	apex := strings.TrimPrefix(suffix, ".")
	seen := make(map[string]struct{})

	var lastErr error
	successes := 0
	for _, s := range sources {
		names, err := s.fn(ctx, domain)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  %s: %v\n", s.name, err)
			lastErr = err
			continue
		}
		successes++
		fmt.Fprintf(os.Stderr, "  %s: %d raw names\n", s.name, len(names))
		for _, raw := range names {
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
	if successes == 0 {
		return nil, fmt.Errorf("all CT sources failed; last error: %w", lastErr)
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

// --- crt.sh ----------------------------------------------------------------

type crtEntry struct {
	NameValue string `json:"name_value"`
}

func fetchCrtSh(ctx context.Context, domain string) ([]string, error) {
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json&exclude=expired", domain)
	body, err := getWithRetry(ctx, url, "application/json", 5, time.Second)
	if err != nil {
		return nil, err
	}
	defer body.Close()

	var entries []crtEntry
	if err := json.NewDecoder(body).Decode(&entries); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	out := make([]string, 0, len(entries)*2)
	for _, e := range entries {
		for _, n := range strings.Split(e.NameValue, "\n") {
			out = append(out, n)
		}
	}
	return out, nil
}

// --- CertSpotter -----------------------------------------------------------

type certspotterEntry struct {
	DNSNames []string `json:"dns_names"`
}

func fetchCertSpotter(ctx context.Context, domain string) ([]string, error) {
	url := fmt.Sprintf(
		"https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names",
		domain,
	)
	body, err := getWithRetry(ctx, url, "application/json", 3, time.Second)
	if err != nil {
		return nil, err
	}
	defer body.Close()

	var entries []certspotterEntry
	if err := json.NewDecoder(body).Decode(&entries); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	out := make([]string, 0, len(entries)*2)
	for _, e := range entries {
		out = append(out, e.DNSNames...)
	}
	return out, nil
}

// --- shared HTTP with retry/backoff ---------------------------------------

func getWithRetry(ctx context.Context, url, accept string, maxAttempts int, initialBackoff time.Duration) (io.ReadCloser, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	backoff := initialBackoff

	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "portscan-poc/0.1")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}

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
		if attempt == maxAttempts {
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
