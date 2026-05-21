// portscan — minimal concurrent TCP connect scanner with CT-based subdomain
// discovery (PoC).
//
//	portscan -domain altinity.cloud                # scan default top-100
//	portscan -domain altinity.cloud -ports 80,443
//	portscan -domain altinity.cloud -ports all
//	portscan -domain altinity.cloud -no-cache      # force re-discovery
//
// Intended for authorized use: your own infrastructure, lab targets, CTFs, or
// systems you have explicit written permission to test.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"portscan/internal/cache"
	"portscan/internal/discover"
	"portscan/internal/scan"
)

func main() {
	var (
		domain    = flag.String("domain", "", "apex domain to enumerate via CT logs, then scan (required)")
		portsSpec = flag.String("ports", "", "ports: \"1-1024\", \"22,80,443\", \"all\". Defaults to nmap top-100.")
		noCache   = flag.Bool("no-cache", false, "skip cache; re-run discover and do not write the cache")
	)
	flag.Parse()

	if *domain == "" {
		fmt.Fprintln(os.Stderr, "error: -domain is required")
		flag.Usage()
		os.Exit(2)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hosts, err := resolveHosts(ctx, *domain, *noCache)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "discovered %d live host(s) under %s\n", len(hosts), *domain)

	ports := scan.DefaultPorts
	if *portsSpec != "" {
		ports, err = scan.ParsePorts(*portsSpec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(2)
		}
	}
	if len(ports) == 0 || len(hosts) == 0 {
		fmt.Fprintln(os.Stderr, "error: nothing to scan")
		os.Exit(2)
	}

	totalJobs := len(hosts) * len(ports)
	fmt.Fprintf(os.Stderr, "scanning %d host(s) × %d port(s) = %d probes, %d workers\n",
		len(hosts), len(ports), totalJobs, scan.Workers)

	results := scan.Run(ctx, hosts, ports)

	start := time.Now()
	openCount := 0
	hiddenCount := 0
	for r := range results {
		if scan.IsHidden(r.Port) {
			hiddenCount++
			continue
		}
		openCount++
		fmt.Fprintf(os.Stdout, "open    %-40s :%-5d  rtt=%dms\n", r.Host, r.Port, r.RTTMS)
	}

	fmt.Fprintf(os.Stderr, "\ndone in %s — %d open / %d hidden / %d probes\n",
		time.Since(start).Round(time.Millisecond), openCount, hiddenCount, totalJobs)
}

// resolveHosts is the cache-or-discover composer. If noCache is true it
// always calls discover.Hosts and writes nothing. Otherwise it tries
// cache.Get first; on hit, returns the cached list. On miss/stale/any
// error, falls through to discover.Hosts and best-effort cache.Put.
func resolveHosts(ctx context.Context, domain string, noCache bool) ([]string, error) {
	if !noCache {
		if hosts, age, err := cache.Get(domain, cache.DefaultMaxAge); err == nil {
			fmt.Fprintf(os.Stderr, "using %d cached host(s) for %s (age %s)\n",
				len(hosts), domain, ageString(age))
			return hosts, nil
		}
	}
	hosts, err := discover.Hosts(ctx, domain)
	if err != nil {
		return nil, err
	}
	if !noCache {
		if err := cache.Put(domain, hosts); err != nil {
			fmt.Fprintf(os.Stderr, "warning: cache write failed: %v\n", err)
		}
	}
	return hosts, nil
}

// ageString renders a time.Duration as "Xh Ym" (rounded down to the
// nearest minute). Avoids the noisy default String() output for time
// intervals in the stderr cache-hit line.
func ageString(d time.Duration) string {
	d = d.Round(time.Minute)
	h := int(d / time.Hour)
	m := int((d % time.Hour) / time.Minute)
	if h == 0 {
		return fmt.Sprintf("%dm", m)
	}
	return fmt.Sprintf("%dh %dm", h, m)
}
