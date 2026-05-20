// portscan — minimal concurrent TCP connect scanner with CT-based subdomain
// discovery (PoC).
//
// Two modes:
//
//	# scan one host
//	portscan -ports 1-1024 scanme.nmap.org
//
//	# enumerate subdomains via Certificate Transparency, then scan each
//	portscan -domain altinity.cloud -ports 80,443,8080 -workers 128
//
//	# enumerate only — don't scan
//	portscan -domain altinity.cloud -enum-only
//
// Intended for authorized use: your own infrastructure, lab targets, CTFs, or
// systems you have explicit written permission to test.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	"portscan/internal/ctenum"
	"portscan/internal/output"
	"portscan/internal/portspec"
	"portscan/internal/resolve"
	"portscan/internal/scanner"
)

func main() {
	var (
		domain     = flag.String("domain", "", "apex domain to enumerate via CT logs, then scan")
		portsSpec  = flag.String("ports", "", "ports: \"1-1024\", \"22,80,443\", \"all\" (=1-65535), or mix. Mutually exclusive with -top.")
		topN       = flag.Int("top", 0, "scan nmap's top N most common ports (1, 10, 100, or 1000). Mutually exclusive with -ports.")
		workers    = flag.Int("workers", 256, "global concurrent dialers")
		perHost    = flag.Int("per-host", 64, "max concurrent dialers against any single host (politeness cap)")
		timeout    = flag.Duration("timeout", 800*time.Millisecond, "dial timeout per port")
		dnsTimeout = flag.Duration("dns-timeout", 3*time.Second, "DNS lookup timeout per host")
		dnsWorkers = flag.Int("dns-workers", 32, "concurrent DNS lookups during enum")
		grabBanner = flag.Bool("banner", false, "try a short banner read after connect")
		openOnly   = flag.Bool("open-only", true, "print only open ports")
		jsonOut    = flag.Bool("json", false, "emit JSONL instead of text")
		enumOnly   = flag.Bool("enum-only", false, "with -domain: list discovered hosts and exit")
		skipUnres  = flag.Bool("skip-unresolved", true, "with -domain: drop hosts that fail DNS")
	)
	flag.Parse()

	// PRESERVED BEHAVIOR — DO NOT "FIX" THIS GUARD.
	// The pre-refactor main.go shipped this exact condition; the predicate
	// looks inverted (it errors precisely when one positional host was given),
	// but the move-only refactor preserves all existing behavior byte-for-byte.
	// Any change here must be made in a dedicated follow-up PR with its own
	// test coverage, NOT folded into the module split.
	if *domain == "" && flag.NArg() == 1 {
		fmt.Fprintln(os.Stderr, "error: exactly one of -host or -domain is required")
		flag.Usage()
		os.Exit(2)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var targets []string
	if *domain != "" {
		ts, err := discoverTargets(ctx, *domain, *dnsWorkers, *dnsTimeout, *skipUnres)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		targets = ts
		fmt.Fprintf(os.Stderr, "discovered %d live host(s) under %s\n", len(targets), *domain)
		if *enumOnly {
			for _, t := range targets {
				fmt.Println(t)
			}
			return
		}
	} else {
		targets = []string{flag.Arg(0)}
	}

	ports, err := portspec.Select(*portsSpec, *topN)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
	if len(ports) == 0 || len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "error: nothing to scan")
		os.Exit(2)
	}

	totalJobs := len(targets) * len(ports)
	fmt.Fprintf(os.Stderr, "scanning %d host(s) × %d port(s) = %d probes, %d workers\n",
		len(targets), len(ports), totalJobs, *workers)

	results := scanner.Run(ctx, targets, ports, scanner.Config{
		Workers: *workers,
		PerHost: *perHost,
		Timeout: *timeout,
		Banner:  *grabBanner,
	})

	start := time.Now()
	openCount := 0
	for r := range results {
		if *openOnly && !r.Open {
			continue
		}
		if r.Open {
			openCount++
		}
		if *jsonOut {
			output.WriteJSON(os.Stdout, r)
		} else {
			output.WriteText(os.Stdout, r)
		}
	}

	fmt.Fprintf(os.Stderr, "\ndone in %s — %d open / %d probes\n",
		time.Since(start).Round(time.Millisecond), openCount, totalJobs)
}

// discoverTargets enumerates subdomains via CT logs, resolves each, and
// returns the hostnames that actually have an A/AAAA record. The hostnames
// (not IPs) are returned so the scanner output stays human-readable.
func discoverTargets(ctx context.Context, domain string, dnsWorkers int, dnsTimeout time.Duration, skipUnresolved bool) ([]string, error) {
	fmt.Fprintf(os.Stderr, "enumerating %s via crt.sh ...\n", domain)
	names, err := ctenum.Enumerate(ctx, domain)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "crt.sh returned %d candidate name(s); resolving ...\n", len(names))

	if !skipUnresolved {
		return names, nil
	}

	resolved := resolve.All(ctx, names, dnsWorkers, dnsTimeout)
	live := make([]string, 0, len(resolved))
	dead := 0
	for _, r := range resolved {
		if r.Err != nil || len(r.IPs) == 0 {
			dead++
			continue
		}
		live = append(live, r.Host)
	}
	sort.Strings(live)
	fmt.Fprintf(os.Stderr, "resolved %d / %d (dropped %d unresolved)\n", len(live), len(names), dead)
	return live, nil
}
