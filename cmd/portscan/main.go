// portscan — minimal concurrent TCP connect scanner with CT-based subdomain
// discovery (PoC).
//
//	portscan -domain altinity.cloud                # scan default top-100
//	portscan -domain altinity.cloud -ports 80,443
//	portscan -domain altinity.cloud -ports all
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
		domain    = flag.String("domain", "", "apex domain to enumerate via CT logs, then scan (required)")
		portsSpec = flag.String("ports", "", "ports: \"1-1024\", \"22,80,443\", \"all\". Defaults to nmap top-100.")
	)
	flag.Parse()

	if *domain == "" {
		fmt.Fprintln(os.Stderr, "error: -domain is required")
		flag.Usage()
		os.Exit(2)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targets, err := discoverTargets(ctx, *domain)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "discovered %d live host(s) under %s\n", len(targets), *domain)

	ports, err := selectPorts(*portsSpec)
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
		len(targets), len(ports), totalJobs, scanner.Workers)

	results := scanner.Run(ctx, targets, ports)

	start := time.Now()
	openCount := 0
	for r := range results {
		openCount++
		output.WriteText(os.Stdout, r)
	}

	fmt.Fprintf(os.Stderr, "\ndone in %s — %d open / %d probes\n",
		time.Since(start).Round(time.Millisecond), openCount, totalJobs)
}

func selectPorts(spec string) ([]int, error) {
	if spec == "" {
		return portspec.NmapTop100, nil
	}
	return portspec.Parse(spec)
}

// discoverTargets enumerates subdomains via CT logs, resolves each, and
// returns the hostnames that actually have an A/AAAA record. Unresolved
// hosts are always dropped.
func discoverTargets(ctx context.Context, domain string) ([]string, error) {
	fmt.Fprintf(os.Stderr, "enumerating %s via crt.sh ...\n", domain)
	names, err := ctenum.Enumerate(ctx, domain)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "crt.sh returned %d candidate name(s); resolving ...\n", len(names))

	resolved := resolve.All(ctx, names)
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
