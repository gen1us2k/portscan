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
	"time"

	"portscan/internal/discover"
	"portscan/internal/scan"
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

	hosts, err := discover.Hosts(ctx, *domain)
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
