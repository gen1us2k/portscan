// Package resolve performs bounded-concurrency DNS lookups with a fixed
// worker count and per-host timeout.
package resolve

import (
	"context"
	"net"
	"time"

	"portscan/internal/model"
)

// DNS-tuning constants — frozen values for the old -dns-workers /
// -dns-timeout flags.
const (
	Workers = 32
	Timeout = 3 * time.Second
)

// All resolves each hostname concurrently with a bounded worker pool.
// Hostnames that fail to resolve are returned with Err set so the caller can
// decide whether to drop or report them.
func All(ctx context.Context, hosts []string) []model.ResolveResult {
	resolver := &net.Resolver{}
	jobs := make(chan string)
	out := make(chan model.ResolveResult, len(hosts))

	for i := 0; i < Workers; i++ {
		go func() {
			for h := range jobs {
				rctx, cancel := context.WithTimeout(ctx, Timeout)
				ips, err := resolver.LookupIPAddr(rctx, h)
				cancel()
				if err != nil {
					out <- model.ResolveResult{Host: h, Err: err}
					continue
				}
				addrs := make([]net.IP, 0, len(ips))
				for _, ip := range ips {
					addrs = append(addrs, ip.IP)
				}
				out <- model.ResolveResult{Host: h, IPs: addrs}
			}
		}()
	}

	go func() {
		for _, h := range hosts {
			select {
			case <-ctx.Done():
				close(jobs)
				return
			case jobs <- h:
			}
		}
		close(jobs)
	}()

	results := make([]model.ResolveResult, 0, len(hosts))
	for i := 0; i < len(hosts); i++ {
		results = append(results, <-out)
	}
	return results
}
