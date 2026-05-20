// Package scanner implements the concurrent TCP-connect port scanner.
package scanner

import (
	"context"
	"net"
	"strconv"
	"sync"
	"time"

	"portscan/internal/model"
)

// Scan-tuning constants — frozen values for the old -workers / -per-host /
// -timeout flags.
const (
	Workers = 256                    // global concurrent dialers
	PerHost = 64                     // max concurrent dialers per single host
	Timeout = 800 * time.Millisecond // dial timeout per port
)

type job struct {
	host string
	port int
}

// Run launches the worker pool and returns a result channel that closes when
// all probes complete. Only open ports produce a result; closed/errored
// probes are dropped silently.
func Run(ctx context.Context, targets []string, ports []int) <-chan model.ScanResult {
	jobs := make(chan job, Workers)
	results := make(chan model.ScanResult, Workers)
	limiter := newHostLimiter(PerHost)

	var wg sync.WaitGroup
	for i := 0; i < Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			worker(ctx, limiter, jobs, results)
		}()
	}

	// Interleave by port across hosts (h1:p1, h2:p1, ..., h1:p2, h2:p2, ...)
	// so large port-range scans naturally spread load across all targets.
	go func() {
		defer close(jobs)
		for _, p := range ports {
			for _, t := range targets {
				select {
				case <-ctx.Done():
					return
				case jobs <- job{host: t, port: p}:
				}
			}
		}
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	return results
}

func worker(ctx context.Context, limiter *hostLimiter, jobs <-chan job, out chan<- model.ScanResult) {
	dialer := &net.Dialer{Timeout: Timeout}
	for {
		select {
		case <-ctx.Done():
			return
		case j, ok := <-jobs:
			if !ok {
				return
			}
			limiter.acquire(j.host)
			r, open := probe(ctx, dialer, j.host, j.port)
			limiter.release(j.host)
			if open {
				out <- r
			}
		}
	}
}

func probe(ctx context.Context, dialer *net.Dialer, host string, port int) (model.ScanResult, bool) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	rtt := time.Since(start).Milliseconds()
	if err != nil {
		return model.ScanResult{}, false
	}
	defer conn.Close()
	return model.ScanResult{Host: host, Port: port, RTTMS: rtt}, true
}
