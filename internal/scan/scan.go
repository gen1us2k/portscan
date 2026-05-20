package scan

import (
	"context"
	"net"
	"strconv"
	"sync"
	"time"
)

// Scan-tuning constants — frozen values for what used to be the
// -workers / -per-host / -timeout flags.
const (
	Workers = 256                    // global concurrent dialers (exported: main reports it)
	perHost = 64                     // max concurrent dialers per single host
	timeout = 800 * time.Millisecond // dial timeout per port
)

// Result is the outcome of one successful TCP probe. Closed probes are
// filtered inside worker and never reach a Result value.
type Result struct {
	Host  string
	Port  int
	RTTMS int64
}

type job struct {
	host string
	port int
}

// Run launches the worker pool and returns a result channel that closes when
// all probes complete. Only open ports produce a result; closed/errored
// probes are dropped silently.
func Run(ctx context.Context, hosts []string, ports []int) <-chan Result {
	jobs := make(chan job, Workers)
	results := make(chan Result, Workers)
	limiter := newHostLimiter(perHost)

	var wg sync.WaitGroup
	for i := 0; i < Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			worker(ctx, limiter, jobs, results)
		}()
	}

	// Interleave by port across hosts (h1:p1, h2:p1, ..., h1:p2, h2:p2, ...)
	// so large port-range scans spread load across all targets.
	go func() {
		defer close(jobs)
		for _, p := range ports {
			for _, h := range hosts {
				select {
				case <-ctx.Done():
					return
				case jobs <- job{host: h, port: p}:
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

func worker(ctx context.Context, limiter *hostLimiter, jobs <-chan job, out chan<- Result) {
	dialer := &net.Dialer{Timeout: timeout}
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

func probe(ctx context.Context, dialer *net.Dialer, host string, port int) (Result, bool) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	rtt := time.Since(start).Milliseconds()
	if err != nil {
		return Result{}, false
	}
	defer conn.Close()
	return Result{Host: host, Port: port, RTTMS: rtt}, true
}
