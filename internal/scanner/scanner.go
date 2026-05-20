// Package scanner implements the concurrent TCP-connect port scanner.
package scanner

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"portscan/internal/model"
)

// Config bundles the runtime parameters for a scan.
type Config struct {
	Workers int
	PerHost int
	Timeout time.Duration
	Banner  bool
}

type job struct {
	host string
	port int
}

// Run launches the worker pool, feeds it (host, port) jobs, and returns a
// result channel that closes when all probes complete. The caller is
// responsible for ranging over the channel until close.
func Run(ctx context.Context, targets []string, ports []int, cfg Config) <-chan model.ScanResult {
	jobs := make(chan job, cfg.Workers)
	results := make(chan model.ScanResult, cfg.Workers)
	limiter := newHostLimiter(cfg.PerHost)

	var wg sync.WaitGroup
	for i := 0; i < cfg.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			worker(ctx, cfg.Timeout, cfg.Banner, limiter, jobs, results)
		}()
	}

	// Interleave by port across hosts (h1:p1, h2:p1, ..., h1:p2, h2:p2, ...)
	// so large port-range scans naturally spread load across all targets
	// instead of saturating one host before moving to the next.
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

func worker(ctx context.Context, timeout time.Duration, banner bool, limiter *hostLimiter, jobs <-chan job, out chan<- model.ScanResult) {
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
			r := probe(ctx, dialer, j.host, j.port, timeout, banner)
			limiter.release(j.host)
			out <- r
		}
	}
}

func probe(ctx context.Context, dialer *net.Dialer, host string, port int, timeout time.Duration, banner bool) model.ScanResult {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	rtt := time.Since(start).Milliseconds()
	if err != nil {
		return model.ScanResult{Host: host, Port: port, Open: false, RTTMS: rtt, ErrText: classifyErr(err)}
	}
	defer conn.Close()

	r := model.ScanResult{Host: host, Port: port, Open: true, RTTMS: rtt}
	if banner {
		r.Banner = readBanner(conn, timeout)
	}
	return r
}

func readBanner(conn net.Conn, timeout time.Duration) string {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return ""
	}
	s := strings.TrimSpace(string(buf[:n]))
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, s)
	if len(s) > 120 {
		s = s[:120] + "..."
	}
	return s
}

// classifyErr collapses a network error into a short categorical tag.
func classifyErr(err error) string {
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		return "timeout"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "refused"):
		return "refused"
	case strings.Contains(msg, "no route to host"):
		return "no-route"
	case strings.Contains(msg, "network is unreachable"):
		return "unreachable"
	case strings.Contains(msg, "no such host"):
		return "nxdomain"
	default:
		return msg
	}
}
