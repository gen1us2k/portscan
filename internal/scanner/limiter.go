package scanner

import "sync"

// hostLimiter caps concurrent probes against any single host. Politeness +
// avoids stateful-firewall throttling on aggressive scans (e.g., "-ports all").
type hostLimiter struct {
	cap int
	mu  sync.Mutex
	sem map[string]chan struct{}
}

func newHostLimiter(perHost int) *hostLimiter {
	if perHost < 1 {
		perHost = 1
	}
	return &hostLimiter{cap: perHost, sem: make(map[string]chan struct{})}
}

func (h *hostLimiter) chanFor(host string) chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	c, ok := h.sem[host]
	if !ok {
		c = make(chan struct{}, h.cap)
		h.sem[host] = c
	}
	return c
}

func (h *hostLimiter) acquire(host string) { h.chanFor(host) <- struct{}{} }
func (h *hostLimiter) release(host string) { <-h.chanFor(host) }
