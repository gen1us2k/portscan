package scanner

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// fakeNetErr satisfies net.Error so we can probe the Timeout() branch of
// classifyErr without opening a real socket.
type fakeNetErr struct {
	timeout bool
	msg     string
}

func (e *fakeNetErr) Error() string   { return e.msg }
func (e *fakeNetErr) Timeout() bool   { return e.timeout }
func (e *fakeNetErr) Temporary() bool { return false }

func TestClassifyErr(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"timeout via net.Error", &fakeNetErr{timeout: true, msg: "i/o timeout"}, "timeout"},
		{"refused", errors.New("dial tcp: connection refused"), "refused"},
		{"no route", errors.New("no route to host"), "no-route"},
		{"unreachable", errors.New("network is unreachable"), "unreachable"},
		{"nxdomain", errors.New("lookup foo: no such host"), "nxdomain"},
		{"passthrough", errors.New("something else weird"), "something else weird"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyErr(tt.err); got != tt.want {
				t.Errorf("classifyErr(%v) = %q, want %q", tt.err, got, tt.want)
			}
		})
	}
}

// TestHostLimiterCap verifies hostLimiter genuinely caps concurrency under
// -race. Lower-bound peak >= 2 ensures the test actually exercises contention
// (a no-op acquire would trivially pass an upper-bound-only check).
func TestHostLimiterCap(t *testing.T) {
	const cap = 4
	l := newHostLimiter(cap)

	var (
		mu      sync.Mutex
		current int
		peak    int
	)

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.acquire("host-a")
			mu.Lock()
			current++
			if current > peak {
				peak = current
			}
			mu.Unlock()

			time.Sleep(2 * time.Millisecond)

			mu.Lock()
			current--
			mu.Unlock()
			l.release("host-a")
		}()
	}
	wg.Wait()

	if peak > cap {
		t.Errorf("peak concurrency %d exceeds cap %d", peak, cap)
	}
	if peak < 2 {
		t.Errorf("peak concurrency %d < 2 — test did not exercise contention; limiter may be a no-op", peak)
	}
}

func TestNewHostLimiterMinimum(t *testing.T) {
	l := newHostLimiter(0)
	if l.cap != 1 {
		t.Errorf("perHost=0 should clamp to 1, got %d", l.cap)
	}
	l2 := newHostLimiter(-5)
	if l2.cap != 1 {
		t.Errorf("perHost=-5 should clamp to 1, got %d", l2.cap)
	}
}
