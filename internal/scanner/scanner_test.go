package scanner

import (
	"sync"
	"testing"
	"time"
)

// TestHostLimiterCap verifies hostLimiter caps concurrency under -race.
// Lower-bound peak >= 2 ensures the test actually exercises contention.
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
