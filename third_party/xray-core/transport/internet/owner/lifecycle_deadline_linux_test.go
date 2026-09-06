//go:build linux

package owner

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func stopIdleBoundary(timer *IdleTimer) uint64 {
	timer.mu.Lock()
	defer timer.mu.Unlock()
	if timer.timer != nil {
		timer.timer.Stop()
	}
	return timer.generation
}

// Drive the first timer boundary directly, so scheduler jitter cannot turn
// the historical extra-idle-interval regression into a passing result.
func TestIdleTimerStartExpiresAtFirstIdleBoundary(t *testing.T) {
	var fired atomic.Int32
	var timer IdleTimer
	timer.Start(time.Hour, func() { fired.Add(1) })
	defer timer.Stop()
	timer.check(stopIdleBoundary(&timer))
	if got := fired.Load(); got != 1 {
		t.Fatalf("first idle boundary fired %d times, want 1", got)
	}
}

func TestIdleTimerPolicySwitchExpiresAtFirstIdleBoundary(t *testing.T) {
	var fired atomic.Int32
	var timer IdleTimer
	timer.Start(time.Hour, func() { fired.Add(1) })
	defer timer.Stop()
	timer.Update()
	timer.SetTimeout(time.Minute)
	timer.check(stopIdleBoundary(&timer))
	if got := fired.Load(); got != 1 {
		t.Fatalf("first boundary after policy switch fired %d times, want 1", got)
	}
}

func TestIdleTimerUpdateDefersOneBoundary(t *testing.T) {
	var fired atomic.Int32
	var timer IdleTimer
	timer.Start(time.Hour, func() { fired.Add(1) })
	defer timer.Stop()
	timer.Update()
	timer.Start(time.Minute, func() { t.Error("duplicate Start replaced callback") })
	timer.check(stopIdleBoundary(&timer))
	if fired.Load() != 0 {
		t.Fatal("payload activity was lost by duplicate Start")
	}
	timer.check(stopIdleBoundary(&timer))
	if fired.Load() != 1 {
		t.Fatal("idle connection did not expire at the next boundary")
	}
}

func TestIdleTimerStaleBoundaryCannotAffectNewPolicy(t *testing.T) {
	var fired atomic.Int32
	var timer IdleTimer
	timer.Start(time.Hour, func() { fired.Add(1) })
	defer timer.Stop()
	oldGeneration := stopIdleBoundary(&timer)
	timer.SetTimeout(time.Minute)
	timer.Update()
	newGeneration := stopIdleBoundary(&timer)
	newTimer := timer.timer
	timer.check(oldGeneration)
	if fired.Load() != 0 || !timer.activity.Load() || timer.timer != newTimer {
		t.Fatal("stale callback changed the new policy or consumed its activity")
	}
	timer.check(newGeneration)
	if fired.Load() != 0 {
		t.Fatal("new policy expired despite fresh activity")
	}
	timer.check(stopIdleBoundary(&timer))
	if fired.Load() != 1 {
		t.Fatal("new policy did not expire after becoming idle")
	}
}

func TestIdleTimerPolicySwitchArmsNewGeneration(t *testing.T) {
	fired := make(chan time.Time, 1)
	var timer IdleTimer
	timer.Start(time.Hour, func() { fired <- time.Now() })
	defer timer.Stop()
	const newTimeout = 10 * time.Millisecond
	switchedAt := time.Now()
	timer.SetTimeout(newTimeout)
	select {
	case expiredAt := <-fired:
		if expiredAt.Sub(switchedAt) < newTimeout {
			t.Fatal("new policy expired before its deadline")
		}
	case <-time.After(time.Second):
		t.Fatal("new policy retained a stale timer callback")
	}
}

func TestIdleTimerConcurrentPolicyClose(t *testing.T) {
	for i := 0; i < 256; i++ {
		var fired atomic.Int32
		var timer IdleTimer
		timer.Start(time.Hour, func() { fired.Add(1) })
		oldGeneration := stopIdleBoundary(&timer)
		timer.SetTimeout(time.Hour)
		stopIdleBoundary(&timer)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for _, action := range []func(){
			func() { timer.check(oldGeneration) },
			func() { timer.SetTimeout(0) },
			func() { timer.SetTimeout(time.Hour) },
			timer.Stop,
		} {
			wg.Add(1)
			go func(action func()) {
				defer wg.Done()
				<-start
				action()
			}(action)
		}
		close(start)
		wg.Wait()
		timer.Stop()
		before := fired.Load()
		timer.check(stopIdleBoundary(&timer))
		if before > 1 || fired.Load() != before {
			t.Fatalf("iteration %d: repeated expiry or callback after Stop", i)
		}
	}
}

func FuzzIdleTimerPolicyTransitions(f *testing.F) {
	f.Add([]byte{0, 1, 2, 5, 0, 4, 5})
	f.Add([]byte{2, 0, 6, 5, 5, 3, 4})
	f.Fuzz(func(t *testing.T, events []byte) {
		if len(events) > 1024 {
			events = events[:1024]
		}
		var fired atomic.Int32
		var timer IdleTimer
		timer.Start(time.Hour, func() { fired.Add(1) })
		defer timer.Stop()
		generation := stopIdleBoundary(&timer)
		oldGeneration := generation
		active, stopped := false, false
		wantFired := int32(0)
		for _, event := range events {
			switch event % 7 {
			case 0:
				timer.Update()
				active = true
			case 1:
				timer.Start(time.Hour, func() { t.Error("duplicate Start") })
			case 2:
				oldGeneration = generation
				timer.SetTimeout(time.Hour)
				if !stopped {
					generation++
					active = false
				}
			case 3:
				timer.SetTimeout(0)
				if !stopped {
					generation++
					stopped = true
					wantFired++
				}
			case 4:
				timer.Stop()
				if !stopped {
					generation++
					stopped = true
				}
			case 5, 6:
				checkGeneration := generation
				if event%7 == 6 {
					checkGeneration = oldGeneration
				}
				timer.check(checkGeneration)
				if !stopped && checkGeneration == generation {
					if active {
						active = false
					} else {
						stopped = true
						wantFired++
					}
				}
			}
			stopIdleBoundary(&timer)
			if got := fired.Load(); got != wantFired {
				t.Fatalf("event %d: expiry count %d, want %d", event%7, got, wantFired)
			}
		}
	})
}
