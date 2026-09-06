//go:build linux

package owner

import (
	"sync"
	"sync/atomic"
	"time"
)

// IdleTimer implements the Xray connection-idle policy without resetting a
// runtime timer on every payload callback. Update is lock-free; a timer is
// rescheduled only when its current deadline is reached or policy changes.
type IdleTimer struct {
	activity atomic.Bool

	mu         sync.Mutex
	timer      *time.Timer
	timeout    time.Duration
	expire     func()
	stopped    bool
	generation uint64
}

// Start arms the timer. It must be called once after both owned endpoints are
// available.
func (t *IdleTimer) Start(timeout time.Duration, expire func()) {
	t.mu.Lock()
	if t.timer != nil || t.stopped {
		t.mu.Unlock()
		return
	}
	t.activity.Store(false)
	t.generation++
	t.timeout = timeout
	t.expire = expire
	if timeout <= 0 {
		t.stopped = true
		t.mu.Unlock()
		if expire != nil {
			expire()
		}
		return
	}
	generation := t.generation
	t.timer = time.AfterFunc(timeout, func() { t.check(generation) })
	t.mu.Unlock()
}

// Update records payload activity without taking the timer mutex.
func (t *IdleTimer) Update() {
	t.activity.Store(true)
}

// SetTimeout switches to the one-direction timeout after one side finishes.
// A zero timeout preserves Xray's immediate-cancel semantics.
func (t *IdleTimer) SetTimeout(timeout time.Duration) {
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return
	}
	t.activity.Store(false)
	t.generation++
	t.timeout = timeout
	if t.timer != nil {
		t.timer.Stop()
	}
	if timeout <= 0 {
		t.stopped = true
		expire := t.expire
		t.mu.Unlock()
		if expire != nil {
			expire()
		}
		return
	}
	// Stop cannot revoke an already queued callback. A new closure identifies
	// this policy generation so an old callback cannot consume its activity or
	// expire the new policy early. Reset would retain the old closure.
	generation := t.generation
	t.timer = time.AfterFunc(timeout, func() { t.check(generation) })
	t.mu.Unlock()
}

// Stop prevents future expiry callbacks.
func (t *IdleTimer) Stop() {
	t.mu.Lock()
	if !t.stopped {
		t.stopped = true
		t.generation++
		if t.timer != nil {
			t.timer.Stop()
		}
	}
	t.mu.Unlock()
}

func (t *IdleTimer) check(generation uint64) {
	t.mu.Lock()
	if t.stopped || generation != t.generation {
		t.mu.Unlock()
		return
	}
	if t.activity.Swap(false) {
		t.timer.Reset(t.timeout)
		t.mu.Unlock()
		return
	}
	t.stopped = true
	expire := t.expire
	t.mu.Unlock()
	if expire != nil {
		expire()
	}
}
