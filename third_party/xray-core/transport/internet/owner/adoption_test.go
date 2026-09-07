package owner

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type adoptionTestFlow struct{ released atomic.Int64 }

func (*adoptionTestFlow) OwnerEligible() bool               { return true }
func (*adoptionTestFlow) Acquire(int) (time.Duration, bool) { return 0, true }
func (*adoptionTestFlow) AddUplink(int64)                   {}
func (*adoptionTestFlow) AddDownlink(int64)                 {}
func (f *adoptionTestFlow) Release()                        { f.released.Add(1) }

func TestAdoptionAbortBeforeEnrollment(t *testing.T) {
	f := new(adoptionTestFlow)
	a := NewAdoption(f)
	a.Abort()
	var closes atomic.Int64
	if a.Open(func() error { closes.Add(1); return nil }) {
		t.Fatal("aborted late enrollment entered protocol")
	}
	a.Release()
	a.Abort()
	if f.released.Load() != 1 || closes.Load() < 1 {
		t.Fatal("late endpoint lifetime is invalid")
	}
}

func TestAdoptionAbortRetriesTransientCloseWithoutEarlyRelease(t *testing.T) {
	f := new(adoptionTestFlow)
	a := NewAdoption(f)
	var attempts atomic.Int64
	a.Open(func() error {
		if f.released.Load() != 0 {
			t.Error("released before OnClose")
		}
		if attempts.Add(1) == 1 {
			return errors.New("queue full")
		}
		a.Release() // simulated serialized OnClose
		return nil
	})
	if err := a.Abort(); err != nil {
		t.Fatal(err)
	}
	if attempts.Load() != 2 || f.released.Load() != 1 || a.Allowed() {
		t.Fatal("partial adoption cancellation failed")
	}
}

func TestAdoptionAbortPersistentCloseErrorRetainsFlow(t *testing.T) {
	f := new(adoptionTestFlow)
	a := NewAdoption(f)
	want := errors.New("queue full")
	a.Open(func() error { return want })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := a.abort(ctx); !errors.Is(err, want) || !errors.Is(err, context.Canceled) {
		t.Fatalf("lost cleanup error: %v", err)
	}
	if f.released.Load() != 0 {
		t.Fatal("released orphan with failed close")
	}
	a.Release()
}

func TestAdoptionAbortAfterOneEndpointWaitsForClose(t *testing.T) {
	f := new(adoptionTestFlow)
	a := NewAdoption(f)
	var closes atomic.Int64
	if !a.Open(func() error { closes.Add(1); return nil }) {
		t.Fatal("initial enrollment rejected")
	}
	a.Abort()
	if f.released.Load() != 0 || closes.Load() != 1 {
		t.Fatal("partial endpoint released before OnClose")
	}
	if a.Open(func() error { closes.Add(1); return nil }) {
		t.Fatal("second endpoint accepted after abort")
	}
	a.Release()
	a.Release()
	if f.released.Load() != 1 {
		t.Fatal("flow not released exactly once")
	}
}

func TestAdoptionAbortAndOpenRace(t *testing.T) {
	for iteration := 0; iteration < 1000; iteration++ {
		f := new(adoptionTestFlow)
		a := NewAdoption(f)
		var closes atomic.Int64
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); a.Open(func() error { closes.Add(1); return nil }) }()
		go func() { defer wg.Done(); a.Abort() }()
		wg.Wait()
		a.Release()
		if f.released.Load() != 1 || closes.Load() != 1 {
			t.Fatalf("release=%d close=%d", f.released.Load(), closes.Load())
		}
	}
}
