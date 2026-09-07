package owner

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/transport"
)

// Adoption serializes setup failure with asynchronous endpoint callbacks. The
// setup goroutine never writes event-loop-owned protocol fields. A published
// endpoint retains the flow until OnClose; an aborted late enrollment may only
// close its socket, never perform protocol I/O.
type Adoption struct {
	mu          sync.Mutex
	flow        transport.DirectFlow
	closers     []func() error
	aborted     atomic.Bool
	releaseOnce sync.Once
}

func NewAdoption(flow transport.DirectFlow) *Adoption { return &Adoption{flow: flow} }

func (a *Adoption) Open(close func() error) bool {
	a.mu.Lock()
	a.closers = append(a.closers, close)
	aborted := a.aborted.Load()
	a.mu.Unlock()
	if flow, ok := a.flow.(transport.ShutdownFlow); ok {
		flow.OnShutdown(close)
	}
	if aborted {
		_ = close()
	}
	return !aborted
}

func (a *Adoption) Abort() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return a.abort(ctx)
}

func (a *Adoption) Allowed() bool {
	return !a.aborted.Load()
}

// An aborted late enrollment must be closed by its current event loop even
// when an asynchronous Close could not be queued.
func sessionOpenAllowed(session any) bool {
	if guard, ok := session.(interface{ OwnerOpenAllowed() bool }); ok {
		return guard.OwnerOpenAllowed()
	}
	return true
}

func (a *Adoption) abort(ctx context.Context) error {
	a.mu.Lock()
	a.aborted.Store(true)
	closers := append([]func() error(nil), a.closers...)
	a.mu.Unlock()
	if len(closers) == 0 {
		a.Release()
		return nil
	}
	// Only the already-running setup goroutine retries failed cancellation.
	// No helper or unbounded queue is created. OnClose retains release ownership.
	for len(closers) > 0 {
		var pending []func() error
		var errs []error
		for _, close := range closers {
			if err := close(); err != nil {
				pending = append(pending, close)
				errs = append(errs, err)
			}
		}
		if len(pending) == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(append(errs, ctx.Err())...)
		case <-time.After(10 * time.Millisecond):
		}
		closers = pending
	}
	return nil
}

func (a *Adoption) Release() {
	a.releaseOnce.Do(func() {
		if a.flow != nil {
			a.flow.Release()
		}
	})
}
