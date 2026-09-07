package mydispatcher

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

func (r *userFlowRegistry) rememberRuntime(runtime *userFlowRuntime) {
	if r.runtimes == nil {
		r.runtimes = make(map[*userFlowRuntime]struct{})
	}
	r.runtimes[runtime] = struct{}{}
}

func (r *userFlowRegistry) runtimeDrained(runtime *userFlowRuntime) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if runtime.active.Load() == 0 {
		delete(r.runtimes, runtime)
	}
}

func (r *userFlowRegistry) trackFlow(flow *userIO) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closing {
		return false
	}
	if r.flows == nil {
		r.flows = make(map[*userIO]struct{})
	}
	flow.registry = r
	r.flows[flow] = struct{}{}
	return true
}

func (r *userFlowRegistry) forgetFlow(flow *userIO) {
	r.mu.Lock()
	delete(r.flows, flow)
	r.mu.Unlock()
}

// OnShutdown registers only thread-safe cancellation operations. In particular,
// owner sessions register Conn.Close, never access to event-loop-owned state.
// Registration after shutdown immediately runs the callback, closing the gap
// between a pending dial/enrollment and its eventual completion.
type shutdownCallback struct {
	mu            sync.Mutex
	fn            func() error
	running, done bool
	err           error
}

func (c *shutdownCallback) attempt() (bool, error) {
	c.mu.Lock()
	if c.done || c.running {
		done, err := c.done, c.err
		c.mu.Unlock()
		return done, err
	}
	c.running = true
	c.mu.Unlock()
	err := c.fn()
	// Socket owners may win the close race before the shutdown callback runs.
	// net.ErrClosed means the requested terminal state is already reached;
	// preserve every other close error so shutdown cannot hide resource loss.
	if isOnlyNetClosed(err) {
		err = nil
	}
	c.mu.Lock()
	c.err, c.done, c.running = err, err == nil, false
	c.mu.Unlock()
	return err == nil, err
}

func isOnlyNetClosed(err error) bool {
	if err == nil {
		return false
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		children := joined.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !isOnlyNetClosed(child) {
				return false
			}
		}
		return true
	}
	if wrapped, ok := err.(interface{ Unwrap() error }); ok {
		return isOnlyNetClosed(wrapped.Unwrap())
	}
	return err == net.ErrClosed
}

func (u *userIO) OnShutdown(close func() error) {
	callback := &shutdownCallback{fn: close}
	u.shutdownMu.Lock()
	u.shutdownCallbacks = append(u.shutdownCallbacks, callback)
	requested := u.shutdownRequested
	u.shutdownMu.Unlock()
	if requested {
		_, _ = callback.attempt()
	}
}

func (u *userIO) requestShutdown() (bool, error) {
	u.shutdownMu.Lock()
	u.shutdownRequested = true
	callbacks := append([]*shutdownCallback(nil), u.shutdownCallbacks...)
	u.shutdownMu.Unlock()
	complete := true
	var errs []error
	for _, callback := range callbacks {
		done, err := callback.attempt()
		complete = complete && done
		if err != nil {
			errs = append(errs, err)
		}
	}
	return complete, errors.Join(errs...)
}

// Shutdown rejects new flows before closing existing ones. It waits for both
// connection references and already accepted I/O/accounting pins. Callbacks
// run outside registry locks and may release their own flow. Queue-full owner
// closes are retried only within the caller's bounded shutdown window.
func (d *DefaultDispatcher) Shutdown(ctx context.Context) error {
	r := &d.userFlows
	r.mu.Lock()
	// Keep this shutdown's entries even after flow.Release removes them from
	// the live registry: cancellation errors must not disappear with the flow.
	if !r.closing {
		r.closing = true
		for flow := range r.flows {
			r.shutdownFlows = append(r.shutdownFlows, flow)
		}
	}
	flows := r.shutdownFlows
	r.mu.Unlock()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		r.mu.Lock()
		pending := len(r.runtimes)
		r.mu.Unlock()
		complete := true
		var errs []error
		for _, flow := range flows {
			done, err := flow.requestShutdown()
			complete = complete && done
			if err != nil {
				errs = append(errs, err)
			}
		}
		if pending == 0 && (complete || len(errs) > 0) {
			return errors.Join(errs...)
		}
		select {
		case <-ctx.Done():
			return errors.Join(append(errs, newError("connection accounting did not quiesce during shutdown").Base(ctx.Err()))...)
		case <-ticker.C:
		}
	}
}
