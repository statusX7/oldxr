package mydispatcher

import (
	"context"
	"errors"
	stdnet "net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

func TestDispatcherCloseRejectsNewFlows(t *testing.T) {
	d, _ := newLifecycleTestDispatcher(t)
	d.RegisterManagedUsers("node", []string{"user"})
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"node", "unmanaged"} {
		flow, allowed := d.userFlows.acquire(tag, "user")
		if allowed {
			flow.release()
			t.Errorf("Close still admitted flow for %s", tag)
		}
	}
}

func TestDispatcherShutdownWaitsForRegisteringFlow(t *testing.T) {
	d, _ := newLifecycleTestDispatcher(t)
	runtime, allowed := d.userFlows.acquire("unknown", "user")
	if !allowed {
		t.Fatal("initial admission failed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Shutdown(ctx) }()
	for {
		d.userFlows.mu.Lock()
		closing := d.userFlows.closing
		d.userFlows.mu.Unlock()
		if closing {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("gate not set")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	flow := &userIO{runtime: runtime}
	if d.userFlows.trackFlow(flow) {
		t.Fatal("late registration accepted")
	}
	select {
	case err := <-done:
		t.Fatalf("returned before pending registration released: %v", err)
	default:
	}
	flow.Release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestDispatcherShutdownWaitsForLastAcceptedIO(t *testing.T) {
	d, manager := newLifecycleTestDispatcher(t)
	runtime, allowed := d.userFlows.acquire("unmanaged", "")
	if !allowed {
		t.Fatal("initial admission failed")
	}
	flow := &userIO{runtime: runtime}
	if !d.userFlows.trackFlow(flow) {
		t.Fatal("registration failed")
	}
	reader, writer := pipe.New()
	defer reader.Interrupt()
	counter, err := stats.GetOrRegisterCounter(manager, "last-write")
	if err != nil {
		t.Fatal(err)
	}
	accepted, resume := make(chan struct{}), make(chan struct{})
	paused := &pausedAccountingWriter{Writer: writer, accepted: accepted, resume: resume}
	counted := &SizeStatWriter{Writer: paused, Counter: counter, runtime: runtime}
	flow.OnShutdown(func() error { writer.Interrupt(); flow.Release(); return nil })
	written := make(chan error, 1)
	go func() { written <- counted.WriteMultiBuffer(buf.MergeBytes(nil, []byte("last-byte"))) }()
	<-accepted
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := d.Shutdown(ctx); err == nil {
		t.Error("shutdown ignored accepted I/O pin")
	}
	if counter.Value() != 0 {
		t.Error("barrier did not precede accounting")
	}
	close(resume)
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	if err := d.Shutdown(ctx2); err != nil {
		t.Fatal(err)
	}
	if counter.Value() != 9 {
		t.Fatalf("last accounting=%d want9", counter.Value())
	}
}

func TestShutdownLateCloserAndTransientQueueFailure(t *testing.T) {
	d, _ := newLifecycleTestDispatcher(t)
	flow, err := d.getUserIO(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	var successes atomic.Int64
	flow.OnShutdown(func() error { successes.Add(1); return nil })
	flow.OnShutdown(func() error {
		if calls.Add(1) < 3 {
			return errors.New("synthetic owner queue full")
		}
		flow.Release()
		return nil
	})
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Fatalf("close requests=%d want3", calls.Load())
	}
	if successes.Load() != 1 {
		t.Fatal("successful close request was repeated")
	}
	var late atomic.Int64
	flow.OnShutdown(func() error { late.Add(1); return nil })
	if late.Load() != 1 {
		t.Fatal("late completion did not replay shutdown")
	}
}

func TestShutdownKeepsCloseErrorAfterFlowRelease(t *testing.T) {
	d, _ := newLifecycleTestDispatcher(t)
	flow, err := d.getUserIO(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := errors.New("synthetic close failure")
	link := transport.NewDirectLink(nil, nil, func() error { return want })
	link.SetFlow(flow)
	flow.OnShutdown(link.CloseIfFlowOwned)
	for attempt := 0; attempt < 2; attempt++ {
		if err := d.Close(); !errors.Is(err, want) {
			t.Fatalf("close=%v want preserved error", err)
		}
	}
}

func TestShutdownAcceptsAlreadyClosedSocket(t *testing.T) {
	d, _ := newLifecycleTestDispatcher(t)
	flow, err := d.getUserIO(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	flow.OnShutdown(func() error {
		flow.Release()
		return &stdnet.OpError{Op: "close", Net: "tcp", Err: stdnet.ErrClosed}
	})
	if err := d.Close(); err != nil {
		t.Fatalf("already closed socket rejected: %v", err)
	}
}

func TestShutdownPreservesErrorJoinedWithClosedSocket(t *testing.T) {
	d, _ := newLifecycleTestDispatcher(t)
	flow, err := d.getUserIO(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := errors.New("persistent close failure")
	flow.OnShutdown(func() error {
		flow.Release()
		return errors.Join(&stdnet.OpError{Op: "close", Net: "tcp", Err: stdnet.ErrClosed}, want)
	})
	if err := d.Close(); !errors.Is(err, want) {
		t.Fatalf("joined close error = %v, want %v", err, want)
	}
}

func TestShutdownRegistrationAndReleaseRace(t *testing.T) {
	for iteration := 0; iteration < 50; iteration++ {
		d, _ := newLifecycleTestDispatcher(t)
		var wg sync.WaitGroup
		for worker := 0; worker < 16; worker++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				flow, err := d.getUserIO(context.Background())
				if err != nil {
					return
				}
				flow.OnShutdown(func() error { flow.Release(); return nil })
				flow.Release()
			}()
		}
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		d.userFlows.mu.Lock()
		if len(d.userFlows.flows) != 0 || len(d.userFlows.runtimes) != 0 {
			t.Error("flow state leaked")
		}
		d.userFlows.mu.Unlock()
	}
}

func TestDispatcherCloseStopsExistingPipes(t *testing.T) {
	d, _ := newLifecycleTestDispatcher(t)
	in, out, err := d.getLink(context.Background(), net.Network_TCP, session.SniffingRequest{})
	if err != nil {
		t.Fatal(err)
	}
	defer common.Interrupt(in.Writer)
	defer common.Interrupt(out.Writer)
	defer common.Interrupt(in.Reader)
	defer common.Interrupt(out.Reader)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	for _, writer := range []buf.Writer{in.Writer, out.Writer} {
		if err := writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte("after-close"))); err == nil {
			t.Error("Close returned while pipe still accepted data")
		}
	}
}
