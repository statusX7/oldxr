package transport

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

type directLinkTestFlow struct {
	releases atomic.Int32
}

func TestDirectLinkShutdownPreservesEarlierCloseError(t *testing.T) {
	want := errors.New("socket close failed")
	flow := new(directLinkTestFlow)
	link := NewDirectLink(nil, nil, func() error { return want })
	link.SetFlow(flow)
	if !errors.Is(link.Close(), want) || !errors.Is(link.CloseIfFlowOwned(), want) || flow.releases.Load() != 1 {
		t.Fatal("shutdown lost ordinary close result")
	}
}

func TestDirectLinkShutdownWaitsForConcurrentCloseResult(t *testing.T) {
	want := errors.New("socket close failed")
	entered, finish := make(chan struct{}), make(chan struct{})
	link := NewDirectLink(nil, nil, func() error { close(entered); <-finish; return want })
	link.SetFlow(new(directLinkTestFlow))
	done := make(chan error, 1)
	go func() { done <- link.Close() }()
	<-entered
	shutdown := make(chan error, 1)
	go func() { shutdown <- link.CloseIfFlowOwned() }()
	select {
	case err := <-shutdown:
		t.Fatalf("returned before close completed: %v", err)
	case <-time.After(time.Millisecond):
	}
	close(finish)
	if !errors.Is(<-done, want) || !errors.Is(<-shutdown, want) {
		t.Fatal("close result not preserved")
	}
}

type directLinkWaitWriter struct {
	cancels    atomic.Int32
	closes     atomic.Int32
	interrupts atomic.Int32
}

func (w *directLinkWaitWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return nil
}

func (w *directLinkWaitWriter) CancelWriteWait() { w.cancels.Add(1) }
func (w *directLinkWaitWriter) Close() error {
	w.closes.Add(1)
	return nil
}
func (w *directLinkWaitWriter) Interrupt() { w.interrupts.Add(1) }

func TestDirectLinkCancelsOnlyWaitBeforeSocketClose(t *testing.T) {
	for _, transfer := range []bool{false, true} {
		writer := new(directLinkWaitWriter)
		flow := new(directLinkTestFlow)
		var socketCloses atomic.Int32
		link := NewDirectLink(nil, writer, func() error {
			if writer.cancels.Load() != 1 {
				t.Error("socket closed before write wait was canceled")
			}
			socketCloses.Add(1)
			return nil
		})
		link.SetFlow(flow)
		if transfer && link.TakeFlow() != flow {
			t.Fatal("flow transfer failed")
		}
		var callers sync.WaitGroup
		for i := 0; i < 8; i++ {
			callers.Add(1)
			go func() { defer callers.Done(); _ = link.Close() }()
		}
		callers.Wait()
		if writer.cancels.Load() != 1 || socketCloses.Load() != 1 {
			t.Fatal("closeOnce did not protect write wait and socket")
		}
		if writer.closes.Load() != 0 || writer.interrupts.Load() != 0 {
			t.Fatal("DirectLink invoked generic writer shutdown")
		}
		if transfer {
			if flow.releases.Load() != 0 {
				t.Fatal("link released a transferred flow")
			}
			flow.Release()
		}
		if flow.releases.Load() != 1 {
			t.Fatal("flow must be released exactly once")
		}
	}
}

func (*directLinkTestFlow) OwnerEligible() bool               { return true }
func (*directLinkTestFlow) Acquire(int) (time.Duration, bool) { return 0, true }
func (*directLinkTestFlow) AddUplink(int64)                   {}
func (*directLinkTestFlow) AddDownlink(int64)                 {}
func (f *directLinkTestFlow) Release()                        { f.releases.Add(1) }

func TestDirectLinkCloseReleasesFlowExactlyOnce(t *testing.T) {
	flow := new(directLinkTestFlow)
	var closes atomic.Int32
	link := NewDirectLink(nil, nil, func() error {
		closes.Add(1)
		return nil
	})
	link.SetFlow(flow)
	if err := link.Close(); err != nil {
		t.Fatal(err)
	}
	if err := link.Close(); err != nil {
		t.Fatal(err)
	}
	if got := closes.Load(); got != 1 {
		t.Fatalf("socket closes = %d, want 1", got)
	}
	if got := flow.releases.Load(); got != 1 {
		t.Fatalf("flow releases = %d, want 1", got)
	}
}

func TestDirectLinkTakeFlowTransfersRelease(t *testing.T) {
	flow := new(directLinkTestFlow)
	link := NewDirectLink(nil, nil, nil)
	link.SetFlow(flow)
	taken := link.TakeFlow()
	if taken != flow {
		t.Fatal("TakeFlow did not return the owned flow")
	}
	if err := link.Close(); err != nil {
		t.Fatal(err)
	}
	if got := flow.releases.Load(); got != 0 {
		t.Fatalf("link released transferred flow %d times", got)
	}
	taken.Release()
	if got := flow.releases.Load(); got != 1 {
		t.Fatalf("transferred flow releases = %d, want 1", got)
	}
}

func TestDirectLinkShutdownDoesNotCloseOwnerPendingSocket(t *testing.T) {
	for _, transferFirst := range []bool{false, true} {
		flow := new(directLinkTestFlow)
		var closes atomic.Int32
		link := NewDirectLink(nil, nil, func() error { closes.Add(1); return nil })
		link.SetFlow(flow)
		if transferFirst {
			if link.TakeFlow() != flow {
				t.Fatal("transfer failed")
			}
		}
		if err := link.CloseIfFlowOwned(); err != nil {
			t.Fatal(err)
		}
		if transferFirst {
			if closes.Load() != 0 || flow.releases.Load() != 0 {
				t.Fatal("shutdown interrupted pending owner duplication")
			}
			flow.Release()
			_ = link.Close()
		} else if link.TakeFlow() != nil || closes.Load() != 1 || flow.releases.Load() != 1 {
			t.Fatal("shutdown did not claim the direct link atomically")
		}
	}
}

func TestDirectLinkShutdownTakeFlowRace(t *testing.T) {
	for iteration := 0; iteration < 1000; iteration++ {
		flow := new(directLinkTestFlow)
		var closes atomic.Int32
		link := NewDirectLink(nil, nil, func() error { closes.Add(1); return nil })
		link.SetFlow(flow)
		var transferred DirectFlow
		var workers sync.WaitGroup
		workers.Add(2)
		go func() { defer workers.Done(); _ = link.CloseIfFlowOwned() }()
		go func() { defer workers.Done(); transferred = link.TakeFlow() }()
		workers.Wait()
		if transferred != nil {
			if closes.Load() != 0 || flow.releases.Load() != 0 {
				t.Fatal("pending owner socket closed")
			}
			transferred.Release()
			_ = link.Close()
		}
		if closes.Load() != 1 || flow.releases.Load() != 1 {
			t.Fatal("non-unique shutdown ownership")
		}
	}
}

func FuzzDirectLinkShutdownOwnership(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3})
	f.Add([]byte{0, 2, 0, 1, 3, 2})
	f.Fuzz(func(t *testing.T, operations []byte) {
		if len(operations) > 128 {
			t.Skip()
		}
		var flows []*directLinkTestFlow
		var transferred []DirectFlow
		var closes int
		link := NewDirectLink(nil, nil, func() error { closes++; return nil })
		for _, op := range operations {
			switch op % 4 {
			case 0:
				flow := new(directLinkTestFlow)
				flows = append(flows, flow)
				link.SetFlow(flow)
			case 1:
				if flow := link.TakeFlow(); flow != nil {
					transferred = append(transferred, flow)
				}
			case 2:
				_ = link.CloseIfFlowOwned()
			case 3:
				_ = link.Close()
			}
		}
		_ = link.Close()
		for _, flow := range transferred {
			flow.Release()
		}
		for _, flow := range flows {
			if flow.releases.Load() != 1 {
				t.Fatal("invalid flow ownership")
			}
		}
		if closes != 1 {
			t.Fatal("invalid socket ownership")
		}
	})
}
