package transport

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

type directLinkTestFlow struct {
	releases atomic.Int32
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
