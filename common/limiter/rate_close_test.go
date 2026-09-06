package limiter

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"golang.org/x/time/rate"
)

type closingBufferWriter struct {
	testBufferWriter
	closes     atomic.Int32
	interrupts atomic.Int32
}

func (w *closingBufferWriter) Close() error {
	w.closes.Add(1)
	return nil
}

func (w *closingBufferWriter) Interrupt() { w.interrupts.Add(1) }

func TestRateWriterShutdownCancelsPendingReservation(t *testing.T) {
	for _, interrupt := range []bool{false, true} {
		name := "close"
		if interrupt {
			name = "interrupt"
		}
		t.Run(name, func(t *testing.T) {
			// Only the test cleanup cancels this parent. The operation under test
			// must terminate from the writer's own lifetime, not request cancel.
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			bucket := rate.NewLimiter(1, 1)
			if !bucket.Allow() {
				t.Fatal("initial token unavailable")
			}
			underlying := new(closingBufferWriter)
			writer := New().RateWriterContext(ctx, underlying, bucket)
			result := make(chan error, 1)
			go func() {
				mb := buf.MultiBuffer{buf.FromBytes([]byte{1})}
				err := writer.WriteMultiBuffer(mb)
				result <- err
			}()
			deadline := time.Now().Add(500 * time.Millisecond)
			for bucket.Tokens() > -0.5 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if bucket.Tokens() > -0.5 {
				t.Fatal("writer did not enter the pending reservation")
			}
			if interrupt {
				common.Interrupt(writer)
			} else if err := common.Close(writer); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("write result = %v, want canceled", err)
				}
			case <-time.After(200 * time.Millisecond):
				t.Fatal("closed writer retained a pending quota reservation")
			}
			if atomic.LoadInt32(&underlying.calls) != 0 {
				t.Fatal("closed writer forwarded pending bytes")
			}
			// Another connection sharing this user bucket must not inherit the
			// abandoned reservation. It still pays for its own token normally.
			next := bucket.Reserve()
			defer next.Cancel()
			if delay := next.Delay(); delay > 1050*time.Millisecond {
				t.Fatalf("abandoned reservation delayed another connection: %s", delay)
			}
			if interrupt && underlying.interrupts.Load() != 1 {
				t.Fatal("interrupt was not propagated")
			}
			if !interrupt && underlying.closes.Load() != 1 {
				t.Fatal("close was not propagated")
			}
		})
	}
}

func TestRateWriterConcurrentShutdown(t *testing.T) {
	for iteration := 0; iteration < 50; iteration++ {
		underlying := new(closingBufferWriter)
		writer := New().RateWriter(underlying, rate.NewLimiter(rate.Inf, 1))
		var workers sync.WaitGroup
		for worker := 0; worker < 3; worker++ {
			workers.Add(1)
			go func(worker int) {
				defer workers.Done()
				switch worker {
				case 0:
					mb := buf.MultiBuffer{buf.FromBytes([]byte{1})}
					_ = writer.WriteMultiBuffer(mb)
				case 1:
					_ = common.Close(writer)
				case 2:
					common.Interrupt(writer)
				}
			}(worker)
		}
		workers.Wait()
	}
}
