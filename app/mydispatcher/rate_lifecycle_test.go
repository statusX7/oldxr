package mydispatcher

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XrayR-project/XrayR/common/limiter"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/pipe"
	"golang.org/x/time/rate"
)

type tailBufferWriter struct {
	calls atomic.Int32
	bytes atomic.Int64
}

func (w *tailBufferWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.calls.Add(1)
	w.bytes.Add(int64(mb.Len()))
	buf.ReleaseMulti(mb)
	return nil
}

func TestUserWriterDrainsTailAfterConnectionContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	underlying := new(tailBufferWriter)
	dispatcher := &DefaultDispatcher{Limiter: limiter.New()}
	bucket := rate.NewLimiter(1_000_000, 4)
	writer := dispatcher.wrapUserWriter(ctx, underlying, bucket, true, nil, nil)
	payload := buf.MultiBuffer{buf.FromBytes(make([]byte, 8))}

	if err := writer.WriteMultiBuffer(payload); err != nil {
		t.Fatalf("tail write failed after connection context cancellation: %v", err)
	}
	if got := underlying.calls.Load(); got != 1 {
		t.Fatalf("underlying calls = %d, want 1", got)
	}
	if got := underlying.bytes.Load(); got != 8 {
		t.Fatalf("underlying bytes = %d, want 8", got)
	}
}

func TestUserWriterCanceledQuotaDoesNotChargeTraffic(t *testing.T) {
	underlying := new(tailBufferWriter)
	dispatcher := &DefaultDispatcher{Limiter: limiter.New()}
	bucket := rate.NewLimiter(1, 1)
	if !bucket.Allow() {
		t.Fatal("initial token unavailable")
	}
	counter := new(stats.Counter)
	writer := dispatcher.wrapUserWriter(context.Background(), underlying, bucket, true, counter, nil)
	done := make(chan error, 1)
	buffer := buf.New()
	_, _ = buffer.Write([]byte{1})
	go func() { done <- writer.WriteMultiBuffer(buf.MultiBuffer{buffer}) }()
	deadline := time.Now().Add(500 * time.Millisecond)
	for bucket.Tokens() > -0.5 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	common.Interrupt(writer)
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("pending write = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("writer did not stop")
	}
	if counter.Value() != 0 || underlying.bytes.Load() != 0 || !buffer.IsEmpty() {
		t.Fatalf("canceled write leaked/charged data: counter=%d bytes=%d buffer=%d", counter.Value(), underlying.bytes.Load(), buffer.Len())
	}
}

func TestUserWriterGracefulCloseKeepsQueuedTail(t *testing.T) {
	reader, output := pipe.New()
	dispatcher := &DefaultDispatcher{Limiter: limiter.New()}
	counter := new(stats.Counter)
	writer := dispatcher.wrapUserWriter(context.Background(), output, rate.NewLimiter(rate.Inf, 4), true, counter, nil)
	if err := writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("tail"))}); err != nil {
		t.Fatal(err)
	}
	if err := common.Close(writer); err != nil {
		t.Fatal(err)
	}
	mb, err := reader.ReadMultiBuffer()
	defer buf.ReleaseMulti(mb)
	if err != nil || mb.Len() != 4 || counter.Value() != 4 {
		t.Fatalf("queued tail lost on normal close: len=%d counter=%d err=%v", mb.Len(), counter.Value(), err)
	}
}
