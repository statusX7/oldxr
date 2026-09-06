package mydispatcher

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	corestats "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// Pause after real pipe admission/read, before the product counter can be
// updated. Close may run during this scheduler window without waiting for I/O.
type pausedAccountingWriter struct {
	*pipe.Writer
	accepted chan struct{}
	resume   chan struct{}
}

func (w *pausedAccountingWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	_, err := w.WriteMultiBufferCounted(mb)
	return err
}

func (w *pausedAccountingWriter) WriteMultiBufferCounted(mb buf.MultiBuffer) (int64, error) {
	n, err := w.Writer.WriteMultiBufferCounted(mb)
	close(w.accepted)
	<-w.resume
	return n, err
}

type pausedAccountingReader struct {
	*pipe.Reader
	accepted chan struct{}
	resume   chan struct{}
}

func (r *pausedAccountingReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	close(r.accepted)
	<-r.resume
	return mb, err
}

func TestUserRetirementWaitsForAcceptedIO(t *testing.T) {
	for _, mode := range []string{"generic_write", "direct_write", "direct_read"} {
		t.Run(mode, func(t *testing.T) {
			dispatcher, manager := newLifecycleTestDispatcher(t)
			const tag, email = "accounting-node", "accounting-user"
			dispatcher.RegisterManagedUsers(tag, []string{email})
			runtime, allowed := dispatcher.userFlows.acquire(tag, email)
			if !allowed {
				t.Fatal("could not acquire test user")
			}
			counterName := userUplinkCounterName(email)
			if mode == "direct_read" {
				counterName = userDownlinkCounterName(email)
			}
			counter, err := stats.GetOrRegisterCounter(manager, counterName)
			if err != nil {
				t.Fatal(err)
			}
			flow := &userIO{runtime: runtime}
			reader, output := pipe.New()
			defer reader.Interrupt()
			defer output.Close()
			accepted, resume := make(chan struct{}), make(chan struct{})
			completed := make(chan error, 1)
			var closeFlow func() error
			if mode == "direct_read" {
				if err := output.WriteMultiBuffer(buf.MergeBytes(nil, []byte("accepted"))); err != nil {
					t.Fatal(err)
				}
				paused := &pausedAccountingReader{Reader: reader, accepted: accepted, resume: resume}
				counted := dispatcher.wrapUserReader(context.Background(), paused, nil, false, counter, runtime)
				link := transport.NewDirectLink(counted, output, output.Close)
				link.SetFlow(flow)
				closeFlow = link.Close
				go func() {
					mb, readErr := counted.ReadMultiBuffer()
					buf.ReleaseMulti(mb)
					completed <- readErr
				}()
			} else {
				paused := &pausedAccountingWriter{Writer: output, accepted: accepted, resume: resume}
				counted := dispatcher.wrapUserWriter(context.Background(), paused, nil, false, counter, runtime)
				if mode == "generic_write" {
					lifecycle := newUserConnectionLifecycle(flow, 2)
					first := &lifecycleWriter{Writer: counted, lifecycle: lifecycle}
					second := &lifecycleWriter{Writer: buf.Discard, lifecycle: lifecycle}
					counted = first
					closeFlow = func() error {
						if err := first.Close(); err != nil {
							return err
						}
						return second.Close()
					}
				} else {
					link := transport.NewDirectLink(reader, counted, output.Close)
					link.SetFlow(flow)
					closeFlow = link.Close
				}
				go func() { completed <- counted.WriteMultiBuffer(buf.MergeBytes(nil, []byte("accepted"))) }()
			}
			select {
			case <-accepted:
			case <-time.After(time.Second):
				close(resume)
				t.Fatal("I/O did not reach the accepted-byte barrier")
			}
			dispatcher.RetireManagedUsers(tag, []string{email})
			closeErr := closeFlow()
			premature := dispatcher.FinalizeRetiredUser(tag, email)
			close(resume)
			select {
			case err := <-completed:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("accepted I/O did not finish")
			}
			if closeErr != nil {
				t.Fatal(closeErr)
			}
			if mode != "direct_read" {
				mb, err := reader.ReadMultiBuffer()
				buf.ReleaseMulti(mb)
				if err != nil {
					t.Fatal(err)
				}
			}
			if premature || manager.GetCounter(counterName) != counter {
				t.Fatalf("retired counter detached before accepted I/O returned: finalized=%v late_bytes=%d", premature, counter.Value())
			}
			if counter.Value() != 8 || dispatcher.FinalizeRetiredUser(tag, email) {
				t.Fatalf("pending accepted bytes lost: count=%d", counter.Value())
			}
			counter.Set(0)
			if !dispatcher.FinalizeRetiredUser(tag, email) {
				t.Fatal("drained I/O reference remained pinned")
			}
		})
	}
}

type accountingNeverReader struct{ calls int }

func (r *accountingNeverReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	r.calls++
	return nil, nil
}

func TestAccountingCannotResurrectRetiredRuntime(t *testing.T) {
	runtime := new(userFlowRuntime)
	runtime.acquire()
	runtime.release()
	sink := &acceptedPrefixWriter{n: 8}
	reader := new(accountingNeverReader)
	counter := new(corestats.Counter)
	writer := &SizeStatWriter{Writer: &buf.BufferToBytesWriter{Writer: sink}, Counter: counter, runtime: runtime}
	input := buf.MergeBytes(nil, []byte("accepted"))
	held := input[0]
	n, err := writer.WriteMultiBufferCounted(input)
	if n != 0 || !errors.Is(err, io.ErrClosedPipe) || sink.calls != 0 || !held.IsEmpty() {
		t.Fatalf("retired write n=%d err=%v calls=%d retained=%d", n, err, sink.calls, held.Len())
	}
	mb, err := (&SizeStatReader{Reader: reader, Counter: counter, runtime: runtime}).ReadMultiBuffer()
	buf.ReleaseMulti(mb)
	if !errors.Is(err, io.ErrClosedPipe) || reader.calls != 0 || counter.Value() != 0 || runtime.active.Load() != 0 {
		t.Fatalf("retired read err=%v calls=%d counter=%d refs=%d", err, reader.calls, counter.Value(), runtime.active.Load())
	}
}
