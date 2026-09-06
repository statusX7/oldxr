package mydispatcher

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

type acceptedPrefixWriter struct {
	n     int
	err   error
	calls int
}

type uncountedProductWriter struct{ calls int }

func (w *uncountedProductWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.calls++
	buf.ReleaseMulti(mb)
	return nil
}

func TestProductStatsWriterRejectsUncountedBeforeWrite(t *testing.T) {
	sink := new(uncountedProductWriter)
	counter := new(stats.Counter)
	writer := &SizeStatWriter{Counter: counter, Writer: sink}
	mb := buf.MergeBytes(nil, []byte("abcdefgh"))
	held := mb[0]
	n, err := writer.WriteMultiBufferCounted(mb)
	if n != 0 || !errors.Is(err, errUncountedWriter) || sink.calls != 0 || counter.Value() != 0 || !held.IsEmpty() {
		t.Fatalf("n=%d err=%v calls=%d counter=%d retained=%d", n, err, sink.calls, counter.Value(), held.Len())
	}
}

type countedPrefixConn struct {
	net.Conn
	sink acceptedPrefixWriter
}

func (c *countedPrefixConn) Write(p []byte) (int, error) { return c.sink.Write(p) }

func TestProductStatsWireAndUserCountPartialOnce(t *testing.T) {
	failure := errors.New("injected partial socket write")
	conn := &countedPrefixConn{sink: acceptedPrefixWriter{n: 3, err: failure}}
	userCounter, wireCounter := new(stats.Counter), new(stats.Counter)
	wrapped := &stat.CounterConnection{Connection: conn, WriteCounter: wireCounter}
	writer := &SizeStatWriter{Counter: userCounter, Writer: buf.NewWriter(wrapped)}
	mb := buf.MergeBytes(nil, []byte("abcdefgh"))
	held := mb[0]
	n, err := writer.WriteMultiBufferCounted(mb)
	if n != 3 || !errors.Is(err, failure) || userCounter.Value() != 3 || wireCounter.Value() != 3 || conn.sink.calls != 1 || !held.IsEmpty() {
		t.Fatalf("n=%d err=%v user=%d wire=%d calls=%d retained=%d", n, err, userCounter.Value(), wireCounter.Value(), conn.sink.calls, held.Len())
	}
}

func TestProductStatsDiscardOverflowIsUncharged(t *testing.T) {
	reader, output := pipe.New(pipe.WithSizeLimit(0), pipe.DiscardOverflow())
	defer output.Close()
	defer reader.Interrupt()
	counter := new(stats.Counter)
	writer := &SizeStatWriter{Counter: counter, Writer: output}
	if err := writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte("accepted"))); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte("dropped"))); err != nil {
		t.Fatal(err)
	}
	if counter.Value() != 8 {
		t.Fatalf("counter=%d, want accepted 8 only", counter.Value())
	}
}

func (w *acceptedPrefixWriter) Write(p []byte) (int, error) {
	w.calls++
	n := w.n
	if n > len(p) {
		n = len(p)
	}
	return n, w.err
}

func TestProductStatsWriterAcceptedBytes(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		var sink bytes.Buffer
		counter := new(stats.Counter)
		writer := &SizeStatWriter{Counter: counter, Writer: &buf.BufferToBytesWriter{Writer: &sink}}
		if err := writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte("abcdefgh"))); err != nil {
			t.Fatal(err)
		}
		if counter.Value() != 8 || sink.String() != "abcdefgh" {
			t.Fatalf("counter=%d payload=%q", counter.Value(), sink.String())
		}
	})
	t.Run("closed_pipe", func(t *testing.T) {
		reader, output := pipe.New()
		defer reader.Interrupt()
		if err := output.Close(); err != nil {
			t.Fatal(err)
		}
		counter := new(stats.Counter)
		writer := &SizeStatWriter{Counter: counter, Writer: output}
		mb := buf.MergeBytes(nil, []byte("abcdefgh"))
		buffer := mb[0]
		if err := writer.WriteMultiBuffer(mb); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("error=%v, want closed pipe", err)
		}
		if counter.Value() != 0 || !buffer.IsEmpty() {
			t.Fatalf("closed pipe charged=%d retained=%d, want 0/0", counter.Value(), buffer.Len())
		}
	})
	t.Run("partial_error", func(t *testing.T) {
		failure := errors.New("injected partial write")
		sink := &acceptedPrefixWriter{n: 3, err: failure}
		counter := new(stats.Counter)
		writer := &SizeStatWriter{Counter: counter, Writer: &buf.BufferToBytesWriter{Writer: sink}}
		mb := buf.MergeBytes(nil, []byte("abcdefgh"))
		buffer := mb[0]
		if err := writer.WriteMultiBuffer(mb); !errors.Is(err, failure) {
			t.Fatalf("error=%v, want original error", err)
		}
		if counter.Value() != 3 || sink.calls != 1 || !buffer.IsEmpty() {
			t.Fatalf("partial charged=%d calls=%d retained=%d, want 3/1/0", counter.Value(), sink.calls, buffer.Len())
		}
	})
}
