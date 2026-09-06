package mydispatcher

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/pipe"
)

type acceptedPrefixWriter struct {
	n     int
	err   error
	calls int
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
