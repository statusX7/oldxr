package buf

import (
	"bytes"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

type writeResult struct {
	n   int
	err error
}

type countedTestSink struct {
	steps []writeResult
	calls int
	data  bytes.Buffer
}

func (w *countedTestSink) Write(p []byte) (int, error) {
	result := writeResult{n: len(p)}
	if w.calls < len(w.steps) {
		result = w.steps[w.calls]
	}
	w.calls++
	if result.n >= 0 && result.n <= len(p) {
		w.data.Write(p[:result.n])
	}
	return result.n, result.err
}

type countedTestCounter struct {
	value int64
	calls int
}

func (c *countedTestCounter) Value() int64 { return c.value }
func (c *countedTestCounter) Set(n int64) int64 {
	old := c.value
	c.value = n
	return old
}
func (c *countedTestCounter) Add(n int64) int64 {
	c.calls++
	c.value += n
	return c.value
}

func countedTestBuffers(parts ...string) MultiBuffer {
	var mb MultiBuffer
	for _, part := range parts {
		b := New()
		b.Write([]byte(part))
		mb = append(mb, b)
	}
	return mb
}

func assertCountedReleased(t *testing.T, buffers MultiBuffer) {
	t.Helper()
	for i, b := range buffers {
		if !b.IsEmpty() {
			t.Errorf("buffer %d retained %d bytes", i, b.Len())
		}
	}
}

func TestBufferToBytesCounted(t *testing.T) {
	failure := errors.New("injected write failure")
	for _, tc := range []struct {
		name  string
		parts []string
		steps []writeResult
		want  string
		err   error
		calls int
	}{
		{"single", []string{"abcd"}, nil, "abcd", nil, 1},
		{"multi", []string{"abcd", "efgh"}, nil, "abcdefgh", nil, 2},
		{"partial_error", []string{"abcd"}, []writeResult{{3, failure}}, "abc", failure, 1},
		{"second_partial_error", []string{"abcd", "efgh"}, []writeResult{{4, nil}, {2, failure}}, "abcdef", failure, 2},
		{"short_nil_in_order", []string{"abcd", "efgh"}, []writeResult{{3, nil}}, "abcdefgh", nil, 3},
		{"zero_progress", []string{"abcd", "efgh"}, []writeResult{{0, nil}}, "", io.ErrShortWrite, 1},
		{"zero_error", []string{"abcd"}, []writeResult{{0, failure}}, "", failure, 1},
		{"negative", []string{"abcd", "efgh"}, []writeResult{{-1, nil}}, "", errInvalidWriteCount, 1},
		{"too_large", []string{"abcd", "efgh"}, []writeResult{{5, nil}}, "", errInvalidWriteCount, 1},
		{"invalid_after_prefix", []string{"abcd", "efgh"}, []writeResult{{4, nil}, {-1, failure}}, "abcd", errInvalidWriteCount, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &countedTestSink{steps: tc.steps}
			counter := new(countedTestCounter)
			writer := &BufferToBytesWriter{Writer: sink, counter: counter}
			mb := countedTestBuffers(tc.parts...)
			held := append(MultiBuffer(nil), mb...)
			n, err := writer.WriteMultiBufferCounted(mb)
			if n != int64(len(tc.want)) || !errors.Is(err, tc.err) || sink.data.String() != tc.want || sink.calls != tc.calls {
				t.Fatalf("n=%d err=%v data=%q calls=%d; want %d/%v/%q/%d", n, err, sink.data.String(), sink.calls, len(tc.want), tc.err, tc.want, tc.calls)
			}
			if counter.Value() != n || counter.calls != 1 {
				t.Fatalf("wire counter=%d calls=%d, want %d/1", counter.Value(), counter.calls, n)
			}
			assertCountedReleased(t, held)
		})
	}
}

func TestSequentialCountedDatagramBoundaries(t *testing.T) {
	failure := errors.New("injected datagram failure")
	for _, tc := range []struct {
		name  string
		steps []writeResult
		want  string
		err   error
		calls int
	}{
		{"success", nil, "abcdefgh", nil, 2},
		{"short_nil", []writeResult{{2, nil}}, "ab", io.ErrShortWrite, 1},
		{"partial_error", []writeResult{{3, failure}}, "abc", failure, 1},
		{"second_partial_error", []writeResult{{4, nil}, {2, failure}}, "abcdef", failure, 2},
		{"no_progress", []writeResult{{0, nil}}, "", io.ErrShortWrite, 1},
		{"negative", []writeResult{{-1, nil}}, "", errInvalidWriteCount, 1},
		{"too_large", []writeResult{{5, nil}}, "", errInvalidWriteCount, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &countedTestSink{steps: tc.steps}
			writer := &SequentialWriter{Writer: sink}
			mb := countedTestBuffers("abcd", "efgh")
			held := append(MultiBuffer(nil), mb...)
			n, err := writer.WriteMultiBufferCounted(mb)
			if n != int64(len(tc.want)) || !errors.Is(err, tc.err) || sink.data.String() != tc.want || sink.calls != tc.calls {
				t.Fatalf("n=%d err=%v data=%q calls=%d", n, err, sink.data.String(), sink.calls)
			}
			assertCountedReleased(t, held)
		})
	}
}

func TestDiscardCounted(t *testing.T) {
	mb := countedTestBuffers("abcd", "efgh")
	held := append(MultiBuffer(nil), mb...)
	n, err := Discard.(CountedWriter).WriteMultiBufferCounted(mb)
	if n != 8 || err != nil {
		t.Fatalf("discard n=%d error=%v", n, err)
	}
	assertCountedReleased(t, held)
}

// A wrapper must not be unwrapped to reach writev, even when it embeds TCPConn.
type countedTCPWrapper struct {
	*net.TCPConn
	calls int
}

func (w *countedTCPWrapper) Write(p []byte) (int, error) {
	w.calls++
	return w.TCPConn.Write(p)
}

func TestCountedSocketAndWrapper(t *testing.T) {
	for _, network := range []string{"tcp", "unix", "tcp-wrapper"} {
		t.Run(network, func(t *testing.T) {
			netName, address := network, "127.0.0.1:0"
			if network == "tcp-wrapper" {
				netName = "tcp"
			}
			if netName == "unix" {
				address = filepath.Join(t.TempDir(), "counted.sock")
			}
			listener, err := net.Listen(netName, address)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			client, err := net.DialTimeout(netName, listener.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			server, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			client.SetDeadline(time.Now().Add(time.Second))
			server.SetDeadline(time.Now().Add(time.Second))
			var sink io.Writer = client
			var wrapper *countedTCPWrapper
			if network == "tcp-wrapper" {
				wrapper = &countedTCPWrapper{TCPConn: client.(*net.TCPConn)}
				sink = wrapper
			}
			counter := new(countedTestCounter)
			writer := &BufferToBytesWriter{Writer: sink, counter: counter}
			mb := countedTestBuffers("abcd", "efgh")
			held := append(MultiBuffer(nil), mb...)
			n, err := writer.WriteMultiBufferCounted(mb)
			if n != 8 || err != nil || counter.Value() != 8 || counter.calls != 1 {
				t.Fatalf("n=%d err=%v counter=%d calls=%d", n, err, counter.Value(), counter.calls)
			}
			payload := make([]byte, 8)
			if _, err := io.ReadFull(server, payload); err != nil || string(payload) != "abcdefgh" {
				t.Fatalf("payload=%q err=%v", payload, err)
			}
			if wrapper != nil && wrapper.calls != 2 {
				t.Fatalf("wrapper calls=%d, want 2", wrapper.calls)
			}
			assertCountedReleased(t, held)
		})
	}
}

type boundedStreamSink struct {
	limit int
	fail  bool
	data  bytes.Buffer
}

var countedFuzzError = errors.New("injected stream failure")

func (w *boundedStreamSink) Write(p []byte) (int, error) {
	n := len(p)
	if n > w.limit {
		n = w.limit
	}
	w.data.Write(p[:n])
	if w.fail {
		return n, countedFuzzError
	}
	return n, nil
}

func FuzzCountedStreamWrites(f *testing.F) {
	f.Add([]byte("abcdefgh"), uint8(3), false, true)
	f.Add([]byte("abcdefgh"), uint8(3), true, true)
	f.Add([]byte("abcdefgh"), uint8(0), false, false)
	f.Fuzz(func(t *testing.T, payload []byte, limit uint8, fail, split bool) {
		if len(payload) > 8192 {
			payload = payload[:8192]
		}
		var mb MultiBuffer
		if split {
			mid := len(payload) / 2
			mb = append(MergeBytes(nil, payload[:mid]), MergeBytes(nil, payload[mid:])...)
		} else {
			mb = MergeBytes(nil, payload)
		}
		held := append(MultiBuffer(nil), mb...)
		sink := &boundedStreamSink{limit: int(limit), fail: fail}
		counter := new(countedTestCounter)
		n, err := (&BufferToBytesWriter{Writer: sink, counter: counter}).WriteMultiBufferCounted(mb)
		if n < 0 || n > int64(len(payload)) || int64(sink.data.Len()) != n || !bytes.Equal(sink.data.Bytes(), payload[:n]) || counter.Value() != n || counter.calls != 1 {
			t.Fatalf("accepted=%d len=%d wire=%d, order or accounting mismatch", n, len(payload), counter.Value())
		}
		if err == nil && n != int64(len(payload)) {
			t.Fatal("successful write did not accept complete payload")
		}
		if len(payload) > 0 && fail && !errors.Is(err, countedFuzzError) {
			t.Fatalf("error=%v, want original failure", err)
		}
		assertCountedReleased(t, held)
	})
}
