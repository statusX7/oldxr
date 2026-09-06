package freedom

import (
	"errors"
	"io"
	"net"
	"testing"

	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type directCountedTimer struct{ calls int }

func (t *directCountedTimer) Update() { t.calls++ }

type legacyCountedConn struct {
	net.Conn
	n          int
	err        error
	writes     int
	multiCalls int
}

func (c *legacyCountedConn) Write(p []byte) (int, error) {
	c.writes++
	n := c.n
	if n > len(p) {
		n = len(p)
	}
	return n, c.err
}

func (c *legacyCountedConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	c.multiCalls++
	buf.ReleaseMulti(mb)
	return nil
}

func TestDirectCountedCustomConnection(t *testing.T) {
	failure := errors.New("injected connection failure")
	for _, withWireCounter := range []bool{false, true} {
		for _, tc := range []struct {
			payload  string
			writeErr error
			wantErr  error
		}{
			{"abc", nil, nil},
			{"abcdefgh", failure, failure},
			{"abcdefgh", nil, io.ErrShortWrite},
		} {
			conn := &legacyCountedConn{n: 3, err: tc.writeErr}
			var wrapped stat.Connection = conn
			counter := new(stats.Counter)
			if withWireCounter {
				wrapped = &stat.CounterConnection{Connection: conn, WriteCounter: counter}
			}
			timer := new(directCountedTimer)
			writer := newDirectActivityWriter(wrapped, timer)
			mb := buf.MergeBytes(nil, []byte(tc.payload))
			held := mb[0]
			n, err := writer.WriteMultiBufferCounted(mb)
			if n != 3 || !errors.Is(err, tc.wantErr) || conn.writes != 1 || conn.multiCalls != 0 || timer.calls != 1 || !held.IsEmpty() {
				t.Fatalf("n=%d err=%v writes=%d multi=%d updates=%d retained=%d", n, err, conn.writes, conn.multiCalls, timer.calls, held.Len())
			}
			if withWireCounter && counter.Value() != 3 {
				t.Fatalf("wire counter=%d, want 3", counter.Value())
			}
			if n, err := writer.WriteMultiBufferCounted(nil); n != 0 || err != nil || timer.calls != 1 || conn.writes != 1 {
				t.Fatalf("empty write n=%d err=%v updates=%d calls=%d", n, err, timer.calls, conn.writes)
			}
		}
	}
}
