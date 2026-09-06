//go:build linux

package owner

import (
	"net"
	"testing"
	"time"
)

type advancedEOFOrderResult struct {
	received int
	buffered int
}

// A protocol callback may consume less than the advertised window without
// suspending its socket. EOF must remain behind all owner-retained input.
type advancedEOFOrderSession struct {
	received int
	result   chan advancedEOFOrderResult
}

func (*advancedEOFOrderSession) OnOpen(Role, Conn) {}
func (s *advancedEOFOrderSession) OnTraffic(role Role, c Conn) Action {
	if role == Inbound && c.InboundBuffered() > 0 {
		p, err := c.Next(1)
		if err != nil {
			return Close
		}
		s.received += len(p)
	}
	return None
}
func (*advancedEOFOrderSession) OnWritable(Role, Conn) Action { return None }
func (s *advancedEOFOrderSession) OnReadClosed(role Role, c Conn) Action {
	if role == Inbound {
		s.result <- advancedEOFOrderResult{s.received, c.InboundBuffered()}
	}
	return None
}
func (*advancedEOFOrderSession) OnClose(Role, Conn, error) {}

func TestAdvancedUringEOFAfterResidualRead(t *testing.T) {
	reactor, err := newAdvancedUringOwnerReactorSized(1, advancedUringOwnerTestEntries)
	if advancedUringOwnerUnavailable(err) {
		t.Skipf("advanced io_uring unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer reactor.close()
	listener := listenAdvancedUringOwnerTCP(t)
	defer listener.Close()
	targetListener := listenAdvancedUringOwnerTCP(t)
	defer targetListener.Close()
	client, err := net.DialTCP("tcp", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	in, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := net.DialTCP("tcp", nil, targetListener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	target, err := targetListener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	s := &advancedEOFOrderSession{result: make(chan advancedEOFOrderResult, 1)}
	if err := reactor.adoptPair(in, out, s); err != nil {
		t.Fatal(err)
	}
	payload := []byte("all-buffered-input-must-precede-EOF")
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := client.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("request=%d/%d err=%v", n, len(payload), err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-s.result:
		if got.received != len(payload) || got.buffered != 0 {
			t.Fatalf("EOF overtook owner input: received=%d/%d residual=%d", got.received, len(payload), got.buffered)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("owner did not finish draining input before EOF")
	}
}
