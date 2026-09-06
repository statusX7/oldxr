//go:build linux

package owner

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The production advanced reactor is exercised by the authenticated TCP tests.
// This fixture separately locks down every pending/identity guard of its
// event-loop-only FIN operation using a real, exclusively test-owned TCP fd.
func advancedShutdownWriteFixture(t *testing.T) (*advancedUringOwnerConn, *net.TCPConn) {
	t.Helper()
	listener := listenAdvancedUringOwnerTCP(t)
	defer listener.Close()
	peer, err := net.DialTCP("tcp", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	owned, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	file, err := owned.File()
	owned.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	fd := int(file.Fd())
	if err := unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	loop := &advancedUringOwnerLoop{sessions: make([]*advancedUringOwnerSession, 2)}
	session := &advancedUringOwnerSession{id: 1, fds: [2]int{fd, -1}}
	conn := &advancedUringOwnerConn{loop: loop, session: session, side: 0}
	session.endpoint[0].conn = conn
	loop.sessions[1] = session
	return conn, peer
}

func TestAdvancedUringShutdownWriteDrainedAndIdempotent(t *testing.T) {
	c, peer := advancedShutdownWriteFixture(t)
	payload := []byte("advanced-drained-data-before-FIN")
	if n, err := unix.Write(c.session.fds[0], payload); n != len(payload) || err != nil {
		t.Fatalf("write=%d,%v", n, err)
	}
	if err := c.ShutdownWrite(); err != nil {
		t.Fatal(err)
	}
	if err := c.ShutdownWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(peer)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("payload/FIN=%q,%v", got, err)
	}
	if n, err := c.TryWrite([]byte("forbidden")); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write after FIN=%d,%v", n, err)
	}
	// FIN is write-only: the peer can still return data after consuming EOF.
	if _, err := peer.Write([]byte("tail")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	var gotTail [4]byte
	count := 0
	for count < len(gotTail) && time.Now().Before(deadline) {
		n, err := unix.Read(c.session.fds[0], gotTail[count:])
		if n > 0 {
			count += n
		}
		if err == unix.EAGAIN || err == unix.EINTR {
			time.Sleep(time.Millisecond)
			continue
		}
		if err != nil || n == 0 {
			t.Fatalf("remaining read=%d,%v", n, err)
		}
	}
	if string(gotTail[:]) != "tail" || count != 4 {
		t.Fatal("FIN disabled remaining read direction")
	}
}

func TestAdvancedUringShutdownWriteRejectsPendingAndStale(t *testing.T) {
	for _, kind := range []string{"send-pending", "send-completion", "write-armed", "send-buffer", "closing", "closed", "registry", "endpoint", "fd", "side", "session-id"} {
		t.Run(kind, func(t *testing.T) {
			c, peer := advancedShutdownWriteFixture(t)
			fd := c.session.fds[0]
			switch kind {
			case "send-pending":
				c.state().sendPending = true
			case "send-completion":
				c.state().sendCompletion = true
			case "write-armed":
				c.state().writeArmed = true
			case "send-buffer":
				c.state().sendBuffer = []byte("pending")
			case "closing":
				c.session.closing = true
			case "closed":
				c.session.closed = true
			case "registry":
				c.loop.sessions[1] = &advancedUringOwnerSession{id: 1}
			case "endpoint":
				c.session.endpoint[0].conn = &advancedUringOwnerConn{session: c.session, loop: c.loop}
			case "fd":
				c.session.fds[0] = -1
			case "side":
				c.side = 2
			case "session-id":
				c.session.id = 2
			}
			err := c.ShutdownWrite()
			pending := kind == "send-pending" || kind == "send-completion" || kind == "write-armed" || kind == "send-buffer"
			if err == nil || c.session.endpoint[0].writeShutdown {
				t.Fatal("invalid/pending shutdown succeeded")
			}
			if pending {
				if !strings.Contains(err.Error(), "half-close before backend write completion") {
					t.Fatalf("pending error category=%v", err)
				}
			} else if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("stale error category=%v", err)
			}
			if n, err := unix.Write(fd, []byte("ok")); n != 2 || err != nil {
				t.Fatalf("refusal changed socket=%d,%v", n, err)
			}
			got := make([]byte, 2)
			if _, err := io.ReadFull(peer, got); err != nil || string(got) != "ok" {
				t.Fatalf("refusal changed TCP=%q,%v", got, err)
			}
			if pending {
				endpoint := c.state()
				endpoint.sendPending, endpoint.sendCompletion, endpoint.writeArmed = false, false, false
				endpoint.sendBuffer = nil
				if err := c.ShutdownWrite(); err != nil {
					t.Fatal(err)
				}
				if tail, err := io.ReadAll(peer); err != nil || len(tail) != 0 {
					t.Fatalf("cleared pending did not produce FIN: %v", err)
				}
			}
		})
	}
	var nilConn *advancedUringOwnerConn
	if err := nilConn.ShutdownWrite(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("nil endpoint=%v", err)
	}
}

func TestAdvancedUringShutdownWriteErrorDoesNotMarkComplete(t *testing.T) {
	// A pipe descriptor has deterministic ENOTSOCK without closing or reusing
	// a descriptor owned by another goroutine.
	var pipeFD [2]int
	if err := unix.Pipe2(pipeFD[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pipeFD[0])
	defer unix.Close(pipeFD[1])
	loop := &advancedUringOwnerLoop{sessions: make([]*advancedUringOwnerSession, 1)}
	session := &advancedUringOwnerSession{fds: [2]int{pipeFD[1], -1}}
	c := &advancedUringOwnerConn{loop: loop, session: session, side: 0}
	session.endpoint[0].conn = c
	loop.sessions[0] = session
	if err := c.ShutdownWrite(); !errors.Is(err, unix.ENOTSOCK) || c.state().writeShutdown {
		t.Fatalf("failed syscall state=%t err=%v", c.state().writeShutdown, err)
	}
}

func TestAdvancedUringShutdownWriteStaleSessionFDReuse(t *testing.T) {
	stale, _ := advancedShutdownWriteFixture(t)
	fresh, peer := advancedShutdownWriteFixture(t)
	oldFD, newFD := stale.session.fds[0], fresh.session.fds[0]
	if err := unix.Dup3(newFD, oldFD, unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	// Keep the old descriptor owned throughout its atomic replacement; no
	// intermediate close can accidentally overwrite another goroutine's fd.
	currentSession := &advancedUringOwnerSession{id: stale.session.id, fds: [2]int{oldFD, -1}}
	current := &advancedUringOwnerConn{loop: stale.loop, session: currentSession, side: 0}
	currentSession.endpoint[0].conn = current
	stale.loop.sessions[currentSession.id] = currentSession
	for i := 0; i < 128; i++ {
		if err := stale.ShutdownWrite(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("stale generation FIN=%v", err)
		}
	}
	if n, err := unix.Write(oldFD, []byte("new")); n != 3 || err != nil {
		t.Fatalf("replacement socket=%d,%v", n, err)
	}
	if err := current.ShutdownWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(peer)
	if err != nil || string(got) != "new" {
		t.Fatalf("replacement data/FIN=%q,%v", got, err)
	}
}
