//go:build linux

package gnet

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	errorx "github.com/panjf2000/gnet/v2/pkg/errors"
	"golang.org/x/sys/unix"
)

// Return a test-owned TCP descriptor, not a descriptor borrowed from Go's
// netpoller. No reactor goroutine accesses this manual event-loop fixture.
func shutdownWriteTCP(t *testing.T) (int, *net.TCPConn) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	peer, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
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
	if err := peer.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return fd, peer
}

func shutdownWriteLoopConn(fd int) (*eventloop, *conn) {
	loop := &eventloop{engine: &engine{opts: &Options{WriteBufferCap: 4096}}}
	loop.connections.init()
	c := newStreamConn("tcp", fd, loop, &unix.SockaddrInet4{}, &net.TCPAddr{}, &net.TCPAddr{})
	c.opened = true
	loop.connections.addConn(c, 0)
	return loop, c
}

func readShutdownWriteFD(t *testing.T, fd int, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	count := 0
	deadline := time.Now().Add(2 * time.Second)
	for count < len(got) && time.Now().Before(deadline) {
		n, err := unix.Read(fd, got[count:])
		if n > 0 {
			count += n
		}
		if err == unix.EAGAIN || err == unix.EINTR {
			time.Sleep(time.Millisecond)
			continue
		}
		if err != nil || n == 0 {
			t.Fatalf("remaining TCP read: n=%d err=%v", n, err)
		}
	}
	if count != len(want) || !bytes.Equal(got, want) {
		t.Fatal("write FIN disabled or damaged remaining read direction")
	}
}

func TestShutdownWriteDrainedTCPAndIdempotence(t *testing.T) {
	fd, peer := shutdownWriteTCP(t)
	loop, c := shutdownWriteLoopConn(fd)
	defer c.outboundBuffer.Release()
	payload := []byte("drained-output-before-FIN")
	if n, err := c.TryWrite(payload); err != nil || n != len(payload) {
		t.Fatalf("TryWrite=%d,%v", n, err)
	}
	if err := c.ShutdownWrite(); err != nil {
		t.Fatal(err)
	}
	if err := c.ShutdownWrite(); err != nil {
		t.Fatal(err)
	}
	if !c.writeShutdown || loop.connections.getConn(fd) != c {
		t.Fatal("half-close removed live read endpoint")
	}
	got, err := io.ReadAll(peer)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("TCP payload/FIN=%q,%v", got, err)
	}
	if n, err := c.TryWrite([]byte("forbidden")); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write after FIN=%d,%v", n, err)
	}
	reply := []byte("reply-after-receiving-FIN")
	if _, err := peer.Write(reply); err != nil {
		t.Fatal(err)
	}
	readShutdownWriteFD(t, fd, reply)
	c.release()
	if err := c.ShutdownWrite(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("released endpoint=%v", err)
	}
}

func TestShutdownWriteRejectsPendingAndWrongOwner(t *testing.T) {
	for _, kind := range []string{"buffer", "armed", "write-only", "wrong-loop", "wrong-attachment", "non-TCP"} {
		t.Run(kind, func(t *testing.T) {
			fd, peer := shutdownWriteTCP(t)
			loop, c := shutdownWriteLoopConn(fd)
			defer c.outboundBuffer.Release()
			wantErr := errorx.ErrWritePending
			switch kind {
			case "buffer":
				_, _ = c.outboundBuffer.Write([]byte("pending"))
			case "armed":
				c.ownerWriteArmed = true
			case "write-only":
				c.ownerWriteOnly = true
			case "wrong-loop":
				c.loop = &eventloop{}
				wantErr = net.ErrClosed
			case "wrong-attachment":
				c.pollAttachment.FD = fd + 1
				wantErr = net.ErrClosed
			case "non-TCP":
				c.proto = "udp"
				wantErr = errorx.ErrUnsupportedOp
			}
			if err := loop.shutdownWrite(c); !errors.Is(err, wantErr) || c.writeShutdown {
				t.Fatalf("premature shutdown=%v state=%t", err, c.writeShutdown)
			}
			// Refusal must have left the actual socket fully writable.
			if n, err := unix.Write(fd, []byte("ok")); n != 2 || err != nil {
				t.Fatalf("socket changed on refusal: %d,%v", n, err)
			}
			got := make([]byte, 2)
			if _, err := io.ReadFull(peer, got); err != nil || string(got) != "ok" {
				t.Fatalf("refused FIN altered transport: %q,%v", got, err)
			}
		})
	}
}

func TestShutdownWriteRejectsStaleObjectAfterFDReuse(t *testing.T) {
	// Reuse only descriptors still owned by this fixture. Dup3 atomically
	// replaces oldFD, so another goroutine cannot claim it between close/open.
	oldFD, _ := shutdownWriteTCP(t)
	newFD, peer := shutdownWriteTCP(t)
	loop, stale := shutdownWriteLoopConn(oldFD)
	defer stale.outboundBuffer.Release()
	loop.connections.delConn(stale)
	if err := unix.Dup3(newFD, oldFD, unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	current := newStreamConn("tcp", oldFD, loop, &unix.SockaddrInet4{}, &net.TCPAddr{}, &net.TCPAddr{})
	current.opened = true
	loop.connections.addConn(current, 0)
	defer current.outboundBuffer.Release()
	// A stale callback may still carry opened=true; pointer equality, not
	// numeric fd existence, is the required ownership test.
	for i := 0; i < 128; i++ {
		if err := stale.ShutdownWrite(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("stale FIN=%v", err)
		}
		if err := loop.wake(stale); err != nil {
			t.Fatal(err)
		}
		if err := loop.close(stale, nil); err != nil {
			t.Fatal(err)
		}
	}
	if loop.connections.getConn(oldFD) != current || current.writeShutdown {
		t.Fatal("stale callback mutated replacement endpoint")
	}
	payload := []byte("new-owner-retains-reused-FD")
	if n, err := current.TryWrite(payload); n != len(payload) || err != nil {
		t.Fatalf("replacement write=%d,%v", n, err)
	}
	if err := current.ShutdownWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(peer)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("replacement payload/FIN=%q,%v", got, err)
	}
	if _, err := peer.Write([]byte("tail")); err != nil {
		t.Fatal(err)
	}
	readShutdownWriteFD(t, oldFD, []byte("tail"))
}

func TestShutdownWriteSyscallFailureDoesNotMarkComplete(t *testing.T) {
	var pipeFD [2]int
	if err := unix.Pipe2(pipeFD[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pipeFD[0])
	defer unix.Close(pipeFD[1])
	_, c := shutdownWriteLoopConn(pipeFD[1])
	defer c.outboundBuffer.Release()
	if err := c.ShutdownWrite(); !errors.Is(err, unix.ENOTSOCK) || c.writeShutdown {
		t.Fatalf("failed shutdown err=%v complete=%t", err, c.writeShutdown)
	}
}
