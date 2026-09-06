//go:build linux

package owner

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/pawelgaczynski/giouring"
	"golang.org/x/sys/unix"
)

type advancedEOFOrderResult struct {
	received int
	buffered int
}

type advancedEOFDrainSession struct {
	step        int
	pauseAfter  int
	calls       int
	received    int
	readClosed  int
	residualEOF int
	closes      int
	closeErr    error
	marker      int
	order       *[]int
}

func (*advancedEOFDrainSession) OnOpen(Role, Conn) {}
func (s *advancedEOFDrainSession) OnTraffic(_ Role, c Conn) Action {
	s.calls++
	if s.order != nil {
		*s.order = append(*s.order, s.marker)
	}
	if n := c.InboundBuffered(); n > 0 && s.step > 0 {
		if n > s.step {
			n = s.step
		}
		p, err := c.Next(n)
		if err != nil {
			return Close
		}
		s.received += len(p)
	}
	if s.pauseAfter > 0 && s.calls == s.pauseAfter {
		if err := c.SuspendRead(); err != nil {
			return Close
		}
	}
	return None
}
func (*advancedEOFDrainSession) OnWritable(Role, Conn) Action { return None }
func (s *advancedEOFDrainSession) OnReadClosed(_ Role, c Conn) Action {
	s.readClosed++
	s.residualEOF += c.InboundBuffered()
	return None
}
func (s *advancedEOFDrainSession) OnClose(_ Role, _ Conn, err error) {
	s.closes++
	s.closeErr = err
}

// Use the real read queue, callback driver and eventfd without a kernel ring.
// The opposite endpoint retains a simulated cancel completion, keeping failure
// tests short of kernel unregister/close. No descriptor owned elsewhere is used.
func advancedEOFDrainFixture(t *testing.T, size, queueSize int) (*advancedUringOwnerLoop, *advancedUringOwnerSession, *advancedEOFDrainSession) {
	t.Helper()
	wakeFD, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(wakeFD) })
	loop := &advancedUringOwnerLoop{wakeFD: wakeFD, tasks: make(chan advancedUringOwnerTask, queueSize),
		done: make(chan struct{}), sessions: make([]*advancedUringOwnerSession, 3),
		bufferMemory: make([]byte, advancedUringOwnerBufferSize), bufferRing: new(giouring.BufAndRing),
		bufferCount: 1, buffersHeld: 1}
	h := &advancedEOFDrainSession{step: 1}
	s := &advancedUringOwnerSession{id: 1, fds: [2]int{-1, -1}, handler: h}
	for side := range s.endpoint {
		s.endpoint[side].conn = &advancedUringOwnerConn{loop: loop, session: s, side: side}
	}
	s.endpoint[0].readQueue = []advancedUringOwnerReadChunk{{length: size}}
	s.endpoint[0].readBuffered = size
	s.endpoint[0].readEOF = true
	s.endpoint[1].cancelPending = true
	loop.sessions[1] = s
	return loop, s, h
}

func TestAdvancedUringEOFDrainBudgetAndFairness(t *testing.T) {
	count := advancedUringOwnerReadDrainBudget*3 + 7
	loop, s, h := advancedEOFDrainFixture(t, count, 8)
	var order []int
	h.marker, h.order = 1, &order
	other := &advancedEOFDrainSession{marker: 2, order: &order}
	otherSession := &advancedUringOwnerSession{id: 2, fds: [2]int{-1, -1}, handler: other}
	otherConn := &advancedUringOwnerConn{loop: loop, session: otherSession, side: 0}
	otherSession.endpoint[0].conn = otherConn
	loop.sessions[2] = otherSession
	loop.tasks <- advancedUringOwnerTask{kind: advancedUringOwnerTaskWake, conn: otherConn}
	loop.settleRead(s, 0)
	if h.calls != advancedUringOwnerReadDrainBudget || !s.endpoint[0].readDrainQueued || len(loop.tasks) != 2 || h.readClosed != 0 {
		t.Fatal("first bounded drain lost residual data or its continuation")
	}
	loop.drainTasks()
	if h.calls != 2*advancedUringOwnerReadDrainBudget || other.calls != 1 || order[advancedUringOwnerReadDrainBudget] != 2 || len(loop.tasks) != 1 {
		t.Fatal("self continuation monopolized its event cycle or starved peer task")
	}
	loop.drainTasks()
	loop.drainTasks()
	if h.received != count || h.readClosed != 1 || h.residualEOF != 0 || h.closes != 0 || loop.buffersHeld != 0 || s.endpoint[0].readDrainQueued || len(loop.tasks) != 0 {
		t.Fatalf("drain/EOF/recycle mismatch: bytes=%d/%d EOF=%d residual=%d closes=%d held=%d queued=%d", h.received, count, h.readClosed, h.residualEOF, h.closes, loop.buffersHeld, len(loop.tasks))
	}
	loop.settleRead(s, 0)
	if h.readClosed != 1 {
		t.Fatal("EOF delivered more than once")
	}
}

func TestAdvancedUringEOFDrainPauseCancelOrder(t *testing.T) {
	for _, cancelFirst := range []bool{false, true} {
		t.Run(map[bool]string{false: "resume-before-cancel", true: "cancel-before-resume"}[cancelFirst], func(t *testing.T) {
			loop, s, h := advancedEOFDrainFixture(t, 2*advancedUringOwnerReadDrainBudget+3, 8)
			h.pauseAfter = 1
			s.endpoint[0].cancelPending = true
			loop.settleRead(s, 0)
			if h.received != 1 || !s.endpoint[0].readPaused || h.readClosed != 0 || len(loop.tasks) != 0 {
				t.Fatal("pause did not retain EOF and remaining input")
			}
			if cancelFirst {
				loop.handleRecvCancel(s, 0, 0)
				if h.calls != 1 || h.readClosed != 0 {
					t.Fatal("cancel bypassed read pause")
				}
			}
			h.pauseAfter = 0
			c := s.endpoint[0].conn
			if err := c.ResumeRead(); err != nil {
				t.Fatal(err)
			}
			if err := c.Wake(nil); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 4 && len(loop.tasks) > 0; i++ {
				loop.drainTasks()
			}
			if !cancelFirst {
				loop.handleRecvCancel(s, 0, 0)
			}
			if h.readClosed != 1 || h.residualEOF != 0 || h.received != 2*advancedUringOwnerReadDrainBudget+3 || s.endpoint[0].readArmed || h.closes != 0 {
				t.Fatal("resume/cancel lost bytes, duplicated EOF or rearmed a finished read")
			}
		})
	}
}

func TestAdvancedUringEOFDrainFailsClosedWithoutProgressOrWake(t *testing.T) {
	for _, kind := range []string{"no-progress", "queue-full", "wake-error"} {
		t.Run(kind, func(t *testing.T) {
			loop, s, h := advancedEOFDrainFixture(t, advancedUringOwnerReadDrainBudget+2, 1)
			want := "read callback made no progress"
			switch kind {
			case "no-progress":
				h.step = 0
			case "queue-full":
				loop.tasks <- advancedUringOwnerTask{}
				want = "read continuation queue is full"
			case "wake-error":
				loop.wakeFD = -1
				want = "eventfd write"
			}
			loop.settleRead(s, 0)
			if h.closes != 1 || h.closeErr == nil || !strings.Contains(h.closeErr.Error(), want) || !s.closing || h.readClosed != 0 || loop.buffersHeld != 0 {
				t.Fatalf("failure was not terminal/bounded: close=%d err=%v closing=%t EOF=%d held=%d", h.closes, h.closeErr, s.closing, h.readClosed, loop.buffersHeld)
			}
			calls := h.calls
			loop.drainTasks()
			loop.settleRead(s, 0)
			if h.calls != calls || h.closes != 1 || len(loop.tasks) != 0 {
				t.Fatal("closed session continued spinning callbacks or queue items")
			}
		})
	}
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
	testAdvancedUringEOFReadTCP(t, 1)
}

func TestAdvancedUringEOFContinuesAfterBudget(t *testing.T) {
	// 350 single-byte callbacks require multiple real eventfd continuation
	// cycles, unlike the smaller BEFORE fixture or the manually driven model.
	testAdvancedUringEOFReadTCP(t, 10)
}

func testAdvancedUringEOFReadTCP(t *testing.T, copies int) {
	t.Helper()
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
	payload := bytes.Repeat([]byte("all-buffered-input-must-precede-EOF"), copies)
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
