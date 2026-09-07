//go:build linux

package shadowsocks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/owner"
	"golang.org/x/sys/unix"
)

type shutdownProtocolFlow struct {
	mu                     sync.Mutex
	requested              bool
	callbacks              []func() error
	up, down, afterRelease atomic.Int64
	released               atomic.Bool
	releases               atomic.Int64
	failFirst              atomic.Bool
	transientFailures      atomic.Int64
	closed                 chan struct{}
	started                chan struct{}
}

func TestOwnerSSAbortedPartialEnrollmentRejectsAllCallbacks(t *testing.T) {
	f := newShutdownProtocolFlow(false)
	a := owner.NewAdoption(f)
	if !a.Open(func() error { return errors.New("synthetic persistent close failure") }) {
		t.Fatal("first endpoint not published")
	}
	s := &ownerSSSession{flow: f, adoption: a}
	if err := a.Abort(); err == nil {
		t.Fatal("persistent failure disappeared")
	}
	if f.releases.Load() != 0 {
		t.Fatal("flow released before OnClose")
	}
	for _, role := range []owner.Role{owner.Outbound, owner.Inbound} {
		if s.OnTraffic(role, nil) != owner.Close || s.OnWritable(role, nil) != owner.Close || s.OnReadClosed(role, nil) != owner.Close {
			t.Fatal("aborted endpoint processed protocol")
		}
	}
	if f.up.Load() != 0 || f.down.Load() != 0 {
		t.Fatal("aborted endpoint charged traffic")
	}
	s.OnClose(owner.Outbound, nil, nil)
	s.OnClose(owner.Inbound, nil, nil)
	if f.releases.Load() != 1 {
		t.Fatal("OnClose did not release exactly once")
	}
}

func newShutdownProtocolFlow(fail bool) *shutdownProtocolFlow {
	f := &shutdownProtocolFlow{closed: make(chan struct{}), started: make(chan struct{})}
	f.failFirst.Store(fail)
	return f
}
func (*shutdownProtocolFlow) OwnerEligible() bool                 { return true }
func (f *shutdownProtocolFlow) Acquire(int) (time.Duration, bool) { return 0, !f.released.Load() }
func (f *shutdownProtocolFlow) AddUplink(n int64) {
	if f.released.Load() {
		f.afterRelease.Add(1)
	}
	f.up.Add(n)
}
func (f *shutdownProtocolFlow) AddDownlink(n int64) {
	if f.released.Load() {
		f.afterRelease.Add(1)
	}
	f.down.Add(n)
}
func (f *shutdownProtocolFlow) Release() {
	if f.releases.Add(1) == 1 {
		f.released.Store(true)
		close(f.closed)
	}
}
func (f *shutdownProtocolFlow) OnShutdown(closeFn func() error) {
	callback := func() error {
		if f.failFirst.CompareAndSwap(true, false) {
			f.transientFailures.Add(1)
			return errors.New("synthetic queue full")
		}
		return closeFn()
	}
	f.mu.Lock()
	f.callbacks = append(f.callbacks, callback)
	requested := f.requested
	f.mu.Unlock()
	if requested {
		_ = callback()
	}
}
func (f *shutdownProtocolFlow) shutdown(ctx context.Context) error {
	f.mu.Lock()
	f.requested = true
	f.mu.Unlock()
	close(f.started)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		f.mu.Lock()
		callbacks := append([]func() error(nil), f.callbacks...)
		f.mu.Unlock()
		for _, callback := range callbacks {
			_ = callback()
		}
		select {
		case <-f.closed:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

type shutdownProtocolSession struct {
	owner.Session
	gateRole         owner.Role
	gate             bool
	entered, proceed chan struct{}
	opened           chan string
}

func (s *shutdownProtocolSession) OwnerOpenAllowed() bool {
	if guard, ok := s.Session.(interface{ OwnerOpenAllowed() bool }); ok {
		return guard.OwnerOpenAllowed()
	}
	return true
}
func (s *shutdownProtocolSession) OnOpen(role owner.Role, conn owner.Conn) {
	if s.gate && role == s.gateRole {
		close(s.entered)
		<-s.proceed
	}
	s.Session.OnOpen(role, conn)
	s.opened <- fmt.Sprintf("%T", conn)
}
func TestOwnerSSShutdownRealTCPEnrollment(t *testing.T) {
	for _, backend := range []string{"gnet", "uring-advanced"} {
		for _, mode := range []string{"before-open", "between-open", "active-payload", "transient-close"} {
			t.Run(backend+"/"+mode, func(t *testing.T) {
				t.Setenv("XRAYR_SOCKET_OWNER_REACTOR", backend)

				clientUser := &protocol.MemoryUser{Email: "shutdown@example.invalid", Account: ssCompatAccount(t)}
				validator := new(Validator)
				if err := validator.Add(&protocol.MemoryUser{Email: clientUser.Email, Account: ssCompatAccount(t)}); err != nil {
					t.Fatal(err)
				}
				client, inbound := ssHalfCloseTCPPair(t)
				outbound, target := ssHalfCloseTCPPair(t)
				if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if err := target.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				request := &protocol.RequestHeader{Version: Version, User: clientUser, Command: protocol.RequestCommandTCP, Address: net.IPAddress([]byte{127, 0, 0, 1}), Port: 443}
				writer, err := WriteTCPRequest(request, client)
				if err != nil {
					t.Fatal(err)
				}
				decoded, reader, err := readOwnerTCPSession(validator, inbound)
				if err != nil {
					t.Fatal(err)
				}
				flow := newShutdownProtocolFlow(mode == "transient-close")
				session := newOwnerSSSession(reader, decoded, &transport.DirectLink{}, flow, policy.Timeout{ConnectionIdle: time.Minute, UplinkOnly: time.Minute, DownlinkOnly: time.Minute}, nil, nil, nil)
				send := func() []byte {
					p := bytes.Repeat([]byte("shutdown-authenticated-record-"), 300)
					if err := writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(append([]byte(nil), p...))}); err != nil {
						t.Fatal(err)
					}
					return p
				}

				observed := &shutdownProtocolSession{Session: session, entered: make(chan struct{}), proceed: make(chan struct{}), opened: make(chan string, 2)}
				if mode == "before-open" {
					observed.gate = true
					observed.gateRole = owner.Outbound
				}
				if mode == "between-open" {
					observed.gate = true
					observed.gateRole = owner.Inbound
				}
				var gateOnce sync.Once
				releaseGate := func() { gateOnce.Do(func() { close(observed.proceed) }) }
				t.Cleanup(releaseGate)
				adopted := make(chan error, 1)
				go func() { adopted <- owner.AdoptPair(inbound, outbound, observed) }()
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				var adoptErr error
				alreadyAdopted := false
				if observed.gate {
					select {
					case <-observed.entered:
					case adoptErr = <-adopted:
						alreadyAdopted = true
					case <-ctx.Done():
						t.Fatal("owner enrollment blocked before gate")
					}
				} else {
					select {
					case adoptErr = <-adopted:
						alreadyAdopted = true
					case <-ctx.Done():
						t.Fatal("enrollment blocked")
					}
				}
				if adoptErr != nil {
					if backend == "uring-advanced" && (errors.Is(adoptErr, unix.ENOSYS) || errors.Is(adoptErr, unix.EINVAL) || errors.Is(adoptErr, unix.EPERM) || errors.Is(adoptErr, unix.EACCES)) {
						t.Skipf("advanced unavailable: %v", adoptErr)
					}
					t.Fatal(adoptErr)
				}
				var acceptedUp int64
				if !observed.gate {
					want := send()
					got := make([]byte, len(want))
					if _, err := io.ReadFull(target, got); err != nil || !bytes.Equal(got, want) {
						t.Fatalf("authenticated payload bytes=%d err=%v", len(got), err)
					}
					// Peer receipt can precede the io_uring completion callback.
					// Assert the final count after shutdown, never before that barrier.
					acceptedUp = int64(len(want))
				}
				shutdown := make(chan error, 1)
				go func() { shutdown <- flow.shutdown(ctx) }()
				<-flow.started
				releaseGate()
				if !alreadyAdopted {
					select {
					case err := <-adopted:
						if err != nil {
							t.Fatal(err)
						}
					case <-ctx.Done():
						t.Fatal("adoption never finished")
					}
				}
				if err := <-shutdown; err != nil {
					t.Fatalf("shutdown: %v", err)
				}
				if flow.releases.Load() != 1 {
					t.Fatal("flow not released once")
				}
				if flow.up.Load() != acceptedUp {
					t.Fatalf("final accounted upload=%d want=%d", flow.up.Load(), acceptedUp)
				}
				if mode == "transient-close" && flow.transientFailures.Load() != 1 {
					t.Fatal("close failure was not injected")
				}
				wantType := "*gnet.conn"
				if backend == "uring-advanced" {
					wantType = "*owner.advancedUringOwnerConn"
				}
				for side := 0; side < 2; side++ {
					select {
					case got := <-observed.opened:
						if got != wantType {
							t.Fatalf("backend %s", got)
						}
					case <-ctx.Done():
						t.Fatal("missing opened endpoint")
					}
				}
				_ = inbound.Close()
				_ = outbound.Close()
				beforeUp, beforeDown := flow.up.Load(), flow.down.Load()
				_ = client.Close()
				_ = target.Close()
				time.Sleep(20 * time.Millisecond)
				if flow.up.Load() != beforeUp || flow.down.Load() != beforeDown || flow.afterRelease.Load() != 0 {
					t.Fatal("accounting changed after shutdown")
				}
				t.Logf("backend=%s mode=%s releases=1 up=%d down=%d late=0", wantType, mode, beforeUp, beforeDown)
			})
		}
	}
}
