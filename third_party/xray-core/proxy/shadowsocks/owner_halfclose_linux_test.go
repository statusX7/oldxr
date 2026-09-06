//go:build linux

package shadowsocks

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	stdnet "net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/owner"
)

func ssHalfCloseTCPPair(t *testing.T) (*stdnet.TCPConn, *stdnet.TCPConn) {
	t.Helper()
	listener, err := stdnet.ListenTCP("tcp4", &stdnet.TCPAddr{IP: stdnet.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := stdnet.DialTCP("tcp4", nil, listener.Addr().(*stdnet.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	server, err := listener.AcceptTCP()
	if err != nil {
		client.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

type ssHalfCloseFlow struct {
	up, down atomic.Int64
	releases atomic.Int32
	closed   chan struct{}
}

func (*ssHalfCloseFlow) OwnerEligible() bool               { return true }
func (*ssHalfCloseFlow) Acquire(int) (time.Duration, bool) { return 0, true }
func (f *ssHalfCloseFlow) AddUplink(n int64)               { f.up.Add(n) }
func (f *ssHalfCloseFlow) AddDownlink(n int64)             { f.down.Add(n) }
func (f *ssHalfCloseFlow) Release() {
	if f.releases.Add(1) == 1 {
		close(f.closed)
	}
}

type ssHalfCloseBackendSession struct {
	owner.Session
	opened chan string
}

func (s *ssHalfCloseBackendSession) OnOpen(role owner.Role, conn owner.Conn) {
	s.opened <- fmt.Sprintf("%T", conn)
	s.Session.OnOpen(role, conn)
}

func TestOwnerSSHalfCloseTransfersTailTCP(t *testing.T) {
	for _, backend := range []string{"gnet", "uring-advanced"} {
		t.Run(backend, func(t *testing.T) {
			t.Setenv("XRAYR_SOCKET_OWNER_REACTOR", backend)
			clientUser := &protocol.MemoryUser{Email: "half-close@example.invalid", Account: ssCompatAccount(t)}
			validator := new(Validator)
			if err := validator.Add(&protocol.MemoryUser{Email: clientUser.Email, Account: ssCompatAccount(t)}); err != nil {
				t.Fatal(err)
			}
			client, inbound := ssHalfCloseTCPPair(t)
			outbound, target := ssHalfCloseTCPPair(t)
			deadline := time.Now().Add(3 * time.Second)
			if err := client.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if err := target.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			request := &protocol.RequestHeader{Version: Version, User: clientUser, Command: protocol.RequestCommandTCP,
				Address: net.IPAddress([]byte{127, 0, 0, 1}), Port: 443}
			writer, err := WriteTCPRequest(request, client)
			if err != nil {
				t.Fatal(err)
			}
			decoded, reader, err := readOwnerTCPSession(validator, inbound)
			if err != nil {
				t.Fatal(err)
			}
			flow := &ssHalfCloseFlow{closed: make(chan struct{})}
			session := newOwnerSSSession(reader, decoded, &transport.DirectLink{}, flow,
				policy.Timeout{ConnectionIdle: time.Minute, UplinkOnly: time.Minute, DownlinkOnly: time.Minute}, nil, nil, nil)
			observed := &ssHalfCloseBackendSession{Session: session, opened: make(chan string, 2)}
			if err := owner.AdoptPair(inbound, outbound, observed); err != nil {
				if backend == "uring-advanced" && (errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES)) {
					t.Skipf("advanced io_uring unavailable: %v", err)
				}
				t.Fatal(err)
			}
			t.Cleanup(func() {
				client.Close()
				target.Close()
				select {
				case <-flow.closed:
				case <-time.After(2 * time.Second):
					t.Error("closed TCP pair did not release its flow")
				}
			})
			wantType := "*gnet.conn"
			if backend == "uring-advanced" {
				wantType = "*owner.advancedUringOwnerConn"
			}
			for side := 0; side < 2; side++ {
				select {
				case gotType := <-observed.opened:
					if gotType != wantType {
						t.Fatalf("backend=%s got=%s want=%s", backend, gotType, wantType)
					}
				case <-time.After(time.Second):
					t.Fatal("missing owner enrollment")
				}
			}
			t.Logf("actual backend: %s, both endpoints", wantType)
			requestPayload := bytes.Repeat([]byte("request-final-record-"), 300)
			if err := writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(append([]byte(nil), requestPayload...))}); err != nil {
				t.Fatal(err)
			}
			if err := client.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(target)
			if err != nil || !bytes.Equal(got, requestPayload) {
				t.Fatalf("target request/EOF: bytes=%d want=%d err=%v", len(got), len(requestPayload), err)
			}
			response := bytes.Repeat([]byte("response-after-FIN-"), 1024)
			if _, err := target.Write(response); err != nil {
				t.Fatal(err)
			}
			if err := target.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			body, err := ReadTCPResponse(clientUser, client)
			if err != nil {
				t.Fatal(err)
			}
			got, err = io.ReadAll(&buf.BufferedReader{Reader: body})
			if err != nil || !bytes.Equal(got, response) {
				t.Fatalf("authenticated response tail/EOF: bytes=%d want=%d err=%v", len(got), len(response), err)
			}
			select {
			case <-flow.closed:
			case <-time.After(2 * time.Second):
				t.Fatal("completed half-close did not release the pair")
			}
			if flow.up.Load() != int64(len(requestPayload)) || flow.down.Load() != int64(len(response)) || flow.releases.Load() != 1 {
				t.Fatalf("flow up/down/releases=%d/%d/%d", flow.up.Load(), flow.down.Load(), flow.releases.Load())
			}
		})
	}
}
