//go:build linux

package inbound

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/owner"
)

type vmessHalfCloseBackendSession struct {
	owner.Session
	opened chan string
}

func (s *vmessHalfCloseBackendSession) OnOpen(role owner.Role, conn owner.Conn) {
	s.opened <- fmt.Sprintf("%T", conn)
	s.Session.OnOpen(role, conn)
}

// Exercise authenticated framing and real TCP FIN, not a raw relay stand-in.
// A target that waits for request EOF must still be able to send its response.
func TestOwnerVMessHalfCloseTransfersTailTCP(t *testing.T) {
	for _, backend := range []string{"gnet", "uring-advanced"} {
		for _, protocolEnd := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/protocol-end=%t", backend, protocolEnd), func(t *testing.T) {
				t.Setenv("XRAYR_SOCKET_OWNER_REACTOR", backend)
				f := newVMessSniffFixture(t, protocol.RequestOptionChunkStream|protocol.RequestOptionChunkMasking|protocol.RequestOptionAuthenticatedLength)
				client, inbound := vmessSniffTCPPair(t)
				outbound, target := vmessSniffTCPPair(t)
				deadline := time.Now().Add(3 * time.Second)
				if err := client.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				if err := target.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				if _, err := client.Write(f.header); err != nil {
					t.Fatal(err)
				}
				codec := f.decode(t, inbound)
				flow := &vmessSniffFlow{closed: make(chan struct{})}
				session := newOwnerVMessSession(codec, &transport.DirectLink{}, flow,
					policy.Timeout{ConnectionIdle: time.Minute, UplinkOnly: time.Minute, DownlinkOnly: time.Minute}, nil, codec.TakeEncryptedBuffered(), nil, nil)
				observed := &vmessHalfCloseBackendSession{Session: session, opened: make(chan string, 2)}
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
				if _, err := client.Write(f.wire); err != nil {
					t.Fatal(err)
				}
				if protocolEnd {
					if _, err := client.Write(f.endWire); err != nil {
						t.Fatal(err)
					}
				} else if err := client.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				want := bytes.Join(f.payload, nil)
				got, err := io.ReadAll(target)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("target request/EOF: bytes=%d want=%d err=%v", len(got), len(want), err)
				}
				response := bytes.Repeat([]byte("authenticated-response-after-request-FIN-"), 1024)
				if _, err := target.Write(response); err != nil {
					t.Fatal(err)
				}
				if err := target.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				if _, err := f.client.DecodeResponseHeader(client); err != nil {
					t.Fatal(err)
				}
				body, err := f.client.DecodeResponseBody(f.request, client)
				if err != nil {
					t.Fatal(err)
				}
				got, err = io.ReadAll(&buf.BufferedReader{Reader: body})
				if err != nil || !bytes.Equal(got, response) {
					t.Fatalf("response tail: bytes=%d want=%d err=%v", len(got), len(response), err)
				}
				if trailing, err := io.ReadAll(client); err != nil || len(trailing) != 0 {
					t.Fatalf("TCP EOF after authenticated termination: bytes=%d err=%v", len(trailing), err)
				}
				select {
				case <-flow.closed:
				case <-time.After(2 * time.Second):
					t.Fatal("completed half-close did not release the pair")
				}
				if flow.up.Load() != int64(len(want)) || flow.down.Load() != int64(len(response)) || flow.releases.Load() != 1 {
					t.Fatalf("flow up/down/releases=%d/%d/%d", flow.up.Load(), flow.down.Load(), flow.releases.Load())
				}
			})
		}
	}
}
