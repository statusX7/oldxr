//go:build linux

package inbound

import (
	"bytes"
	"context"
	"fmt"
	"io"
	stdnet "net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/bitmask"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/proxy/vmess/encoding"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/owner"
)

type vmessSniffFixture struct {
	client    *encoding.ClientSession
	server    *encoding.ServerSession
	request   *protocol.RequestHeader
	header    []byte
	wire      []byte
	endWire   []byte
	firstWire int
	payload   [][]byte
}

func newVMessSniffFixture(t *testing.T, option bitmask.Byte) *vmessSniffFixture {
	t.Helper()
	id := uuid.New()
	account, err := (&vmess.Account{Id: id.String()}).AsAccount()
	if err != nil {
		t.Fatal(err)
	}
	user := &protocol.MemoryUser{Email: "sniff-compat@example.com", Account: account}
	request := &protocol.RequestHeader{Version: 1, User: user, Command: protocol.RequestCommandTCP,
		Address: net.IPAddress([]byte{127, 0, 0, 1}), Port: 443, Security: protocol.SecurityType_AES128_GCM, Option: option}
	client := encoding.NewClientSession(context.Background(), true, protocol.DefaultIDHash, 0)
	var header, body bytes.Buffer
	if err := client.EncodeRequestHeader(request, &header); err != nil {
		t.Fatal(err)
	}
	w, err := client.EncodeRequestBody(request, &body)
	if err != nil {
		t.Fatal(err)
	}
	f := &vmessSniffFixture{client: client, request: request, header: header.Bytes(),
		payload: [][]byte{[]byte("already-sniffed-plaintext"), bytes.Repeat([]byte("fragment-"), 600), []byte("following-record-nonce")}}
	for i, p := range f.payload {
		if err := w.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(append([]byte(nil), p...))}); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			f.firstWire = body.Len()
		}
	}
	endStart := body.Len()
	if err := w.WriteMultiBuffer(nil); err != nil {
		t.Fatal(err)
	}
	f.wire = body.Bytes()[:endStart]
	f.endWire = body.Bytes()[endStart:]
	validator := vmess.NewTimedUserValidator(protocol.DefaultIDHash)
	t.Cleanup(func() { common.Close(validator) })
	if err := validator.Add(user); err != nil {
		t.Fatal(err)
	}
	history := encoding.NewSessionHistory()
	t.Cleanup(func() { common.Close(history) })
	f.server = encoding.NewServerSession(validator, history)
	f.server.SetAEADForced(true)
	return f
}

func (f *vmessSniffFixture) decode(t *testing.T, r io.Reader) *encoding.OwnerBodyCodec {
	t.Helper()
	reader := &buf.BufferedReader{Reader: buf.NewReader(r)}
	request, err := f.server.DecodeRequestHeader(reader, false)
	if err != nil {
		t.Fatal(err)
	}
	codec, err := f.server.NewOwnerBodyCodec(request, reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := codec.PrepareResponse(&protocol.ResponseHeader{}); err != nil {
		t.Fatal(err)
	}
	return codec
}

func vmessSniffTCPPair(t *testing.T) (*stdnet.TCPConn, *stdnet.TCPConn) {
	t.Helper()
	l, err := stdnet.ListenTCP("tcp4", &stdnet.TCPAddr{IP: stdnet.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client, err := stdnet.DialTCP("tcp4", nil, l.Addr().(*stdnet.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	server, err := l.AcceptTCP()
	if err != nil {
		client.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

type vmessSniffFlow struct {
	up       atomic.Int64
	down     atomic.Int64
	releases atomic.Int32
	closed   chan struct{}
}

func (*vmessSniffFlow) OwnerEligible() bool               { return true }
func (*vmessSniffFlow) Acquire(int) (time.Duration, bool) { return 0, true }
func (f *vmessSniffFlow) AddUplink(n int64)               { f.up.Add(n) }
func (f *vmessSniffFlow) AddDownlink(n int64)             { f.down.Add(n) }
func (f *vmessSniffFlow) Release() {
	if f.releases.Add(1) == 1 {
		close(f.closed)
	}
}

// This crosses the actual header/crypto reader -> session constructor -> gnet
// ownership boundary. A TCP deadline consumes part of the second record during
// sniffing, followed by the rest of that record and a third nonce-bearing record.
func TestOwnerVMessSniffTCPHandoffPreservesRecordSequence(t *testing.T) {
	t.Setenv("XRAYR_SOCKET_OWNER_REACTOR", "gnet")
	base := protocol.RequestOptionChunkStream
	masked := base | protocol.RequestOptionChunkMasking | protocol.RequestOptionGlobalPadding
	for _, option := range []bitmask.Byte{base, masked, masked | protocol.RequestOptionAuthenticatedLength} {
		for _, prefixOnly := range []bool{true, false} {
			t.Run(fmt.Sprintf("options=%d/prefix=%v", option, prefixOnly), func(t *testing.T) {
				f := newVMessSniffFixture(t, option)
				client, inbound := vmessSniffTCPPair(t)
				outbound, target := vmessSniffTCPPair(t)
				deadline := time.Now().Add(5 * time.Second)
				client.SetDeadline(deadline)
				target.SetDeadline(deadline)
				if _, err := client.Write(f.header); err != nil {
					t.Fatal(err)
				}
				codec := f.decode(t, inbound)
				split := 1
				if !prefixOnly {
					split = codec.RequestSizeBytes() + 13
				}
				cut := f.firstWire + split
				if _, err := client.Write(f.wire[:cut]); err != nil {
					t.Fatal(err)
				}
				first, err := codec.ReadMultiBuffer()
				if err != nil {
					t.Fatal(err)
				}
				plain := []byte(first.String())
				buf.ReleaseMulti(first)
				if !bytes.Equal(plain, f.payload[0]) {
					t.Fatal("first sniff payload mismatch")
				}
				inbound.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
				partial, err := codec.ReadMultiBuffer()
				buf.ReleaseMulti(partial)
				if netErr, ok := err.(stdnet.Error); !ok || !netErr.Timeout() {
					t.Fatalf("sniff did not stop at a partial TCP record: %v", err)
				}
				inbound.SetReadDeadline(time.Time{})
				flow := &vmessSniffFlow{closed: make(chan struct{})}
				session := newOwnerVMessSession(codec, &transport.DirectLink{}, flow,
					policy.Timeout{ConnectionIdle: time.Minute, UplinkOnly: time.Minute, DownlinkOnly: time.Minute},
					plain, codec.TakeEncryptedBuffered(), nil, nil)
				if err := owner.AdoptPair(inbound, outbound, session); err != nil {
					t.Fatal(err)
				}
				if _, err := client.Write(f.wire[cut:]); err != nil {
					t.Fatal(err)
				}
				want := bytes.Join(f.payload, nil)
				got := make([]byte, len(want))
				if _, err := io.ReadFull(target, got); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, want) {
					t.Fatal("owner changed record order or payload")
				}
				if _, err := target.Write(got); err != nil {
					t.Fatal(err)
				}
				if _, err := f.client.DecodeResponseHeader(client); err != nil {
					t.Fatal(err)
				}
				body, err := f.client.DecodeResponseBody(f.request, client)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(&buf.BufferedReader{Reader: body}, got); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, want) {
					t.Fatal("response mismatch")
				}
				client.Close()
				target.Close()
				select {
				case <-flow.closed:
				case <-time.After(3 * time.Second):
					t.Fatal("owner did not release closed TCP pair")
				}
				if flow.releases.Load() != 1 || flow.up.Load() != int64(len(want)) || flow.down.Load() != int64(len(want)) {
					t.Fatalf("flow up/down/releases = %d/%d/%d", flow.up.Load(), flow.down.Load(), flow.releases.Load())
				}
			})
		}
	}
}

func TestOwnerVMessSniffReadAheadPreservesRecordSequence(t *testing.T) {
	base := protocol.RequestOptionChunkStream
	masked := base | protocol.RequestOptionChunkMasking | protocol.RequestOptionGlobalPadding
	for _, option := range []bitmask.Byte{base, masked, masked | protocol.RequestOptionAuthenticatedLength} {
		t.Run(fmt.Sprint(option), func(t *testing.T) {
			f := newVMessSniffFixture(t, option)
			codec := f.decode(t, bytes.NewReader(bytes.Join([][]byte{f.header, f.wire}, nil)))
			first, err := codec.ReadMultiBuffer()
			if err != nil {
				t.Fatal(err)
			}
			plain := []byte(first.String())
			buf.ReleaseMulti(first)
			cached := codec.TakeEncryptedBuffered()
			if len(cached) == 0 {
				t.Fatal("fixture did not exercise encrypted read-ahead")
			}
			flow := new(vmessOwnerTestFlow)
			s := newOwnerVMessSession(codec, &transport.DirectLink{}, flow,
				policy.Timeout{ConnectionIdle: time.Minute, UplinkOnly: time.Minute, DownlinkOnly: time.Minute}, plain, cached, nil, nil)
			inbound, outbound := new(vmessOwnerTestConn), new(vmessOwnerTestConn)
			s.OnOpen(owner.Outbound, outbound)
			s.OnOpen(owner.Inbound, inbound)
			defer s.OnClose(owner.Inbound, inbound, nil)
			want := bytes.Join(f.payload, nil)
			if !bytes.Equal(outbound.bytes(), want) || flow.uplink != int64(len(want)) || inbound.closed != 0 || outbound.closed != 0 {
				t.Fatal("sniff plaintext/read-ahead changed order, accounting or connection state")
			}
			if len(s.cachedWire) != 0 || s.wantWire != 0 || len(s.sizePrefix) != 0 || len(s.recordWire) != 0 {
				t.Fatal("read-ahead framing was not drained")
			}
		})
	}
}

func TestOwnerVMessSniffEndPolicyAppliedExactlyOnce(t *testing.T) {
	for _, downlink := range []time.Duration{0, time.Minute} {
		t.Run(downlink.String(), func(t *testing.T) {
			f := newVMessSniffFixture(t, protocol.RequestOptionChunkStream|protocol.RequestOptionChunkMasking)
			codec := f.decode(t, bytes.NewReader(bytes.Join([][]byte{f.header, f.wire, f.endWire}, nil)))
			var plain []byte
			for {
				mb, err := codec.ReadMultiBuffer()
				plain = append(plain, []byte(mb.String())...)
				buf.ReleaseMulti(mb)
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			s := newOwnerVMessSession(codec, &transport.DirectLink{}, new(vmessOwnerTestFlow),
				policy.Timeout{ConnectionIdle: time.Minute, UplinkOnly: time.Minute, DownlinkOnly: downlink}, plain, codec.TakeEncryptedBuffered(), nil, nil)
			inbound, outbound := new(vmessOwnerTestConn), new(vmessOwnerTestConn)
			s.OnOpen(owner.Outbound, outbound)
			s.OnOpen(owner.Inbound, inbound)
			defer s.OnClose(owner.Inbound, inbound, nil)
			wantClosed := 0
			if downlink == 0 {
				wantClosed = 1
			}
			if !s.inboundReadDone || s.requestEndPending || inbound.closed != wantClosed || outbound.closed != wantClosed {
				t.Fatalf("sniff end state/close count = %v/%v/%d/%d", s.inboundReadDone, s.requestEndPending, inbound.closed, outbound.closed)
			}
			if !bytes.Equal(outbound.bytes(), bytes.Join(f.payload, nil)) {
				t.Fatal("termination discarded sniffed plaintext")
			}
		})
	}
}

func TestOwnerVMessPartialSniffEOFCannotBeAccepted(t *testing.T) {
	f := newVMessSniffFixture(t, protocol.RequestOptionChunkStream|protocol.RequestOptionChunkMasking)
	wire := bytes.Join([][]byte{f.header, f.wire[:f.firstWire+3]}, nil)
	codec := f.decode(t, bytes.NewReader(wire))
	first, err := codec.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte(first.String())
	buf.ReleaseMulti(first)
	partial, err := codec.ReadMultiBuffer()
	buf.ReleaseMulti(partial)
	if err == nil {
		t.Fatal("truncated body accepted")
	}
	s := newOwnerVMessSession(codec, &transport.DirectLink{}, new(vmessOwnerTestFlow),
		policy.Timeout{ConnectionIdle: time.Minute, UplinkOnly: time.Minute, DownlinkOnly: time.Minute}, plain, codec.TakeEncryptedBuffered(), nil, nil)
	inbound, outbound := new(vmessOwnerTestConn), new(vmessOwnerTestConn)
	s.OnOpen(owner.Outbound, outbound)
	s.OnOpen(owner.Inbound, inbound)
	defer s.OnClose(owner.Inbound, inbound, nil)
	if s.OnReadClosed(owner.Inbound, inbound) != owner.Close {
		t.Fatal("partial record EOF was treated as a valid half-close")
	}
	if !bytes.Equal(outbound.bytes(), f.payload[0]) {
		t.Fatal("truncated plaintext was forwarded")
	}
}
