//go:build linux

package inbound

import (
	"bytes"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/owner"
)

// The reactor may observe TCP EOF after an async send unpauses the source but
// before the queued wake drains the protocol's private encrypted cache.
func TestOwnerVMessHalfCloseEOFBeforeProtocolWake(t *testing.T) {
	for _, quotaWait := range []bool{false, true} {
		t.Run(map[bool]string{false: "resumed-before-wake", true: "quota-still-pending"}[quotaWait], func(t *testing.T) {
			f := newVMessSniffFixture(t, protocol.RequestOptionChunkStream|protocol.RequestOptionChunkMasking|protocol.RequestOptionAuthenticatedLength)
			codec := f.decode(t, bytes.NewReader(f.header))
			flow := new(vmessOwnerTestFlow)
			s := newOwnerVMessSession(codec, &transport.DirectLink{}, flow,
				policy.Timeout{ConnectionIdle: time.Minute, UplinkOnly: time.Minute, DownlinkOnly: time.Minute}, nil, codec.TakeEncryptedBuffered(), nil, nil)
			in := &vmessOwnerTestConn{input: append([]byte(nil), f.wire...)}
			out := &vmessOwnerTestConn{tryLimit: 1}
			s.OnOpen(owner.Outbound, out)
			s.OnOpen(owner.Inbound, in)
			defer s.idle.Stop()
			if len(s.cachedWire) == 0 || len(s.pendingUpload) == 0 || !s.uploadPaused {
				t.Fatal("fixture did not retain encrypted records behind a pending first write")
			}
			if quotaWait {
				s.uploadWaiting.Store(true)
			} else {
				out.tryLimit = 0
				if s.OnWritable(owner.Outbound, out) != owner.None || s.uploadPaused || len(s.cachedWire) == 0 || in.delivered == 0 {
					t.Fatal("fixture did not pause the scheduled protocol wake")
				}
			}
			if s.OnReadClosed(owner.Inbound, in) != owner.None {
				t.Fatalf("physical EOF discarded valid cached records: delivered=%d remaining=%d", flow.uplink, len(s.cachedWire))
			}
			if quotaWait {
				if out.shutdownCalls != 0 || s.inboundReadDone {
					t.Fatal("EOF bypassed pending authentication/quota work")
				}
				s.uploadWaiting.Store(false)
				out.tryLimit = 0
			}
			// Deliver the already queued wake, also exercising a harmless late
			// wake if the EOF callback managed to drain the remaining records.
			if s.OnTraffic(owner.Inbound, in) != owner.None {
				t.Fatal("queued wake closed the still-readable response direction")
			}
			want := bytes.Join(f.payload, nil)
			if !bytes.Equal(out.bytes(), want) || flow.uplink != int64(len(want)) || !s.inboundReadDone || out.shutdownCalls != 1 {
				t.Fatalf("request tail/FIN: bytes=%d/%d accounted=%d readDone=%t FINs=%d", len(out.bytes()), len(want), flow.uplink, s.inboundReadDone, out.shutdownCalls)
			}
			s.OnClose(owner.Inbound, in, nil)
			s.OnClose(owner.Outbound, out, nil)
			if flow.released != 1 {
				t.Fatalf("release count=%d", flow.released)
			}
		})
	}
}

func TestOwnerVMessHalfCloseRejectsCachedTruncation(t *testing.T) {
	for _, kind := range []string{"prefix", "body"} {
		t.Run(kind, func(t *testing.T) {
			f := newVMessSniffFixture(t, protocol.RequestOptionChunkStream|protocol.RequestOptionChunkMasking|protocol.RequestOptionAuthenticatedLength)
			codec := f.decode(t, bytes.NewReader(f.header))
			cut := len(f.wire) - 1
			if kind == "prefix" {
				cut = f.firstWire + 1
			}
			flow := new(vmessOwnerTestFlow)
			s := newOwnerVMessSession(codec, &transport.DirectLink{}, flow,
				policy.Timeout{ConnectionIdle: time.Minute, DownlinkOnly: time.Minute}, nil, nil, nil, nil)
			in := &vmessOwnerTestConn{input: append([]byte(nil), f.wire[:cut]...)}
			out := &vmessOwnerTestConn{tryLimit: 1}
			s.OnOpen(owner.Outbound, out)
			s.OnOpen(owner.Inbound, in)
			defer s.OnClose(owner.Inbound, in, nil)
			if len(s.cachedWire) == 0 || !s.uploadPaused {
				t.Fatal("missing cached truncation fixture")
			}
			if s.OnReadClosed(owner.Inbound, in) != owner.None || out.shutdownCalls != 0 {
				t.Fatal("EOF was classified before queued ciphertext was parsed")
			}
			out.tryLimit = 0
			if s.OnWritable(owner.Outbound, out) != owner.Close || out.shutdownCalls != 0 || s.inboundReadDone {
				t.Fatal("truncated cached record was accepted as clean input EOF")
			}
			if flow.uplink != int64(len(out.bytes())) {
				t.Fatal("failed tail corrupted successful-byte accounting")
			}
		})
	}
}

func TestOwnerVMessHalfCloseWakeFailureAndSingleFlight(t *testing.T) {
	for _, cached := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "private-cache"}[cached], func(t *testing.T) {
			in := &vmessOwnerTestConn{wakeError: io.ErrClosedPipe}
			s := &ownerVMessSession{inbound: in, outbound: new(vmessOwnerTestConn), uploadPaused: true}
			if cached {
				s.cachedWire = []byte("unparsed-wire")
			}
			if s.OnWritable(owner.Outbound, s.outbound) != owner.Close || s.uploadWakePending {
				t.Fatal("failed wake left a live session waiting indefinitely")
			}
		})
	}
	in, out := new(vmessOwnerTestConn), new(vmessOwnerTestConn)
	s := &ownerVMessSession{inbound: in, outbound: out, uploadPaused: true, cachedWire: []byte("private-wire")}
	if !s.resumeUpload() || !s.uploadWakePending || in.delivered != 1 {
		t.Fatal("initial protocol wake was not queued")
	}
	for i := 0; i < 8; i++ {
		s.uploadPaused = true
		if !s.resumeUpload() || in.delivered != 1 {
			t.Fatal("one pending private wake became multiple queue items")
		}
	}
	// The real backend calls this on the owner after the queued OnTraffic,
	// not merely when an unrelated I/O event happened to invoke OnTraffic.
	if s.uploadWakeCallback(nil, nil) != nil || s.uploadWakePending {
		t.Fatal("completed wake did not release its single-flight latch")
	}
	s.uploadPaused = true
	if !s.resumeUpload() || in.delivered != 2 {
		t.Fatal("a subsequent pending record lost its next wake")
	}
}

func TestOwnerVMessHalfCloseCleanEOFBeginsPolicyBeforePendingWrite(t *testing.T) {
	codec, _, _ := newVMessOwnerCodecForResponseTest(t)
	in, out := new(vmessOwnerTestConn), new(vmessOwnerTestConn)
	s := &ownerVMessSession{codec: codec, flow: new(vmessOwnerTestFlow), inbound: in, outbound: out,
		pendingUpload: []byte("quota-held-plaintext"), uploadPaused: true,
		timeouts: policy.Timeout{ConnectionIdle: time.Hour, DownlinkOnly: time.Minute}}
	s.uploadWaiting.Store(true)
	s.idle.Start(time.Hour, s.expire)
	defer s.OnClose(owner.Inbound, in, nil)
	if s.OnReadClosed(owner.Inbound, in) != owner.None || !s.inboundReadDone || s.uploadWriteDone || out.shutdownCalls != 0 {
		t.Fatal("clean input EOF and pending output FIN eligibility were conflated")
	}
	s.uploadWaiting.Store(false)
	if s.OnTraffic(owner.Inbound, in) != owner.None || out.shutdownCalls != 1 {
		t.Fatal("cleared quota failed to drain and half-close")
	}
}
