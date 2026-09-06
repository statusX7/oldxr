//go:build linux

package inbound

import (
	"bytes"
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
