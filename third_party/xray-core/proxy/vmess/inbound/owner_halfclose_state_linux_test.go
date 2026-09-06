//go:build linux

package inbound

import (
	"bytes"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport/internet/owner"
)

func TestOwnerVMessHalfCloseWaitsForPendingUpload(t *testing.T) {
	for _, quotaWait := range []bool{false, true} {
		t.Run(map[bool]string{false: "partial-write", true: "quota-wake"}[quotaWait], func(t *testing.T) {
			codec, client, request := newVMessOwnerCodecForResponseTest(t)
			flow := new(vmessOwnerTestFlow)
			s := &ownerVMessSession{codec: codec, flow: flow,
				timeouts: policy.Timeout{ConnectionIdle: time.Minute, UplinkOnly: time.Minute, DownlinkOnly: time.Minute}}
			in, out := new(vmessOwnerTestConn), &vmessOwnerTestConn{tryLimit: 3}
			s.OnOpen(owner.Outbound, out)
			s.OnOpen(owner.Inbound, in)
			defer s.idle.Stop()
			payload := []byte("last-request-payload-before-FIN")
			if !s.writeUpload(payload) || len(s.pendingUpload) == 0 {
				t.Fatal("fixture did not produce partial upload")
			}
			if quotaWait {
				// Deterministically hold the state released by the quota timer;
				// there is no wall-clock wait or data-racing fake timer here.
				s.uploadWaiting.Store(true)
			}
			if a := s.OnReadClosed(owner.Inbound, in); a != owner.None {
				t.Fatalf("first EOF with pending upload: %v", a)
			}
			if a := s.OnReadClosed(owner.Outbound, out); a != owner.None {
				t.Fatalf("second EOF discarded pending upload: %v", a)
			}
			if out.shutdowns != 0 || s.uploadWriteDone || in.shutdowns != 1 || !s.downloadWriteDone {
				t.Fatal("write-half state did not distinguish drained response from pending request")
			}
			if quotaWait {
				if a := s.OnWritable(owner.Outbound, out); a != owner.None || flow.uplink != 3 || out.shutdowns != 0 {
					t.Fatal("writable callback bypassed outstanding quota reservation")
				}
				s.uploadWaiting.Store(false)
			}
			out.tryLimit = 0
			// Quota wake enters OnTraffic; ordinary socket completion enters
			// OnWritable. Both must re-evaluate FIN after draining all bytes.
			var action owner.Action
			if quotaWait {
				action = s.OnTraffic(owner.Inbound, in)
			} else {
				action = s.OnWritable(owner.Outbound, out)
			}
			if action != owner.Close || out.shutdowns != 1 || !s.uploadWriteDone || len(s.pendingUpload) != 0 {
				t.Fatal("fully drained pair was not closed exactly after its final write")
			}
			if !bytes.Equal(out.bytes(), payload) || flow.uplink != int64(len(payload)) {
				t.Fatal("partial request bytes/accounting changed at half-close")
			}
			response := bytes.NewReader(in.bytes())
			if _, err := client.DecodeResponseHeader(response); err != nil {
				t.Fatal(err)
			}
			body, err := client.DecodeResponseBody(request, response)
			if err != nil {
				t.Fatal(err)
			}
			mb, err := body.ReadMultiBuffer()
			defer buf.ReleaseMulti(mb)
			if err != io.EOF || !mb.IsEmpty() {
				t.Fatalf("authenticated response termination: %v", err)
			}
			if s.finishWrites(owner.None) != owner.Close || out.shutdowns != 1 || in.shutdowns != 1 || out.shutdownCalls != 1 || in.shutdownCalls != 1 {
				t.Fatal("duplicate completion re-sent FIN")
			}
			s.OnClose(owner.Inbound, in, nil)
			s.OnClose(owner.Outbound, out, nil)
			if flow.released != 1 || s.OnWritable(owner.Outbound, out) != owner.Close {
				t.Fatal("closed pair retained flow or accepted a late callback")
			}
		})
	}
}

func TestOwnerVMessHalfCloseLateOutboundEnrollment(t *testing.T) {
	for _, failShutdown := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "shutdown-error"}[failShutdown], func(t *testing.T) {
			flow := new(vmessOwnerTestFlow)
			payload := []byte("request-before-owner-enrollment")
			s := &ownerVMessSession{flow: flow, pendingUpload: append([]byte(nil), payload...),
				timeouts: policy.Timeout{ConnectionIdle: time.Minute, DownlinkOnly: time.Minute}}
			in, out := new(vmessOwnerTestConn), new(vmessOwnerTestConn)
			if failShutdown {
				out.shutdownError = io.ErrClosedPipe
			}
			s.OnOpen(owner.Inbound, in)
			defer s.idle.Stop()
			if s.OnReadClosed(owner.Inbound, in) != owner.None || s.uploadWriteDone {
				t.Fatal("absent outbound marked as half-closed")
			}
			s.OnOpen(owner.Outbound, out)
			if !bytes.Equal(out.bytes(), payload) || flow.uplink != int64(len(payload)) {
				t.Fatal("late enrollment failed to drain pending request")
			}
			if failShutdown {
				if out.closed != 1 || s.uploadWriteDone || out.shutdowns != 0 {
					t.Fatal("failed shutdown was silently treated as successful FIN")
				}
			} else if !s.uploadWriteDone || out.shutdowns != 1 || out.closed != 0 {
				t.Fatal("late enrollment did not propagate the pending FIN")
			}
			s.OnClose(owner.Outbound, out, nil)
			s.OnClose(owner.Inbound, in, nil)
			if flow.released != 1 {
				t.Fatalf("flow releases=%d", flow.released)
			}
		})
	}
}

// Exercise cancellation and arbitrary interleavings of pending/quota state.
// Full protocol/tag correctness is covered by the real TCP companion test.
func FuzzOwnerVMessHalfCloseDrainState(f *testing.F) {
	for bit := uint(0); bit < 16; bit++ {
		f.Add(uint32(1)<<bit, false)
		f.Add(uint32(1)<<bit, true)
	}
	f.Add(uint32(1|512), false)
	for _, mask := range []uint32{0, 1, 3, 15, 255, 65535, 0xffffffff} {
		f.Add(mask, false)
		f.Add(mask, true)
	}
	f.Fuzz(func(t *testing.T, mask uint32, cancel bool) {
		in, out := new(vmessOwnerTestConn), new(vmessOwnerTestConn)
		flow := new(vmessOwnerTestFlow)
		s := &ownerVMessSession{inbound: in, outbound: out, flow: flow,
			inboundReadDone: true, outboundReadDone: true, outboundEOF: true, responseEnded: true}
		// Each bit represents independent work which forbids graceful pair close.
		if mask&1 != 0 {
			s.pendingUpload = []byte{1}
		}
		if mask&2 != 0 {
			s.uploadWaiting.Store(true)
		}
		if mask&4 != 0 {
			s.uploadReserved = true
		}
		if mask&8 != 0 {
			s.uploadPaused = true
		}
		if mask&16 != 0 {
			s.sizePrefix = []byte{1}
		}
		if mask&32 != 0 {
			s.wantWire = 1
		}
		if mask&64 != 0 {
			s.recordWire = []byte{1}
		}
		if mask&128 != 0 {
			s.cachedWire = []byte{1}
		}
		if mask&256 != 0 {
			s.requestEndPending = true
		}
		if mask&512 != 0 {
			s.pendingDownload = []byte{1}
		}
		if mask&1024 != 0 {
			s.pendingWire = []byte{1}
		}
		if mask&2048 != 0 {
			s.pendingWirePlain = 1
		}
		if mask&4096 != 0 {
			s.pendingWireEnd = true
		}
		if mask&8192 != 0 {
			s.downloadWaiting.Store(true)
		}
		if mask&16384 != 0 {
			s.downloadReserved = true
		}
		if mask&32768 != 0 {
			s.downloadPaused = true
		}
		a := s.finishWrites(owner.None)
		if (out.shutdowns != 0) != (mask&511 == 0) || (in.shutdowns != 0) != (mask&65024 == 0) {
			t.Fatal("FIN bypassed pending protocol/quota work")
		}
		if (a == owner.Close) != (mask&65535 == 0) {
			t.Fatal("pair close did not require both complete write halves")
		}
		if cancel {
			s.OnClose(owner.Inbound, in, io.ErrClosedPipe)
			s.OnClose(owner.Outbound, out, nil)
			if flow.released != 1 || s.OnTraffic(owner.Inbound, in) != owner.Close {
				t.Fatal("cancel did not release the pair")
			}
			return
		}
		s.pendingUpload, s.sizePrefix, s.recordWire, s.cachedWire = nil, nil, nil, nil
		s.wantWire, s.requestEndPending, s.uploadReserved, s.uploadPaused = 0, false, false, false
		s.uploadWaiting.Store(false)
		s.pendingDownload, s.pendingWire, s.pendingWirePlain, s.pendingWireEnd = nil, nil, 0, false
		s.downloadWaiting.Store(false)
		s.downloadReserved, s.downloadPaused = false, false
		if s.finishWrites(owner.None) != owner.Close || out.shutdowns != 1 || in.shutdowns != 1 || out.shutdownCalls != 1 || in.shutdownCalls != 1 {
			t.Fatal("last completion lost FIN or repeated shutdown")
		}
	})
}
