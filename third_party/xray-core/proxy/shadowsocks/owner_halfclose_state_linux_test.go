//go:build linux

package shadowsocks

import (
	"bytes"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport/internet/owner"
)

func TestOwnerSSHalfCloseWaitsForPendingUpload(t *testing.T) {
	for _, quotaWait := range []bool{false, true} {
		t.Run(map[bool]string{false: "partial-write", true: "quota-wake"}[quotaWait], func(t *testing.T) {
			flow := new(ownerTestFlow)
			s := &ownerSSSession{flow: flow, wantLength: true,
				timeouts: policy.Timeout{ConnectionIdle: time.Minute, UplinkOnly: time.Minute, DownlinkOnly: time.Minute}}
			in, out := new(ownerTestConn), &ownerTestConn{tryLimit: 3}
			s.OnOpen(owner.Outbound, out)
			s.OnOpen(owner.Inbound, in)
			defer s.idle.Stop()
			payload := []byte("last-SS-request-before-FIN")
			if !s.writeUpload(payload) || len(s.pendingUpload) == 0 {
				t.Fatal("fixture did not produce partial upload")
			}
			if quotaWait {
				s.uploadWaiting.Store(true)
			}
			if s.OnReadClosed(owner.Inbound, in) != owner.None || s.OnReadClosed(owner.Outbound, out) != owner.None {
				t.Fatal("two read EOFs discarded pending upload")
			}
			if out.shutdowns != 0 || s.uploadWriteDone || in.shutdowns != 1 {
				t.Fatal("request FIN preceded pending bytes")
			}
			if quotaWait {
				if s.OnWritable(owner.Outbound, out) != owner.None || flow.uplink != 3 || out.shutdowns != 0 {
					t.Fatal("writable callback bypassed quota wait")
				}
				s.uploadWaiting.Store(false)
			}
			out.tryLimit = 0
			var action owner.Action
			if quotaWait {
				action = s.OnTraffic(owner.Inbound, in)
			} else {
				action = s.OnWritable(owner.Outbound, out)
			}
			if action != owner.Close || !s.uploadWriteDone || out.shutdowns != 1 || in.shutdowns != 1 || out.shutdownCalls != 1 || in.shutdownCalls != 1 {
				t.Fatal("drained pair failed to close or repeated FIN")
			}
			if !bytes.Equal(out.output.Bytes(), payload) || flow.uplink != int64(len(payload)) {
				t.Fatal("request payload/accounting changed")
			}
			s.OnClose(owner.Inbound, in, nil)
			s.OnClose(owner.Outbound, out, nil)
			if flow.released != 1 || s.OnWritable(owner.Outbound, out) != owner.Close {
				t.Fatal("late completion retained closed pair")
			}
		})
	}
}

func TestOwnerSSHalfCloseWaitsForLastEncryptedRecord(t *testing.T) {
	account, err := (&Account{Password: "half-close-record-test", CipherType: CipherType_AES_128_GCM}).AsAccount()
	if err != nil {
		t.Fatal(err)
	}
	flow := new(ownerTestFlow)
	s := &ownerSSSession{account: account.(*MemoryAccount), flow: flow, wantLength: true,
		timeouts: policy.Timeout{ConnectionIdle: time.Minute, UplinkOnly: time.Minute, DownlinkOnly: time.Minute}}
	in, out := &ownerTestConn{tryLimit: 1}, new(ownerTestConn)
	s.OnOpen(owner.Outbound, out)
	s.OnOpen(owner.Inbound, in)
	defer s.idle.Stop()
	payload := bytes.Repeat([]byte("SS-final-encrypted-payload-"), 1600)
	if !s.writeDownload(payload) || len(s.pendingWire) == 0 {
		t.Fatal("no partial encrypted record")
	}
	if s.OnReadClosed(owner.Outbound, out) != owner.None || s.OnReadClosed(owner.Inbound, in) != owner.None {
		t.Fatal("EOFs closed the pair before encrypted response drained")
	}
	if in.shutdowns != 0 || flow.downlink != 0 {
		t.Fatal("premature response FIN/accounting")
	}
	in.tryLimit = 0
	if s.OnWritable(owner.Inbound, in) != owner.Close || in.shutdowns != 1 || !s.downloadWriteDone {
		t.Fatal("last encrypted write failed to complete graceful close")
	}
	response, err := ReadTCPResponse(&protocol.MemoryUser{Account: account}, bytes.NewReader(in.output.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(&buf.BufferedReader{Reader: response})
	if err != nil || !bytes.Equal(got, payload) || flow.downlink != int64(len(payload)) {
		t.Fatalf("response bytes/accounting mismatch: bytes=%d err=%v", len(got), err)
	}
	// A full close/cancel still owns release, not the successful FIN operation.
	s.OnClose(owner.Inbound, in, nil)
	s.OnClose(owner.Outbound, out, nil)
	if flow.released != 1 {
		t.Fatalf("releases=%d", flow.released)
	}
}

func TestOwnerSSHalfCloseLateOutboundEnrollment(t *testing.T) {
	for _, failShutdown := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "shutdown-error"}[failShutdown], func(t *testing.T) {
			flow := new(ownerTestFlow)
			payload := []byte("SS-before-owner-enrollment")
			s := &ownerSSSession{flow: flow, wantLength: true, pendingUpload: append([]byte(nil), payload...),
				timeouts: policy.Timeout{ConnectionIdle: time.Minute, DownlinkOnly: time.Minute}}
			in, out := new(ownerTestConn), new(ownerTestConn)
			if failShutdown {
				out.shutdownError = io.ErrClosedPipe
			}
			s.OnOpen(owner.Inbound, in)
			defer s.idle.Stop()
			if s.OnReadClosed(owner.Inbound, in) != owner.None || s.uploadWriteDone {
				t.Fatal("missing endpoint marked complete")
			}
			s.OnOpen(owner.Outbound, out)
			if !bytes.Equal(out.output.Bytes(), payload) || flow.uplink != int64(len(payload)) {
				t.Fatal("lost pending upload")
			}
			if failShutdown {
				if out.closed != 1 || s.uploadWriteDone || out.shutdowns != 0 {
					t.Fatal("failed FIN treated as success")
				}
			} else if !s.uploadWriteDone || out.shutdowns != 1 || out.closed != 0 {
				t.Fatal("late FIN not propagated")
			}
			s.OnClose(owner.Outbound, out, nil)
			s.OnClose(owner.Inbound, in, nil)
			if flow.released != 1 {
				t.Fatalf("releases=%d", flow.released)
			}
		})
	}
}

func FuzzOwnerSSHalfCloseDrainState(f *testing.F) {
	for bit := uint(0); bit < 14; bit++ {
		f.Add(uint16(1)<<bit, false)
		f.Add(uint16(1)<<bit, true)
	}
	f.Add(uint16(1|256), false)
	for _, mask := range []uint16{0, 1, 3, 15, 255, 32767, 65535} {
		f.Add(mask, false)
		f.Add(mask, true)
	}
	f.Fuzz(func(t *testing.T, mask uint16, cancel bool) {
		in, out := new(ownerTestConn), new(ownerTestConn)
		flow := new(ownerTestFlow)
		s := &ownerSSSession{inbound: in, outbound: out, flow: flow, wantLength: true, inboundReadDone: true, outboundReadDone: true}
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
			s.wantLength = false
		}
		if mask&32 != 0 {
			s.want = 1
		}
		if mask&64 != 0 {
			s.lengthWire = []byte{1}
		}
		if mask&128 != 0 {
			s.recordWire = []byte{1}
		}
		if mask&256 != 0 {
			s.pendingDownload = []byte{1}
		}
		if mask&512 != 0 {
			s.pendingWire = []byte{1}
		}
		if mask&1024 != 0 {
			s.pendingWirePlain = 1
		}
		if mask&2048 != 0 {
			s.downloadWaiting.Store(true)
		}
		if mask&4096 != 0 {
			s.downloadReserved = true
		}
		if mask&8192 != 0 {
			s.downloadPaused = true
		}
		a := s.finishWrites(owner.None)
		if (out.shutdowns != 0) != (mask&255 == 0) || (in.shutdowns != 0) != (mask&16128 == 0) {
			t.Fatal("premature FIN")
		}
		if (a == owner.Close) != (mask&16383 == 0) {
			t.Fatal("pending work bypassed pair close")
		}
		if cancel {
			s.OnClose(owner.Inbound, in, io.ErrClosedPipe)
			s.OnClose(owner.Outbound, out, nil)
			if flow.released != 1 || s.OnTraffic(owner.Inbound, in) != owner.Close {
				t.Fatal("cancel failed")
			}
			return
		}
		s.pendingUpload, s.lengthWire, s.recordWire = nil, nil, nil
		s.wantLength, s.want, s.uploadReserved, s.uploadPaused = true, 0, false, false
		s.uploadWaiting.Store(false)
		s.pendingDownload, s.pendingWire, s.pendingWirePlain = nil, nil, 0
		s.downloadWaiting.Store(false)
		s.downloadReserved, s.downloadPaused = false, false
		if s.finishWrites(owner.None) != owner.Close || out.shutdowns != 1 || in.shutdowns != 1 || out.shutdownCalls != 1 || in.shutdownCalls != 1 {
			t.Fatal("last completion lost/repeated FIN")
		}
	})
}
