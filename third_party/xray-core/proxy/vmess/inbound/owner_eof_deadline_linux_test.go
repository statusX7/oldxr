//go:build linux && go1.25

package inbound

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport/internet/owner"
)

// Use virtual time around the actual session callbacks. A protocol end followed
// by TCP FIN contains no new payload and must not extend the half-close policy.
func TestOwnerVMessProtocolEndThenFINKeepsDeadline(t *testing.T) {
	for _, role := range []owner.Role{owner.Inbound, owner.Outbound} {
		for _, payloadActivity := range []bool{false, true} {
			if role == owner.Outbound && payloadActivity {
				continue
			}
			t.Run(fmt.Sprintf("role%d/activity%t", role, payloadActivity), func(t *testing.T) {
				codec, _, _ := newVMessOwnerCodecForResponseTest(t)
				synctest.Test(t, func(t *testing.T) {
					inbound, outbound := new(vmessOwnerTestConn), new(vmessOwnerTestConn)
					flow := new(vmessOwnerTestFlow)
					session := &ownerVMessSession{
						inbound: inbound, outbound: outbound,
						codec: codec, flow: flow,
						timeouts: policy.Timeout{ConnectionIdle: time.Hour, UplinkOnly: 300 * time.Second, DownlinkOnly: 300 * time.Second},
					}
					session.idle.Start(time.Hour, session.expire)
					defer session.idle.Stop()
					if role == owner.Outbound {
						// Outbound repetition is an idempotence invariant, not a
						// claim of a second EOF notification from a real reactor.
						session.responseEnded = true
					}
					if action := session.finishRead(role); action != owner.None {
						t.Fatalf("protocol end action = %v", action)
					}
					time.Sleep(100 * time.Second)
					connection := inbound
					if role == owner.Outbound {
						connection = outbound
					}
					if action := session.OnReadClosed(role, connection); action != owner.None {
						t.Fatalf("TCP FIN action = %v", action)
					}
					if payloadActivity {
						// The remaining direction can still carry payload. Its real
						// activity must retain the existing interval deferral.
						payload := []byte("remaining direction is still active")
						outbound.input = payload
						if action := session.OnTraffic(owner.Outbound, outbound); action != owner.None {
							t.Fatalf("remaining-direction payload action = %v", action)
						}
						if flow.downlink != int64(len(payload)) {
							t.Fatal("remaining-direction payload was not transferred")
						}
					}
					time.Sleep(200*time.Second - time.Nanosecond)
					synctest.Wait()
					assertVMessOwnerClosedCount(t, inbound, outbound, 0)
					time.Sleep(time.Nanosecond)
					synctest.Wait()
					if payloadActivity {
						assertVMessOwnerClosedCount(t, inbound, outbound, 0)
						time.Sleep(300 * time.Second)
						synctest.Wait()
					}
					assertVMessOwnerClosedCount(t, inbound, outbound, 1)
				})
			})
		}
	}
}

func TestOwnerVMessOutboundEOFStartsPolicyAfterTerminationDrain(t *testing.T) {
	codec, _, _ := newVMessOwnerCodecForResponseTest(t)
	synctest.Test(t, func(t *testing.T) {
		inbound := &vmessOwnerTestConn{tryLimit: 5}
		outbound := new(vmessOwnerTestConn)
		session := &ownerVMessSession{
			codec: codec, flow: new(vmessOwnerTestFlow),
			timeouts: policy.Timeout{ConnectionIdle: time.Hour, UplinkOnly: 300 * time.Second, DownlinkOnly: 300 * time.Second},
		}
		session.OnOpen(owner.Outbound, outbound)
		session.OnOpen(owner.Inbound, inbound)
		defer session.idle.Stop()
		if action := session.OnReadClosed(owner.Outbound, outbound); action != owner.None {
			t.Fatalf("outbound EOF action = %v", action)
		}
		if session.outboundReadDone || len(session.pendingWire) == 0 {
			t.Fatal("half-close policy started before partial termination drained")
		}
		time.Sleep(100 * time.Second)
		inbound.tryLimit = 0
		if action := session.OnWritable(owner.Inbound, inbound); action != owner.None {
			t.Fatalf("termination drain action = %v", action)
		}
		if !session.outboundReadDone || !session.responseEnded {
			t.Fatal("half-close policy missing after termination drain")
		}
		time.Sleep(300*time.Second - time.Nanosecond)
		synctest.Wait()
		assertVMessOwnerClosedCount(t, inbound, outbound, 0)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		assertVMessOwnerClosedCount(t, inbound, outbound, 1)
	})
}

func assertVMessOwnerClosedCount(t *testing.T, inbound, outbound *vmessOwnerTestConn, want int) {
	t.Helper()
	for _, connection := range []*vmessOwnerTestConn{inbound, outbound} {
		connection.mu.Lock()
		got := connection.closed
		connection.mu.Unlock()
		if got != want {
			t.Fatalf("endpoint close count = %d, want %d", got, want)
		}
	}
}

func TestOwnerVMessEmptyWakeDoesNotExtendHalfClose(t *testing.T) {
	codec, _, _ := newVMessOwnerCodecForResponseTest(t)
	synctest.Test(t, func(t *testing.T) {
		in, out := new(vmessOwnerTestConn), new(vmessOwnerTestConn)
		s := &ownerVMessSession{codec: codec, flow: new(vmessOwnerTestFlow), inbound: in, outbound: out,
			timeouts: policy.Timeout{ConnectionIdle: time.Hour, DownlinkOnly: 300 * time.Second}}
		s.idle.Start(time.Hour, s.expire)
		defer s.idle.Stop()
		if s.OnReadClosed(owner.Inbound, in) != owner.None || out.shutdownCalls != 1 {
			t.Fatal("missing clean half-close")
		}
		for i := 0; i < 2; i++ {
			time.Sleep(100 * time.Second)
			if s.OnTraffic(owner.Inbound, in) != owner.None || s.OnTraffic(owner.Outbound, out) != owner.None {
				t.Fatal("empty wake closed remaining direction")
			}
			if s.OnReadClosed(owner.Inbound, in) != owner.None || out.shutdownCalls != 1 {
				t.Fatal("late physical EOF was not idempotent")
			}
		}
		time.Sleep(100 * time.Second)
		synctest.Wait()
		assertVMessOwnerClosedCount(t, in, out, 1)
	})
}
