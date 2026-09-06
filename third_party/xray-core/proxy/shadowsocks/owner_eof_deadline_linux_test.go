//go:build linux && go1.25

package shadowsocks

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport/internet/owner"
)

func TestOwnerSSHalfCloseKeepsEnrollmentDeadlineAndCancel(t *testing.T) {
	for _, role := range []owner.Role{owner.Inbound, owner.Outbound} {
		for _, lateInbound := range []bool{false, true} {
			if lateInbound && role == owner.Inbound {
				continue
			}
			for _, cancel := range []bool{false, true} {
				t.Run(fmt.Sprintf("role%d/late%t/cancel%t", role, lateInbound, cancel), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						flow := new(ownerTestFlow)
						s := &ownerSSSession{flow: flow, wantLength: true,
							timeouts: policy.Timeout{ConnectionIdle: time.Hour, UplinkOnly: 300 * time.Second, DownlinkOnly: 300 * time.Second}}
						in, out := new(ownerTestConn), new(ownerTestConn)
						s.OnOpen(owner.Outbound, out)
						if !lateInbound {
							s.OnOpen(owner.Inbound, in)
						}
						defer s.idle.Stop()
						closedSide := in
						if role == owner.Outbound {
							closedSide = out
						}
						if s.OnReadClosed(role, closedSide) != owner.None {
							t.Fatal("one EOF fully closed pair")
						}
						if lateInbound {
							time.Sleep(100 * time.Second)
							// Existing SS policy starts its usable expiry callback at
							// inbound enrollment. This branch checks that preserved
							// origin, not a claim of a deadline at the earlier EOF.
							s.OnOpen(owner.Inbound, in)
							if !s.downloadWriteDone || in.shutdowns != 1 {
								t.Fatal("late inbound missed response FIN")
							}
						}
						time.Sleep(300*time.Second - time.Nanosecond)
						synctest.Wait()
						if in.closeCount() != 0 || out.closeCount() != 0 {
							t.Fatal("expired before configured boundary")
						}
						if cancel {
							s.OnClose(owner.Inbound, in, nil)
							s.OnClose(owner.Outbound, out, nil)
							time.Sleep(300 * time.Second)
							synctest.Wait()
							if flow.released != 1 || in.closeCount() != 0 || out.closeCount() != 1 {
								t.Fatal("stopped timer raced cancel or double-released flow")
							}
						} else {
							time.Sleep(time.Nanosecond)
							synctest.Wait()
							if in.closeCount() != 1 || out.closeCount() != 1 {
								t.Fatal("EOF activity extended configured timeout")
							}
						}
					})
				})
			}
		}
	}
}
