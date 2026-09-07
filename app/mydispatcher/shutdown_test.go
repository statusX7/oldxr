package mydispatcher

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

func TestDispatcherCloseRejectsNewFlows(t *testing.T) {
	d, _ := newLifecycleTestDispatcher(t)
	d.RegisterManagedUsers("node", []string{"user"})
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"node", "unmanaged"} {
		flow, allowed := d.userFlows.acquire(tag, "user")
		if allowed {
			flow.release()
			t.Errorf("Close still admitted flow for %s", tag)
		}
	}
}

func TestDispatcherCloseStopsExistingPipes(t *testing.T) {
	d, _ := newLifecycleTestDispatcher(t)
	in, out, err := d.getLink(context.Background(), net.Network_TCP, session.SniffingRequest{})
	if err != nil {
		t.Fatal(err)
	}
	defer common.Interrupt(in.Writer)
	defer common.Interrupt(out.Writer)
	defer common.Interrupt(in.Reader)
	defer common.Interrupt(out.Reader)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	for _, writer := range []buf.Writer{in.Writer, out.Writer} {
		if err := writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte("after-close"))); err == nil {
			t.Error("Close returned while pipe still accepted data")
		}
	}
}
