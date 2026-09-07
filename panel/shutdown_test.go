package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	stdnet "net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XrayR-project/XrayR/api"
	"github.com/XrayR-project/XrayR/app/mydispatcher"
	"github.com/XrayR-project/XrayR/service/controller"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"net/http"
	"net/http/httptest"
)

func TestPanelCloseQuiescesBeforeJournalAndReload(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XRAY_LOCATION_CONFIG", configDir)
	reserve, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := reserve.Addr().(*stdnet.TCPAddr).Port
	if err := reserve.Close(); err != nil {
		t.Fatal(err)
	}
	var accept atomic.Bool
	var submittedUp, submittedDown, posts atomic.Int64
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var response any
		switch r.URL.Path {
		case "/api/v1/server/Deepbwork/config":
			response = map[string]any{"inbounds": []any{map[string]any{"port": port, "streamSettings": map[string]any{"network": "tcp", "security": "none"}}}, "routing": map[string]any{"rules": []any{map[string]any{}, map[string]any{"domain": []string{}}}}}
		case "/api/v1/server/Deepbwork/user":
			response = map[string]any{"data": []any{map[string]any{"id": 1, "v2ray_user": map[string]any{"uuid": "11111111-1111-1111-1111-111111111111", "email": "shutdown@example.invalid", "alter_id": 0}}}}
		case "/api/v1/server/Deepbwork/submit":
			posts.Add(1)
			var rows []struct {
				UID  int   `json:"user_id"`
				Up   int64 `json:"u"`
				Down int64 `json:"d"`
			}
			if err := json.NewDecoder(r.Body).Decode(&rows); err != nil {
				t.Error(err)
			}
			response = map[string]any{"ret": 0}
			if accept.Load() {
				for _, row := range rows {
					if row.UID != 1 {
						t.Error("cross-user traffic")
					}
					submittedUp.Add(row.Up)
					submittedDown.Add(row.Down)
				}
				response = map[string]any{"ret": 1}
			}
		default:
			t.Errorf("unexpected API path %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if err := json.NewEncoder(w).Encode(response); err != nil {
			t.Error(err)
		}
	}))
	defer mock.Close()
	p := New(&Config{NodesConfig: []*NodesConfig{{PanelType: "V2board", ApiConfig: &api.Config{APIHost: mock.URL, Key: "synthetic", NodeID: 7, NodeType: "V2ray", Timeout: 1}, ControllerConfig: &controller.Config{ListenIP: "127.0.0.1", SendIP: "0.0.0.0", UpdatePeriodic: 3600}}}})
	t.Cleanup(func() { _ = p.Close() })
	for generation := 0; generation < 2; generation++ {
		p.Start()
		if generation == 1 {
			accept.Store(true)
		}
		listener, err := stdnet.ListenTCP("tcp4", &stdnet.TCPAddr{IP: stdnet.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		echoDone := make(chan error, 1)
		go func() {
			c, err := listener.AcceptTCP()
			if err != nil {
				echoDone <- err
				return
			}
			defer c.Close()
			_, err = io.Copy(c, c)
			echoDone <- err
		}()
		tag := fmt.Sprintf("V2ray_127.0.0.1_%d", port)
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: tag, Source: net.TCPDestination(net.ParseAddress("127.0.0.1"), 12345), User: &protocol.MemoryUser{Email: tag + "|shutdown@example.invalid|1"}})
		dispatcher := p.Server.GetFeature(routing.DispatcherType()).(*mydispatcher.DefaultDispatcher)
		dest := net.TCPDestination(net.ParseAddress("127.0.0.1"), net.Port(listener.Addr().(*stdnet.TCPAddr).Port))
		link, _, err := dispatcher.DispatchDirect(ctx, dest, nil)
		if err != nil || link == nil {
			t.Fatalf("direct dispatch: %v", err)
		}
		if err := link.Connection.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		payload := bytes.Repeat([]byte("journal-close-"), 100)
		if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(append([]byte(nil), payload...))}); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(&buf.BufferedReader{Reader: link.Reader}, got); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("real echo: %v", err)
		}
		// Leave the connection and its flow live: Panel.Close must cancel it
		// and wait for its accounting before persisting/submitting the final bytes.
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
		if p.Server != nil || p.Running || len(p.Service) != 0 {
			t.Fatal("closed generation still published")
		}
		if _, _, err := dispatcher.DispatchDirect(ctx, dest, nil); err == nil {
			t.Fatal("old generation accepted new traffic")
		}
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-echoDone:
		case <-time.After(time.Second):
			t.Fatal("outbound not released")
		}
		_ = listener.Close()
		files, err := filepath.Glob(filepath.Join(configDir, ".traffic", "*.json"))
		if err != nil {
			t.Fatal(err)
		}
		if generation == 0 && len(files) != 1 {
			t.Fatal("rejected final bytes not persisted")
		}
		if generation == 1 && (len(files) != 0 || submittedUp.Load() != int64(2*len(payload)) || submittedDown.Load() != int64(2*len(payload))) {
			t.Fatalf("reload conservation: files=%d bytes=%d/%d", len(files), submittedUp.Load(), submittedDown.Load())
		}
	}
	if posts.Load() != 2 {
		t.Fatalf("duplicate report: %d", posts.Load())
	}
	info, err := os.Stat(filepath.Join(configDir, ".traffic"))
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("default state path not private")
	}
}
