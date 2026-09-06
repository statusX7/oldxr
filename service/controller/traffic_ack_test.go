package controller

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/XrayR-project/XrayR/api"
	"github.com/XrayR-project/XrayR/api/v2board"
)

func TestV2BoardRejectedTrafficRestoresUntilAcknowledged(t *testing.T) {
	uplink := &testTrafficCounter{value: 100}
	downlink := &testTrafficCounter{value: 200}
	var requests, acceptedUp, acceptedDown atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request := requests.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/server/Deepbwork/submit" || r.URL.Query().Get("node_id") != "7" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		var rows []struct {
			UID      int   `json:"user_id"`
			Upload   int64 `json:"u"`
			Download int64 `json:"d"`
		}
		if err := json.NewDecoder(r.Body).Decode(&rows); err != nil || len(rows) != 1 || rows[0].UID != 1 {
			t.Errorf("unexpected body: rows=%+v err=%v", rows, err)
			http.Error(w, "unexpected traffic body", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if request == 1 {
			if rows[0].Upload != 100 || rows[0].Download != 200 {
				t.Errorf("initial traffic=%+v, want 100/200", rows[0])
			}
			// Traffic can continue while the failed report is in flight.
			uplink.Add(7)
			downlink.Add(11)
			if err := json.NewEncoder(w).Encode(map[string]any{"ret": 0, "msg": "server is not found"}); err != nil {
				t.Errorf("encode rejection: %v", err)
			}
			return
		}
		if request != 2 || rows[0].Upload != 107 || rows[0].Download != 211 {
			t.Errorf("recovered submission %d=%+v, want submission 2 of 107/211", request, rows[0])
		}
		acceptedUp.Add(rows[0].Upload)
		acceptedDown.Add(rows[0].Download)
		if err := json.NewEncoder(w).Encode(map[string]any{"ret": 1, "msg": "ok"}); err != nil {
			t.Errorf("encode acknowledgement: %v", err)
		}
	}))
	defer server.Close()
	client := v2board.New(&api.Config{APIHost: server.URL, Key: "synthetic-traffic-key", NodeID: 7, NodeType: "V2ray", Timeout: 1})
	flush := func() error {
		up, upOK := drainTrafficCounter(uplink)
		down, downOK := drainTrafficCounter(downlink)
		if !upOK || !downOK {
			t.Fatal("expected pending traffic in both directions")
		}
		return flushUserTraffic(client, false,
			[]api.UserTraffic{{UID: 1, Upload: up.value, Download: down.value}},
			[]trafficCounterDelta{up, down})
	}

	if err := flush(); err == nil {
		t.Error("ret:0 was incorrectly acknowledged as a successful report")
	}
	if up, down := uplink.Value(), downlink.Value(); up != 107 || down != 211 {
		t.Fatalf("pending after rejection=%d/%d, want 107/211 including concurrent increments", up, down)
	}
	if acceptedUp.Load() != 0 || acceptedDown.Load() != 0 || requests.Load() != 1 {
		t.Fatal("rejected report was retried or committed")
	}
	if err := flush(); err != nil {
		t.Fatalf("recovered report failed: %v", err)
	}
	if acceptedUp.Load() != 107 || acceptedDown.Load() != 211 || uplink.Value() != 0 || downlink.Value() != 0 || requests.Load() != 2 {
		t.Fatalf("traffic not conserved: accepted=%d/%d pending=%d/%d requests=%d", acceptedUp.Load(), acceptedDown.Load(), uplink.Value(), downlink.Value(), requests.Load())
	}
}
