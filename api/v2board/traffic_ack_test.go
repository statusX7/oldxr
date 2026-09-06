package v2board_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/XrayR-project/XrayR/api"
)

func TestV2BoardTrafficAcknowledgement(t *testing.T) {
	nodes := []struct {
		name string
		path string
	}{
		{"V2ray", "/api/v1/server/Deepbwork/submit"},
		{"Trojan", "/api/v1/server/TrojanTidalab/submit"},
		{"Shadowsocks", "/api/v1/server/ShadowsocksTidalab/submit"},
	}
	cases := []struct {
		name    string
		status  int
		body    string
		wantErr bool
	}{
		{"success", 200, `{"ret":1,"msg":"ok"}`, false},
		{"business_failure", 200, `{"ret":0,"msg":"internal-marker"}`, true},
		{"unknown_result", 200, `{"ret":2}`, true},
		{"missing_result", 200, `{"data":true}`, true},
		{"empty_object", 200, `{}`, true},
		{"null_result", 200, `{"ret":null}`, true},
		{"boolean_result", 200, `{"ret":true}`, true},
		{"string_result", 200, `{"ret":"1"}`, true},
		{"decimal_result", 200, `{"ret":1.0}`, true},
		{"exponent_result", 200, `{"ret":1e0}`, true},
		{"fractional_result", 200, `{"ret":1.5}`, true},
		{"object_result", 200, `{"ret":{}}`, true},
		{"array_result", 200, `{"ret":[1]}`, true},
		{"array_response", 200, `[1]`, true},
		{"invalid_json", 200, `{"ret":`, true},
		{"http_rejection", 503, `{"ret":1}`, true},
	}
	for _, node := range nodes {
		node := node
		t.Run(node.name, func(t *testing.T) {
			for _, tc := range cases {
				tc := tc
				t.Run(tc.name, func(t *testing.T) {
					var requests atomic.Int32
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						requests.Add(1)
						if r.Method != http.MethodPost || r.URL.Path != node.path || r.URL.Query().Get("node_id") != "7" || r.URL.Query().Get("token") != testToken {
							t.Errorf("unexpected traffic request: method=%s path=%s", r.Method, r.URL.Path)
							http.Error(w, "unexpected request", http.StatusBadRequest)
							return
						}
						var rows []struct {
							UID      int   `json:"user_id"`
							Upload   int64 `json:"u"`
							Download int64 `json:"d"`
						}
						if err := json.NewDecoder(r.Body).Decode(&rows); err != nil || len(rows) != 1 || rows[0].UID != 101 || rows[0].Upload != 1234 || rows[0].Download != 5678 {
							t.Errorf("unexpected traffic body: rows=%+v err=%v", rows, err)
							http.Error(w, "unexpected traffic body", http.StatusBadRequest)
							return
						}
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(tc.status)
						if _, err := io.WriteString(w, tc.body); err != nil {
							t.Errorf("write response: %v", err)
						}
					}))
					defer server.Close()
					client := newClient(server.URL, node.name)
					traffic := []api.UserTraffic{{UID: 101, Upload: 1234, Download: 5678}}
					err := client.ReportUserTraffic(&traffic)
					if (err != nil) != tc.wantErr {
						t.Errorf("ReportUserTraffic error=%v, wantErr=%v", err, tc.wantErr)
					}
					if err != nil && strings.Contains(err.Error(), "internal-marker") {
						t.Error("business rejection error exposes the raw panel message")
					}
					if got := requests.Load(); got != 1 {
						t.Errorf("request count=%d, want 1; a business rejection must not retry within this submission", got)
					}
					if len(traffic) != 1 || traffic[0].UID != 101 || traffic[0].Upload != 1234 || traffic[0].Download != 5678 {
						t.Errorf("ReportUserTraffic modified its input: %+v", traffic)
					}
				})
			}
		})
	}
}
