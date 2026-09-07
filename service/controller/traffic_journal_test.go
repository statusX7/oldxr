package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/XrayR-project/XrayR/api"
	"github.com/XrayR-project/XrayR/api/v2board"
	corestats "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/features/stats"
)

func journalTestIdentity(t *testing.T) trafficIdentity {
	t.Helper()
	id, err := newTrafficIdentity("V2board", api.ClientInfo{APIHost: "https://synthetic.invalid", NodeType: "V2ray", NodeID: 7})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func journalTestOpen(t *testing.T, dir string, id trafficIdentity) *trafficJournal {
	t.Helper()
	j, err := openTrafficJournal(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.lock.Close() })
	return j
}

func TestTrafficJournalPrivateIdentityAndLock(t *testing.T) {
	id, err := newTrafficIdentity("V2board", api.ClientInfo{APIHost: "https://name:secret@synthetic.invalid/api?token=secret#fragment", NodeType: "V2ray", NodeID: 7})
	if err != nil {
		t.Fatal(err)
	}
	if id.Endpoint != "https://synthetic.invalid/api" {
		t.Fatalf("unsanitized identity %q", id.Endpoint)
	}
	dir := filepath.Join(t.TempDir(), "state")
	j := journalTestOpen(t, dir, id)
	if _, err := openTrafficJournal(dir, id); err == nil {
		t.Fatal("two processes claimed one journal")
	}
	other := id
	other.NodeID++
	j2 := journalTestOpen(t, dir, other)
	if j.path == j2.path {
		t.Fatal("node state collision")
	}
	if _, err := j.save([]api.UserTraffic{{UID: 1, Upload: 7, Email: "secret"}}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, j.path, j.path + ".lock"} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0077 != 0 {
			t.Fatalf("non-private state %v", info.Mode())
		}
	}
	data, err := os.ReadFile(j.path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("secret")) || bytes.Contains(data, []byte("fragment")) {
		t.Fatal("credentials entered state")
	}
}

func TestTrafficJournalRejectsUnsafeOrCorruptFilesWithoutRemoving(t *testing.T) {
	for _, kind := range []string{"permissions", "symlink", "checksum", "schema", "identity", "oversize"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			id := journalTestIdentity(t)
			j := journalTestOpen(t, dir, id)
			users := []api.UserTraffic{{UID: 1, Upload: 13}}
			if _, err := j.save(users); err != nil {
				t.Fatal(err)
			}
			if err := j.lock.Close(); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "permissions":
				if err := os.Chmod(j.path, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				target := filepath.Join(t.TempDir(), "unique-state")
				if err := os.Rename(j.path, target); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, j.path); err != nil {
					t.Fatal(err)
				}
			case "checksum":
				if err := os.WriteFile(j.path, []byte(`{"Payload":{},"SHA256":"bad"}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "schema", "identity":
				p := trafficJournalPayload{Version: 1, Identity: id, Users: users}
				if kind == "schema" {
					p.Version = 999
				} else {
					p.Identity.NodeID++
				}
				payload, _ := json.Marshal(p)
				sum := sha256.Sum256(payload)
				data, _ := json.Marshal(trafficJournalRecord{Payload: payload, SHA256: hex.EncodeToString(sum[:])})
				if err := os.WriteFile(j.path, data, 0600); err != nil {
					t.Fatal(err)
				}
			case "oversize":
				if err := os.Truncate(j.path, trafficJournalMaxBytes+1); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := openTrafficJournal(dir, id); err == nil {
				t.Fatal("unsafe state accepted")
			}
			if _, err := os.Lstat(j.path); err != nil {
				t.Fatal("original state was removed")
			}
		})
	}
}

func TestTrafficJournalBoundedMerge(t *testing.T) {
	got, err := mergeJournalTraffic([]api.UserTraffic{{UID: 2, Upload: 1}, {UID: 1, Upload: 3}}, []api.UserTraffic{{UID: 1, Download: 5}})
	if err != nil || len(got) != 2 || got[0].UID != 1 || got[0].Upload != 3 || got[0].Download != 5 {
		t.Fatalf("merge=%+v err=%v", got, err)
	}
	for _, group := range [][]api.UserTraffic{
		{{UID: 1, Upload: math.MaxInt64}, {UID: 1, Upload: 1}},
		{{UID: 0, Upload: 1}}, {{UID: 1, Download: -1}},
	} {
		if _, err := mergeJournalTraffic(group); err == nil {
			t.Fatal("invalid merge accepted")
		}
	}
	users := make([]api.UserTraffic, trafficJournalMaxUsers+1)
	for i := range users {
		users[i] = api.UserTraffic{UID: i + 1, Upload: 1}
	}
	if _, err := mergeJournalTraffic(users); err == nil {
		t.Fatal("unbounded state accepted")
	}
}

func TestTrafficJournalAcknowledgedCleanupFailureDoesNotResubmit(t *testing.T) {
	j := journalTestOpen(t, filepath.Join(t.TempDir(), "state"), journalTestIdentity(t))
	if _, err := j.save([]api.UserTraffic{{UID: 1, Upload: 19}}); err != nil {
		t.Fatal(err)
	}
	var calls int
	reporter := testTrafficReporter{report: func(*[]api.UserTraffic) error { calls++; return nil }}
	// A non-empty directory deterministically makes unlink fail, including as root.
	if err := os.Remove(j.path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(j.path, 0700); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(j.path, "blocked")
	if err := os.WriteFile(child, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := j.report(reporter); err == nil {
		t.Fatal("expected cleanup error")
	}
	if err := j.report(reporter); err == nil || calls != 1 {
		t.Fatal("acknowledged batch resubmitted")
	}
	if err := os.Remove(child); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(j.path); err != nil {
		t.Fatal(err)
	}
	if err := j.report(reporter); err != nil || calls != 1 || len(j.pending) != 0 {
		t.Fatalf("cleanup=%v calls=%d", err, calls)
	}
}

func journalController(t *testing.T, client api.API, dir string) (*Controller, stats.Counter, stats.Counter) {
	t.Helper()
	manager, err := corestats.NewManager(context.Background(), &corestats.Config{})
	if err != nil {
		t.Fatal(err)
	}
	users := []api.UserInfo{{UID: 1, Email: "synthetic@example.invalid"}}
	c := &Controller{apiClient: client, panelType: "V2board", config: &Config{}, Tag: "synthetic-node", userList: &users, stm: manager, retiringUsers: make(map[retiringUserKey]retiringUser)}
	if err := c.OpenTrafficState(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.CloseTrafficState() })
	email := c.buildUserTagWithTag(c.Tag, &users[0])
	up, err := stats.GetOrRegisterCounter(manager, "user>>>"+email+">>>traffic>>>uplink")
	if err != nil {
		t.Fatal(err)
	}
	down, err := stats.GetOrRegisterCounter(manager, "user>>>"+email+">>>traffic>>>downlink")
	if err != nil {
		t.Fatal(err)
	}
	return c, up, down
}

func TestTrafficJournalShutdownRejectRestartLegacyReplay(t *testing.T) {
	var accept atomic.Bool
	var requests, acceptedUp, acceptedDown atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var rows []struct {
			UID  int   `json:"user_id"`
			Up   int64 `json:"u"`
			Down int64 `json:"d"`
		}
		if r.Method != "POST" || r.URL.Path != "/api/v1/server/Deepbwork/submit" || r.URL.Query().Get("node_id") != "7" {
			t.Error("legacy API changed")
		}
		if err := json.NewDecoder(r.Body).Decode(&rows); err != nil {
			t.Error(err)
		}
		if !accept.Load() {
			_ = json.NewEncoder(w).Encode(map[string]any{"ret": 0})
			return
		}
		for _, row := range rows {
			if row.UID != 1 {
				t.Error("wrong user")
			}
			acceptedUp.Add(row.Up)
			acceptedDown.Add(row.Down)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ret": 1})
	}))
	defer server.Close()
	newClient := func() api.API {
		return v2board.New(&api.Config{APIHost: server.URL, Key: "synthetic", NodeID: 7, NodeType: "V2ray", Timeout: 1})
	}
	dir := filepath.Join(t.TempDir(), "state")
	c, up, down := journalController(t, newClient(), dir)
	up.Add(100)
	down.Add(200)
	if err := c.FlushTrafficOnShutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 || up.Value() != 0 || down.Value() != 0 || len(c.trafficJournal.pending) != 1 {
		t.Fatal("shutdown ownership failed")
	}
	if err := c.CloseTrafficState(); err != nil {
		t.Fatal(err)
	}
	// A genuinely new controller/client/lock reconstructs pending only from disk.
	restored, newUp, newDown := journalController(t, newClient(), dir)
	newUp.Add(7)
	newDown.Add(11)
	accept.Store(true)
	if err := restored.FlushTrafficOnShutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if acceptedUp.Load() != 107 || acceptedDown.Load() != 211 || newUp.Value() != 0 || newDown.Value() != 0 {
		t.Fatal("restart traffic not conserved")
	}
	if err := restored.FlushTrafficOnShutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 2 || len(restored.trafficJournal.pending) != 0 {
		t.Fatal("repeated close submitted twice")
	}
	if _, err := os.Stat(restored.trafficJournal.path); !os.IsNotExist(err) {
		t.Fatalf("acknowledged state retained: %v", err)
	}
}

func TestTrafficJournalSaveFailureRestoresAndDisabledKeepsOldState(t *testing.T) {
	client := v2board.New(&api.Config{APIHost: "http://127.0.0.1:1", NodeType: "V2ray", NodeID: 7, Timeout: 1})
	c, up, down := journalController(t, client, filepath.Join(t.TempDir(), "state"))
	up.Add(7)
	down.Add(11)
	if err := os.Mkdir(c.trafficJournal.path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := c.FlushTrafficOnShutdown(context.Background()); err == nil {
		t.Fatal("save failure ignored")
	}
	if up.Value() != 7 || down.Value() != 11 {
		t.Fatal("pre-rename failure lost live counters")
	}
	if err := os.Remove(c.trafficJournal.path); err != nil {
		t.Fatal(err)
	}
	old := []api.UserTraffic{{UID: 1, Upload: 17}}
	if _, err := c.trafficJournal.save(old); err != nil {
		t.Fatal(err)
	}
	c.config.DisableUploadTraffic = true
	if err := c.FlushTrafficOnShutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.trafficJournal.pending, old) || up.Value() != 7 {
		t.Fatal("disabled upload changed retained state")
	}
}

func TestTrafficJournalShutdownDeadlineKeepsRecoverableFile(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-started:
		default:
			close(started)
		}
		<-release
	}))
	defer server.Close()
	defer close(release)
	client := v2board.New(&api.Config{APIHost: server.URL, NodeType: "V2ray", NodeID: 7, Timeout: 30})
	c, up, _ := journalController(t, client, filepath.Join(t.TempDir(), "state"))
	up.Add(31)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	begin := time.Now()
	if err := c.FlushTrafficOnShutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if time.Since(begin) > time.Second {
		t.Fatal("shutdown ignored request context")
	}
	if up.Value() != 0 || len(c.trafficJournal.pending) != 1 || c.trafficJournal.pending[0].Upload != 31 {
		t.Fatal("timeout lost traffic")
	}
	if _, err := os.Stat(c.trafficJournal.path); err != nil {
		t.Fatal(err)
	}
}

func TestTrafficJournalRejectDoesNotMutatePending(t *testing.T) {
	j := journalTestOpen(t, filepath.Join(t.TempDir(), "state"), journalTestIdentity(t))
	want := []api.UserTraffic{{UID: 1, Upload: 47}}
	if _, err := j.save(want); err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("rejected")
	err := j.report(testTrafficReporter{report: func(rows *[]api.UserTraffic) error { (*rows)[0].Upload = 0; return sentinel }})
	if !errors.Is(err, sentinel) || !reflect.DeepEqual(j.pending, want) {
		t.Fatal("reporter changed retained batch")
	}
}

func FuzzTrafficJournalMergeConservation(f *testing.F) {
	f.Add([]byte{1, 7, 11, 1, 3, 5})
	f.Add([]byte{64, 255, 255, 64, 255, 255, 2, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			t.Skip()
		}
		var groups [2][]api.UserTraffic
		var wantUp, wantDown int64
		for i := 0; i+2 < len(data); i += 3 {
			up, down := int64(data[i+1]), int64(data[i+2])
			wantUp += up
			wantDown += down
			groups[i%2] = append(groups[i%2], api.UserTraffic{UID: int(data[i]) + 1, Email: "not-to-be-persisted", Upload: up, Download: down})
		}
		merged, err := mergeJournalTraffic(groups[0], groups[1])
		if err != nil {
			t.Fatal(err)
		}
		var up, down int64
		previous := 0
		for _, row := range merged {
			if row.UID <= previous || row.Email != "" || row.Upload < 0 || row.Download < 0 {
				t.Fatal("invalid compact state")
			}
			previous = row.UID
			up += row.Upload
			down += row.Download
		}
		if up != wantUp || down != wantDown {
			t.Fatal("journal merge lost or duplicated bytes")
		}
	})
}
