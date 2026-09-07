package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"sort"

	"github.com/XrayR-project/XrayR/api"
	"github.com/gofrs/flock"
)

const trafficJournalMaxBytes = 16 << 20
const trafficJournalMaxUsers = 100000

type trafficIdentity struct {
	Provider string
	Endpoint string
	NodeType string
	NodeID   int
}

type trafficJournalPayload struct {
	Version  int
	Identity trafficIdentity
	Users    []api.UserTraffic
}

type trafficJournalRecord struct {
	Payload json.RawMessage
	SHA256  string
}

type trafficJournal struct {
	path         string
	identity     trafficIdentity
	lock         *flock.Flock
	pending      []api.UserTraffic
	acknowledged bool
}

func newTrafficIdentity(provider string, client api.ClientInfo) (trafficIdentity, error) {
	endpoint, err := url.Parse(client.APIHost)
	if err != nil || endpoint.Host == "" {
		return trafficIdentity{}, errors.New("流量状态的面板地址无效")
	}
	// Credentials and query tokens never enter the journal. Credential rotation
	// on the same panel/node keeps ownership of previously retained traffic.
	endpoint.User, endpoint.RawQuery, endpoint.Fragment = nil, "", ""
	return trafficIdentity{Provider: provider, Endpoint: endpoint.String(), NodeType: client.NodeType, NodeID: client.NodeID}, nil
}

func openTrafficJournal(dir string, identity trafficIdentity) (*trafficJournal, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("流量状态目录必须是私有目录（权限0700）")
	}
	key, _ := json.Marshal(identity)
	digest := sha256.Sum256(key)
	path := filepath.Join(dir, hex.EncodeToString(digest[:])+".json")
	for _, file := range []string{path, path + ".lock"} {
		if err := validateTrafficStateFile(file); err != nil {
			return nil, err
		}
	}
	lock := flock.New(path+".lock", flock.SetPermissions(0600))
	locked, err := lock.TryLock()
	if err != nil {
		return nil, err
	}
	if !locked {
		return nil, errors.New("同一面板节点的流量状态已被其他实例占用")
	}
	j := &trafficJournal{path: path, identity: identity, lock: lock}
	if err := j.load(); err != nil {
		_ = lock.Close()
		return nil, err
	}
	return j, nil
}

func validateTrafficStateFile(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errors.New("流量状态文件必须是私有普通文件（权限0600）")
	}
	if info.Size() > trafficJournalMaxBytes {
		return errors.New("流量状态文件超出容量上限")
	}
	return nil
}

func mergeJournalTraffic(groups ...[]api.UserTraffic) ([]api.UserTraffic, error) {
	index := make(map[int]api.UserTraffic)
	for _, group := range groups {
		for _, user := range group {
			if user.UID <= 0 || user.Upload < 0 || user.Download < 0 {
				return nil, errors.New("流量状态包含无效用户或计数")
			}
			if user.Upload == 0 && user.Download == 0 {
				continue
			}
			old := index[user.UID]
			if user.Upload > math.MaxInt64-old.Upload || user.Download > math.MaxInt64-old.Download {
				return nil, errors.New("流量状态计数溢出")
			}
			user.Upload += old.Upload
			user.Download += old.Download
			// All supported traffic adapters identify the account by UID. Some
			// legacy adapters use a credential as Email; never persist that field.
			user.Email = ""
			index[user.UID] = user
			if len(index) > trafficJournalMaxUsers {
				return nil, errors.New("流量状态用户数超出上限")
			}
		}
	}
	users := make([]api.UserTraffic, 0, len(index))
	for _, user := range index {
		users = append(users, user)
	}
	sort.Slice(users, func(i, j int) bool { return users[i].UID < users[j].UID })
	return users, nil
}

func (j *trafficJournal) load() error {
	file, err := os.Open(j.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, trafficJournalMaxBytes+1))
	if err != nil {
		return err
	}
	if len(data) > trafficJournalMaxBytes {
		return errors.New("流量状态超出容量上限")
	}
	var record trafficJournalRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return errors.New("流量状态文件损坏，原文件已保留")
	}
	digest := sha256.Sum256(record.Payload)
	if record.SHA256 != hex.EncodeToString(digest[:]) {
		return errors.New("流量状态校验失败，原文件已保留")
	}
	var payload trafficJournalPayload
	if err := json.Unmarshal(record.Payload, &payload); err != nil || payload.Version != 1 || payload.Identity != j.identity {
		return errors.New("流量状态版本或节点归属不匹配")
	}
	users, err := mergeJournalTraffic(payload.Users)
	if err != nil {
		return err
	}
	j.pending = users
	return nil
}

// save writes only during controlled shutdown, before any shutdown submission.
// The published flag distinguishes a visible rename from a pre-rename failure:
// once published, those bytes must never be restored into live counters too.
func (j *trafficJournal) save(users []api.UserTraffic) (published bool, err error) {
	users, err = mergeJournalTraffic(users)
	if err != nil {
		return false, err
	}
	payload, err := json.Marshal(trafficJournalPayload{Version: 1, Identity: j.identity, Users: users})
	if err != nil {
		return false, err
	}
	digest := sha256.Sum256(payload)
	data, err := json.Marshal(trafficJournalRecord{Payload: payload, SHA256: hex.EncodeToString(digest[:])})
	if err != nil {
		return false, err
	}
	if len(data) > trafficJournalMaxBytes {
		return false, errors.New("流量状态超出容量上限")
	}
	if err := validateTrafficStateFile(j.path); err != nil {
		return false, err
	}
	file, err := os.CreateTemp(filepath.Dir(j.path), ".pending-")
	if err != nil {
		return false, err
	}
	temp := file.Name()
	defer func() { _ = file.Close(); _ = os.Remove(temp) }()
	if _, err = file.Write(data); err != nil {
		return false, err
	}
	if err = file.Sync(); err != nil {
		return false, err
	}
	if err = file.Close(); err != nil {
		return false, err
	}
	if err = os.Rename(temp, j.path); err != nil {
		return false, err
	}
	j.pending = users
	j.acknowledged = false
	return true, syncTrafficDirectory(filepath.Dir(j.path))
}

func syncTrafficDirectory(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Sync()
}

func (j *trafficJournal) clearAcknowledged() error {
	if err := os.Remove(j.path); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := syncTrafficDirectory(filepath.Dir(j.path)); err != nil {
		return err
	}
	j.pending = nil
	j.acknowledged = false
	return nil
}

func (j *trafficJournal) report(reporter userTrafficReporter) error {
	if j == nil || len(j.pending) == 0 {
		return nil
	}
	if !j.acknowledged {
		traffic := append([]api.UserTraffic(nil), j.pending...)
		if err := reporter.ReportUserTraffic(&traffic); err != nil {
			return err
		}
		// If local cleanup fails, do not resubmit the acknowledged batch in this
		// process. A crash between remote ACK and local fsync remains an explicit
		// legacy API at-least-once boundary, not an exactly-once guarantee.
		j.acknowledged = true
	}
	return j.clearAcknowledged()
}

func (c *Controller) OpenTrafficState(dir string) error {
	if c.trafficJournal != nil {
		return errors.New("后端流量状态已经打开")
	}
	identity, err := newTrafficIdentity(c.panelType, c.apiClient.Describe())
	if err != nil {
		return err
	}
	journal, err := openTrafficJournal(dir, identity)
	if err != nil {
		return fmt.Errorf("无法打开后端流量状态: %w", err)
	}
	c.trafficJournal = journal
	return nil
}

func (c *Controller) CloseTrafficState() error {
	if c.trafficJournal == nil {
		return nil
	}
	return c.trafficJournal.lock.Close()
}

type contextualTrafficReporter interface {
	ReportUserTrafficContext(context.Context, *[]api.UserTraffic) error
}

type shutdownTrafficReporter struct {
	ctx      context.Context
	reporter contextualTrafficReporter
}

func (r shutdownTrafficReporter) ReportUserTraffic(traffic *[]api.UserTraffic) error {
	return r.reporter.ReportUserTrafficContext(r.ctx, traffic)
}

// FlushTrafficOnShutdown must run after all monitors and dispatcher I/O pins
// have quiesced, and before core counters are destroyed. Normal traffic has no
// disk writes: only the controlled-shutdown handoff is journaled here.
func (c *Controller) FlushTrafficOnShutdown(ctx context.Context) error {
	if c.config.DisableUploadTraffic {
		return nil
	}
	j := c.trafficJournal
	if j == nil {
		return errors.New("后端流量状态未打开，拒绝丢弃待报流量")
	}
	if j.acknowledged {
		if err := j.clearAcknowledged(); err != nil {
			return err
		}
	}
	c.stateMu.RLock()
	tag := c.Tag
	var users []api.UserInfo
	if c.userList != nil {
		users = append(users, (*c.userList)...)
	}
	c.stateMu.RUnlock()
	var traffic []api.UserTraffic
	var deltas []trafficCounterDelta
	drain := func(tag string, user api.UserInfo) {
		up, down, sampled := c.drainTraffic(c.buildUserTagWithTag(tag, &user))
		deltas = append(deltas, sampled...)
		if up > 0 || down > 0 {
			traffic = append(traffic, api.UserTraffic{UID: user.UID, Email: user.Email, Upload: up, Download: down})
		}
	}
	for _, user := range users {
		drain(tag, user)
	}
	for _, retired := range c.retiringUserSnapshot() {
		drain(retired.tag, retired.user)
	}
	published := false
	defer func() {
		if !published {
			restoreTraffic(deltas)
		}
	}()
	merged, err := mergeJournalTraffic(j.pending, traffic)
	if err != nil {
		return err
	}
	if len(merged) == 0 {
		return nil
	}
	published, err = j.save(merged)
	if err != nil {
		return err
	}
	// Other panel adapters keep their unchanged periodic API. Do not launch an
	// unbounded request/goroutine at shutdown merely to emulate cancellation.
	if reporter, ok := c.apiClient.(contextualTrafficReporter); ok {
		if err := j.report(shutdownTrafficReporter{ctx: ctx, reporter: reporter}); err != nil {
			log.Print("退出流量已保存在后端，将在下次启动后重试确认")
		}
	}
	return nil
}
