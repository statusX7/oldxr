package controller

import (
	"fmt"
	"log"
	"reflect"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"

	"github.com/XrayR-project/XrayR/api"
	"github.com/XrayR-project/XrayR/app/mydispatcher"
	"github.com/XrayR-project/XrayR/common/mylego"
	"github.com/XrayR-project/XrayR/common/serverstatus"
)

type LimitInfo struct {
	end               int64
	currentSpeedLimit int
	originSpeedLimit  uint64
}

type Controller struct {
	server         *core.Instance
	config         *Config
	clientInfo     api.ClientInfo
	apiClient      api.API
	nodeInfo       *api.NodeInfo
	Tag            string
	userList       *[]api.UserInfo
	tasks          []periodicTask
	limitedUsers   map[api.UserInfo]LimitInfo
	warnedUsers    map[api.UserInfo]int
	retiringUsers  map[retiringUserKey]retiringUser
	stateMu        sync.RWMutex
	monitorMu      sync.Mutex
	monitorWG      sync.WaitGroup
	monitorClosed  bool
	taskStartWG    sync.WaitGroup
	trafficJournal *trafficJournal // accessed by the traffic monitor, then by shutdown after Close
	panelType      string
	ibm            inbound.Manager
	obm            outbound.Manager
	stm            stats.Manager
	dispatcher     *mydispatcher.DefaultDispatcher
	startAt        time.Time
}

type periodicTask struct {
	tag string
	*task.Periodic
}

// New return a Controller service with default parameters.
func New(server *core.Instance, api api.API, config *Config, panelType string) *Controller {
	controller := &Controller{
		server:        server,
		config:        config,
		apiClient:     api,
		panelType:     panelType,
		ibm:           server.GetFeature(inbound.ManagerType()).(inbound.Manager),
		obm:           server.GetFeature(outbound.ManagerType()).(outbound.Manager),
		stm:           server.GetFeature(stats.ManagerType()).(stats.Manager),
		dispatcher:    server.GetFeature(routing.DispatcherType()).(*mydispatcher.DefaultDispatcher),
		startAt:       time.Now(),
		retiringUsers: make(map[retiringUserKey]retiringUser),
	}

	return controller
}

// Start implement the Start() function of the service interface
func (c *Controller) Start() error {
	c.clientInfo = c.apiClient.Describe()
	// First fetch Node Info
	newNodeInfo, err := c.apiClient.GetNodeInfo()
	if err != nil {
		return err
	}
	c.stateMu.Lock()
	c.nodeInfo = newNodeInfo
	c.Tag = c.buildNodeTag(newNodeInfo)
	tag := c.Tag
	c.stateMu.Unlock()

	// Add new tag
	err = c.addNewTag(newNodeInfo, tag)
	if err != nil {
		log.Panic(err)
		return err
	}
	// Update user
	userInfo, err := c.apiClient.GetUserList()
	if err != nil {
		return err
	}

	// sync controller userList
	c.stateMu.Lock()
	c.userList = userInfo
	c.stateMu.Unlock()

	err = c.addNewUser(userInfo, newNodeInfo, tag)
	if err != nil {
		return err
	}

	// Add Limiter
	if err := c.AddInboundLimiter(tag, newNodeInfo.SpeedLimit, userInfo, c.config.GlobalDeviceLimitConfig); err != nil {
		log.Print(err)
	}

	// Add Rule Manager
	if !c.config.DisableGetRule {
		if ruleList, err := c.apiClient.GetNodeRule(); err != nil {
			log.Printf("Get rule list filed: %s", err)
		} else {
			if err := c.UpdateRule(tag, *ruleList); err != nil {
				log.Print(err)
			}
		}
	}

	// Init AutoSpeedLimitConfig
	if c.config.AutoSpeedLimitConfig == nil {
		c.config.AutoSpeedLimitConfig = &AutoSpeedLimitConfig{0, 0, 0, 0}
	}
	if c.config.AutoSpeedLimitConfig.Limit > 0 {
		c.limitedUsers = make(map[api.UserInfo]LimitInfo)
		c.warnedUsers = make(map[api.UserInfo]int)
	}

	// Add periodic tasks
	c.tasks = append(c.tasks, periodicTask{
		tag: "node info monitor",
		Periodic: &task.Periodic{
			Interval: time.Duration(c.config.UpdatePeriodic) * time.Second,
			Execute: func() error {
				return c.runMonitor(c.nodeInfoMonitor)
			},
		},
	})
	c.tasks = append(c.tasks, periodicTask{
		tag: "user info monitor",
		Periodic: &task.Periodic{
			Interval: time.Duration(c.config.UpdatePeriodic) * time.Second,
			Execute: func() error {
				return c.runMonitor(c.userInfoMonitor)
			},
		},
	})

	// Check cert service in need
	if newNodeInfo.EnableTLS {
		c.tasks = append(c.tasks, periodicTask{
			tag: "cert monitor",
			Periodic: &task.Periodic{
				Interval: time.Duration(c.config.UpdatePeriodic) * time.Second * 60,
				Execute: func() error {
					return c.runMonitor(c.certMonitor)
				},
			}})
	}

	// Start periodic tasks
	c.monitorMu.Lock()
	c.monitorClosed = false
	c.monitorMu.Unlock()
	for i := range c.tasks {
		log.Printf("%s Start %s periodic task", c.logPrefix(), c.tasks[i].tag)
		c.taskStartWG.Add(1)
		go func(periodic *task.Periodic) {
			defer c.taskStartWG.Done()
			if err := periodic.Start(); err != nil {
				log.Printf("%s periodic task failed: %s", c.logPrefix(), err)
			}
		}(c.tasks[i].Periodic)
	}

	return nil
}

// Close implement the Close() function of the service interface
func (c *Controller) Close() error {
	c.taskStartWG.Wait()
	c.monitorMu.Lock()
	c.monitorClosed = true
	c.monitorMu.Unlock()
	for i := range c.tasks {
		if c.tasks[i].Periodic != nil {
			if err := c.tasks[i].Periodic.Close(); err != nil {
				log.Panicf("%s %s periodic task close failed: %s", c.logPrefix(), c.tasks[i].tag, err)
			}
		}
	}
	c.monitorWG.Wait()

	return nil
}

func (c *Controller) runMonitor(execute func() error) error {
	c.monitorMu.Lock()
	if c.monitorClosed {
		c.monitorMu.Unlock()
		return nil
	}
	c.monitorWG.Add(1)
	c.monitorMu.Unlock()
	defer c.monitorWG.Done()
	return execute()
}

func (c *Controller) nodeInfoMonitor() (err error) {
	// delay to start
	if time.Since(c.startAt) < time.Duration(c.config.UpdatePeriodic)*time.Second {
		return nil
	}
	c.stateMu.RLock()
	oldNodeInfo := c.nodeInfo
	oldTag := c.Tag
	oldUserInfo := c.userList
	c.stateMu.RUnlock()

	// First fetch Node Info
	newNodeInfo, err := c.apiClient.GetNodeInfo()
	if err != nil {
		log.Print(err)
		return nil
	}

	// Update User
	var usersChanged = true
	newUserInfo, err := c.apiClient.GetUserList()
	if err != nil {
		if err.Error() == "users no change" {
			usersChanged = false
			newUserInfo = oldUserInfo
		} else {
			log.Print(err)
			return nil
		}
	}

	var nodeInfoChanged = false
	activeTag := oldTag
	// If nodeInfo changed
	if !reflect.DeepEqual(oldNodeInfo, newNodeInfo) {
		c.retireManagedUsers(oldTag, oldUserInfo)
		// Remove old tag
		err := c.removeOldTag(oldTag)
		if err != nil {
			c.restoreManagedUsers(oldTag, oldUserInfo)
			log.Print(err)
			return nil
		}
		if oldNodeInfo.NodeType == "Shadowsocks-Plugin" {
			err = c.removeOldTag(fmt.Sprintf("dokodemo-door_%s+1", oldTag))
		}
		if err != nil {
			c.restoreManagedUsers(oldTag, oldUserInfo)
			log.Print(err)
			return nil
		}
		// Add new tag
		activeTag = c.buildNodeTag(newNodeInfo)
		err = c.addNewTag(newNodeInfo, activeTag)
		if err != nil {
			log.Print(err)
			return nil
		}
		nodeInfoChanged = true
		// Remove Old limiter
		if err = c.DeleteInboundLimiter(oldTag); err != nil {
			log.Print(err)
			return nil
		}
	}

	// Check Rule
	if !c.config.DisableGetRule {
		if ruleList, err := c.apiClient.GetNodeRule(); err != nil {
			log.Printf("Get rule list filed: %s", err)
		} else {
			if err := c.UpdateRule(activeTag, *ruleList); err != nil {
				log.Print(err)
			}
		}
	}

	if nodeInfoChanged {
		err = c.addNewUser(newUserInfo, newNodeInfo, activeTag)
		if err != nil {
			log.Print(err)
			return nil
		}

		// Add Limiter
		if err := c.AddInboundLimiter(activeTag, newNodeInfo.SpeedLimit, newUserInfo, c.config.GlobalDeviceLimitConfig); err != nil {
			log.Print(err)
			return nil
		}

	} else {
		var deleted, added, limitUpdated []api.UserInfo
		if usersChanged {
			deleted, added, limitUpdated = compareUserList(oldUserInfo, newUserInfo)
			if len(deleted) > 0 {
				c.retireManagedUsers(activeTag, &deleted)
				deletedEmail := make([]string, len(deleted))
				for i, u := range deleted {
					deletedEmail[i] = c.buildUserTagWithTag(activeTag, &u)
				}
				err := c.removeUsers(deletedEmail, activeTag)
				if err != nil {
					c.restoreManagedUsers(activeTag, &deleted)
					log.Print(err)
					return nil
				} else if err := c.DeleteInboundLimiterUsers(activeTag, &deleted); err != nil {
					log.Print(err)
				}
			}
			if len(added) > 0 {
				err = c.addNewUser(&added, oldNodeInfo, activeTag)
				if err != nil {
					log.Print(err)
				}
			}
			if len(added) > 0 || len(limitUpdated) > 0 {
				limiterUpdates := make([]api.UserInfo, 0, len(added)+len(limitUpdated))
				limiterUpdates = append(limiterUpdates, added...)
				limiterUpdates = append(limiterUpdates, limitUpdated...)
				if err := c.UpdateInboundLimiter(activeTag, &limiterUpdates); err != nil {
					log.Print(err)
				}
			}
		}
		log.Printf("%s %d user deleted, %d user added, %d user limits updated", c.logPrefix(), len(deleted), len(added), len(limitUpdated))
	}
	c.stateMu.Lock()
	if nodeInfoChanged {
		c.nodeInfo = newNodeInfo
		c.Tag = activeTag
	}
	c.userList = newUserInfo
	c.stateMu.Unlock()
	return nil
}

func (c *Controller) removeOldTag(oldTag string) (err error) {
	err = c.removeInbound(oldTag)
	if err != nil {
		return err
	}
	err = c.removeOutbound(oldTag)
	if err != nil {
		return err
	}
	return nil
}

func (c *Controller) addNewTag(newNodeInfo *api.NodeInfo, tag string) (err error) {
	if newNodeInfo.NodeType != "Shadowsocks-Plugin" {
		inboundConfig, err := InboundBuilder(c.config, newNodeInfo, tag)
		if err != nil {
			return err
		}
		err = c.addInbound(inboundConfig)
		if err != nil {

			return err
		}
		outBoundConfig, err := OutboundBuilder(c.config, newNodeInfo, tag)
		if err != nil {

			return err
		}
		err = c.addOutbound(outBoundConfig)
		if err != nil {

			return err
		}

	} else {
		return c.addInboundForSSPlugin(*newNodeInfo, tag)
	}
	return nil
}

func (c *Controller) addInboundForSSPlugin(newNodeInfo api.NodeInfo, tag string) (err error) {
	// Shadowsocks-Plugin require a separate inbound for other TransportProtocol likes: ws, grpc
	fakeNodeInfo := newNodeInfo
	fakeNodeInfo.TransportProtocol = "tcp"
	fakeNodeInfo.EnableTLS = false
	// Add a regular Shadowsocks inbound and outbound
	inboundConfig, err := InboundBuilder(c.config, &fakeNodeInfo, tag)
	if err != nil {
		return err
	}
	err = c.addInbound(inboundConfig)
	if err != nil {

		return err
	}
	outBoundConfig, err := OutboundBuilder(c.config, &fakeNodeInfo, tag)
	if err != nil {

		return err
	}
	err = c.addOutbound(outBoundConfig)
	if err != nil {

		return err
	}
	// Add an inbound for upper streaming protocol
	fakeNodeInfo = newNodeInfo
	fakeNodeInfo.Port++
	fakeNodeInfo.NodeType = "dokodemo-door"
	dokodemoTag := fmt.Sprintf("dokodemo-door_%s+1", tag)
	inboundConfig, err = InboundBuilder(c.config, &fakeNodeInfo, dokodemoTag)
	if err != nil {
		return err
	}
	err = c.addInbound(inboundConfig)
	if err != nil {

		return err
	}
	outBoundConfig, err = OutboundBuilder(c.config, &fakeNodeInfo, dokodemoTag)
	if err != nil {

		return err
	}
	err = c.addOutbound(outBoundConfig)
	if err != nil {

		return err
	}
	return nil
}

func (c *Controller) addNewUser(userInfo *[]api.UserInfo, nodeInfo *api.NodeInfo, tag string) (err error) {
	users := make([]*protocol.User, 0)
	switch nodeInfo.NodeType {
	case "V2ray":
		if nodeInfo.EnableVless {
			users = c.buildVlessUser(userInfo, tag)
		} else {
			var alterID uint16 = 0
			if (c.panelType == "V2board" || c.panelType == "V2RaySocks") && len(*userInfo) > 0 {
				// use latest userInfo
				alterID = (*userInfo)[0].AlterID
			} else {
				alterID = nodeInfo.AlterID
			}
			users = c.buildVmessUser(userInfo, alterID, tag)
		}
	case "Trojan":
		users = c.buildTrojanUser(userInfo, tag)
	case "Shadowsocks":
		users = c.buildSSUser(userInfo, nodeInfo.CypherMethod, tag)
	case "Shadowsocks-Plugin":
		users = c.buildSSPluginUser(userInfo, tag)
	default:
		return fmt.Errorf("unsupported node type: %s", nodeInfo.NodeType)
	}

	c.registerManagedUsers(tag, userInfo)
	err = c.addUsers(users, tag)
	if err != nil {
		c.retireManagedUsers(tag, userInfo)
		return err
	}
	log.Printf("%s Added %d new users", c.logPrefix(), len(*userInfo))
	return nil
}

func sameRuntimeUser(old, new api.UserInfo) bool {
	return old.UID == new.UID &&
		old.Email == new.Email &&
		old.Passwd == new.Passwd &&
		old.Port == new.Port &&
		old.Method == new.Method &&
		old.Protocol == new.Protocol &&
		old.ProtocolParam == new.ProtocolParam &&
		old.Obfs == new.Obfs &&
		old.ObfsParam == new.ObfsParam &&
		old.UUID == new.UUID &&
		old.AlterID == new.AlterID
}

func compareUserList(old, new *[]api.UserInfo) (deleted, added, limitUpdated []api.UserInfo) {
	oldIndex := make(map[int]int, len(*old))
	newUIDs := make(map[int]struct{}, len(*new))

	for index, user := range *old {
		oldIndex[user.UID] = index
	}

	for _, user := range *new {
		newUIDs[user.UID] = struct{}{}
		oldPosition, exists := oldIndex[user.UID]
		if !exists {
			added = append(added, user)
			continue
		}

		oldUser := (*old)[oldPosition]
		if !sameRuntimeUser(oldUser, user) {
			deleted = append(deleted, oldUser)
			added = append(added, user)
			continue
		}
		if oldUser.SpeedLimit != user.SpeedLimit || oldUser.DeviceLimit != user.DeviceLimit {
			limitUpdated = append(limitUpdated, user)
		}
	}

	for _, user := range *old {
		if _, exists := newUIDs[user.UID]; !exists {
			deleted = append(deleted, user)
		}
	}

	return deleted, added, limitUpdated
}

func limitUser(c *Controller, tag string, user api.UserInfo, silentUsers *[]api.UserInfo) {
	c.limitedUsers[user] = LimitInfo{
		end:               time.Now().Unix() + int64(c.config.AutoSpeedLimitConfig.LimitDuration*60),
		currentSpeedLimit: c.config.AutoSpeedLimitConfig.LimitSpeed,
		originSpeedLimit:  user.SpeedLimit,
	}
	log.Printf("Limit User: %s Speed: %d End: %s", c.buildUserTagWithTag(tag, &user), c.config.AutoSpeedLimitConfig.LimitSpeed, time.Unix(c.limitedUsers[user].end, 0).Format("01-02 15:04:05"))
	user.SpeedLimit = uint64((c.config.AutoSpeedLimitConfig.LimitSpeed * 1000000) / 8)
	*silentUsers = append(*silentUsers, user)
}

func (c *Controller) userInfoMonitor() (err error) {
	// delay to start
	if time.Since(c.startAt) < time.Duration(c.config.UpdatePeriodic)*time.Second {
		return nil
	}

	// Get server status
	CPU, Mem, Disk, Uptime, err := serverstatus.GetSystemInfo()
	if err != nil {
		log.Print(err)
	}
	err = c.apiClient.ReportNodeStatus(
		&api.NodeStatus{
			CPU:    CPU,
			Mem:    Mem,
			Disk:   Disk,
			Uptime: Uptime,
		})
	if err != nil {
		log.Print(err)
	}
	c.stateMu.RLock()
	tag := c.Tag
	var userInfo []api.UserInfo
	if c.userList != nil {
		userInfo = append(userInfo, (*c.userList)...)
	}
	c.stateMu.RUnlock()
	retiringUsers := c.retiringUserSnapshot()
	// Unlock users
	if c.config.AutoSpeedLimitConfig.Limit > 0 && len(c.limitedUsers) > 0 {
		log.Printf("%s Limited users:", c.logPrefix())
		toReleaseUsers := make([]api.UserInfo, 0)
		for user, limitInfo := range c.limitedUsers {
			if time.Now().Unix() > limitInfo.end {
				user.SpeedLimit = limitInfo.originSpeedLimit
				toReleaseUsers = append(toReleaseUsers, user)
				log.Printf("User: %s Speed: %d End: nil (Unlimit)", c.buildUserTagWithTag(tag, &user), user.SpeedLimit)
				delete(c.limitedUsers, user)
			} else {
				log.Printf("User: %s Speed: %d End: %s", c.buildUserTagWithTag(tag, &user), limitInfo.currentSpeedLimit, time.Unix(c.limitedUsers[user].end, 0).Format("01-02 15:04:05"))
			}
		}
		if len(toReleaseUsers) > 0 {
			if err := c.UpdateInboundLimiter(tag, &toReleaseUsers); err != nil {
				log.Print(err)
			}
		}
	}

	// Get User traffic
	var userTraffic []api.UserTraffic
	trafficIndex := make(map[int]int, len(userInfo)+len(retiringUsers))
	var trafficDeltas []trafficCounterDelta
	AutoSpeedLimit := int64(c.config.AutoSpeedLimitConfig.Limit)
	UpdatePeriodic := int64(c.config.UpdatePeriodic)
	limitedUsers := make([]api.UserInfo, 0)
	for _, user := range userInfo {
		up, down, deltas := c.drainTraffic(c.buildUserTagWithTag(tag, &user))
		if up > 0 || down > 0 {
			// Over speed users
			if AutoSpeedLimit > 0 {
				if down > AutoSpeedLimit*1000000*UpdatePeriodic/8 || up > AutoSpeedLimit*1000000*UpdatePeriodic/8 {
					if _, ok := c.limitedUsers[user]; !ok {
						if c.config.AutoSpeedLimitConfig.WarnTimes == 0 {
							limitUser(c, tag, user, &limitedUsers)
						} else {
							c.warnedUsers[user] += 1
							if c.warnedUsers[user] > c.config.AutoSpeedLimitConfig.WarnTimes {
								limitUser(c, tag, user, &limitedUsers)
								delete(c.warnedUsers, user)
							}
						}
					}
				} else {
					delete(c.warnedUsers, user)
				}
			}
			appendUserTraffic(&userTraffic, trafficIndex, user, up, down)
			trafficDeltas = append(trafficDeltas, deltas...)
		} else {
			delete(c.warnedUsers, user)
		}
	}
	for _, retired := range retiringUsers {
		email := c.buildUserTagWithTag(retired.tag, &retired.user)
		up, down, deltas := c.drainTraffic(email)
		appendUserTraffic(&userTraffic, trafficIndex, retired.user, up, down)
		trafficDeltas = append(trafficDeltas, deltas...)
	}
	if len(limitedUsers) > 0 {
		if err := c.UpdateInboundLimiter(tag, &limitedUsers); err != nil {
			log.Print(err)
		}
	}
	reportSucceeded := true
	if !c.config.DisableUploadTraffic && c.trafficJournal != nil {
		if err := c.trafficJournal.report(c.apiClient); err != nil {
			log.Print("后端保留流量尚未确认，将在下个周期重试")
			restoreTraffic(trafficDeltas)
			reportSucceeded = false
		}
	}
	if reportSucceeded && len(userTraffic) > 0 {
		if err := flushUserTraffic(c.apiClient, c.config.DisableUploadTraffic, userTraffic, trafficDeltas); err != nil {
			log.Print(err)
			reportSucceeded = false
		}
	}
	if reportSucceeded {
		c.finalizeRetiringUsers(retiringUsers)
	}

	// Report Online info
	if onlineDevice, err := c.GetOnlineDevice(tag); err != nil {
		log.Print(err)
	} else if len(*onlineDevice) > 0 {
		if err = c.apiClient.ReportNodeOnlineUsers(onlineDevice); err != nil {
			log.Print(err)
		} else {
			log.Printf("%s Report %d online users", c.logPrefix(), len(*onlineDevice))
		}
	}

	// Report Illegal user
	if detectResult, err := c.GetDetectResult(tag); err != nil {
		log.Print(err)
	} else if len(*detectResult) > 0 {
		if err = c.apiClient.ReportIllegal(detectResult); err != nil {
			log.Print(err)
		} else {
			log.Printf("%s Report %d illegal behaviors", c.logPrefix(), len(*detectResult))
		}

	}
	return nil
}

func (c *Controller) buildNodeTag(nodeInfo *api.NodeInfo) string {
	return fmt.Sprintf("%s_%s_%d", nodeInfo.NodeType, c.config.ListenIP, nodeInfo.Port)
}

func (c *Controller) logPrefix() string {
	c.stateMu.RLock()
	nodeInfo := c.nodeInfo
	c.stateMu.RUnlock()
	return fmt.Sprintf("[%s] %s(ID=%d)", c.clientInfo.APIHost, nodeInfo.NodeType, nodeInfo.NodeID)
}

// Check Cert
func (c *Controller) certMonitor() error {
	c.stateMu.RLock()
	enableTLS := c.nodeInfo.EnableTLS
	c.stateMu.RUnlock()
	if enableTLS {
		switch c.config.CertConfig.CertMode {
		case "dns", "http", "tls":
			lego, err := mylego.New(c.config.CertConfig)
			if err != nil {
				log.Print(err)
			}
			// Xray-core supports the OcspStapling certification hot renew
			_, _, _, err = lego.RenewCert()
			if err != nil {
				log.Print(err)
			}
		}
	}
	return nil
}
