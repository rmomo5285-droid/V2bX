package node

import (
	"errors"
	"fmt"
	"net/url"
	"sync"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/task"
	"github.com/InazumaV/V2bX/conf"
	vCore "github.com/InazumaV/V2bX/core"
	"github.com/InazumaV/V2bX/limiter"
	log "github.com/sirupsen/logrus"
)

type apiBackoff struct {
	mu            sync.Mutex
	failures      int
	skipRemaining int
}

func (b *apiBackoff) shouldSkip() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.skipRemaining > 0 {
		b.skipRemaining--
		return true
	}
	return false
}

func (b *apiBackoff) onSuccess() {
	b.mu.Lock()
	b.failures = 0
	b.skipRemaining = 0
	b.mu.Unlock()
}

func (b *apiBackoff) onFailure() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures++
	shift := b.failures - 1
	if shift > 3 {
		shift = 3
	}
	b.skipRemaining = 1 << shift
}

type Controller struct {
	telemetry                 nodeTelemetry
	telemetryPeriodic         *task.Task
	monitorMu                 sync.Mutex
	stateMu                   sync.RWMutex
	closed                    bool
	nodeAdded                 bool
	onlineReportMu            sync.Mutex
	trafficReportMu           sync.Mutex
	pullBackoff               apiBackoff
	pendingTraffic            map[int]panel.UserTraffic
	trafficStateDir           string
	savedTrafficChecked       bool
	hasSavedTraffic           bool
	server                    vCore.Core
	apiClient                 *panel.Client
	tag                       string
	limiter                   *limiter.Limiter
	traffic                   map[string]int64
	userList                  []panel.UserInfo
	aliveMap                  map[int]int
	reportedOnline            map[int]struct{}
	info                      *panel.NodeInfo
	nodeInfoMonitorPeriodic   *task.Task
	userReportPeriodic        *task.Task
	renewCertPeriodic         *task.Task
	dynamicSpeedLimitPeriodic *task.Task
	onlineIpReportPeriodic    *task.Task
	*conf.Options
}

// NewController return a Node controller with default parameters.
func NewController(server vCore.Core, api *panel.Client, config *conf.Options) *Controller {
	controller := &Controller{
		server:    server,
		Options:   config,
		apiClient: api,
	}
	return controller
}

// Start implement the Start() function of the service interface
func (c *Controller) Start() (startErr error) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if c.closed {
		return fmt.Errorf("controller is closed")
	}
	defer func() {
		if startErr != nil {
			if c.nodeAdded {
				_ = c.server.DelNode(c.tag)
				c.nodeAdded = false
			}
			if c.limiter != nil {
				limiter.DeleteLimiter(c.tag)
				c.limiter = nil
			}
			c.apiClient.CloseRequests()
			c.closed = true
		}
	}()
	// First fetch Node Info
	var err error
	node, err := c.apiClient.GetNodeInfo()
	if err != nil {
		return fmt.Errorf("get node info error: %s", err)
	}
	// Update user
	c.userList, err = c.apiClient.GetUserList()
	if err != nil {
		return fmt.Errorf("get user list error: %s", err)
	}
	c.aliveMap, err = c.apiClient.GetUserAlive()
	if err != nil {
		return fmt.Errorf("failed to get user alive list: %s", err)
	}
	if len(c.Options.Name) == 0 {
		c.tag = c.buildNodeTag(node)
	} else {
		c.tag = c.Options.Name
	}

	// add limiter
	if _, err := limiter.GetLimiter(c.tag); err == nil {
		return fmt.Errorf("duplicate node tag %q", c.tag)
	}
	l := limiter.AddLimiter(c.tag, &c.LimitConfig, c.userList, c.aliveMap)
	c.limiter = l
	l.NodeID = node.Id
	l.EntryTag = c.Options.EntryTag
	l.OnlineMinTraffic = c.effectiveDeviceOnlineMinTraffic(node) * 1000
	var autoLoopDomains []string
	if c.apiClient != nil && c.apiClient.APIHost != "" {
		if u, parseErr := url.Parse(c.apiClient.APIHost); parseErr == nil && u.Hostname() != "" {
			autoLoopDomains = append(autoLoopDomains, u.Hostname())
		}
	}
	if c.Options != nil && c.Options.CertConfig != nil && c.Options.CertConfig.CertDomain != "" {
		autoLoopDomains = append(autoLoopDomains, c.Options.CertConfig.CertDomain)
	}
	if len(autoLoopDomains) > 0 {
		l.AddProxyLoopTargets(autoLoopDomains, nil)
	}
	// add rule limiter
	if err = l.UpdateRule(&node.Rules); err != nil {
		return fmt.Errorf("update rule error: %s", err)
	}
	c.limiter = l
	if node.Security == panel.Tls {
		err = c.requestCert()
		if err != nil {
			return fmt.Errorf("request cert error: %s", err)
		}
	}
	// Add new tag
	c.nodeAdded = true // Also clean up a partially constructed inbound on failure.
	effectiveOpts := c.effectiveNodeOptions(node)
	err = safeCoreCall("add initial node", func() error { return c.server.AddNode(c.tag, node, effectiveOpts) })
	if err != nil {
		return fmt.Errorf("add new node error: %s", err)
	}
	added := 0
	if len(c.userList) > 0 {
		err = safeCoreCall("add initial users", func() error {
			added, err = c.server.AddUsers(&vCore.AddUsersParams{Tag: c.tag, Users: c.userList, NodeInfo: node})
			return err
		})
		if err != nil {
			return fmt.Errorf("add users error: %s", err)
		}
	}
	log.WithField("tag", c.tag).Infof("Added %d new users", added)
	c.info = node
	c.startTasks(node)
	if c.trafficStateDir != "" {
		go c.replaySavedTrafficOnStart()
	}
	return nil
}

// Close implement the Close() function of the service interface
func (c *Controller) Close() error {
	c.apiClient.CloseRequests()
	c.monitorMu.Lock()
	defer c.monitorMu.Unlock()
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	if c.nodeInfoMonitorPeriodic != nil {
		c.nodeInfoMonitorPeriodic.Close()
	}
	if c.userReportPeriodic != nil {
		c.userReportPeriodic.Close()
	}
	if c.renewCertPeriodic != nil {
		c.renewCertPeriodic.Close()
	}
	if c.dynamicSpeedLimitPeriodic != nil {
		c.dynamicSpeedLimitPeriodic.Close()
	}
	if c.onlineIpReportPeriodic != nil {
		c.onlineIpReportPeriodic.Close()
	}
	if c.telemetryPeriodic != nil {
		c.telemetryPeriodic.Close()
	}
	var err error
	if c.nodeAdded || c.info != nil {
		err = safeCoreCall("delete closing node", c.retireNode)
		err = errors.Join(err, c.flushTrafficBeforeShutdown())
	}
	limiter.DeleteLimiter(c.tag)
	c.nodeAdded = false
	if err != nil {
		return err
	}
	return nil
}

func (c *Controller) buildNodeTag(node *panel.NodeInfo) string {
	return fmt.Sprintf("[%s]-%s:%d", c.apiClient.APIHost, node.Type, node.Id)
}

func (c *Controller) effectiveDeviceOnlineMinTraffic(node *panel.NodeInfo) int64 {
	if c.Options != nil && c.Options.DeviceOnlineMinTraffic > 0 {
		return c.Options.DeviceOnlineMinTraffic
	}
	if node != nil && node.DeviceOnlineMinTraffic > 0 {
		return node.DeviceOnlineMinTraffic
	}
	return 0
}

func (c *Controller) effectiveReportMinTraffic(node *panel.NodeInfo) int64 {
	if c.Options != nil && c.Options.ReportMinTraffic > 0 {
		return c.Options.ReportMinTraffic
	}
	if node != nil && node.NodeReportMinTraffic > 0 {
		return node.NodeReportMinTraffic
	}
	return 0
}

func (c *Controller) effectiveNodeOptions(node *panel.NodeInfo) *conf.Options {
	if c.Options == nil {
		return nil
	}
	reportMin := c.effectiveReportMinTraffic(node)
	if reportMin == c.Options.ReportMinTraffic {
		return c.Options
	}
	cloned := *c.Options
	cloned.ReportMinTraffic = reportMin
	return &cloned
}
