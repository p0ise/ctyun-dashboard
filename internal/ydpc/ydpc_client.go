package ydpc

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"ctyun-dashboard/internal/config"
)

const (
	DataPlaneFailLimit     = 2
	AutoBootCooldown       = 10 * time.Minute
	MqttRetryBackoff       = 5 * time.Minute
	EffectVerifyInterval   = 30 * time.Minute
	EffectVerifyFirstDelay = 5 * time.Minute
	EffectVerifySampleSec  = 60
)

type Deps struct {
	AppendLog        func(source, msg, level, accountName, platform string)
	SendNotification func(account map[string]any, title, content string)
	SaveConfig       func()
	State            *sync.RWMutex
}

type VmAction struct {
	Text  string `json:"text"`
	Level string `json:"level"`
	At    int64  `json:"at"`
}

type Metrics struct {
	Status              string              `json:"status"`
	VmStatus            string              `json:"vmStatus"`
	DurationMode        string              `json:"durationMode"`
	RemainHours         float64             `json:"remainHours"`
	RemainText          string              `json:"remainText"`
	LastHeartbeatTime   string              `json:"lastHeartbeatTime"`
	LastHeartbeatResult string              `json:"lastHeartbeatResult"`
	SuccessCount        int                 `json:"successCount"`
	ErrorCount          int                 `json:"errorCount"`
	Vms                 []map[string]any    `json:"vms"`
	VmActions           map[string]VmAction `json:"vmActions"`
}

type dataPlaneTask struct {
	mu             sync.Mutex
	running        bool
	stopFlag       bool
	conn           net.Conn
	failStreak     int
	configError    string
	lastProgressAt int64
	demoted        bool
	path           string // raw | tls | scg
	routeKind      string
}

type Client struct {
	mu      sync.Mutex
	Account map[string]any
	deps    Deps

	Soho       *SohoClient
	Metrics    Metrics
	mqtt       *MqttClient
	lastMqttAt time.Time

	dataPlaneTasks   map[string]*dataPlaneTask
	autoBootFailures map[string]string
	vmPrevOffState   map[string]bool
	lastVmsRefAt     time.Time

	workerRunning       bool
	stopCh              chan struct{}
	effectVerifyRunning bool
}

func NewClient(account map[string]any, deps Deps) *Client {
	if deps.State == nil {
		deps.State = new(sync.RWMutex)
	}
	dc := strOf(account["deviceCode"])
	soho := NewSohoClient(dc)
	if dc == "" {
		account["deviceCode"] = soho.DeviceID
	}
	soho.AccountType = firstNonEmpty(strOf(account["accountType"]), "main")

	var initVms []map[string]any
	if vs, ok := account["vms"].([]any); ok {
		for _, it := range vs {
			if m, ok := it.(map[string]any); ok {
				initVms = append(initVms, m)
			}
		}
	} else if vs, ok := account["vms"].([]map[string]any); ok {
		initVms = vs
	}
	if initVms == nil {
		initVms = []map[string]any{}
	}
	return &Client{
		Account:          account,
		deps:             deps,
		Soho:             soho,
		dataPlaneTasks:   make(map[string]*dataPlaneTask),
		autoBootFailures: make(map[string]string),
		vmPrevOffState:   make(map[string]bool),
		Metrics: Metrics{
			Status:              "offline",
			VmStatus:            "未知",
			DurationMode:        "permanent",
			RemainText:          "♾️ 永久使用",
			LastHeartbeatResult: "保活巡检待命中",
			Vms:                 initVms,
			VmActions:           make(map[string]VmAction),
		},
	}
}

func (c *Client) accName() string {
	c.deps.State.RLock()
	defer c.deps.State.RUnlock()
	return firstNonEmpty(strOf(c.Account["name"]), strOf(c.Account["user"]), "移动爱家账号")
}

func (c *Client) logMsg(source, msg, level string) {
	if c.deps.AppendLog != nil {
		c.deps.AppendLog(source, fmt.Sprintf("[%s] %s", c.accName(), msg), level, c.accName(), "ydpc")
	}
}

func (c *Client) recordVmAction(usid any, text, level string) {
	key := strOf(usid)
	if key == "" || text == "" {
		return
	}
	c.deps.State.Lock()
	c.mu.Lock()
	c.Metrics.VmActions[key] = VmAction{Text: text, Level: level, At: time.Now().UnixMilli()}
	c.mu.Unlock()
	c.deps.State.Unlock()
}

func (c *Client) currentVms() []map[string]any {
	c.deps.State.RLock()
	defer c.deps.State.RUnlock()
	return cloneVmMaps(c.currentVmsUnlocked())
}

func (c *Client) currentVmsUnlocked() []map[string]any {
	switch v := c.Account["vms"].(type) {
	case []map[string]any:
		return v
	case []any:
		res := make([]map[string]any, 0, len(v))
		for _, it := range v {
			if m, ok := it.(map[string]any); ok {
				res = append(res, m)
			}
		}
		return res
	default:
		return []map[string]any{}
	}
}

func cloneVmMaps(vms []map[string]any) []map[string]any {
	clones := make([]map[string]any, 0, len(vms))
	for _, vm := range vms {
		cloned := make(map[string]any, len(vm))
		for key, value := range vm {
			cloned[key] = value
		}
		clones = append(clones, cloned)
	}
	return clones
}

func cloneMapSnapshot(src map[string]any) map[string]any {
	cloned := make(map[string]any, len(src))
	for key, value := range src {
		switch nested := value.(type) {
		case map[string]any:
			cloned[key] = cloneMapSnapshot(nested)
		case []any:
			items := make([]any, len(nested))
			for i, item := range nested {
				if child, ok := item.(map[string]any); ok {
					items[i] = cloneMapSnapshot(child)
				} else {
					items[i] = item
				}
			}
			cloned[key] = items
		default:
			cloned[key] = value
		}
	}
	return cloned
}

func (c *Client) updateMetrics(update func(*Metrics)) {
	c.deps.State.Lock()
	update(&c.Metrics)
	c.deps.State.Unlock()
}

func (c *Client) updateVm(usid int64, update func(map[string]any)) {
	c.deps.State.Lock()
	for _, vm := range c.currentVmsUnlocked() {
		if int64Of(vm["userServiceId"]) == usid {
			update(vm)
			break
		}
	}
	c.deps.State.Unlock()
}

// IsVmOff returns true when a YDPC VM is powered off, stopped, expired, or unknown.
func IsVmOff(vm map[string]any) bool {
	if vm == nil {
		return true
	}
	st := strOf(vm["vmStatus"])
	if st == "" {
		st = strOf(vm["vmStatusShow"])
	}
	for _, kw := range []string{"关机", "停止", "未开机", "到期", "未知"} {
		if strings.Contains(st, kw) {
			return true
		}
	}
	if st == "23" || st == "16" || st == "0" {
		return true
	}
	code := intOf(vm["vmStatusCode"], -1)
	return code == 23 || code == 16 || code == 0
}

func IsVmLimitedExpired(vm map[string]any) bool {
	if vm == nil {
		return false
	}
	rt := strOf(vm["remainText"])
	if strOf(vm["durationMode"]) == "permanent" || strings.Contains(rt, "永久") {
		return false
	}
	if exh, _ := vm["_durationExhausted"].(bool); exh {
		return true
	}
	remain0 := false
	switch v := vm["remainHours"].(type) {
	case float64:
		if v <= 0 {
			remain0 = true
		}
	case int:
		if v <= 0 {
			remain0 = true
		}
	}
	if strings.Contains(rt, "0小时") || strings.Contains(rt, "已耗尽") || strings.Contains(rt, "用完") {
		remain0 = true
	}
	if strOf(vm["durationMode"]) == "limited" && remain0 {
		return true
	}
	if (strings.Contains(strOf(vm["skuName"]), "20小时") || strings.Contains(strOf(vm["vmName"]), "20小时")) && remain0 {
		return true
	}
	return false
}

func isScgVm(vm map[string]any) bool {
	if vm == nil {
		return false
	}
	if r, ok := vm["_route"].(VmRoute); ok {
		return r.Kind == "SCG"
	}
	if strings.EqualFold(strOf(vm["vendor"]), "SCG") {
		return true
	}
	return reSpuScg.MatchString(strOf(vm["spuCode"]))
}

func autoBootArmed(vm map[string]any, vms []map[string]any, features map[string]any) bool {
	hasAnyScg := false
	for _, x := range vms {
		if isScgVm(x) {
			hasAnyScg = true
			break
		}
	}
	accOn := hasAnyScg
	if features != nil {
		if b, exists := features["autoBoot"].(bool); exists {
			accOn = b
		}
	}
	vmOn := isScgVm(vm)
	if b, exists := vm["autoBootEnabled"].(bool); exists {
		vmOn = b
	}
	return accOn && vmOn
}

func (c *Client) Login(verificationCode, randomCode string) (map[string]any, error) {
	c.deps.State.RLock()
	user := strOf(c.Account["user"])
	password := strOf(c.Account["password"])
	accountType := firstNonEmpty(strOf(c.Account["accountType"]), "main")
	c.deps.State.RUnlock()
	data, err := c.Soho.Login(user, password, accountType, verificationCode, randomCode)
	if err != nil {
		return nil, err
	}
	if c.Soho.AccountType != "" {
		c.deps.State.Lock()
		c.Account["accountType"] = c.Soho.AccountType
		c.deps.State.Unlock()
	}
	return data, nil
}

func (c *Client) RefreshVms() ([]map[string]any, error) {
	if c.Soho.SohoToken == "" {
		if _, err := c.Login("", ""); err != nil {
			return c.currentVms(), err
		}
	}
	fresh, err := c.Soho.ListCloudPcs()
	if err != nil {
		return c.currentVms(), err
	}

	oldMap := make(map[string]map[string]any)
	for _, old := range c.currentVms() {
		oldMap[strOf(old["userServiceId"])] = old
	}

	for _, vm := range fresh {
		key := strOf(vm["userServiceId"])
		old := oldMap[key]
		if old != nil {
			for k, v := range old {
				if strings.HasPrefix(k, "_") {
					vm[k] = v
				}
			}
			for _, keep := range []string{"keepaliveEnabled", "keepaliveInterval", "lastKeepAliveAt", "autoBootEnabled", "vendor", "vendorName", "vendorProbedAt", "vendorProbeStale"} {
				if v, ok := old[keep]; ok {
					vm[keep] = v
				}
			}
		} else {
			vm["keepaliveEnabled"] = true
		}

		// Clear exhausted mark if balance renewed
		if rh, ok := vm["remainHours"].(float64); ok && rh > 0 {
			delete(vm, "_durationExhausted")
		}

		// Sticky vendor probe
		stale, _ := vm["vendorProbeStale"].(bool)
		if strOf(vm["vendor"]) == "" || stale {
			r := ResolveVmRoute(vm, nil)
			if r.Kind == "UNKNOWN" {
				if fa, ferr := c.Soho.GetFirmAuth(int64Of(vm["userServiceId"])); ferr == nil && fa != nil {
					r = ResolveVmRoute(vm, fa)
				} else {
					vm["vendorProbeStale"] = true
				}
			}
			if r.Kind != "UNKNOWN" {
				vCode, vName := RouteVendorLabel(r)
				vm["_route"] = r
				vm["vendor"] = vCode
				vm["vendorName"] = vName
				vm["vendorProbedAt"] = time.Now().UnixMilli()
				vm["vendorProbeStale"] = false
			}
		} else if _, has := vm["_route"].(VmRoute); !has {
			r := ResolveVmRoute(vm, nil)
			if r.Kind == "UNKNOWN" {
				r = RouteFromPersistedVendor(strOf(vm["vendor"]))
			}
			vm["_route"] = r
		}
	}

	c.deps.State.Lock()
	latestByID := make(map[string]map[string]any)
	for _, old := range c.currentVmsUnlocked() {
		latestByID[strOf(old["userServiceId"])] = old
	}
	for _, vm := range fresh {
		if old := latestByID[strOf(vm["userServiceId"])]; old != nil {
			for k, v := range old {
				if strings.HasPrefix(k, "_") {
					if k == "_durationExhausted" && intOf(vm["remainHours"], 0) > 0 {
						continue
					}
					vm[k] = v
				}
			}
			for _, key := range []string{"keepaliveEnabled", "keepaliveInterval", "lastKeepAliveAt", "autoBootEnabled", "vendor", "vendorName", "vendorProbedAt", "vendorProbeStale"} {
				if value, exists := old[key]; exists {
					vm[key] = value
				}
			}
		}
	}
	c.Account["vms"] = fresh
	c.Metrics.Vms = fresh
	c.lastVmsRefAt = time.Now()
	if len(fresh) > 0 {
		first := fresh[0]
		c.Metrics.VmStatus = strOf(first["vmStatus"])
		c.Metrics.DurationMode = strOf(first["durationMode"])
		if rh, ok := first["remainHours"].(float64); ok {
			c.Metrics.RemainHours = rh
		}
		c.Metrics.RemainText = strOf(first["remainText"])
		stats, _ := c.Account["stats"].(map[string]any)
		if stats == nil {
			stats = map[string]any{}
			c.Account["stats"] = stats
		}
		stats["vmStatus"] = c.Metrics.VmStatus
		stats["durationMode"] = c.Metrics.DurationMode
		stats["remainHours"] = c.Metrics.RemainHours
		stats["remainText"] = c.Metrics.RemainText
	}
	c.deps.State.Unlock()

	c.DetectKeepAliveFailure(fresh)
	if c.deps.SaveConfig != nil {
		c.deps.SaveConfig()
	}
	return c.currentVms(), nil
}

func (c *Client) findVm(usid int64) map[string]any {
	for _, vm := range c.currentVms() {
		if int64Of(vm["userServiceId"]) == usid {
			return vm
		}
	}
	return nil
}

func (c *Client) SendHeartbeat(usid int64) map[string]any {
	vm := c.findVm(usid)
	if vm != nil && IsVmOff(vm) {
		c.recordVmAction(usid, "云电脑处于关机状态（跳过心跳）", "idle")
		return map[string]any{"success": false, "message": "云电脑处于关机状态"}
	}
	res, err := c.Soho.Heartbeat(usid)
	if err != nil {
		c.updateMetrics(func(m *Metrics) { m.ErrorCount++ })
		c.recordVmAction(usid, "SOHO 心跳异常: "+err.Error(), "error")
		return map[string]any{"success": false, "message": err.Error()}
	}
	go c.Soho.PointEvent("heartbeat", map[string]any{"userServiceId": usid})
	ok := intOf(res["code"], -1) == 2000
	if ok {
		c.updateMetrics(func(m *Metrics) {
			m.SuccessCount++
			m.LastHeartbeatTime = config.BeijingClockString()
			m.Status = "online"
		})
		c.recordVmAction(usid, "SOHO 控制面心跳成功", "ok")
	} else {
		c.updateMetrics(func(m *Metrics) { m.ErrorCount++ })
		c.recordVmAction(usid, "SOHO 心跳返回: "+strOf(res["msg"]), "warn")
	}
	return map[string]any{"success": ok, "message": strOf(res["msg"]), "data": res}
}

func (c *Client) PingCag(usid int64, holdSeconds int) map[string]any {
	if holdSeconds <= 0 {
		holdSeconds = 3
	}
	vm := c.findVm(usid)
	if vm != nil && IsVmOff(vm) {
		return map[string]any{"success": false, "message": "云电脑处于关机状态"}
	}
	if vm != nil && isScgVm(vm) {
		return map[string]any{"success": false, "message": "SCG 底座无 CAG 通道，本次未发起握手"}
	}
	fa, err := c.Soho.GetFirmAuth(usid)
	if err != nil {
		return map[string]any{"success": false, "message": err.Error()}
	}
	if firstNonEmpty(strOf(fa["cagIp"]), strOf(fa["cagHost"])) == "" {
		return map[string]any{"success": false, "message": "未暴露 CAG 地址"}
	}
	res, err := PerformCagAuthHold(fa, holdSeconds)
	if err != nil {
		msg := err.Error()
		if vm != nil && (strings.Contains(msg, "用完") || strings.Contains(msg, "已用尽") || strings.Contains(msg, "计费周期") || strings.Contains(msg, "到期") || strings.Contains(msg, "欠费")) {
			c.updateVm(usid, func(vm map[string]any) {
				vm["_durationExhausted"] = true
				vm["remainHours"] = 0.0
			})
		}
		c.updateMetrics(func(m *Metrics) { m.ErrorCount++ })
		c.recordVmAction(usid, "CAG 握手失败: "+msg, "error")
		return map[string]any{"success": false, "message": msg}
	}
	c.updateMetrics(func(m *Metrics) {
		m.SuccessCount++
		m.LastHeartbeatTime = config.BeijingClockString()
	})
	c.deps.State.Lock()
	if stats, ok := c.Account["stats"].(map[string]any); ok {
		stats["lastKeepAliveTime"] = config.BeijingTimeString()
		stats["keepAliveStatus"] = "online"
	}
	c.deps.State.Unlock()
	if c.deps.SaveConfig != nil {
		c.deps.SaveConfig()
	}
	c.recordVmAction(usid, "CAG 控制面握手通过", "ok")
	return map[string]any{"success": res.Success, "cagCode": res.CagCode, "message": res.Message}
}

func (c *Client) ControlPower(usid int64, action string) map[string]any {
	if usid <= 0 {
		return map[string]any{"success": false, "message": "未找到有效的 userServiceId"}
	}
	act := strings.ToLower(strings.TrimSpace(action))
	switch act {
	case "reboot", "restart", "shutdown", "poweroff", "poweron", "boot", "awake", "start":
	default:
		return map[string]any{"success": false, "message": "未知的电源操作: " + action}
	}
	if c.Soho.SohoToken == "" {
		if _, err := c.Login("", ""); err != nil {
			return map[string]any{"success": false, "message": err.Error()}
		}
	}
	switch act {
	case "reboot", "restart":
		ok, msg := c.Soho.RebootVm(usid)
		go func() {
			time.Sleep(3 * time.Second)
			_, _ = c.RefreshVms()
		}()
		return map[string]any{"success": ok, "message": firstNonEmpty(msg, "重启指令已下发")}
	case "shutdown", "poweroff":
		ok, msg := c.Soho.ShutdownVm(usid)
		go func() {
			time.Sleep(2 * time.Second)
			_, _ = c.RefreshVms()
		}()
		return map[string]any{"success": ok, "message": firstNonEmpty(msg, "关机指令已下发")}
	case "poweron", "boot", "awake", "start":
		return c.BootVmViaCag(usid)
	}
	return map[string]any{"success": false, "message": "未知的电源操作: " + action}
}

func (c *Client) BootVmViaCag(usid int64) map[string]any {
	res, err := c.bootVM(usid)
	if err != nil {
		return map[string]any{"success": false, "message": err.Error()}
	}
	return res
}

func (c *Client) autoBoot(usid int64) {
	res, err := c.bootVM(usid)
	var failure string
	if errors.Is(err, config.ErrPlatformConfig) || errors.Is(err, errCAGCredentials) {
		failure = err.Error()
	} else if err != nil || res["success"] != true {
		failure = "本次自动开机未成功，请检查平台连接和设备状态"
	}
	c.mu.Lock()
	c.autoBootFailures[strOf(usid)] = failure
	c.mu.Unlock()
	if failure != "" {
		c.logMsg("CAG", failure, "warning")
	}
}

func (c *Client) bootVM(usid int64) (map[string]any, error) {
	if c.Soho.SohoToken == "" {
		if _, err := c.Login("", ""); err != nil {
			return nil, err
		}
	}
	fa, err := c.Soho.GetFirmAuth(usid)
	if err != nil {
		return nil, fmt.Errorf("getFirmAuth 失败: %w", err)
	}
	vm := c.findVm(usid)
	r := ResolveVmRoute(vm, fa)
	if allow, reason := RouteGate(&r); !allow {
		return nil, errors.New(reason)
	}
	if r.Kind == "SCG" {
		cem, err := readCEM()
		if err != nil {
			return nil, err
		}
		return c.bootVmViaCem(usid, fa, cem), nil
	}
	creds, err := operatorCAGCipher()
	if err != nil {
		return nil, err
	}
	boot := creds.bootVM(fa, CagBootOptions{
		BootWait: 180,
	})
	if boot.ConfigErr != nil {
		return nil, boot.ConfigErr
	}
	if boot.Success {
		go func() {
			time.Sleep(3 * time.Second)
			_, _ = c.RefreshVms()
		}()
	}
	return map[string]any{
		"success":       boot.Success,
		"message":       firstNonEmpty(boot.Message, "ZTE CAG 开机完成"),
		"waitedSeconds": boot.WaitedSeconds,
	}, nil
}

func (c *Client) bootVmViaCem(usid int64, fa map[string]any, cem *cemCredentials) map[string]any {
	res := cem.bootVM(fa, 180)
	if res.OK {
		go func() {
			time.Sleep(3 * time.Second)
			_, _ = c.RefreshVms()
		}()
		return map[string]any{"success": true, "message": "SCG CEM 开机指令已完成，会话就绪"}
	}
	// Independently verify via listCloudPcs
	if vms, err := c.Soho.ListCloudPcs(); err == nil {
		for _, v := range vms {
			if int64Of(v["userServiceId"]) == usid && !IsVmOff(v) {
				return map[string]any{"success": true, "message": "独立核验确认云电脑已运行"}
			}
		}
	}
	if res.Pending {
		go func() {
			time.Sleep(10 * time.Second)
			_, _ = c.RefreshVms()
		}()
		return map[string]any{"success": true, "message": "CEM 开机指令已下发，机器仍在启动中..."}
	}
	return map[string]any{"success": false, "message": res.Message}
}

// ---------- Data Plane Manager ----------

func (c *Client) IsDataPlaneActive(usid any) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.dataPlaneTasks[strOf(usid)]
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.running && t.failStreak < DataPlaneFailLimit
}

func (c *Client) StopDataPlaneTask(usid any) {
	c.stopDataPlaneTask(usid, false)
}

func (c *Client) stopDataPlaneTask(usid any, preservePause bool) {
	key := strOf(usid)
	c.mu.Lock()
	t := c.dataPlaneTasks[key]
	if t != nil {
		if preservePause {
			t.mu.Lock()
			paused := t.configError != ""
			t.mu.Unlock()
			if paused {
				c.mu.Unlock()
				return
			}
		}
		delete(c.dataPlaneTasks, key)
	}
	c.mu.Unlock()
	if t == nil {
		return
	}
	t.mu.Lock()
	t.stopFlag = true
	t.running = false
	conn := t.conn
	t.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	c.logMsg("CAGRAW", fmt.Sprintf("数据面保活已停止 (userServiceId: %s)", key), "info")
	c.recordVmAction(usid, "数据面保活已停止", "off")
}

func (c *Client) startDataPlaneTask(vm map[string]any, usid int64) {
	key := strconv.FormatInt(usid, 10)
	c.mu.Lock()
	if c.dataPlaneTasks[key] != nil {
		c.mu.Unlock()
		return
	}
	rk := ""
	if r, ok := vm["_route"].(VmRoute); ok {
		rk = r.Kind
	}
	task := &dataPlaneTask{running: true, routeKind: rk}
	c.dataPlaneTasks[key] = task
	c.mu.Unlock()

	holdS := intOf(vm["_dataPlaneHoldSeconds"], 900)
	if holdS <= 0 {
		holdS = 900
	}

	c.logMsg("CAGRAW", fmt.Sprintf("🚀 数据面保活已启动 (userServiceId: %s)", key), "info")
	c.recordVmAction(usid, "📡 数据面隧道建立中", "idle")

	go func() {
		defer func() {
			c.mu.Lock()
			// A config failure stays paused until the operator toggles the task or restarts.
			task.mu.Lock()
			paused := task.configError != ""
			task.mu.Unlock()
			if !paused && c.dataPlaneTasks[key] == task {
				delete(c.dataPlaneTasks, key)
			}
			c.mu.Unlock()
		}()

		for {
			task.mu.Lock()
			stop := task.stopFlag || !task.running
			task.mu.Unlock()
			if stop {
				return
			}

			if c.Soho.SohoToken == "" {
				_, _ = c.Login("", "")
			}
			fa, err := c.Soho.GetFirmAuth(usid)
			if err != nil {
				if errors.Is(err, config.ErrPlatformConfig) {
					c.pauseDataPlane(task, err)
					return
				}
				c.noteDataPlaneFailure(task, usid, err.Error())
				time.Sleep(30 * time.Second)
				continue
			}

			r := ResolveVmRoute(vm, fa)
			if !c.acceptDataPlaneRoute(task, usid, r) {
				// Keep the task and failure count across ticks, as with a failed lookup.
				time.Sleep(30 * time.Second)
				continue
			}
			if r.Kind == "SCG" {
				task.mu.Lock()
				task.path = "scg"
				task.routeKind = "SCG"
				task.mu.Unlock()

				pres := DescribeScgMaterialPresence(fa)
				if !pres.ScAuthCode || !pres.VmID {
					msg := fmt.Sprintf("SCG 材料未下发（scAuthCode=%v vmId=%v）", pres.ScAuthCode, pres.VmID)
					c.noteDataPlaneFailure(task, usid, msg)
					c.logMsg("SCG", msg+" —— 60s 后重试", "warning")
					c.recordVmAction(usid, "⏸ SCG 材料未下发（机器可能未运行）· 等待重试", "warn")
					time.Sleep(60 * time.Second)
					continue
				}
				sess, err := RunScgSession(ScgSessionOptions{
					FirmAuth:    fa,
					HoldSeconds: holdS,
					Timeout:     10 * time.Second,
					OnSlowPlane: func() { c.SendHeartbeat(usid) },
					ShouldStop:  func() bool { task.mu.Lock(); defer task.mu.Unlock(); return task.stopFlag || !task.running },
				})
				if err != nil {
					if errors.Is(err, config.ErrPlatformConfig) {
						c.pauseDataPlane(task, err)
						return
					}
					c.noteDataPlaneFailure(task, usid, err.Error())
					c.logMsg("SCG", "SCG 数据面异常，30s 后重试: "+err.Error(), "warning")
					time.Sleep(30 * time.Second)
					continue
				}
				c.noteDataPlaneProgress(task, usid)
				lvl := "warning"
				actLvl := "warn"
				actTxt := "📡 SCG 切片完成（仅通道就绪，未见显示数据），重拨中"
				if sess.DisplayProven {
					lvl = "success"
					actLvl = "ok"
					actTxt = "📡 SCG 切片完成（已观察到显示数据），重拨中"
				}
				c.logMsg("SCG", fmt.Sprintf("SCG 切片结束：会话 %d，通道 [%s]，帧 %d / 应答 %d，重拨中",
					sess.SessionID, strings.Join(sess.Channels, ","), sess.Frames, sess.Responses), lvl)
				c.recordVmAction(usid, actTxt, actLvl)
				continue
			}

			// ZTE branch
			creds, err := operatorCAGCipher()
			if err != nil {
				c.pauseDataPlane(task, err)
				return
			}
			boot := creds.bootVM(fa, CagBootOptions{
				BootWait: 90,
			})
			if boot.ConfigErr != nil {
				c.pauseDataPlane(task, boot.ConfigErr)
				return
			}
			if !boot.Success || boot.ConnectStr == "" {
				errMsg := firstNonEmpty(boot.Message, "未取得 connectStr")
				if strings.Contains(errMsg, "用完") || strings.Contains(errMsg, "已用尽") || strings.Contains(errMsg, "计费周期") || strings.Contains(errMsg, "欠费") {
					c.updateVm(usid, func(vm map[string]any) {
						vm["_durationExhausted"] = true
						vm["durationMode"] = "limited"
						vm["remainHours"] = 0.0
						vm["remainText"] = "⏱️ 0小时"
					})
					c.logMsg("CAGRAW", "当前计费周期时长已耗尽，数据面保活已停止，改由控制面保活接管", "warning")
					c.recordVmAction(usid, "时长已耗尽 · 数据面无法建立，改走控制面", "warn")
					return
				}
				c.noteDataPlaneFailure(task, usid, errMsg)
				c.logMsg("CAGRAW", "数据面获取 connectStr 失败，30s 后重试: "+errMsg, "warning")
				time.Sleep(30 * time.Second)
				continue
			}

			decoded := zteDecodeConnectStr(creds.csap, boot.ConnectStr)
			parsed := ParseConnectCommand(decoded)
			innerHost := parsed.SpiceHost
			innerPort := parsed.KcpDestPort
			if innerPort <= 0 {
				innerPort = parsed.SpicePort
			}
			vmID := firstNonEmpty(parsed.VmID, strOf(fa["vmId"]))
			ir := ResolveInnerRoute(innerHost)
			if ir.Path == "reject" {
				c.noteDataPlaneFailure(task, usid, ir.Reason)
				time.Sleep(30 * time.Second)
				continue
			}
			task.mu.Lock()
			task.path = ir.Path
			task.mu.Unlock()

			if ir.Path == "tls" {
				sess, err := RunTlsSpiceSession(TlsSpiceOptions{
					OuterHost:   strOf(fa["cagIp"]),
					OuterPort:   intOf(fa["cagPort"], DefaultCagPort),
					InnerHost:   innerHost,
					InnerPort:   innerPort,
					ProxySport:  parsed.SpicePort,
					VmID:        vmID,
					Key:         parsed.SessionKey,
					TraceID:     parsed.TraceID,
					Timeout:     15 * time.Second,
					HoldSeconds: holdS,
					OnEstablished: func(info TlsSpiceEstablishedInfo) {
						c.logMsg("CAGTLS", fmt.Sprintf("✅ 数据面会话已建立 (conv=%d spice=%d 子通道 %d/%d)", info.Conv, info.SpiceSessionID, info.AuthedSubLinks, info.SubLinks), "success")
						c.noteDataPlaneProgress(task, usid)
					},
					ShouldStop: func() bool { task.mu.Lock(); defer task.mu.Unlock(); return task.stopFlag || !task.running },
				})
				if err != nil {
					if errors.Is(err, config.ErrPlatformConfig) {
						c.pauseDataPlane(task, err)
						return
					}
					c.noteDataPlaneFailure(task, usid, err.Error())
					time.Sleep(30 * time.Second)
					continue
				}
				c.recordVmAction(usid, fmt.Sprintf("📡 数据面切片完成 (TLS+SPICE)，重拨中 (消息 %d / 心跳 %d)", sess.Messages, sess.Heartbeats), "ok")
				continue
			}

			// IPv6 raw ZTEC
			dial, err := DialCagTcpRaw(strOf(fa["cagIp"]), intOf(fa["cagPort"], DefaultCagPort), innerHost, innerPort, vmID, 15*time.Second)
			if err != nil {
				c.noteDataPlaneFailure(task, usid, err.Error())
				time.Sleep(30 * time.Second)
				continue
			}
			task.mu.Lock()
			task.conn = dial.Conn
			task.mu.Unlock()
			c.logMsg("CAGRAW", fmt.Sprintf("✅ 数据面保活隧道已建立 (conv=%d)，hold %d 分钟", dial.Conv, holdS/60), "success")
			c.noteDataPlaneProgress(task, usid)

			counters := KeepaliveRawZtecLoop(dial.Conn, holdS, func() bool {
				task.mu.Lock()
				defer task.mu.Unlock()
				return task.stopFlag || !task.running
			})
			task.mu.Lock()
			task.conn = nil
			task.mu.Unlock()
			c.recordVmAction(usid, fmt.Sprintf("📡 数据面切片完成，重拨中 (hb 收/发 %d/%d)", counters.HBRecv, counters.HBSent), "ok")
		}
	}()
}

func (c *Client) acceptDataPlaneRoute(task *dataPlaneTask, usid int64, route VmRoute) bool {
	if ok, reason := RouteGate(&route); !ok {
		c.noteDataPlaneFailure(task, usid, reason)
		return false
	}
	return true
}

func (c *Client) pauseDataPlane(task *dataPlaneTask, err error) {
	task.mu.Lock()
	task.running = false
	task.configError = err.Error()
	task.mu.Unlock()
	c.logMsg("KeepAlive", err.Error()+"，已暂停数据面保活。配置后请重新启用任务或重启服务。", "warning")
}

func (c *Client) noteDataPlaneProgress(task *dataPlaneTask, usid int64) {
	task.mu.Lock()
	task.failStreak = 0
	task.demoted = false
	task.lastProgressAt = time.Now().UnixMilli()
	task.mu.Unlock()
	c.updateVm(usid, func(vm map[string]any) {
		delete(vm, "_lastFailureKind")
		delete(vm, "_lastFailureText")
	})
}

func (c *Client) noteDataPlaneFailure(task *dataPlaneTask, usid int64, errMsg string) {
	kind := ClassifyZteError(errMsg)
	task.mu.Lock()
	task.failStreak++
	if task.failStreak >= DataPlaneFailLimit {
		task.demoted = true
	}
	task.mu.Unlock()
	c.updateVm(usid, func(vm map[string]any) {
		vm["_lastFailureKind"] = kind
		vm["_lastFailureText"] = errMsg
	})
}

// ---------- Detection & Independent Verifier ----------

func (c *Client) DetectKeepAliveFailure(vms []map[string]any) {
	c.deps.State.RLock()
	vms = cloneVmMaps(vms)
	c.deps.State.RUnlock()
	for _, vm := range vms {
		key := strOf(vm["userServiceId"])
		isOff := IsVmOff(vm)
		en := true
		if b, ok := vm["keepaliveEnabled"].(bool); ok {
			en = b
		}
		c.deps.State.Lock()
		wasOff, seen := c.vmPrevOffState[key]
		c.vmPrevOffState[key] = isOff
		failed := seen && !wasOff && isOff && en && !IsVmLimitedExpired(vm)
		var accountSnapshot map[string]any
		if failed {
			if stats, ok := c.Account["stats"].(map[string]any); ok {
				stats["lastKeepAliveFailureAt"] = config.BeijingTimeString()
			}
			accountSnapshot = cloneMapSnapshot(c.Account)
		}
		c.deps.State.Unlock()
		if failed {
			c.logMsg("KeepAlive", fmt.Sprintf("[%s] 🚨 保活失效告警：机器由「运行中」变为「已关机」", strOf(vm["vmName"])), "error")
			c.recordVmAction(vm["userServiceId"], "🚨 检测到保活失效（运行中→已关机）", "error")
			if c.deps.SendNotification != nil {
				c.deps.SendNotification(accountSnapshot,
					fmt.Sprintf("🚨 保活失效：%s / %s", c.accName(), strOf(vm["vmName"])),
					"移动爱家云电脑已由「运行中」变为「已关机」，请检查控制台保活日志。")
			}
		}
	}
}

func (c *Client) VerifyKeepAliveEffect(durationSec, intervalSec int) map[string]any {
	if durationSec < 15 {
		durationSec = 15
	}
	if durationSec > 600 {
		durationSec = 600
	}
	if intervalSec < 5 {
		intervalSec = 5
	}
	if intervalSec > 120 {
		intervalSec = 120
	}
	started := time.Now()
	snapshots := []map[string]any{}
	errList := []map[string]any{}
	stoppedEarly := false
	stopReason := ""
	var firstOffAt any
	var firstOffSec any
	var scopeIDs []string

	c.logMsg("CAG", fmt.Sprintf("启动独立状态验证：持续 %ds，每 %ds 采样一次电源状态", durationSec, intervalSec), "info")

	expected := make(map[string]bool)
	for _, v := range c.currentVms() {
		en := true
		if b, ok := v["keepaliveEnabled"].(bool); ok {
			en = b
		}
		if en && !IsVmLimitedExpired(v) {
			expected[strOf(v["userServiceId"])] = true
		}
	}

	count := 0
	for int(time.Since(started).Seconds()) < durationSec {
		count++
		elapsed := int(time.Since(started).Seconds())
		vms, err := c.Soho.ListCloudPcs()
		if err != nil {
			errList = append(errList, map[string]any{"index": count, "elapsedSeconds": elapsed, "error": err.Error()})
		} else {
			running, off := 0, 0
			scopeIDs = nil
			parts := []string{}
			for _, v := range vms {
				id := strOf(v["userServiceId"])
				if len(expected) > 0 && !expected[id] {
					continue
				}
				scopeIDs = append(scopeIDs, id)
				if IsVmOff(v) {
					off++
				} else {
					running++
				}
				parts = append(parts, fmt.Sprintf("%s=%s", strOf(v["vmName"]), strOf(v["vmStatus"])))
			}
			snapshots = append(snapshots, map[string]any{
				"index": count, "elapsedSeconds": elapsed, "total": running + off,
				"running": running, "off": off, "statusText": strings.Join(parts, ", "),
			})
			if off > 0 {
				stoppedEarly = true
				stopReason = "power_state_not_running"
				firstOffAt = time.Now().UTC().Format(time.RFC3339)
				firstOffSec = elapsed
				break
			}
		}
		if int(time.Since(started).Seconds()) >= durationSec {
			break
		}
		time.Sleep(time.Duration(intervalSec) * time.Second)
	}

	durActual := int(time.Since(started).Seconds())
	poweredThroughout := len(snapshots) > 0 && !stoppedEarly && durActual >= durationSec-1
	if poweredThroughout {
		last := snapshots[len(snapshots)-1]
		if intOf(last["total"], 0) == 0 || intOf(last["off"], 0) > 0 {
			poweredThroughout = false
		}
	}
	ok := poweredThroughout && len(errList) == 0
	return map[string]any{
		"ok":                       ok,
		"userServiceIds":           scopeIDs,
		"requestedDurationSeconds": durationSec,
		"intervalSeconds":          intervalSec,
		"durationSeconds":          durActual,
		"snapshots":                snapshots,
		"errors":                   errList,
		"poweredThroughout":        poweredThroughout,
		"firstOffAt":               firstOffAt,
		"firstOffSeconds":          firstOffSec,
		"stoppedEarly":             stoppedEarly,
		"stopReason":               stopReason,
	}
}

// ---------- Worker & View ----------

func (c *Client) WorkerRunning() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.workerRunning
}

func (c *Client) StartKeepAliveWorker() {
	c.mu.Lock()
	if c.workerRunning {
		c.mu.Unlock()
		return
	}
	c.workerRunning = true
	stopCh := make(chan struct{})
	c.stopCh = stopCh
	c.mu.Unlock()

	c.deps.State.RLock()
	defSec := intOf(c.Account["keepaliveInterval"], 600)
	c.deps.State.RUnlock()
	if defSec < 60 {
		defSec = 60
	}
	c.logMsg("CAG", fmt.Sprintf("移动爱家多机独立时间戳看门狗已启动 (基准周期: %d 分钟)...", defSec/60), "info")

	go func() {
		t := time.NewTimer(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-t.C:
				c.runTick()
				t.Reset(20 * time.Second)
			}
		}
	}()
}

func (c *Client) StopKeepAliveWorker() {
	c.mu.Lock()
	if !c.workerRunning {
		c.mu.Unlock()
		return
	}
	c.workerRunning = false
	if c.stopCh != nil {
		close(c.stopCh)
		c.stopCh = nil
	}
	keys := make([]string, 0, len(c.dataPlaneTasks))
	for k := range c.dataPlaneTasks {
		keys = append(keys, k)
	}
	mq := c.mqtt
	c.mqtt = nil
	c.mu.Unlock()

	for _, k := range keys {
		c.StopDataPlaneTask(k)
	}
	if mq != nil {
		mq.Disconnect()
	}
}

func (c *Client) runTick() {
	vms := c.currentVms()
	c.deps.State.RLock()
	features, _ := c.Account["features"].(map[string]any)
	featureSnapshot := cloneMapSnapshot(features)
	defInterval := intOf(c.Account["keepaliveInterval"], 600)
	lastVmsRefAt := c.lastVmsRefAt
	c.deps.State.RUnlock()
	kaOn := true
	ctrlOn := true
	mqttOn := true
	dpOn := true
	if featureSnapshot != nil {
		if b, ok := featureSnapshot["keepAlive"].(bool); ok {
			kaOn = b
		}
		if b, ok := featureSnapshot["controlPlaneKeepalive"].(bool); ok {
			ctrlOn = b
		}
		if b, ok := featureSnapshot["mqttKeepAlive"].(bool); ok {
			mqttOn = b
		}
		if b, ok := featureSnapshot["dataPlaneKeepalive"].(bool); ok {
			dpOn = b
		}
	}

	if !kaOn || (!ctrlOn && !mqttOn && !dpOn) {
		c.mu.Lock()
		keys := make([]string, 0, len(c.dataPlaneTasks))
		for k := range c.dataPlaneTasks {
			keys = append(keys, k)
		}
		c.mu.Unlock()
		for _, k := range keys {
			c.StopDataPlaneTask(k)
		}
		c.updateMetrics(func(m *Metrics) {
			m.Status = "offline"
			m.LastHeartbeatResult = "自动化保活通道已全部关闭 (待命中)"
		})
		for _, vm := range vms {
			c.recordVmAction(vm["userServiceId"], "全局保活已关闭 · 本机未参与巡检", "off")
		}
		return
	}

	if lastVmsRefAt.IsZero() || time.Since(lastVmsRefAt) > 60*time.Second {
		_, _ = c.RefreshVms()
		vms = c.currentVms()
	}

	anyRunning := false
	for _, vm := range vms {
		if !IsVmOff(vm) {
			anyRunning = true
			break
		}
	}

	// MQTT keepalive
	if mqttOn && anyRunning {
		c.ensureMqttConnection()
	} else {
		c.mu.Lock()
		mq := c.mqtt
		c.mqtt = nil
		c.mu.Unlock()
		if mq != nil {
			mq.Disconnect()
		}
	}

	nowMS := time.Now().UnixMilli()
	if defInterval < 60 {
		defInterval = 60
	}

	for _, vm := range vms {
		usid := int64Of(vm["userServiceId"])
		vmEn := true
		if b, ok := vm["keepaliveEnabled"].(bool); ok {
			vmEn = b
		}
		if !vmEn {
			c.StopDataPlaneTask(usid)
			continue
		}
		if IsVmOff(vm) {
			c.stopDataPlaneTask(usid, dpOn)
			if !IsVmLimitedExpired(vm) && autoBootArmed(vm, vms, featureSnapshot) {
				if c.markAutoBootAttempt(usid, nowMS) {
					c.logMsg("CAG", fmt.Sprintf("[%s] 🛡️ 自动开机守护触发，正在拉起...", strOf(vm["vmName"])), "info")
					go c.autoBoot(usid)
				}
			}
			continue
		}

		c.mu.Lock()
		delete(c.autoBootFailures, strOf(usid))
		c.mu.Unlock()
		// Data plane
		if dpOn && !IsVmLimitedExpired(vm) {
			c.startDataPlaneTask(vm, usid)
		} else {
			c.stopDataPlaneTask(usid, dpOn)
		}

		// Control plane (suppressed when data plane is actively healthy)
		if ctrlOn && !c.IsDataPlaneActive(usid) {
			intervalSec := intOf(vm["keepaliveInterval"], defInterval)
			if intervalSec < 60 {
				intervalSec = 60
			}
			if c.markHeartbeatAttempt(usid, nowMS, intervalSec) {
				c.SendHeartbeat(usid)
				if !isScgVm(vm) {
					c.PingCag(usid, 3)
				}
			}
		}
	}

	summary := c.BuildSummaryText()
	c.updateMetrics(func(m *Metrics) {
		if anyRunning {
			m.Status = "online"
		} else {
			m.Status = "offline"
		}
		m.LastHeartbeatResult = summary
	})
}

func (c *Client) markAutoBootAttempt(usid int64, nowMS int64) bool {
	c.deps.State.Lock()
	defer c.deps.State.Unlock()
	for _, vm := range c.currentVmsUnlocked() {
		if int64Of(vm["userServiceId"]) != usid {
			continue
		}
		if nowMS-int64Of(vm["_lastAutoBootAt"]) < int64(AutoBootCooldown/time.Millisecond) {
			return false
		}
		vm["_lastAutoBootAt"] = nowMS
		return true
	}
	return false
}

func (c *Client) markHeartbeatAttempt(usid int64, nowMS int64, intervalSec int) bool {
	c.deps.State.Lock()
	defer c.deps.State.Unlock()
	for _, vm := range c.currentVmsUnlocked() {
		if int64Of(vm["userServiceId"]) != usid {
			continue
		}
		if nowMS-int64Of(vm["lastKeepAliveAt"]) < int64(intervalSec)*1000 {
			return false
		}
		vm["lastKeepAliveAt"] = nowMS
		return true
	}
	return false
}

func (c *Client) ensureMqttConnection() {
	c.mu.Lock()
	if c.mqtt != nil && c.mqtt.IsConnected() {
		c.mu.Unlock()
		return
	}
	if !c.lastMqttAt.IsZero() && time.Since(c.lastMqttAt) < MqttRetryBackoff {
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()

	info, err := c.Soho.GetMqttConnectInfo()
	if err != nil {
		c.mu.Lock()
		c.lastMqttAt = time.Now()
		c.mu.Unlock()
		return
	}
	host := firstNonEmpty(strOf(info["host"]), "alive.soho.komect.com")
	port := intOf(info["port"], 8883)
	cid := strOf(info["clientId"])
	user := firstNonEmpty(strOf(info["userName"]), strOf(info["username"]))
	pwd := firstNonEmpty(strOf(info["jwt"]), strOf(info["password"]))
	ka := intOf(info["mqttKeepAlive"], intOf(info["keepAlive"], 60))

	mq := NewMqttClient(host, port, cid, user, pwd, ka)
	if err := mq.Connect(10 * time.Second); err != nil {
		c.mu.Lock()
		c.lastMqttAt = time.Now()
		c.mu.Unlock()
		c.logMsg("MQTT", "MQTT 建连失败（5 分钟退避）: "+err.Error(), "warning")
		return
	}
	c.mu.Lock()
	c.mqtt = mq
	c.mu.Unlock()
	c.logMsg("MQTT", fmt.Sprintf("✅ MQTT 长连接保活已建立 (%s:%d)", host, port), "success")
}

func (c *Client) BuildSummaryText() string {
	vms := c.currentVms()
	if len(vms) == 0 {
		return "名下暂未发现云电脑"
	}
	running, off, paused := 0, 0, 0
	for _, vm := range vms {
		if b, ok := vm["keepaliveEnabled"].(bool); ok && !b {
			paused++
			continue
		}
		if IsVmOff(vm) {
			off++
		} else {
			running++
		}
	}
	var seg []string
	if running > 0 {
		seg = append(seg, fmt.Sprintf("%d 台运行中·巡检中", running))
	}
	if off > 0 {
		seg = append(seg, fmt.Sprintf("%d 台已关机", off))
	}
	if paused > 0 {
		seg = append(seg, fmt.Sprintf("%d 台单机保活关闭", paused))
	}
	return fmt.Sprintf("多机独立巡检 (%s)", strings.Join(seg, " / "))
}

// DescribeVmKeepAlive reports local activity and server acceptance. Neither proves the VM stayed awake.
func (c *Client) DescribeVmKeepAlive(vm map[string]any) map[string]any {
	usid := strOf(vm["userServiceId"])
	vmName := strOf(vm["vmName"])
	running := !IsVmOff(vm)
	keepaliveOn := true
	if b, ok := vm["keepaliveEnabled"].(bool); ok {
		keepaliveOn = b
	}
	defSec := intOf(c.Account["keepaliveInterval"], 600)
	if defSec < 60 {
		defSec = 60
	}
	intervalSec := intOf(vm["keepaliveInterval"], defSec)
	if intervalSec < 60 {
		intervalSec = 60
	}
	lastAt := int64Of(vm["lastKeepAliveAt"])
	nextDueAt := int64(0)
	if lastAt > 0 {
		nextDueAt = lastAt + int64(intervalSec)*1000
	}

	routeKind := strOf(vm["vendor"])
	routeReason := ""
	routeRefused := false
	if r, ok := vm["_route"].(VmRoute); ok {
		routeKind = r.Kind
		routeReason = r.Reason
		routeRefused = !r.Supported
	}
	limitedExpired := IsVmLimitedExpired(vm)
	features, _ := c.Account["features"].(map[string]any)
	autoBootArmed := autoBootArmed(vm, c.currentVmsUnlocked(), features)
	globalOff := false
	if feats, ok := c.Account["features"].(map[string]any); ok {
		if b, exists := feats["keepAlive"].(bool); exists && !b {
			globalOff = true
		}
	}

	c.mu.Lock()
	bootFailure := c.autoBootFailures[usid]
	dpTask := c.dataPlaneTasks[usid]
	dpConfigError := ""
	dpPath := ""
	dpChannel := ""
	dpActive := false
	if dpTask != nil {
		dpTask.mu.Lock()
		dpActive = dpTask.running && dpTask.failStreak < DataPlaneFailLimit
		dpConfigError = dpTask.configError
		dpPath = dpTask.path
		dpTask.mu.Unlock()
		switch dpPath {
		case "raw":
			dpChannel = "IPv6 raw"
		case "tls":
			dpChannel = "IPv4 TLS+SPICE"
		case "scg":
			dpChannel = "SCG TLS+SPICE"
		}
	}
	rec, hasRec := c.Metrics.VmActions[usid]
	c.mu.Unlock()

	failureKind := strOf(vm["_lastFailureKind"])
	failureText := strOf(vm["_lastFailureText"])

	tone := "off"
	actionText := "待命中"
	hintText := ""

	switch {
	case !keepaliveOn:
		tone, actionText, hintText = "off", "单机保活已关闭", "该主机不参与保活巡检"
	case !running:
		if limitedExpired {
			tone, actionText, hintText = "warn", "时长耗尽 · 已关机", "套餐时长已用完，自动开机守护已熔断"
		} else if autoBootArmed && bootFailure != "" {
			tone, actionText, hintText = "warn", "已关机 · 自动开机未成功", bootFailure
		} else if autoBootArmed && routeKind == "SCG" {
			tone, actionText, hintText = "idle", "已关机 · SCG 自动开机守护中（CEM）", "守护已就绪：下个巡检周期将通过 CEM 通道自动拉起（同机 10 分钟冷却）"
		} else if autoBootArmed {
			tone, actionText, hintText = "idle", "已关机 · 自动开机守护中", "CAG/CEM 通道按底座分流，检测到关机将自动拉起（同机 10 分钟冷却）"
		} else {
			tone, actionText, hintText = "off", "已关机 · 守护未开启", "请在移动爱家官方 App 连接一次，或开启「自动开机守护」"
		}
	case globalOff:
		tone, actionText, hintText = "off", "全局保活已关闭", "账号级保活总开关关闭，本机不参与巡检"
	case routeRefused:
		tone = "warn"
		actionText = fmt.Sprintf("底座不支持 (%s) · 已跳过", firstNonEmpty(routeKind, "未知"))
		hintText = routeReason
	case dpConfigError != "":
		tone, actionText, hintText = "warn", "数据面保活已暂停", dpConfigError+"，配置后请重新启用任务或重启服务。"
	case dpActive:
		tone = "ok"
		if dpChannel != "" {
			actionText = fmt.Sprintf("数据面保活中 (%s)", dpChannel)
		} else {
			actionText = "数据面保活中"
		}
		hintText = "独占桌面会话，控制面心跳已抑制"
	case failureKind == "hard" || failureKind == "tokenRetry":
		tone = "error"
		if failureKind == "tokenRetry" {
			actionText = "会话失效 · 待重登重试"
		} else {
			actionText = "拨号失败 · 待下轮重试"
		}
		hintText = failureText
	case failureKind == "soft":
		tone, actionText, hintText = "warn", "通道暂不可用 · 已跳过本轮", failureText
	case lastAt == 0:
		tone, actionText, hintText = "idle", "即将首次巡检", "尚未产生过保活记录"
	case time.Now().UnixMilli() >= nextDueAt:
		tone, actionText = "idle", "巡检时间已到 · 即将执行"
	default:
		tone, actionText = "ok", "保活运行中"
	}

	lastActionText := ""
	lastActionLevel := ""
	var lastActionAt int64
	if hasRec {
		lastActionText = rec.Text
		lastActionLevel = firstNonEmpty(rec.Level, "info")
		lastActionAt = rec.At
	}
	lastKaText := ""
	if lastAt > 0 {
		lastKaText = time.UnixMilli(lastAt).In(config.BeijingLoc).Format("15:04:05")
	}

	return map[string]any{
		"usid":              usid,
		"vmName":            vmName,
		"running":           running,
		"keepaliveOn":       keepaliveOn,
		"intervalSec":       intervalSec,
		"lastKeepAliveAt":   lastAt,
		"nextDueAt":         nextDueAt,
		"tone":              tone,
		"actionText":        actionText,
		"hintText":          hintText,
		"failureKind":       failureKind,
		"failureText":       failureText,
		"routeKind":         routeKind,
		"dataPlanePath":     dpPath,
		"dataPlaneChannel":  dpChannel,
		"serverAccepted":    c.Metrics.SuccessCount > 0,
		"keepaliveProven":   false, // hardcoded invariant
		"lastActionText":    lastActionText,
		"lastActionLevel":   lastActionLevel,
		"lastActionAt":      lastActionAt,
		"lastKeepAliveText": lastKaText,
		"autoBootArmed":     autoBootArmed,
	}
}
