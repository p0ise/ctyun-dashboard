package ecloud

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	LogSource             = "ECLOUD"
	TickInterval          = 20 * time.Second
	DefaultDesktopRefresh = 6 * time.Hour
	DefaultL1IntervalSec  = 12 * 3600 // 43200s (guaranteed within 24h window)
	AutoBootCooldown      = 10 * time.Minute
	ReloginCooldown       = 20 * time.Minute
	UptimeRegressMinSec   = 60
)

var reUptimeCN = regexp.MustCompile(`(?:(\d+)\s*小时)?(?:(\d+)\s*分)?(?:(\d+)\s*秒)?`)

// ParseUptimeSeconds parses "X小时X分X秒" into seconds, returning -1 if unknown.
func ParseUptimeSeconds(text string) int {
	m := reUptimeCN.FindStringSubmatch(text)
	if len(m) < 4 || (m[1] == "" && m[2] == "" && m[3] == "") {
		return -1
	}
	h, _ := strconv.Atoi(m[1])
	min, _ := strconv.Atoi(m[2])
	sec, _ := strconv.Atoi(m[3])
	return h*3600 + min*60 + sec
}

type PersistedSession struct {
	Username       string `json:"username"`
	DeviceUID      string `json:"deviceUid"`
	Mobile         string `json:"mobile"`
	AccessToken    string `json:"accessToken"`
	AccessTicket   string `json:"accessTicket"`
	ClientLoginUID string `json:"clientLoginUid"`
	ServerLoginUID string `json:"serverLoginUid"`
	SavedAt        int64  `json:"savedAt"`
}

// SessionStore persists non-sensitive ecloud tokens/deviceUids across restarts.
type SessionStore struct {
	mu   sync.Mutex
	path string
	data map[string]PersistedSession
}

func NewSessionStore(path string) *SessionStore {
	if strings.TrimSpace(path) == "" {
		path = strings.TrimSpace(os.Getenv("ECLOUD_SESSION_FILE"))
	}
	if path == "" {
		dataDir := strings.TrimSpace(os.Getenv("CTYUN_DATA_DIR"))
		if dataDir == "" {
			dataDir = "data"
		}
		path = filepath.Join(dataDir, "ecloud_sessions.json")
	}
	s := &SessionStore{
		path: path,
		data: make(map[string]PersistedSession),
	}
	s.loadLocked()
	return s
}

func (s *SessionStore) loadLocked() {
	b, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var m map[string]PersistedSession
	if err := json.Unmarshal(b, &m); err == nil && m != nil {
		s.data = m
	}
}

func (s *SessionStore) saveLocked() {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return
	}
	b, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, s.path)
}

func (s *SessionStore) Get(id string) (PersistedSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.data[id]
	return v, ok
}

func (s *SessionStore) Put(id string, ps PersistedSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[id] = ps
	s.saveLocked()
}

func (s *SessionStore) Delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, id)
	s.saveLocked()
}

// AccountData is the ecloud account subset mirrored from app_config.json.
// Using map[string]any allows lossless preservation of all fields in app_config.json.
type Deps struct {
	State              *sync.RWMutex
	AppendLog          func(source, msg, level, accountName, platform string)
	SendNotification   func(account map[string]any, title, content string)
	SaveConfig         func()
	ResolveTaskEnabled func(account map[string]any, desktop map[string]any, taskType string) (bool, string)
	SessionStore       *SessionStore
	RateLimiter        *LoginRateLimiter
}

type DesktopAction struct {
	Text  string `json:"text"`
	Level string `json:"level"`
	At    int64  `json:"at"`
}

type L1Metrics struct {
	LastAt       int64  `json:"lastAt"`
	LastOK       *bool  `json:"lastOk"`
	LastError    string `json:"lastError"`
	OKCount      int    `json:"okCount"`
	FailCount    int    `json:"failCount"`
	UnknownCount int    `json:"unknownCount"`
	Relogins     int    `json:"relogins"`
}

type L2Metrics struct {
	LastAt    int64  `json:"lastAt"`
	LastOK    *bool  `json:"lastOk"`
	LastError string `json:"lastError"`
	OKCount   int    `json:"okCount"`
}

type EngineMetrics struct {
	State    string `json:"state"`
	Offline  bool   `json:"offline"`
	LastExit any    `json:"lastExit"`
	PID      any    `json:"pid"`
}

type ClientMetrics struct {
	Status                string                   `json:"status"`
	LastHeartbeatResult   string                   `json:"lastHeartbeatResult"`
	SuccessCount          int                      `json:"successCount"`
	ErrorCount            int                      `json:"errorCount"`
	Desktops              []map[string]any         `json:"desktops"`
	DesktopActions        map[string]DesktopAction `json:"desktopActions"`
	Engine                EngineMetrics            `json:"engine"`
	L1                    L1Metrics                `json:"l1"`
	L2                    L2Metrics                `json:"l2"`
	KeepaliveClaim        string                   `json:"keepaliveClaim"`
	NeedsInteractiveLogin bool                     `json:"needsInteractiveLogin"`
	SessionSource         string                   `json:"sessionSource"`
}

// Client is the pure-Go per-account China Mobile Public Cloud Desktop worker.
type Client struct {
	// Login, restore and renewal share one session across the worker and browser tabs.
	// Never acquire sessionMu while holding mu or deps.State.
	sessionMu sync.Mutex
	mu        sync.Mutex
	Account   map[string]any
	deps      Deps

	httpCli           *HTTPClient
	tcp               *TCPHeartbeat
	sessionReady      bool
	accessTicket      string
	clientLoginUID    string
	serverLoginUID    string
	mobile            string
	pendingBranch     string
	pendingLoginCode  any
	lastReloginAt     time.Time
	lastDesktopRefAt  time.Time
	lastTokenRefAt    time.Time
	desktopListCached bool
	customParamsMap   map[string]any // instanceId -> customLoginParams
	connectIDs        map[string]string
	suspendedNotified bool

	workerRunning bool
	stopCh        chan struct{}

	Metrics ClientMetrics
}

func NewClient(account map[string]any, deps Deps) *Client {
	if deps.State == nil {
		deps.State = new(sync.RWMutex)
	}
	if deps.SessionStore == nil {
		deps.SessionStore = NewSessionStore("")
	}
	if deps.RateLimiter == nil {
		deps.RateLimiter = NewLoginRateLimiter("")
	}
	var initDesktops []map[string]any
	if ds, ok := account["desktops"].([]any); ok {
		for _, it := range ds {
			if m, ok := it.(map[string]any); ok {
				initDesktops = append(initDesktops, m)
			}
		}
	} else if ds, ok := account["desktops"].([]map[string]any); ok {
		initDesktops = ds
	}
	if initDesktops == nil {
		initDesktops = []map[string]any{}
	}
	return &Client{
		Account:         account,
		deps:            deps,
		customParamsMap: make(map[string]any),
		connectIDs:      make(map[string]string),
		Metrics: ClientMetrics{
			Status:              "offline",
			LastHeartbeatResult: "移动公众保活引擎待命中",
			Desktops:            initDesktops,
			DesktopActions:      make(map[string]DesktopAction),
			Engine: EngineMetrics{
				State:   "ready",
				Offline: false,
				PID:     os.Getpid(),
			},
			KeepaliveClaim: "none",
		},
	}
}

func (c *Client) accID() string {
	c.deps.State.RLock()
	defer c.deps.State.RUnlock()
	s, _ := c.Account["id"].(string)
	return s
}

func (c *Client) accName() string {
	c.deps.State.RLock()
	defer c.deps.State.RUnlock()
	if s, _ := c.Account["name"].(string); s != "" {
		return s
	}
	if s, _ := c.Account["user"].(string); s != "" {
		return s
	}
	return "移动公众账号"
}

func (c *Client) accUser() string {
	c.deps.State.RLock()
	defer c.deps.State.RUnlock()
	s, _ := c.Account["user"].(string)
	return s
}

func (c *Client) accPassword() string {
	c.deps.State.RLock()
	defer c.deps.State.RUnlock()
	s, _ := c.Account["password"].(string)
	return s
}

func (c *Client) logMsg(msg, level string) {
	if c.deps.AppendLog != nil {
		c.deps.AppendLog(LogSource, fmt.Sprintf("[%s] %s", c.accName(), msg), level, c.accName(), "ecloud")
	}
}

func (c *Client) recordDesktopAction(instanceID, text, level string) {
	if instanceID == "" {
		return
	}
	c.deps.State.Lock()
	c.mu.Lock()
	c.Metrics.DesktopActions[instanceID] = DesktopAction{
		Text:  text,
		Level: level,
		At:    time.Now().UnixMilli(),
	}
	c.mu.Unlock()
	c.deps.State.Unlock()
}

func (c *Client) resolveTask(taskType string, desktop map[string]any) (bool, string) {
	if c.deps.ResolveTaskEnabled == nil {
		return false, "缺少开关判定入口"
	}
	c.deps.State.RLock()
	accountSnapshot := cloneMap(c.Account)
	var desktopSnapshot map[string]any
	if desktop != nil {
		desktopSnapshot = cloneMap(desktop)
	}
	c.deps.State.RUnlock()
	return c.deps.ResolveTaskEnabled(accountSnapshot, desktopSnapshot, taskType)
}

func cloneMap(source map[string]any) map[string]any {
	if source == nil {
		return nil
	}
	encoded, err := json.Marshal(source)
	if err != nil {
		return nil
	}
	var cloned map[string]any
	if err := json.Unmarshal(encoded, &cloned); err != nil {
		return nil
	}
	return cloned
}

func (c *Client) EnsureDeviceUID() string {
	c.deps.State.RLock()
	if uid, _ := c.Account["ecloudDeviceUid"].(string); strings.TrimSpace(uid) != "" {
		c.deps.State.RUnlock()
		return uid
	}
	c.deps.State.RUnlock()
	c.deps.State.Lock()
	if uid, _ := c.Account["ecloudDeviceUid"].(string); strings.TrimSpace(uid) != "" {
		c.deps.State.Unlock()
		return uid
	}
	uid := newUUIDv4()
	c.Account["ecloudDeviceUid"] = uid
	c.deps.State.Unlock()
	if c.deps.SaveConfig != nil {
		c.deps.SaveConfig()
	}
	c.logMsg("已生成并持久化设备指纹 deviceUid（用于规避\"未授信设备\"）", "info")
	return uid
}

func (c *Client) ensureHTTP() *HTTPClient {
	c.mu.Lock()
	if c.httpCli == nil {
		c.mu.Unlock()
		deviceUID := c.EnsureDeviceUID()
		c.mu.Lock()
		if c.httpCli == nil {
			c.httpCli = NewHTTPClient(CommonParams(deviceUID))
		}
	}
	cli := c.httpCli
	c.mu.Unlock()
	return cli
}

func (c *Client) getOrCreateTCP() *TCPHeartbeat {
	if !TCPHeartbeatEnabled() {
		return nil
	}
	c.sessionMu.Lock()
	accessTicket := c.accessTicket
	c.sessionMu.Unlock()
	if accessTicket == "" {
		return nil
	}
	uid := c.EnsureDeviceUID()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tcp == nil {
		c.tcp = NewTCPHeartbeat(accessTicket, uid, "", 0)
	} else {
		c.tcp.UpdateCredentials(accessTicket, uid)
	}
	return c.tcp
}

func (c *Client) persistSession() {
	if c.httpCli == nil || c.httpCli.AccessToken() == "" {
		return
	}
	c.deps.SessionStore.Put(c.accID(), PersistedSession{
		Username:       c.accUser(),
		DeviceUID:      c.EnsureDeviceUID(),
		Mobile:         c.mobile,
		AccessToken:    c.httpCli.AccessToken(),
		AccessTicket:   c.accessTicket,
		ClientLoginUID: c.clientLoginUID,
		ServerLoginUID: c.serverLoginUID,
		SavedAt:        time.Now().Unix(),
	})
}

func (c *Client) ensureDeviceRecorded() {
	if c.serverLoginUID != "" {
		return
	}
	httpCli := c.ensureHTTP()
	if httpCli.AccessToken() == "" {
		return
	}
	if c.clientLoginUID == "" {
		c.clientLoginUID = newUUIDv4()
	}
	if rec, err := RecordDeviceInfo(httpCli, c.clientLoginUID); err == nil && rec != nil {
		c.serverLoginUID = rec.LoginUID
		c.persistSession()
	}
}

func (c *Client) EnsureSession() error {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.sessionReady && c.httpCli != nil && c.httpCli.AccessToken() != "" {
		return nil
	}
	if _, err := LoadCredentials(); err != nil {
		return err
	}
	httpCli := c.ensureHTTP()

	// 1. Try restoring persisted token
	if ps, ok := c.deps.SessionStore.Get(c.accID()); ok && ps.AccessToken != "" && ps.Username == c.accUser() {
		httpCli.SetToken(ps.AccessToken)
		c.accessTicket = ps.AccessTicket
		c.clientLoginUID = ps.ClientLoginUID
		c.serverLoginUID = ps.ServerLoginUID
		c.mobile = ps.Mobile
		c.sessionReady = true
		c.lastTokenRefAt = time.Now()
		c.deps.State.Lock()
		c.Metrics.SessionSource = "restored"
		c.Metrics.NeedsInteractiveLogin = false
		c.deps.State.Unlock()
		c.ensureDeviceRecorded()
		c.logMsg("会话已从本地 token 恢复（免重复登录）", "info")
		return nil
	}

	// 2. Password login (with rate-limit guard)
	if locked := c.deps.RateLimiter.GuardLogin(c.accUser()); locked != nil {
		c.deps.State.Lock()
		c.Metrics.NeedsInteractiveLogin = true
		c.deps.State.Unlock()
		errMsg, _ := locked["error"].(string)
		c.logMsg("⛔ 登录被限流拦截："+errMsg, "warning")
		return errors.New("登录被限流：" + errMsg)
	}
	out := LoginWithPassword(httpCli, c.accUser(), c.accPassword())
	return c.applyLoginOutcome(out, "login")
}

func (c *Client) applyLoginOutcome(out LoginOutcome, source string) error {
	if out.Status == LoginStatusSuccess {
		c.accessTicket = out.AccessTicket
		c.sessionReady = true
		c.lastTokenRefAt = time.Now()
		c.deps.State.Lock()
		c.Metrics.SessionSource = source
		c.Metrics.NeedsInteractiveLogin = false
		c.deps.State.Unlock()
		c.ensureDeviceRecorded()
		c.persistSession()
		c.logMsg("✅ 登录成功，会话已建立（token 已本地保存）", "success")
		return nil
	}
	if IsInteractiveBranch(out.Status) {
		c.pendingBranch = out.Status
		c.pendingLoginCode = out.LoginCode
		if out.Mobile != "" {
			c.mobile = out.Mobile
		}
		c.deps.State.Lock()
		c.Metrics.NeedsInteractiveLogin = true
		c.Metrics.LastHeartbeatResult = "需要短信验证码，请在「移动公众」面板完成登录"
		c.deps.State.Unlock()
		c.logMsg(fmt.Sprintf("⚠️ 服务端要求短信验证（分支: %s），后台无法自动完成，请在界面上完成登录", out.Status), "warning")
		if !c.suspendedNotified {
			c.suspendedNotified = true
			if c.deps.SendNotification != nil {
				c.deps.SendNotification(c.snapshotAccount(), "⚠️ 移动公众需要短信验证",
					fmt.Sprintf("账号 [%s] 登录需要短信验证码，请打开面板完成一次登录，之后可长期自动保活。", c.accName()))
			}
		}
		return fmt.Errorf("需要交互式短信验证: %s", out.Status)
	}
	c.deps.State.Lock()
	c.Metrics.NeedsInteractiveLogin = false
	c.deps.State.Unlock()
	msg := out.Error
	if msg == "" {
		msg = out.Status
	}
	c.logMsg("❌ 登录失败: "+msg, "error")
	return errors.New("登录失败: " + msg)
}

// LoginInteractive handles interactive UI login (initial password or SMS verification).
func (c *Client) LoginInteractive(branch, code, mobile string, isTemporary bool) map[string]any {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if _, err := LoadCredentials(); err != nil {
		return map[string]any{"status": LoginStatusFailed, "error": err.Error()}
	}
	httpCli := c.ensureHTTP()
	if branch == "" {
		if locked := c.deps.RateLimiter.GuardLogin(c.accUser()); locked != nil {
			return locked
		}
		out := LoginWithPassword(httpCli, c.accUser(), c.accPassword())
		if out.Status == LoginStatusSuccess {
			c.accessTicket = out.AccessTicket
			c.sessionReady = true
			c.lastTokenRefAt = time.Now()
			c.deps.State.Lock()
			c.Metrics.SessionSource = "login"
			c.Metrics.NeedsInteractiveLogin = false
			c.deps.State.Unlock()
			c.ensureDeviceRecorded()
			c.persistSession()
			c.logMsg("✅ 面板登录成功", "success")
		} else if IsInteractiveBranch(out.Status) {
			c.pendingBranch = out.Status
			c.pendingLoginCode = out.LoginCode
			if out.Mobile != "" {
				c.mobile = out.Mobile
			}
		}
		return map[string]any{
			"status":    out.Status,
			"mobile":    out.Mobile,
			"error":     out.Error,
			"errorCode": out.ErrorCode,
		}
	}

	useMobile := strings.TrimSpace(mobile)
	if useMobile == "" {
		useMobile = c.mobile
	}
	var out LoginOutcome
	switch branch {
	case LoginStatusNeedDeviceTrust:
		out = CompleteDeviceTrust(httpCli, useMobile, code, c.accUser(), isTemporary, c.pendingLoginCode)
	case LoginStatusNeedTwoFactor:
		out = CompleteTwoFactor(httpCli, useMobile, c.accUser(), c.accPassword(), code, c.pendingLoginCode)
	case LoginStatusNeedEnhancedSMS:
		out = CompleteEnhancedSMS(httpCli, useMobile, c.accUser(), code, c.pendingLoginCode)
	default:
		return map[string]any{"status": LoginStatusFailed, "error": "不支持的交互验证分支: " + branch}
	}
	if out.Status == LoginStatusSuccess {
		c.accessTicket = out.AccessTicket
		c.sessionReady = true
		c.lastTokenRefAt = time.Now()
		c.deps.State.Lock()
		c.Metrics.SessionSource = "login"
		c.Metrics.NeedsInteractiveLogin = false
		c.deps.State.Unlock()
		c.ensureDeviceRecorded()
		c.persistSession()
		c.logMsg("✅ 短信验证通过，登录成功", "success")
	}
	return map[string]any{
		"status":    out.Status,
		"mobile":    useMobile,
		"error":     out.Error,
		"errorCode": out.ErrorCode,
	}
}

func (c *Client) LoginSendSMS(branch, mobile string) (map[string]any, error) {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if _, err := LoadCredentials(); err != nil {
		return nil, err
	}
	httpCli := c.ensureHTTP()
	useMobile := strings.TrimSpace(mobile)
	if useMobile == "" {
		useMobile = c.mobile
	}
	if useMobile == "" {
		return nil, errors.New("缺少接收短信验证码的手机号")
	}
	var err error
	switch branch {
	case LoginStatusNeedDeviceTrust:
		_, err = SendSMS(httpCli, useMobile, "trust")
	case LoginStatusNeedTwoFactor:
		_, err = SendTwoFactorSMS(httpCli, useMobile, c.accUser())
	default:
		_, err = SendSMS(httpCli, useMobile, "login")
	}
	if err != nil {
		return nil, err
	}
	c.mobile = useMobile
	c.logMsg("📲 验证码已下发至 "+MaskMobile(useMobile), "success")
	return map[string]any{"sent": true, "mobile": useMobile, "branch": branch}, nil
}

func (c *Client) reloginQuiet() (relogged bool, skipped string, nextInSec int, needInteractive bool, status string, errMsg string) {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	cooldown := ReloginCooldown
	if v := strings.TrimSpace(os.Getenv("ECLOUD_RELOGIN_COOLDOWN_SEC")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 60 {
			cooldown = time.Duration(n) * time.Second
		}
	}
	if !c.lastReloginAt.IsZero() && time.Since(c.lastReloginAt) < cooldown {
		rem := int((cooldown - time.Since(c.lastReloginAt)).Seconds()) + 1
		return false, "cooldown", rem, false, "", ""
	}
	c.lastReloginAt = time.Now()
	httpCli := c.ensureHTTP()
	out := LoginWithPassword(httpCli, c.accUser(), c.accPassword())
	if out.Status == LoginStatusSuccess {
		c.accessTicket = out.AccessTicket
		c.sessionReady = true
		c.lastTokenRefAt = time.Now()
		c.ensureDeviceRecorded()
		c.persistSession()
		return true, "", 0, false, out.Status, ""
	}
	if IsInteractiveBranch(out.Status) {
		c.pendingBranch = out.Status
		c.pendingLoginCode = out.LoginCode
		if out.Mobile != "" {
			c.mobile = out.Mobile
		}
		return false, "", 0, true, out.Status, out.Error
	}
	return false, "", 0, false, out.Status, out.Error
}

func (c *Client) getDesktopListWithRelogin() ([]Desktop, error) {
	httpCli := c.ensureHTTP()
	list, err := GetDesktopList(httpCli)
	if err == nil || !IsTokenExpired(err) {
		return list, err
	}
	c.logMsg(fmt.Sprintf("获取桌面列表遇到 token 失效（%v），尝试自动重登刷新会话", err), "warning")
	relogged, skipped, nextSec, needInt, st, errMsg := c.reloginQuiet()
	if relogged {
		c.deps.State.Lock()
		c.Metrics.L1.Relogins++
		c.Metrics.NeedsInteractiveLogin = false
		c.Metrics.SessionSource = "relogin"
		c.deps.State.Unlock()
		c.logMsg("自动重登成功，已刷新 token，正在重试获取桌面列表", "success")
		return GetDesktopList(httpCli)
	}
	if needInt {
		c.deps.State.Lock()
		c.Metrics.NeedsInteractiveLogin = true
		c.deps.State.Unlock()
		return nil, fmt.Errorf("移动公众会话已过期且需要短信验证（%s），请先在面板账号卡片完成登录验证", st)
	}
	if skipped == "cooldown" {
		return nil, fmt.Errorf("移动公众 token 已失效（自动重登冷却中，剩余 %ds），请在账号卡片点击「登录」刷新会话", nextSec)
	}
	return nil, fmt.Errorf("移动公众 token 已失效，自动重登失败（%s），请在账号卡片点击「登录」刷新会话", errMsg)
}

func (c *Client) RefreshDesktops() []map[string]any {
	if err := c.EnsureSession(); err != nil {
		c.logMsg("刷新桌面列表失败: "+err.Error(), "error")
		c.deps.State.Lock()
		c.Metrics.ErrorCount++
		c.deps.State.Unlock()
		return c.snapshotDesktops()
	}
	httpCli := c.ensureHTTP()
	list, err := c.getDesktopListWithRelogin()
	if err != nil {
		c.logMsg("刷新桌面列表失败: "+err.Error(), "error")
		c.deps.State.Lock()
		c.Metrics.ErrorCount++
		c.deps.State.Unlock()
		return c.snapshotDesktops()
	}
	statuses, _ := GetDesktopStatus(httpCli, list)

	oldMap := make(map[string]map[string]any)
	for _, d := range c.snapshotDesktops() {
		if iid, _ := d["instanceId"].(string); iid != "" {
			oldMap[iid] = d
		}
	}

	out := make([]map[string]any, 0, len(list))
	c.mu.Lock()
	c.desktopListCached = true
	c.mu.Unlock()
	var transitionLogs []struct{ msg, level string }
	for _, d := range list {
		rawSt := statuses[d.InstanceID]
		ps := NormalizePowerState(rawSt)
		if d.CustomLoginParams != nil {
			c.mu.Lock()
			c.customParamsMap[d.InstanceID] = d.CustomLoginParams
			c.mu.Unlock()
		}
		item := map[string]any{
			"instanceId":        d.InstanceID,
			"machineId":         d.MachineID,
			"machineName":       d.MachineName,
			"originCompanyCode": d.OriginCompanyCode,
			"companyCode":       d.CompanyCode,
			"resourcePoolUid":   d.ResourcePoolUID,
			"resourceStatus":    rawSt,
			"powerState":        ps,
			"powerOnHint":       d.PowerOnHint,
		}
		if d.PowerOnEnable != nil {
			item["powerOnEnable"] = *d.PowerOnEnable
		}
		old := oldMap[d.InstanceID]
		if old != nil {
			for k, v := range old {
				if strings.HasPrefix(k, "_") && v != nil {
					item[k] = v
				}
			}
			for _, keep := range []string{"keepaliveEnabled", "keepaliveInterval", "lastKeepAliveAt", "uptime", "autoBootEnabled"} {
				if v, ok := old[keep]; ok && v != nil {
					item[keep] = v
				}
			}
		} else {
			item["keepaliveEnabled"] = true
		}

		// Record power state transitions into logs
		var rawPrev *string
		if old != nil {
			s := fmt.Sprint(old["resourceStatus"])
			if s == "<nil>" {
				s = ""
			}
			rawPrev = &s
		}
		if rawPrev == nil || *rawPrev != rawSt {
			from := "（首次记录）"
			lvl := "info"
			verb := "首次"
			if rawPrev != nil {
				from = *rawPrev
				if from == "" {
					from = "（空）"
				}
				lvl = "warning"
				verb = "变更"
			}
			nowShow := rawSt
			if nowShow == "" {
				nowShow = "（空）"
			}
			name := d.MachineName
			if name == "" {
				name = d.InstanceID
			}
			transitionLogs = append(transitionLogs, struct{ msg, level string }{
				msg: fmt.Sprintf("[%s] 平台电源状态%s：%s → %s（界面口径 powerState=%s）", name, verb, from, nowShow, ps), level: lvl,
			})
		}
		out = append(out, item)
	}
	c.deps.State.Lock()
	c.Account["desktops"] = out
	c.Metrics.Desktops = out
	result := cloneDesktopList(out)
	c.mu.Lock()
	c.lastDesktopRefAt = time.Now()
	c.mu.Unlock()
	c.deps.State.Unlock()
	for _, item := range transitionLogs {
		c.logMsg(item.msg, item.level)
	}

	if c.deps.SaveConfig != nil {
		c.deps.SaveConfig()
	}
	c.logMsg(fmt.Sprintf("已同步桌面列表（%d 台）", len(out)), "info")
	return result
}

func (c *Client) snapshotDesktops() []map[string]any {
	c.deps.State.RLock()
	defer c.deps.State.RUnlock()
	var desktops []map[string]any
	switch raw := c.Account["desktops"].(type) {
	case []map[string]any:
		desktops = raw
	case []any:
		for _, item := range raw {
			if desktop, ok := item.(map[string]any); ok {
				desktops = append(desktops, desktop)
			}
		}
	}
	return cloneDesktopList(desktops)
}

func cloneDesktopList(desktops []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(desktops))
	for _, desktop := range desktops {
		copy := make(map[string]any, len(desktop))
		for key, value := range desktop {
			copy[key] = value
		}
		out = append(out, copy)
	}
	return out
}

func (c *Client) snapshotAccount() map[string]any {
	c.deps.State.RLock()
	defer c.deps.State.RUnlock()
	return cloneMap(c.Account)
}

func (c *Client) setDesktopFields(instanceID string, fields map[string]any) bool {
	c.deps.State.Lock()
	defer c.deps.State.Unlock()
	for _, desktop := range c.desktopMapsLocked() {
		if id, _ := desktop["instanceId"].(string); id == instanceID {
			for key, value := range fields {
				desktop[key] = value
			}
			return true
		}
	}
	return false
}

func (c *Client) updateDesktopUptime(instanceID, machineName, uptime string) string {
	c.deps.State.Lock()
	defer c.deps.State.Unlock()
	for _, desktop := range c.desktopMapsLocked() {
		if id, _ := desktop["instanceId"].(string); id != instanceID {
			continue
		}
		desktop["uptime"] = uptime
		upNow := ParseUptimeSeconds(uptime)
		upPrev := -1
		switch value := desktop["_uptimeSeconds"].(type) {
		case float64:
			upPrev = int(value)
		case int:
			upPrev = value
		}
		if upNow < 0 {
			return ""
		}
		warning := ""
		if upPrev >= 0 && upNow < upPrev-UptimeRegressMinSec {
			previousText, _ := desktop["_uptimeText"].(string)
			if previousText == "" {
				previousText = fmt.Sprintf("%d秒", upPrev)
			}
			warning = fmt.Sprintf("⚠️ [%s] 平台在线时长回退：%s → %s —— 平台侧会话记录被重建，机器在此前后很可能发生过关机/重启", machineName, previousText, uptime)
		}
		desktop["_uptimeSeconds"] = upNow
		desktop["_uptimeText"] = uptime
		return warning
	}
	return ""
}

func (c *Client) desktopMapsLocked() []map[string]any {
	var desktops []map[string]any
	switch raw := c.Account["desktops"].(type) {
	case []map[string]any:
		desktops = raw
	case []any:
		for _, item := range raw {
			if desktop, ok := item.(map[string]any); ok {
				desktops = append(desktops, desktop)
			}
		}
	}
	return desktops
}

func (c *Client) KeepaliveL1(isRetry bool) map[string]any {
	if err := c.EnsureSession(); err != nil {
		return map[string]any{"ok": nil, "error": err.Error(), "relogged": false}
	}
	outcome := KeepaliveProbe(c.ensureHTTP(), c.getOrCreateTCP(), false)
	c.deps.State.Lock()
	c.Metrics.L1.LastAt = time.Now().UnixMilli()
	c.Metrics.L1.LastOK = outcome.OK
	c.Metrics.L1.LastError = outcome.Error
	c.deps.State.Unlock()

	if outcome.OK != nil && *outcome.OK {
		c.deps.State.Lock()
		c.Metrics.L1.OKCount++
		c.Metrics.SuccessCount++
		c.Metrics.LastHeartbeatResult = "L1 账号态探针成功（短连打卡模式，不常驻）"
		c.deps.State.Unlock()
		c.logMsg("L1 账号态探针通过（含 TCP 8090 短连脉冲即断）", "success")
		return map[string]any{"ok": true, "error": "", "relogged": false}
	}

	if outcome.OK != nil && !*outcome.OK {
		c.deps.State.Lock()
		c.Metrics.L1.FailCount++
		c.Metrics.ErrorCount++
		c.deps.State.Unlock()
		c.logMsg(fmt.Sprintf("L1 保活判定 token 失效（服务端: %s），按需重登刷新 token", outcome.Error), "warning")
		relogged, skipped, nextSec, needInt, st, errMsg := c.reloginQuiet()
		if relogged {
			c.deps.State.Lock()
			c.Metrics.L1.Relogins++
			c.deps.State.Unlock()
			c.logMsg("按需重登成功，token 已刷新，立即补跑本次打卡", "success")
			if !isRetry {
				ret := c.KeepaliveL1(true)
				ret["relogged"] = true
				return ret
			}
		} else if skipped == "cooldown" {
			c.logMsg(fmt.Sprintf("重登处于冷却期（%ds 后允许），本轮跳过 —— 防止短信轰炸", nextSec), "warning")
		} else if needInt {
			c.deps.State.Lock()
			c.Metrics.NeedsInteractiveLogin = true
			c.deps.State.Unlock()
			c.logMsg(fmt.Sprintf("重登需要短信验证（%s），请在面板完成登录后再恢复自动保活", st), "error")
		} else {
			c.logMsg("重登未成功: "+errMsg, "error")
		}
		c.deps.State.Lock()
		if relogged {
			c.Metrics.LastHeartbeatResult = "token 已重登刷新"
		} else {
			c.Metrics.LastHeartbeatResult = "L1 判定 token 失效（重登未完成）"
		}
		c.deps.State.Unlock()
		return map[string]any{"ok": false, "error": outcome.Error, "relogged": relogged}
	}

	c.deps.State.Lock()
	c.Metrics.L1.UnknownCount++
	c.Metrics.LastHeartbeatResult = "L1 本轮请求全失败但非 token 错误（不重登，下轮重试）"
	c.deps.State.Unlock()
	c.logMsg(fmt.Sprintf("L1 本轮失败但非 token 失效（%s）→ 按设计**不重登**，下轮重试", outcome.Error), "warning")
	return map[string]any{"ok": nil, "error": outcome.Error, "relogged": false}
}

func (c *Client) KeepaliveL2(desktop map[string]any, isRetry bool) map[string]any {
	if err := c.EnsureSession(); err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	iid, _ := desktop["instanceId"].(string)
	mid, _ := desktop["machineId"].(string)
	mname, _ := desktop["machineName"].(string)
	if mname == "" {
		mname = iid
	}
	comp, _ := desktop["companyCode"].(string)
	origin, _ := desktop["originCompanyCode"].(string)

	c.sessionMu.Lock()
	c.ensureDeviceRecorded()
	ticket, clientUID, serverUID := c.accessTicket, c.clientLoginUID, c.serverLoginUID
	c.sessionMu.Unlock()

	// Fresh sessionId per 24h check-in
	sessionID := newUUIDv4()
	sdkVer := SDKVersionCMSS
	if strings.Contains(strings.ToUpper(origin), "ZTE") {
		sdkVer = SDKVersionZTE
	}
	ds := NewDesktopSession(c.ensureHTTP(), iid, mid, mname, ticket, clientUID, serverUID, sessionID, comp, sdkVer)
	ctrlOK := ds.CheckinOnce(-1)

	// CMSSZTE Path B short-lived display-plane check-in
	var pbRes *PathBCheckinResult
	if PathBEnabled() && strings.EqualFold(strings.TrimSpace(origin), "CMSSZTE") && mid != "" {
		c.mu.Lock()
		clp := c.customParamsMap[iid]
		c.mu.Unlock()
		r := RunCmsszteCheckin(mid, clp, "", 0, "")
		pbRes = &r
	}

	okVal := ctrlOK
	errStr := ds.LastError
	if errStr == "" && pbRes != nil && pbRes.Attempted && !pbRes.OK {
		errStr = "PathB: " + pbRes.Error
	}
	c.deps.State.Lock()
	c.Metrics.L2.LastAt = time.Now().UnixMilli()
	c.Metrics.L2.LastOK = &okVal
	c.Metrics.L2.LastError = errStr
	if ctrlOK {
		c.Metrics.L2.OKCount++
	}
	c.deps.State.Unlock()

	if ctrlOK {
		uptimeWarning := ""
		if ds.LastUptime != "" {
			uptimeWarning = c.updateDesktopUptime(iid, mname, ds.LastUptime)
		}
		if uptimeWarning != "" {
			c.logMsg(uptimeWarning, "warning")
		}

		pbTag := ""
		actText := "L2 单次进桌面打卡完成（已断开）"
		actLvl := "ok"
		logLvl := "success"
		if pbRes != nil && pbRes.Attempted {
			if pbRes.OK {
				pbTag = fmt.Sprintf(" · Path B HEART×%d @ %s 已断开 (%.2fs)", pbRes.HeartCount, pbRes.CAGHost, pbRes.ElapsedS)
				actText = fmt.Sprintf("L2 + Path B 短连打卡完成 (HEART×%d)", pbRes.HeartCount)
			} else {
				pbTag = fmt.Sprintf(" · ⚠️ Path B 未通过(%s)", pbRes.Error)
				actLvl = "warning"
				logLvl = "warning"
			}
		}
		c.recordDesktopAction(iid, actText, actLvl)
		c.setDesktopFields(iid, map[string]any{
			"_l2At": time.Now().UnixMilli(), "_l2NoUptime": false,
		})
		upPart := ""
		if u, _ := desktop["uptime"].(string); u != "" {
			upPart = " · 在线时长 " + u
		}
		c.logMsg(fmt.Sprintf("[%s] L2 单次进桌面打卡完成（已优雅断开）%s%s", mname, upPart, pbTag), logLvl)
	} else {
		pbErr := ""
		if pbRes != nil && pbRes.Attempted && !pbRes.OK {
			pbErr = " | PathB: " + pbRes.Error
		}
		c.recordDesktopAction(iid, fmt.Sprintf("L2 桌面打卡失败: %s%s", ds.LastError, pbErr), "error")
		c.setDesktopFields(iid, map[string]any{
			"_l2At": time.Now().UnixMilli(), "_l2NoUptime": strings.Contains(ds.LastError, "NO_UPTIME"),
		})
		if ds.LastErrorTokenExpired && !isRetry {
			c.logMsg(fmt.Sprintf("[%s] L2 报告 token 失效，按需重登后补跑本次打卡", mname), "warning")
			relogged, _, _, _, _, _ := c.reloginQuiet()
			if relogged {
				c.deps.State.Lock()
				c.Metrics.L1.Relogins++
				c.deps.State.Unlock()
				return c.KeepaliveL2(desktop, true)
			}
		}
	}

	out := map[string]any{"ok": ctrlOK, "error": ds.LastError}
	if pbRes != nil {
		out["pathB"] = pbRes
	}
	return out
}

func (c *Client) PowerDesktop(instanceID, operate string) (map[string]any, error) {
	if operate == "" {
		operate = "available"
	}
	opCn := map[string]string{"available": "开机", "shutdown": "关机", "restart": "重启"}[operate]
	if opCn == "" {
		opCn = operate
	}
	if err := c.EnsureSession(); err != nil {
		return nil, err
	}
	var target map[string]any
	for _, d := range c.snapshotDesktops() {
		if fmt.Sprint(d["instanceId"]) == instanceID {
			target = d
			break
		}
	}
	if target == nil {
		return nil, errors.New("未找到该云电脑（请先「同步桌面」拉取列表）")
	}
	mid, _ := target["machineId"].(string)
	if mid == "" {
		return nil, errors.New("该云电脑缺少 machineId，无法下发电源指令（请先「同步桌面」）")
	}
	mname, _ := target["machineName"].(string)
	pool, _ := target["resourcePoolUid"].(string)
	if _, err := OperateDesktop(c.ensureHTTP(), mid, mname, operate, pool, "", newUUIDv4()); err != nil {
		return nil, err
	}
	name := mname
	if name == "" {
		name = instanceID
	}
	c.logMsg(fmt.Sprintf("[%s] ✅ 已下发【%s】指令，平台已受理（operate=%s）", name, opCn, operate), "success")
	c.recordDesktopAction(instanceID, fmt.Sprintf("✅ 已下发%s指令（待平台生效）", opCn), "ok")
	delay := 8 * time.Second
	if operate == "available" {
		delay = 15 * time.Second
	}
	go func() {
		time.Sleep(delay)
		c.RefreshDesktops()
	}()
	return map[string]any{
		"success": true,
		"message": fmt.Sprintf("已下发%s指令，平台已受理", opCn),
		"operate": operate,
	}, nil
}

func (c *Client) RunKeepAliveOnce() map[string]any {
	out := map[string]any{"l1": nil, "l2": []map[string]any{}}
	if ok, reason := c.resolveTask("ecloudL1AccountKeep", nil); ok {
		out["l1"] = c.KeepaliveL1(false)
	} else {
		c.logMsg("L1 未执行："+reason, "info")
	}
	l2List := []map[string]any{}
	for _, d := range c.snapshotDesktops() {
		if ok, _ := c.resolveTask("ecloudL2DesktopReg", d); !ok {
			continue
		}
		if en, ok := d["keepaliveEnabled"].(bool); ok && !en {
			continue
		}
		r := c.KeepaliveL2(d, false)
		r["instanceId"] = d["instanceId"]
		l2List = append(l2List, r)
	}
	out["l2"] = l2List
	c.logLayerSummary()
	return out
}

func (c *Client) logLayerSummary() {
	c.deps.State.RLock()
	l1 := c.Metrics.L1
	l1Text := fmt.Sprintf("🟣 未判定（累计未判定 %d 次 · 按纪律不重登）", l1.UnknownCount)
	if l1.LastOK != nil && *l1.LastOK {
		l1Text = fmt.Sprintf("🟢 通过（累计 %d 次）", l1.OKCount)
	} else if l1.LastOK != nil && !*l1.LastOK {
		l1Text = fmt.Sprintf("🔴 token 失效（累计失败 %d 次 · 已重登 %d 次）", l1.FailCount, l1.Relogins)
	}
	errPart := ""
	if c.Metrics.L2.LastError != "" {
		errPart = fmt.Sprintf("（最近失败: %s）", c.Metrics.L2.LastError)
	}
	l2OKCount := c.Metrics.L2.OKCount
	c.deps.State.RUnlock()
	c.logMsg(fmt.Sprintf("📊 分层巡检结果 · L1 账号态: %s · L2 桌面登记: 累计 %d 台成功%s · 说明: L1/L2 是 HTTP 层探针，成功不代表云电脑不会被关机",
		l1Text, l2OKCount, errPart), "info")
}

func (c *Client) l1IntervalSec() int {
	c.deps.State.RLock()
	defer c.deps.State.RUnlock()
	return c.l1IntervalSecUnlocked()
}

func (c *Client) l1IntervalSecUnlocked() int {
	def := DefaultL1IntervalSec
	if v := strings.TrimSpace(os.Getenv("ECLOUD_CHECKIN_INTERVAL_SEC")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 60 {
			def = n
		}
	}
	switch v := c.Account["keepaliveInterval"].(type) {
	case float64:
		if int(v) >= 60 {
			return int(v)
		}
	case int:
		if v >= 60 {
			return v
		}
	}
	return def
}

func (c *Client) effectivePowerState(d map[string]any) (string, string) {
	plat, _ := d["powerState"].(string)
	if plat == "" {
		plat = "unknown"
	}
	noUp, _ := d["_l2NoUptime"].(bool)
	var l2At int64
	switch v := d["_l2At"].(type) {
	case float64:
		l2At = int64(v)
	case int64:
		l2At = v
	}
	if plat != "off" && noUp && time.Now().UnixMilli()-l2At < int64(15*time.Minute/time.Millisecond) {
		return "off", "在线时长探测（平台状态滞后，以探针为准）"
	}
	if plat == "unknown" {
		if en, ok := d["powerOnEnable"].(bool); ok && en {
			return "off", "平台操作表（可开机）"
		}
	}
	return plat, "平台状态"
}

func (c *Client) resolveL2ForViewUnlocked(desktop map[string]any) (bool, string) {
	if c.deps.ResolveTaskEnabled == nil {
		return false, "缺少开关判定入口"
	}
	// The view caller holds State and supplies the pure config.ResolveTaskEnabled predicate.
	return c.deps.ResolveTaskEnabled(c.Account, desktop, "ecloudL2DesktopReg")
}

func (c *Client) DescribeDesktopKeepAlive(d map[string]any) map[string]any {
	intervalSec := c.l1IntervalSecUnlocked()
	switch v := d["keepaliveInterval"].(type) {
	case float64:
		if int(v) >= 60 {
			intervalSec = int(v)
		}
	case int:
		if v >= 60 {
			intervalSec = v
		}
	}
	var last int64
	switch v := d["lastKeepAliveAt"].(type) {
	case float64:
		last = int64(v)
	case int64:
		last = v
	}
	elapsed := 0
	remain := 0
	if last > 0 {
		elapsed = int((time.Now().UnixMilli() - last) / 1000)
		if intervalSec > elapsed {
			remain = intervalSec - elapsed
		}
	}
	iid, _ := d["instanceId"].(string)
	c.mu.Lock()
	var act any
	if a, ok := c.Metrics.DesktopActions[iid]; ok {
		act = a
	}
	c.mu.Unlock()
	g2OK, g2Reason := c.resolveL2ForViewUnlocked(d)
	deskEn := true
	if b, ok := d["keepaliveEnabled"].(bool); ok {
		deskEn = b
	}
	disabledReason := ""
	if !deskEn {
		disabledReason = "单机保活开关已关闭"
	} else if !g2OK {
		disabledReason = g2Reason
	}
	powerState, powerEvidence := c.effectivePowerState(d)
	platPower, _ := d["powerState"].(string)
	if platPower == "" {
		platPower = "unknown"
	}
	poEnable, _ := d["powerOnEnable"].(bool)
	uptime, _ := d["uptime"].(string)
	poHint, _ := d["powerOnHint"].(string)

	return map[string]any{
		"intervalSec":        intervalSec,
		"elapsedSec":         elapsed,
		"remainSec":          remain,
		"lastAction":         act,
		"enabled":            deskEn && g2OK,
		"disabledReason":     disabledReason,
		"uptime":             uptime,
		"powerState":         powerState,
		"powerEvidence":      powerEvidence,
		"platformPowerState": platPower,
		"canBoot":            poEnable || powerState == "off",
		"powerOnHint":        poHint,
		"claim":              "none",
	}
}

func (c *Client) BuildSummaryText() string {
	ds := c.snapshotDesktops()
	if len(ds) == 0 {
		return "移动公众账号在线，暂无云电脑"
	}
	parts := make([]string, 0, len(ds))
	c.deps.State.RLock()
	c.mu.Lock()
	for _, d := range ds {
		iid, _ := d["instanceId"].(string)
		name, _ := d["machineName"].(string)
		if name == "" {
			name = iid
		}
		txt := "待巡检"
		if a, ok := c.Metrics.DesktopActions[iid]; ok {
			txt = a.Text
		}
		parts = append(parts, fmt.Sprintf("%s: %s", name, txt))
	}
	c.mu.Unlock()
	c.deps.State.RUnlock()
	return strings.Join(parts, " · ")
}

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

	c.logMsg(fmt.Sprintf("移动公众独立保活看门狗已启动（tick %ds，L1 基准周期 %d 分钟）",
		int(TickInterval.Seconds()), c.l1IntervalSec()/60), "info")

	go func() {
		t := time.NewTimer(1500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-t.C:
				c.runCycle()
				t.Reset(TickInterval)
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
	c.mu.Unlock()
}

func (c *Client) Stop() {
	c.StopKeepAliveWorker()
	c.mu.Lock()
	if c.tcp != nil {
		c.tcp.Disconnect()
		c.tcp = nil
	}
	c.mu.Unlock()
}

func (c *Client) runCycle() {
	c.deps.State.RLock()
	keepAliveEnabled := true
	if feats, ok := c.Account["features"].(map[string]any); ok {
		if enabled, ok := feats["keepAlive"].(bool); ok {
			keepAliveEnabled = enabled
		}
	}
	c.deps.State.RUnlock()
	if !keepAliveEnabled {
		c.deps.State.Lock()
		c.Metrics.Status = "offline"
		c.Metrics.LastHeartbeatResult = "账号级保活总开关已关闭（待命中）"
		c.deps.State.Unlock()
		for _, d := range c.snapshotDesktops() {
			if iid, _ := d["instanceId"].(string); iid != "" {
				c.recordDesktopAction(iid, "全局保活已关闭 · 本机未参与巡检", "off")
			}
		}
		return
	}

	deskRefresh := DefaultDesktopRefresh
	if v := strings.TrimSpace(os.Getenv("ECLOUD_DESKTOP_REFRESH_MS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 60000 {
			deskRefresh = time.Duration(n) * time.Millisecond
		}
	}
	c.mu.Lock()
	lastDesktopRefresh := c.lastDesktopRefAt
	c.mu.Unlock()
	if lastDesktopRefresh.IsZero() || time.Since(lastDesktopRefresh) > deskRefresh {
		c.RefreshDesktops()
	}

	// Auto-boot watchdog
	autoBoot := true
	c.deps.State.RLock()
	if feats, ok := c.Account["features"].(map[string]any); ok {
		if b, ok := feats["autoBoot"].(bool); ok {
			autoBoot = b
		}
	}
	c.deps.State.RUnlock()
	if autoBoot {
		for _, d := range c.snapshotDesktops() {
			if b, ok := d["autoBootEnabled"].(bool); ok && !b {
				continue
			}
			st, ev := c.effectivePowerState(d)
			if st != "off" {
				continue
			}
			var lastBoot int64
			switch v := d["_lastAutoBootAt"].(type) {
			case float64:
				lastBoot = int64(v)
			case int64:
				lastBoot = v
			}
			if time.Now().UnixMilli()-lastBoot < int64(AutoBootCooldown/time.Millisecond) {
				continue
			}
			iid, _ := d["instanceId"].(string)
			bootAt := time.Now().UnixMilli()
			c.setDesktopFields(iid, map[string]any{"_lastAutoBootAt": bootAt})
			name, _ := d["machineName"].(string)
			if name == "" {
				name = iid
			}
			c.logMsg(fmt.Sprintf("[%s] 🛡️ 自动开机守护：检测到关机（依据：%s），正在下发开机指令...", name, ev), "info")
			if _, err := c.PowerDesktop(iid, "available"); err != nil {
				c.logMsg(fmt.Sprintf("[%s] 🛡️ 自动开机失败: %s", name, err.Error()), "warning")
			}
		}
	}

	nowMS := time.Now().UnixMilli()
	acted := false

	// L1
	if ok, reason := c.resolveTask("ecloudL1AccountKeep", nil); !ok {
		c.recordDesktopAction("__account__", "L1 未执行："+reason, "off")
	} else {
		intervalMS := int64(c.l1IntervalSec()) * 1000
		c.deps.State.RLock()
		lastAt := c.Metrics.L1.LastAt
		c.deps.State.RUnlock()
		if nowMS-lastAt >= intervalMS {
			c.deps.State.Lock()
			c.Metrics.L1.LastAt = nowMS
			c.deps.State.Unlock()
			c.KeepaliveL1(false)
			acted = true
		}
	}

	// L2
	for _, d := range c.snapshotDesktops() {
		iid, _ := d["instanceId"].(string)
		if ok, reason := c.resolveTask("ecloudL2DesktopReg", d); !ok {
			c.recordDesktopAction(iid, "L2 未执行："+reason, "off")
			continue
		}
		if en, ok := d["keepaliveEnabled"].(bool); ok && !en {
			c.recordDesktopAction(iid, "单机保活已关闭 · 不参与巡检", "off")
			continue
		}
		intervalSec := c.l1IntervalSec()
		switch v := d["keepaliveInterval"].(type) {
		case float64:
			if int(v) >= 60 {
				intervalSec = int(v)
			}
		case int:
			if v >= 60 {
				intervalSec = v
			}
		}
		var last int64
		switch v := d["lastKeepAliveAt"].(type) {
		case float64:
			last = int64(v)
		case int64:
			last = v
		}
		if nowMS-last < int64(intervalSec)*1000 {
			continue
		}
		c.setDesktopFields(iid, map[string]any{"lastKeepAliveAt": nowMS})
		c.KeepaliveL2(d, false)
		acted = true
	}

	if acted {
		c.logLayerSummary()
	}

	status := "offline"
	c.deps.State.RLock()
	if c.Metrics.NeedsInteractiveLogin {
		status = "needs_login"
	} else if c.Metrics.L1.LastOK != nil && *c.Metrics.L1.LastOK {
		status = "online"
	} else if c.Metrics.L1.LastAt > 0 {
		status = "degraded"
	}
	c.deps.State.RUnlock()
	lastHeartbeatResult := ""
	if status == "online" {
		lastHeartbeatResult = c.BuildSummaryText()
	}
	c.deps.State.Lock()
	c.Metrics.Status = status
	if status == "online" {
		c.Metrics.LastHeartbeatResult = lastHeartbeatResult
	}
	c.deps.State.Unlock()
	if c.deps.SaveConfig != nil {
		c.deps.SaveConfig()
	}
}
