package ctyun

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"ctyun-dashboard/internal/config"
)

const (
	Version     = "103020001"
	DeviceType  = "60"
	AppVersion  = "3.2.0"
	DeviceName  = "Chrome浏览器"
	DeviceModel = "Windows NT 10.0; Win64; x64"
	UserAgent   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/137.0.0.0"
)

var (
	reSpecCG        = regexp.MustCompile(`(?i)(\d+)C(\d+)G`)
	reSpecCN        = regexp.MustCompile(`(?i)(\d+)\s*(?:核|vCPU)\s*[/]?\s*(\d+)\s*(?:G|GB|GiB)`)
	reHTMLStrip     = regexp.MustCompile(`<[^>]+>`)
	bootingMessage  = regexp.MustCompile("启动|开机|初始化|唤醒")
	occupiedMessage = regexp.MustCompile("其他设备|其他地方|正在使用|使用中|占用")
	rePreemptMsg    = regexp.MustCompile(`(?i)preempt|kick|conflict`)
)

type OfficialTask struct {
	Name    string `json:"name"`
	Current int    `json:"current"`
	Total   int    `json:"total"`
	Status  int    `json:"status"`
	Points  int    `json:"points"`
}

type RewardItem struct {
	ProdID      int64  `json:"prodId"`
	ProdName    string `json:"prodName"`
	CostPoints  int    `json:"costPoints"`
	ProdType    string `json:"prodType"`
	Description string `json:"description"`
}

type Metrics struct {
	Status              string           `json:"status"`
	WSAlive             bool             `json:"wsAlive"`
	DesktopID           string           `json:"desktopId"`
	DesktopName         string           `json:"desktopName"`
	UseStatusText       string           `json:"useStatusText"`
	LastHeartbeatTime   string           `json:"lastHeartbeatTime"`
	LastHeartbeatResult string           `json:"lastHeartbeatResult"`
	SuccessCount        int              `json:"successCount"`
	ErrorCount          int              `json:"errorCount"`
	UserPoints          int              `json:"userPoints"`
	OfficialTasks       []OfficialTask   `json:"officialTasks"`
	Desktops            []map[string]any `json:"desktops"`
}

type Deps struct {
	State              *sync.RWMutex
	AppendLog          func(source, msg, level, accountName, platform string)
	SendNotification   func(account map[string]any, title, content string)
	SaveConfig         func()
	GetSettings        func() map[string]any
	ResolveTaskEnabled func(account map[string]any, desktop map[string]any, taskType string) (bool, string)
}

type SessionResult struct {
	HandshakeErr error
	Reason       string
	GoalAchieved bool
	ElapsedSec   int
}

type RefreshResult struct {
	OK     bool
	Reason string
}

type Client struct {
	mu      sync.Mutex
	Account map[string]any
	deps    Deps
	httpCli *http.Client

	LoginInfo map[string]any
	Metrics   Metrics

	WSAlive                bool
	IsTaskHanging          bool
	SignSessionActive      bool
	IsWebUserActive        bool
	WebUserActiveUntil     int64
	ExternalYieldUntil     int64
	SignVerifyPendingSince int64

	workerRunning      bool
	stopCh             chan struct{}
	activeWS           *wsConn
	activeSessionStop  func(reason string)
	lastRenewAt        time.Time
	signVerifyRunning  bool
	signVerifyStopCh   chan struct{}
	hangRetryCountDate string
	hangRetryCount     int
	unverifiedStreak   int
	expiredNotified    bool
}

func NewClient(account map[string]any, deps Deps) *Client {
	if deps.State == nil {
		deps.State = new(sync.RWMutex)
	}
	tr := &http.Transport{
		MaxIdleConns:    16,
		IdleConnTimeout: 60 * time.Second,
	}
	var loginInfo map[string]any
	if saved, ok := account["savedLoginInfo"].(map[string]any); ok && len(saved) > 0 {
		loginInfo = saved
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
		Account:   account,
		deps:      deps,
		httpCli:   &http.Client{Transport: tr, Timeout: 30 * time.Second},
		LoginInfo: loginInfo,
		Metrics: Metrics{
			Status:              "offline",
			LastHeartbeatResult: "保活待命中",
			OfficialTasks:       []OfficialTask{},
			Desktops:            initDesktops,
		},
	}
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
	return "天翼云账号"
}

// AccountSnapshot returns a copy of account fields. Callers use it
// for read-only values and callbacks that must not run while State is locked.
func (c *Client) AccountSnapshot() map[string]any {
	c.deps.State.RLock()
	defer c.deps.State.RUnlock()
	account := make(map[string]any, len(c.Account))
	for key, value := range c.Account {
		account[key] = cloneStateValue(value)
	}
	return account
}

// LoginSnapshot returns a shallow copy of the current login record.
func (c *Client) LoginSnapshot() map[string]any {
	c.deps.State.RLock()
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.deps.State.RUnlock()
	if c.LoginInfo == nil {
		return nil
	}
	login := make(map[string]any, len(c.LoginInfo))
	for key, value := range c.LoginInfo {
		login[key] = cloneStateValue(value)
	}
	return login
}

func (c *Client) ExternalYieldActive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().UnixMilli() < c.ExternalYieldUntil
}

func (c *Client) SignVerifyPending() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.SignVerifyPendingSince > 0
}

func (c *Client) SetExternalYieldUntil(until int64) {
	c.mu.Lock()
	c.ExternalYieldUntil = until
	c.mu.Unlock()
}

func (c *Client) recordPulse(desktop map[string]any, at int64) {
	desktopID := strAny(desktop["desktopId"])
	if desktopID == "" {
		desktopID = strAny(desktop["objId"])
	}
	c.deps.State.Lock()
	for _, list := range [][]map[string]any{c.currentDesktopMapsLocked(), c.Metrics.Desktops} {
		for _, saved := range list {
			savedID := strAny(saved["desktopId"])
			if savedID == "" {
				savedID = strAny(saved["objId"])
			}
			if savedID == desktopID {
				saved["lastPulseAt"] = at
				break
			}
		}
	}
	c.deps.State.Unlock()
	desktop["lastPulseAt"] = at
}

func (c *Client) IsHanging() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.IsTaskHanging
}

func (c *Client) WebUserActive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.IsWebUserActive && time.Now().UnixMilli() < c.WebUserActiveUntil
}

func (c *Client) WebSocketAlive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.WSAlive
}

func (c *Client) SetSignSessionActive(active bool) {
	c.mu.Lock()
	c.SignSessionActive = active
	c.mu.Unlock()
}

func cloneStateValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		copy := make(map[string]any, len(typed))
		for key, nested := range typed {
			copy[key] = cloneStateValue(nested)
		}
		return copy
	case []any:
		copy := make([]any, len(typed))
		for index, nested := range typed {
			copy[index] = cloneStateValue(nested)
		}
		return copy
	case []map[string]any:
		copy := make([]map[string]any, len(typed))
		for index, nested := range typed {
			copy[index] = cloneStateValue(nested).(map[string]any)
		}
		return copy
	default:
		return typed
	}
}

func (c *Client) desktopSnapshotLocked() []map[string]any {
	desktops := c.currentDesktopMapsLocked()
	result := make([]map[string]any, 0, len(desktops))
	for _, desktop := range desktops {
		copy := make(map[string]any, len(desktop))
		for key, value := range desktop {
			copy[key] = cloneStateValue(value)
		}
		result = append(result, copy)
	}
	return result
}

func (c *Client) currentDesktopMapsLocked() []map[string]any {
	var desktops []map[string]any
	switch value := c.Account["desktops"].(type) {
	case []map[string]any:
		desktops = value
	case []any:
		for _, item := range value {
			if desktop, ok := item.(map[string]any); ok {
				desktops = append(desktops, desktop)
			}
		}
	}
	return desktops
}

func (c *Client) desktopSnapshot() []map[string]any {
	c.deps.State.RLock()
	defer c.deps.State.RUnlock()
	return c.desktopSnapshotLocked()
}

func (c *Client) deviceCode() string {
	c.deps.State.Lock()
	defer c.deps.State.Unlock()
	if s, _ := c.Account["deviceCode"].(string); s != "" {
		return s
	}
	dc := config.GenerateDeviceCode()
	c.Account["deviceCode"] = dc
	return dc
}

func (c *Client) logMsg(source, msg, level string) {
	if c.deps.AppendLog != nil {
		c.deps.AppendLog(source, fmt.Sprintf("[%s] %s", c.accName(), msg), level, c.accName(), "ctyun")
	}
}

func (c *Client) ResolveTask(taskType string, desktop map[string]any) (bool, string) {
	resolver := c.deps.ResolveTaskEnabled
	if resolver == nil {
		return true, ""
	}
	return resolver(c.AccountSnapshot(), desktop, taskType)
}

func md5Hex(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// GetSignedHeaders returns the exact signed headers for desk.ctyun.cn API calls.
func (c *Client) GetSignedHeaders(extra map[string]string) http.Header {
	hdr := http.Header{}
	hdr.Set("User-Agent", UserAgent)
	hdr.Set("ctg-devicetype", DeviceType)
	hdr.Set("ctg-version", Version)
	hdr.Set("ctg-devicecode", c.deviceCode())
	hdr.Set("referer", "https://pc.ctyun.cn/")

	li := c.LoginSnapshot()

	if li != nil {
		ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
		uid := strAny(li["userId"])
		tid := strAny(li["tenantId"])
		sk := strAny(li["secretKey"])
		tok := strAny(li["token"])
		sigSrc := DeviceType + ts + tid + ts + uid + Version + sk
		hdr.Set("ctg-userid", uid)
		hdr.Set("ctg-tenantid", tid)
		hdr.Set("ctg-timestamp", ts)
		hdr.Set("ctg-requestid", ts)
		hdr.Set("ctg-signaturestr", md5Hex(sigSrc))
		if tok != "" {
			hdr.Set("Cookie", "token="+tok)
		}
	}
	for k, v := range extra {
		hdr.Set(k, v)
	}
	return hdr
}

func (c *Client) bareDeviceHeaders(extra map[string]string) http.Header {
	hdr := http.Header{}
	hdr.Set("User-Agent", UserAgent)
	hdr.Set("ctg-devicetype", DeviceType)
	hdr.Set("ctg-version", Version)
	hdr.Set("ctg-devicecode", c.deviceCode())
	hdr.Set("referer", "https://pc.ctyun.cn/")
	for k, v := range extra {
		hdr.Set(k, v)
	}
	return hdr
}

func (c *Client) doJSON(method, targetURL string, hdr http.Header, body []byte) (map[string]any, http.Header, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, targetURL, r)
	if err != nil {
		return nil, nil, err
	}
	req.Header = hdr
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, resp.Header, err
	}
	var out map[string]any
	if err := config.DecodeObject(raw, &out); err != nil {
		return nil, resp.Header, fmt.Errorf("HTTP %d non-JSON: %s", resp.StatusCode, truncate(string(raw), 200))
	}
	return out, resp.Header, nil
}

// ---------- Captcha & Password Login ----------

func FetchCaptcha(phone, deviceCode string) (map[string]any, error) {
	if deviceCode == "" {
		deviceCode = config.GenerateDeviceCode()
	}
	cli := &http.Client{Timeout: 20 * time.Second}

	// 1. Challenge
	req1, _ := http.NewRequest(http.MethodPost, "https://desk.ctyun.cn:8810/api/auth/client/genChallengeData", bytes.NewReader([]byte("{}")))
	req1.Header.Set("User-Agent", UserAgent)
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("ctg-devicetype", DeviceType)
	req1.Header.Set("ctg-version", Version)
	req1.Header.Set("ctg-devicecode", deviceCode)
	resp1, err := cli.Do(req1)
	if err != nil {
		return nil, err
	}
	raw1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	var ch map[string]any
	if err := config.DecodeObject(raw1, &ch); err != nil {
		return nil, err
	}
	chData, _ := ch["data"].(map[string]any)
	challengeCode := strAny(chData["challengeCode"])
	challengeID := strAny(chData["challengeId"])
	if challengeCode == "" || challengeID == "" {
		return nil, fmt.Errorf("获取安全挑战码失败: %s", strAny(ch["msg"]))
	}

	// 2. Captcha image
	imgURL := fmt.Sprintf("https://desk.ctyun.cn:8810/api/auth/client/captcha?height=36&width=85&userInfo=%s&mode=auto&_t=%d",
		url.QueryEscape(phone), time.Now().UnixMilli())
	req2, _ := http.NewRequest(http.MethodGet, imgURL, nil)
	req2.Header.Set("User-Agent", UserAgent)
	req2.Header.Set("ctg-devicetype", DeviceType)
	req2.Header.Set("ctg-version", Version)
	req2.Header.Set("ctg-devicecode", deviceCode)
	req2.Header.Set("referer", "https://pc.ctyun.cn/")
	resp2, err := cli.Do(req2)
	if err != nil {
		return nil, err
	}
	imgBytes, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()

	return map[string]any{
		"success":       true,
		"challengeCode": challengeCode,
		"challengeId":   challengeID,
		"deviceCode":    deviceCode,
		"captchaImage":  "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(imgBytes),
	}, nil
}

func (c *Client) LoginWithCaptcha(captchaCode, challengeID, challengeCode string) (bool, string) {
	account := c.AccountSnapshot()
	user := strAny(account["user"])
	pwd := strAny(account["password"])
	form := url.Values{}
	form.Set("userAccount", user)
	form.Set("password", sha256Hex(pwd+challengeCode))
	form.Set("sha256Password", sha256Hex(sha256Hex(pwd)+challengeCode))
	form.Set("challengeId", challengeID)
	form.Set("captchaCode", captchaCode)
	form.Set("deviceCode", c.deviceCode())
	form.Set("deviceName", DeviceName)
	form.Set("deviceType", DeviceType)
	form.Set("deviceModel", DeviceModel)
	form.Set("appVersion", AppVersion)
	form.Set("sysVersion", DeviceModel)
	form.Set("clientVersion", Version)

	hdr := c.bareDeviceHeaders(map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	res, _, err := c.doJSON(http.MethodPost, "https://desk.ctyun.cn:8810/api/auth/client/login", hdr, []byte(form.Encode()))
	if err != nil {
		return false, err.Error()
	}
	if intAny(res["code"], -1) == 0 {
		if data, ok := res["data"].(map[string]any); ok {
			c.applyLoginData(data)
			return true, ""
		}
	}
	msg := strAny(res["msg"])
	if msg == "" {
		msg = "登录失败"
	}
	return false, msg
}

func (c *Client) applyLoginData(data map[string]any) {
	c.deps.State.Lock()
	c.mu.Lock()
	c.LoginInfo = data
	c.lastRenewAt = time.Now()
	c.expiredNotified = false
	c.mu.Unlock()

	c.Account["savedLoginInfo"] = data
	c.Account["sessionExpired"] = false
	if b, ok := data["bondedDevice"].(bool); ok {
		c.Account["bound"] = b
	}
	if dc := strAny(data["deviceCode"]); dc != "" {
		c.Account["deviceCode"] = dc
	}
	if phone := strAny(data["mobilephone"]); phone != "" && strAny(c.Account["user"]) == "" {
		c.Account["user"] = phone
	}
	c.deps.State.Unlock()
	if c.deps.SaveConfig != nil {
		c.deps.SaveConfig()
	}
}

// ---------- QR Code & Silent Token Renewal ----------

func GenQRCode(deviceCode string) (map[string]any, error) {
	if deviceCode == "" {
		deviceCode = config.GenerateDeviceCode()
	}
	cli := &http.Client{Timeout: 20 * time.Second}
	req, _ := http.NewRequest(http.MethodPost, "https://desk.ctyun.cn:8810/api/auth/client/qrCode/genData", nil)
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("ctg-devicetype", DeviceType)
	req.Header.Set("ctg-version", Version)
	req.Header.Set("ctg-devicecode", deviceCode)
	req.Header.Set("referer", "https://pc.ctyun.cn/")
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var res map[string]any
	if err := config.DecodeObject(raw, &res); err != nil {
		return nil, err
	}
	if intAny(res["code"], -1) != 0 {
		return nil, fmt.Errorf("%s", strAny(res["msg"]))
	}
	data, _ := res["data"].(map[string]any)
	qrID := strAny(data["qrCodeId"])
	if qrID == "" {
		return nil, errors.New("获取二维码失败：缺少 qrCodeId")
	}
	ep := strAny(data["qrCodeEndpoint"])
	if ep == "" {
		ep = "https://desk.ctyun.cn/selforder/#/login-confirm"
	}
	separator := "?"
	if strings.Contains(ep, "?") {
		separator = "&"
	}
	return map[string]any{
		"success":    true,
		"deviceCode": deviceCode,
		"qrCodeId":   qrID,
		"qrUrl":      ep + separator + "qrCodeId=" + url.QueryEscape(qrID) + "&loginMode=1",
	}, nil
}

func GetQRCodeStatus(qrCodeID, deviceCode string) (map[string]any, error) {
	if deviceCode == "" {
		deviceCode = config.GenerateDeviceCode()
	}
	cli := &http.Client{Timeout: 20 * time.Second}
	u := "https://desk.ctyun.cn:8810/api/auth/client/qrCode/getStatus?qrCodeId=" + url.QueryEscape(qrCodeID)
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("ctg-devicetype", DeviceType)
	req.Header.Set("ctg-version", Version)
	req.Header.Set("ctg-devicecode", deviceCode)
	req.Header.Set("referer", "https://pc.ctyun.cn/")
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var res map[string]any
	if err := config.DecodeObject(raw, &res); err != nil {
		return nil, err
	}
	if intAny(res["code"], -1) != 0 || res["data"] == nil {
		return nil, fmt.Errorf("查询扫码状态失败: %s", strAny(res["msg"]))
	}
	return res, nil
}

func (c *Client) LoginByToken(accessToken string) (bool, string) {
	dc := c.deviceCode()
	li := c.LoginSnapshot()
	if li != nil {
		if ldc := strAny(li["deviceCode"]); ldc != "" {
			dc = ldc
		}
	}
	payload, _ := json.Marshal(map[string]any{
		"accessToken":   accessToken,
		"osType":        "Windows",
		"deviceModel":   DeviceModel,
		"appVersion":    AppVersion,
		"deviceCode":    dc,
		"deviceName":    DeviceName,
		"deviceType":    DeviceType,
		"sysVersion":    DeviceModel,
		"clientVersion": Version,
	})
	var hdr http.Header
	if li != nil {
		hdr = c.GetSignedHeaders(map[string]string{"Content-Type": "application/json"})
	} else {
		hdr = c.bareDeviceHeaders(map[string]string{"Content-Type": "application/json"})
	}
	res, _, err := c.doJSON(http.MethodPost, "https://desk.ctyun.cn:8810/api/auth/client/tokenLogin", hdr, payload)
	if err != nil {
		return false, err.Error()
	}
	code := intAny(res["code"], -1)
	if code == 0 || code == 200 {
		if data, ok := res["data"].(map[string]any); ok {
			c.applyLoginData(data)
			c.deps.State.Lock()
			c.Account["bound"] = true
			if phone := strAny(data["mobilephone"]); phone != "" {
				c.Account["user"] = phone
			}
			c.deps.State.Unlock()
			if c.deps.SaveConfig != nil {
				c.deps.SaveConfig()
			}
			return true, ""
		}
	}
	return false, strAny(res["msg"])
}

func (c *Client) GenLoginToken() (string, error) {
	payload, _ := json.Marshal(map[string]any{
		"authAppModel":     34,
		"effectiveSeconds": 300,
	})
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			time.Sleep(5 * time.Second)
		}
		hdr := c.GetSignedHeaders(map[string]string{"Content-Type": "application/json"})
		res, _, err := c.doJSON(http.MethodPost, "https://desk.ctyun.cn:8810/api/auth/client/genLoginToken", hdr, payload)
		if err != nil {
			lastErr = err
			continue
		}
		if intAny(res["code"], -1) == 0 {
			if data, ok := res["data"].(map[string]any); ok {
				if tok := strAny(data["token"]); tok != "" {
					return tok, nil
				}
			}
		}
		lastErr = fmt.Errorf("genLoginToken failed: %s (code=%v)", strAny(res["msg"]), res["code"])
	}
	return "", lastErr
}

func (c *Client) RenewToken() error {
	tok, err := c.GenLoginToken()
	if err != nil {
		c.handleSessionExpired(err.Error())
		return err
	}
	ok, msg := c.LoginByToken(tok)
	if !ok {
		c.handleSessionExpired(msg)
		return errors.New(msg)
	}
	c.logMsg("Auth", "静默续期天翼云会话凭据成功", "success")
	return nil
}

func (c *Client) handleSessionExpired(reason string) {
	c.deps.State.Lock()
	c.Account["sessionExpired"] = true
	if stats, ok := c.Account["stats"].(map[string]any); ok {
		stats["keepAliveStatus"] = "offline"
		stats["lastError"] = reason
	}
	c.Metrics.Status = "offline"
	c.Metrics.LastHeartbeatResult = "会话已过期，请重新扫码或验证登录"
	c.deps.State.Unlock()
	if c.deps.SaveConfig != nil {
		c.deps.SaveConfig()
	}
	c.mu.Lock()
	already := c.expiredNotified
	c.expiredNotified = true
	c.mu.Unlock()
	if !already && c.deps.SendNotification != nil {
		c.deps.SendNotification(c.AccountSnapshot(), "⚠️ 天翼云会话已过期 - "+c.accName(),
			fmt.Sprintf("账号 [%s] 静默续期失败（%s），请打开面板重新扫码或登录恢复保活。", c.accName(), reason))
	}
}

// ---------- SMS Device Binding ----------

func (c *Client) GetSMSCodeCaptcha() (string, string, error) {
	u := fmt.Sprintf("https://desk.ctyun.cn:8810/api/auth/client/validateCode/captcha?width=120&height=40&_t=%d", time.Now().UnixMilli())
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	req.Header = c.GetSignedHeaders(nil)
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	imgBytes, _ := io.ReadAll(resp.Body)
	key := resp.Header.Get("ctg-captcha-key")
	return "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(imgBytes), key, nil
}

func (c *Client) SendSMSCode(captchaCode, captchaKey string) (string, error) {
	phone := strAny(c.AccountSnapshot()["user"])
	u := fmt.Sprintf("https://desk.ctyun.cn:8810/api/cdserv/client/device/getSmsCode?mobilePhone=%s&captchaCode=%s&captchaCodeKey=%s",
		url.QueryEscape(phone), url.QueryEscape(captchaCode), url.QueryEscape(captchaKey))
	res, hdr, err := c.doJSON(http.MethodGet, u, c.GetSignedHeaders(nil), nil)
	if err != nil {
		return "", err
	}
	code := intAny(res["code"], -1)
	if code != 0 && code != 200 {
		return "", errors.New(strAny(res["msg"]))
	}
	smsKey := hdr.Get("ctg-sms-key")
	if smsKey != "" {
		c.deps.State.Lock()
		c.Account["_smsCodeKey"] = smsKey
		c.deps.State.Unlock()
		if c.deps.SaveConfig != nil {
			c.deps.SaveConfig()
		}
	}
	return smsKey, nil
}

func (c *Client) BindDevice(verificationCode, smsCodeKey string) error {
	if smsCodeKey == "" {
		smsCodeKey = strAny(c.AccountSnapshot()["_smsCodeKey"])
	}
	form := url.Values{}
	form.Set("verificationCode", verificationCode)
	if smsCodeKey != "" {
		form.Set("smsCodeKey", smsCodeKey)
	}
	form.Set("deviceName", DeviceName)
	form.Set("deviceCode", c.deviceCode())
	form.Set("deviceModel", DeviceModel)
	form.Set("sysVersion", DeviceModel)
	form.Set("appVersion", AppVersion)
	form.Set("hostName", "pc.ctyun.cn")
	form.Set("deviceInfo", "Win32")

	hdr := c.GetSignedHeaders(map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	res, _, err := c.doJSON(http.MethodPost, "https://desk.ctyun.cn:8810/api/cdserv/client/device/binding", hdr, []byte(form.Encode()))
	if err != nil {
		return err
	}
	code := intAny(res["code"], -1)
	if code != 0 && code != 200 {
		return errors.New(strAny(res["msg"]))
	}
	c.deps.State.Lock()
	c.Account["bound"] = true
	delete(c.Account, "_smsCodeKey")
	c.mu.Lock()
	if c.LoginInfo != nil {
		c.LoginInfo["bondedDevice"] = true
	}
	c.mu.Unlock()
	c.deps.State.Unlock()
	if c.deps.SaveConfig != nil {
		c.deps.SaveConfig()
	}
	return nil
}

// ---------- Desktop List & Hardware Parsing ----------

func ExtractDesktopSpecs(d map[string]any) (cpu, mem, specStr string) {
	candidates := []string{
		strAny(d["flavorName"]),
		strAny(d["desktopName"]),
		strAny(d["imageName"]),
		strAny(d["specStr"]),
	}
	joined := strings.Join(candidates, " ")
	if m := reSpecCG.FindStringSubmatch(joined); len(m) == 3 {
		return m[1] + "核", m[2] + "GB", m[1] + "C" + m[2] + "G"
	}
	if m := reSpecCN.FindStringSubmatch(joined); len(m) == 3 {
		return m[1] + "核", m[2] + "GB", m[1] + "C" + m[2] + "G"
	}
	switch {
	case strings.Contains(joined, "旗舰版"):
		return "16核", "32GB", "16C32G"
	case strings.Contains(joined, "尊享版") || strings.Contains(joined, "精英版") || strings.Contains(joined, "政企"):
		return "8核", "16GB", "8C16G"
	case strings.Contains(joined, "标准版"):
		return "4核", "8GB", "4C8G"
	default:
		return "8核", "16GB", "8C16G"
	}
}

func parseAllDesktops(data map[string]any) []map[string]any {
	if data == nil {
		return nil
	}
	out := []map[string]any{}
	appendList := func(raw any, objType int, isPool bool) {
		arr, _ := raw.([]any)
		for _, it := range arr {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			did := strAny(m["desktopId"])
			oid := strAny(m["objId"])
			if isPool {
				if poolID := strAny(m["poolId"]); poolID != "" {
					oid = poolID
				}
				if did == "" {
					did = oid
				}
			}
			if oid == "" {
				oid = did
			}
			if did == "" {
				did = oid
			}
			if did == "" {
				continue
			}
			if objType == 2 {
				oid = did
			}
			name := strAny(m["desktopName"])
			if isPool && strAny(m["poolName"]) != "" {
				name = strAny(m["poolName"])
			}
			if name == "" {
				name = strAny(m["objName"])
			}
			if name == "" {
				name = strAny(m["poolName"])
			}
			useStatus := intAny(m["useStatus"], 0)
			useStatusText := strAny(m["useStatusText"])
			if useStatusText == "" {
				switch useStatus {
				case 25:
					useStatusText = "运行中"
				case 0, 26:
					useStatusText = "已关机"
					if m["useStatus"] == nil {
						useStatusText = "运行中"
					}
				default:
					useStatusText = fmt.Sprintf("状态(%d)", useStatus)
				}
			}
			cpu, mem, spec := ExtractDesktopSpecs(m)
			osStr := strAny(m["os"])
			if osStr == "" {
				osStr = "Windows"
			}
			out = append(out, map[string]any{
				"desktopId":     did,
				"objId":         oid,
				"desktopName":   name,
				"desktopCode":   strAny(m["desktopCode"]),
				"prodInstId":    strAny(m["prodInstId"]),
				"useStatusText": useStatusText,
				"useStatus":     useStatus,
				"imageName":     strAny(m["imageName"]),
				"flavorName":    strAny(m["flavorName"]),
				"cpu":           cpu,
				"memory":        mem,
				"os":            osStr,
				"specStr":       spec,
				"objType":       intAny(m["objType"], objType),
				"isPool":        isPool,
			})
		}
	}
	appendList(data["desktopList"], 0, false)
	appendList(data["desktopPoolList"], 1, true)
	appendList(data["preemptionDesktopList"], 2, false)
	return out
}

func sessionExpired(res map[string]any) bool {
	msg := strAny(res["msg"])
	return intAny(res["code"], -1) == 40010 || strings.Contains(msg, "登录信息已过期") || strings.Contains(msg, "会话已过期")
}

func (c *Client) GetDesktops() ([]map[string]any, error) {
	if c.LoginSnapshot() == nil {
		return c.desktopSnapshot(), errors.New("账号尚未登录")
	}

	var merged []map[string]any
	seen := make(map[string]bool)
	addAll := func(items []map[string]any) {
		for _, d := range items {
			key := strAny(d["desktopId"])
			if key == "" {
				key = strAny(d["objId"])
			}
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			merged = append(merged, d)
		}
	}

	for attempt := 0; attempt < 2; attempt++ {
		pageBody, _ := json.Marshal(map[string]any{
			"getCnt":       50,
			"desktopTypes": []string{"1", "2001", "2002", "2003"},
			"sortType":     "createTimeV1",
		})
		res1, _, err1 := c.doJSON(http.MethodPost, "https://desk.ctyun.cn:8810/api/desktop/client/pageDesktop",
			c.GetSignedHeaders(map[string]string{"Content-Type": "application/json"}), pageBody)
		if err1 == nil && intAny(res1["code"], -1) == 0 {
			if data, ok := res1["data"].(map[string]any); ok {
				addAll(parseAllDesktops(data))
			}
		}

		res2, _, err2 := c.doJSON(http.MethodGet, "https://desk.ctyun.cn:8810/api/desktop/client/list",
			c.GetSignedHeaders(nil), nil)
		if err2 == nil && intAny(res2["code"], -1) == 0 {
			if data, ok := res2["data"].(map[string]any); ok {
				addAll(parseAllDesktops(data))
			}
		}
		if len(merged) > 0 {
			break
		}
		if attempt == 0 && (sessionExpired(res1) || sessionExpired(res2)) && c.RenewToken() == nil {
			continue
		}
		return c.desktopSnapshot(), nil
	}

	for _, d := range merged {
		c.checkExternalPowerOn(d)
	}

	if len(merged) > 0 {
		c.deps.State.Lock()
		oldMap := make(map[string]map[string]any)
		for _, old := range c.desktopSnapshotLocked() {
			id := strAny(old["desktopId"])
			if id == "" {
				id = strAny(old["objId"])
			}
			if id != "" {
				oldMap[id] = old
			}
		}
		for _, desktop := range merged {
			id := strAny(desktop["desktopId"])
			if old := oldMap[id]; old != nil {
				for _, key := range []string{"keepaliveEnabled", "taskEnabled", "autoBootEnabled", "keepaliveInterval", "lastPulseAt"} {
					if value, exists := old[key]; exists {
						desktop[key] = value
					}
				}
			} else {
				desktop["keepaliveEnabled"] = true
				desktop["taskEnabled"] = true
				desktop["autoBootEnabled"] = true
			}
		}
		c.Account["desktops"] = merged
		c.Metrics.Desktops = c.desktopSnapshotLocked()
		c.Metrics.DesktopID = strAny(merged[0]["desktopId"])
		c.Metrics.DesktopName = strAny(merged[0]["desktopName"])
		c.Metrics.UseStatusText = strAny(merged[0]["useStatusText"])
		c.deps.State.Unlock()
		if c.deps.SaveConfig != nil {
			c.deps.SaveConfig()
		}
	}
	return c.desktopSnapshot(), nil
}

func (c *Client) checkExternalPowerOn(d map[string]any) {
	if !IsRunningDesktop(d) {
		return
	}
	c.deps.State.Lock()
	if ms, _ := c.Account["manualShutdown"].(bool); !ms {
		c.deps.State.Unlock()
		return
	}
	if feats, ok := c.Account["features"].(map[string]any); ok {
		feats["keepAlive"] = true
	}
	c.Account["manualShutdown"] = false
	c.deps.State.Unlock()
	c.logMsg("KeepAlive", fmt.Sprintf("检测到云电脑 [%s] 已被外部开机，自动恢复保活守护", strAny(d["desktopName"])), "info")
	c.StartKeepAliveWorker()
}

func IsRunningDesktop(d map[string]any) bool {
	if d == nil {
		return false
	}
	return strAny(d["useStatusText"]) == "运行中" || intAny(d["useStatus"], 0) == 25
}

func (c *Client) currentDesktops() []map[string]any {
	return c.desktopSnapshot()
}

// ---------- Connect Info & Power Control ----------

func (c *Client) Connect(desktopID, vdCommand string) (map[string]any, error) {
	u1 := fmt.Sprintf("https://desk.ctyun.cn:8810/api/desktop/client/status?desktopId=%s&specifiedCertCategory=1",
		url.QueryEscape(desktopID))
	if res, _, err := c.doJSON(http.MethodGet, u1, c.GetSignedHeaders(nil), nil); err == nil {
		if sessionExpired(res) {
			if err := c.RenewToken(); err != nil {
				return nil, err
			}
		} else if data, ok := res["data"].(map[string]any); ok && intAny(res["code"], -1) == 0 {
			if di, ok := data["desktopInfo"].(map[string]any); ok && strAny(di["clinkLvsOutHost"]) != "" {
				return di, nil
			}
		}
	}

	form := url.Values{}
	form.Set("objId", desktopID)
	form.Set("objType", "0")
	form.Set("osType", "15")
	form.Set("deviceId", DeviceType)
	form.Set("vdCommand", vdCommand)
	form.Set("ipAddress", "")
	form.Set("macAddress", "")
	form.Set("deviceCode", c.deviceCode())
	form.Set("deviceName", DeviceName)
	form.Set("deviceType", DeviceType)
	form.Set("deviceModel", DeviceModel)
	form.Set("desktopId", desktopID)
	form.Set("appVersion", AppVersion)
	form.Set("sysVersion", DeviceModel)
	form.Set("clientVersion", Version)
	form.Set("specifiedCertCategory", "1")

	res2, _, err := c.doJSON(http.MethodPost, "https://desk.ctyun.cn:8810/api/desktop/client/connect",
		c.GetSignedHeaders(map[string]string{"Content-Type": "application/x-www-form-urlencoded"}), []byte(form.Encode()))
	if err != nil {
		return nil, err
	}
	if sessionExpired(res2) {
		if err := c.RenewToken(); err != nil {
			return nil, err
		}
	}
	if data, ok := res2["data"].(map[string]any); ok && intAny(res2["code"], -1) == 0 {
		if di, ok := data["desktopInfo"].(map[string]any); ok {
			return di, nil
		}
	}
	return nil, fmt.Errorf("connect 未返回 desktopInfo: %s", strAny(res2["msg"]))
}

func (c *Client) ControlPower(desktopID, action string) (bool, string) {
	act := strings.ToLower(strings.TrimSpace(action))
	opType := "3"
	switch act {
	case "poweron", "start":
		opType = "1"
	case "awake", "wakeup", "resume":
		opType = "18"
	case "shutdown", "poweroff":
		opType = "2"
	}

	callOp := func(ot string) (map[string]any, error) {
		form := url.Values{}
		form.Set("desktopId", desktopID)
		form.Set("operationType", ot)
		res, _, err := c.doJSON(http.MethodPost, "https://desk.ctyun.cn:8810/api/desktop/client/operate",
			c.GetSignedHeaders(map[string]string{"Content-Type": "application/x-www-form-urlencoded"}), []byte(form.Encode()))
		return res, err
	}

	if opType == "1" || opType == "18" {
		res, err := callOp(opType)
		if err == nil && intAny(res["code"], -1) == 0 {
			return true, "开机指令已下发"
		}
		alt := "18"
		if opType == "18" {
			alt = "1"
		}
		res2, err2 := callOp(alt)
		if err2 == nil && intAny(res2["code"], -1) == 0 {
			return true, "唤醒指令已下发"
		}
		// Third fallback: /connect goingRetry
		if _, err3 := c.Connect(desktopID, ""); err3 == nil {
			return true, "已通过连接网关唤醒云电脑"
		}
		msg := strAny(res["msg"])
		if msg == "" && res2 != nil {
			msg = strAny(res2["msg"])
		}
		if strings.Contains(msg, "运行中") || strings.Contains(msg, "正在进行") || strings.Contains(msg, "已经开机") {
			return true, msg
		}
		if msg == "" && err != nil {
			msg = err.Error()
		}
		return false, msg
	}

	res, err := callOp(opType)
	if err != nil {
		return false, err.Error()
	}
	if intAny(res["code"], -1) == 0 {
		label := "重启"
		if opType == "2" {
			label = "关机"
		}
		if c.deps.SendNotification != nil {
			c.deps.SendNotification(c.AccountSnapshot(), fmt.Sprintf("⚡ 天翼云电脑已下发%s - %s", label, c.accName()),
				fmt.Sprintf("账号 [%s] 桌面 %s 已成功下发%s指令。", c.accName(), desktopID, label))
		}
		return true, fmt.Sprintf("%s指令已下发", label)
	}
	return false, strAny(res["msg"])
}

// ---------- Official Tasks & Rewards ----------

func (c *Client) RefreshOfficialTasks() RefreshResult {
	if c.LoginSnapshot() == nil {
		return RefreshResult{OK: false, Reason: "未登录"}
	}
	res, _, err := c.doJSON(http.MethodGet, "https://desk.ctyun.cn/selforder/api/marketing/userPoints/getTaskList",
		c.GetSignedHeaders(nil), nil)
	if err != nil {
		return RefreshResult{OK: false, Reason: err.Error()}
	}
	if intAny(res["code"], -1) == 40010 {
		if c.RenewToken() == nil {
			res, _, err = c.doJSON(http.MethodGet, "https://desk.ctyun.cn/selforder/api/marketing/userPoints/getTaskList",
				c.GetSignedHeaders(nil), nil)
			if err != nil {
				return RefreshResult{OK: false, Reason: err.Error()}
			}
		}
	}
	if intAny(res["code"], -1) != 0 {
		return RefreshResult{OK: false, Reason: strAny(res["msg"])}
	}

	var tasks []OfficialTask
	rawList, ok := res["data"].([]any)
	if !ok {
		return RefreshResult{Reason: "任务中心未返回任务列表"}
	}
	c.deps.State.Lock()
	stats, _ := c.Account["stats"].(map[string]any)
	if stats == nil {
		stats = map[string]any{}
		c.Account["stats"] = stats
	}
	changed := false
	nowStr := config.BeijingTimeString()

	for _, it := range rawList {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		pts := 100
		if pl, ok := m["pointsList"].([]any); ok && len(pl) > 0 {
			if pm, ok := pl[0].(map[string]any); ok {
				if v := intAny(pm["value"], 0); v > 0 {
					pts = v
				}
			}
		}
		t := OfficialTask{
			Name:    strAny(m["taskDefName"]),
			Current: intAny(m["currentProgress"], 0),
			Total:   max(1, intAny(m["totalProgress"], 1)),
			Status:  intAny(m["status"], 0),
			Points:  pts,
		}
		tasks = append(tasks, t)
		done := t.Status == 2 || (t.Total > 0 && t.Current >= t.Total)
		if strings.Contains(t.Name, "登录AI云电脑") && done && !strings.HasPrefix(strAny(stats["lastSignTime"]), nowStr[:10]) {
			stats["lastSignTime"] = nowStr
			changed = true
		}
		if strings.Contains(t.Name, "AI对话") && done && !strings.HasPrefix(strAny(stats["lastAiChatTime"]), nowStr[:10]) {
			stats["lastAiChatTime"] = nowStr
			changed = true
		}
		if strings.Contains(t.Name, "使用1小时") {
			mins := t.Current / 60
			if intAny(stats["hangMinutesToday"], -1) != mins {
				stats["hangMinutesToday"] = mins
				changed = true
			}
			if done && !strings.HasPrefix(strAny(stats["lastHangTime"]), nowStr[:10]) {
				stats["lastHangTime"] = nowStr
				changed = true
			}
		}
	}
	c.Metrics.OfficialTasks = tasks
	c.deps.State.Unlock()

	// User points
	if pres, _, perr := c.doJSON(http.MethodGet, "https://desk.ctyun.cn/selforder/api/marketing/userPoints/getUserPoints",
		c.GetSignedHeaders(nil), nil); perr == nil && intAny(pres["code"], -1) == 0 {
		pts := 0
		if arr, ok := pres["data"].([]any); ok {
			found := false
			for _, it := range arr {
				pm, ok := it.(map[string]any)
				if !ok {
					continue
				}
				willOut, _ := pm["willOutDate"].(bool)
				if !willOut && intAny(pm["pointType"], 0) == 1 {
					pts = intAny(pm["points"], 0)
					found = true
					break
				}
			}
			if !found {
				for _, it := range arr {
					if pm, ok := it.(map[string]any); ok {
						if p := intAny(pm["points"], 0); p > pts {
							pts = p
						}
					}
				}
			}
		}
		c.deps.State.Lock()
		c.Metrics.UserPoints = pts
		currentStats, _ := c.Account["stats"].(map[string]any)
		if currentStats == nil {
			currentStats = map[string]any{}
			c.Account["stats"] = currentStats
		}
		if intAny(currentStats["points"], -1) != pts {
			currentStats["points"] = pts
			changed = true
		}
		c.deps.State.Unlock()
	}

	if changed && c.deps.SaveConfig != nil {
		c.deps.SaveConfig()
	}
	return RefreshResult{OK: true}
}

func (c *Client) IsSignTaskDone() bool {
	c.deps.State.RLock()
	defer c.deps.State.RUnlock()
	for _, t := range c.Metrics.OfficialTasks {
		if strings.Contains(t.Name, "登录AI云电脑") || strings.Contains(t.Name, "登录") {
			return t.Status == 2 || (t.Total > 0 && t.Current >= t.Total)
		}
	}
	return false
}

func (c *Client) IsHangTaskDone() bool {
	c.deps.State.RLock()
	defer c.deps.State.RUnlock()
	for _, t := range c.Metrics.OfficialTasks {
		if strings.Contains(t.Name, "使用1小时") {
			return t.Status == 2 || (t.Total > 0 && t.Current >= t.Total)
		}
	}
	return false
}

func (c *Client) HangProgressSeconds() int {
	c.deps.State.RLock()
	defer c.deps.State.RUnlock()
	for _, t := range c.Metrics.OfficialTasks {
		if strings.Contains(t.Name, "使用1小时") {
			return t.Current
		}
	}
	return 0
}

func (c *Client) GetRewards() ([]RewardItem, error) {
	res, _, err := c.doJSON(http.MethodGet, "https://desk.ctyun.cn/selforder/api/selforder/prod/get?prodId=17000000&prodCode=POINTS",
		c.GetSignedHeaders(nil), nil)
	if err != nil {
		return nil, err
	}
	if intAny(res["code"], -1) != 0 {
		return nil, errors.New(strAny(res["msg"]))
	}
	var out []RewardItem
	arr, _ := res["data"].([]any)
	for _, cat := range arr {
		cm, ok := cat.(map[string]any)
		if !ok {
			continue
		}
		series, _ := cm["series"].([]any)
		for _, s := range series {
			sm, ok := s.(map[string]any)
			if !ok {
				continue
			}
			skus, _ := sm["sku"].([]any)
			for _, sk := range skus {
				skm, ok := sk.(map[string]any)
				if !ok {
					continue
				}
				desc := strAny(skm["description"])
				if desc == "" {
					desc = strAny(sm["description"])
				}
				desc = reHTMLStrip.ReplaceAllString(desc, " ")
				out = append(out, RewardItem{
					ProdID:      int64(intAny(skm["prodId"], 0)),
					ProdName:    strAny(skm["prodName"]),
					CostPoints:  intAny(skm["costPoints"], 0),
					ProdType:    strAny(skm["prodType"]),
					Description: desc,
				})
			}
		}
	}
	return out, nil
}

// ---------- Sign Verification & Web User Yield ----------

func (c *Client) ClearSignVerify() {
	c.mu.Lock()
	c.SignVerifyPendingSince = 0
	if c.signVerifyStopCh != nil {
		close(c.signVerifyStopCh)
		c.signVerifyStopCh = nil
	}
	c.signVerifyRunning = false
	c.mu.Unlock()
}

func (c *Client) ScheduleSignVerify(onLog func(src, msg, lvl string)) {
	c.mu.Lock()
	if c.SignVerifyPendingSince == 0 {
		c.SignVerifyPendingSince = time.Now().UnixMilli()
	}
	if c.signVerifyRunning {
		c.mu.Unlock()
		return
	}
	c.signVerifyRunning = true
	stopCh := make(chan struct{})
	c.signVerifyStopCh = stopCh
	c.mu.Unlock()

	go func() {
		defer func() {
			c.mu.Lock()
			c.signVerifyRunning = false
			c.mu.Unlock()
		}()
		deadline := time.Now().Add(45 * time.Minute)
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for time.Now().Before(deadline) {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				r := c.RefreshOfficialTasks()
				if r.OK && c.IsSignTaskDone() {
					c.deps.State.Lock()
					if stats, ok := c.Account["stats"].(map[string]any); ok {
						stats["lastSignTime"] = config.BeijingTimeString()
					}
					c.deps.State.Unlock()
					if c.deps.SaveConfig != nil {
						c.deps.SaveConfig()
					}
					if onLog != nil {
						onLog("Sign", fmt.Sprintf("[%s] 🎉 跨分钟复检确认：【登录AI云电脑】任务已达成！", c.accName()), "success")
					}
					c.ClearSignVerify()
					return
				}
			}
		}
		c.ClearSignVerify()
	}()
}

func (c *Client) YieldToWebUser(seconds int) {
	if seconds <= 0 {
		seconds = 60
	}
	c.mu.Lock()
	c.IsWebUserActive = true
	c.WebUserActiveUntil = time.Now().Add(time.Duration(seconds) * time.Second).UnixMilli()
	c.mu.Unlock()
	c.EndCurrentSession("Yield to Web User")
}

func (c *Client) ResumeFromWebUser() {
	c.mu.Lock()
	c.IsWebUserActive = false
	c.WebUserActiveUntil = 0
	c.mu.Unlock()
}

func (c *Client) EndCurrentSession(reason string) {
	c.mu.Lock()
	stop := c.activeSessionStop
	ws := c.activeWS
	c.mu.Unlock()
	if stop != nil {
		stop(reason)
	} else if ws != nil {
		_ = ws.CloseWithCode(1000, reason)
	}
}

// ---------- WebSocket KeepAlive / Claim Session ----------

// DesktopProbe is the SPICE 2.2 MAIN link request with one capability
// word per scope. caps_offset is relative to the start of SpiceLinkMess.
type DesktopProbe [42]byte

func BuildDesktopProbe() DesktopProbe {
	var b DesktopProbe
	copy(b[:], "REDQ")
	put := binary.LittleEndian.PutUint32
	put(b[4:], 2)
	put(b[8:], 2)
	put(b[12:], uint32(len(b)-16))
	msg := b[16:]
	msg[4] = 1 // MAIN, channel id and connection id remain zero
	put(msg[6:], 1)
	put(msg[10:], 1)
	put(msg[14:], 18)
	put(msg[18:], 1<<0|1<<3) // auth selection, mini header
	put(msg[22:], 0x0804)
	return b
}

// The tunnel and WebSocket share the same clinkLvsOutHost authority.
func desktopTunnel(lvsHost, desktopID string, di map[string]any) (string, []byte, error) {
	gateway, err := url.Parse("wss://" + lvsHost)
	if err != nil || gateway.Hostname() == "" || gateway.Host != lvsHost {
		return "", nil, errors.New("天翼桌面网关地址无效")
	}
	gateway.Path = "/clinkProxy/" + desktopID + "/MAIN"
	clinkPort := gateway.Port()
	if clinkPort == "" {
		clinkPort = "443"
	}
	tunnel, err := json.Marshal(map[string]any{
		"type":       1,
		"ssl":        1,
		"host":       gateway.Hostname(),
		"port":       clinkPort,
		"ca":         strAny(di["caCert"]),
		"cert":       strAny(di["clientCert"]),
		"key":        strAny(di["clientKey"]),
		"servername": fmt.Sprintf("%s:%s", strAny(di["host"]), strAny(di["port"])),
		"oqs":        0,
	})
	return gateway.String(), tunnel, err
}

func desktopIdentity(login map[string]any) ([]byte, error) {
	identity := map[string]any{"type": 1, "userName": strAny(login["userName"]), "userInfo": ""}
	if id, ok := login["userId"]; ok {
		identity["userId"] = id
	}
	idJSON, err := json.Marshal(identity)
	if err != nil {
		return nil, err
	}
	pkt118 := make([]byte, 6+8+len(idJSON))
	binary.LittleEndian.PutUint16(pkt118[0:2], 118)
	binary.LittleEndian.PutUint32(pkt118[2:6], uint32(8+len(idJSON)))
	binary.LittleEndian.PutUint32(pkt118[6:10], uint32(len(idJSON)))
	binary.LittleEndian.PutUint32(pkt118[10:14], 8)
	copy(pkt118[14:], idJSON)
	return pkt118, nil
}

func desktopClaim(desktopID, token, deviceCode, userName string) ([]byte, error) {
	did, err := strconv.ParseUint(desktopID, 10, 32)
	if err != nil {
		return nil, errors.New("天翼桌面 ID 超出 Type 112 的无符号 32 位范围或格式无效")
	}
	// Four NUL-terminated UTF-8 fields, with offsets relative to the body.
	fields := [...]string{token, DeviceType, deviceCode, userName}
	packet := make([]byte, 6+36, 6+36+len(token)+len(DeviceType)+len(deviceCode)+len(userName)+4)
	put := binary.LittleEndian.PutUint32
	binary.LittleEndian.PutUint16(packet, 112)
	put(packet[6:], uint32(did))
	for i, field := range fields {
		put(packet[10+i*8:], uint32(len(field)+1))
		put(packet[14+i*8:], uint32(len(packet)-6))
		packet = append(packet, field...)
		packet = append(packet, 0)
	}
	put(packet[2:], uint32(len(packet)-6))
	return packet, nil
}

func (c *Client) RunDesktopKeepAliveSession(probe DesktopProbe, desktop map[string]any, isHangMode bool, maxDurationSec int, goalTaskName string) SessionResult {
	started := time.Now()
	desktop = cloneStateValue(desktop).(map[string]any)
	desktopID := strAny(desktop["objId"])
	if desktopID == "" {
		desktopID = strAny(desktop["desktopId"])
	}
	desktopName := strAny(desktop["desktopName"])
	if desktopName == "" {
		desktopName = desktopID
	}

	attempts, gap := 4, 4*time.Second
	if isHangMode {
		attempts, gap = 12, 10*time.Second
	}
	c.mu.Lock()
	workerStop := c.stopCh
	c.mu.Unlock()
	var di map[string]any
	var lvsHost string
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			select {
			case <-workerStop:
				return SessionResult{Reason: "Worker Stopped"}
			case <-time.After(gap):
			}
			if c.WebUserActive() {
				return SessionResult{Reason: "Yield to Web User"}
			}
		}
		var err error
		di, err = c.Connect(desktopID, "")
		if err == nil {
			lvsHost = strAny(di["clinkLvsOutHost"])
			if lvsHost != "" {
				break
			}
		} else if !bootingMessage.MatchString(err.Error()) && occupiedMessage.MatchString(err.Error()) {
			return SessionResult{Reason: "occupied", ElapsedSec: int(time.Since(started).Seconds())}
		}
	}
	if lvsHost == "" {
		return SessionResult{Reason: "no_gateway", ElapsedSec: int(time.Since(started).Seconds())}
	}
	wsURL, tunnelInit, err := desktopTunnel(lvsHost, desktopID, di)
	if err != nil {
		return SessionResult{HandshakeErr: err}
	}
	hdr := http.Header{}
	hdr.Set("Origin", "https://pc.ctyun.cn")

	ws, err := dialWebSocket(wsURL, hdr, 15*time.Second)
	if err != nil {
		c.deps.State.Lock()
		c.Metrics.ErrorCount++
		c.deps.State.Unlock()
		return SessionResult{Reason: "ws_dial_error: " + err.Error(), ElapsedSec: int(time.Since(started).Seconds())}
	}

	var stopOnce sync.Once
	var selfCloseReason string
	var isClosingSelf bool
	stopCh := make(chan struct{})
	closeSession := func(reason string) {
		stopOnce.Do(func() {
			c.mu.Lock()
			isClosingSelf = true
			selfCloseReason = reason
			c.mu.Unlock()
			close(stopCh)
			_ = ws.CloseWithCode(1000, reason)
		})
	}

	c.deps.State.Lock()
	c.mu.Lock()
	c.activeWS = ws
	c.activeSessionStop = closeSession
	c.WSAlive = true
	c.Metrics.WSAlive = true
	c.Metrics.Status = "online"
	c.mu.Unlock()
	c.deps.State.Unlock()

	defer func() {
		closeSession("session_end")
		c.deps.State.Lock()
		c.mu.Lock()
		if c.activeWS == ws {
			c.activeWS = nil
			c.activeSessionStop = nil
		}
		c.WSAlive = false
		c.Metrics.WSAlive = false
		c.mu.Unlock()
		c.deps.State.Unlock()
	}()

	// Step 1: Send TLS tunnel setup JSON frame
	if err := ws.WriteText(string(tunnelInit)); err != nil {
		return SessionResult{Reason: "tunnel_init_write_error", ElapsedSec: int(time.Since(started).Seconds())}
	}

	// Step 2: 500ms later send 42-byte REDQ init probe
	go func() {
		select {
		case <-stopCh:
			return
		case <-time.After(500 * time.Millisecond):
			_ = ws.WriteBinary(probe[:])
		}
	}()

	// Max duration timer
	if maxDurationSec > 0 {
		go func() {
			select {
			case <-stopCh:
				return
			case <-time.After(time.Duration(maxDurationSec) * time.Second):
				closeSession("Window Complete")
			}
		}()
	}

	var hbOnce sync.Once
	clientPresenceSignal := false
	goalAchieved := false

	startHeartbeat := func() {
		hbOnce.Do(func() {
			// 5s Type 7 heartbeat
			go func() {
				hbPkt := make([]byte, 6)
				binary.LittleEndian.PutUint16(hbPkt[0:2], 7)
				binary.LittleEndian.PutUint32(hbPkt[2:6], 0)
				t := time.NewTicker(5 * time.Second)
				defer t.Stop()
				for {
					select {
					case <-stopCh:
						return
					case <-t.C:
						_ = ws.WriteBinary(hbPkt)
						c.deps.State.Lock()
						c.Metrics.LastHeartbeatTime = config.BeijingClockString()
						c.Metrics.SuccessCount++
						c.deps.State.Unlock()
					}
				}
			}()

			// Goal polling for Hang or Sign
			if isHangMode || goalTaskName != "" {
				go func() {
					select {
					case <-stopCh:
						return
					case <-time.After(2500 * time.Millisecond):
					}
					check := func() bool {
						r := c.RefreshOfficialTasks()
						if !r.OK {
							return false
						}
						if goalTaskName != "" && strings.Contains(goalTaskName, "登录") {
							if c.IsSignTaskDone() {
								goalAchieved = true
								closeSession("Sign Goal Achieved")
								return true
							}
						} else if isHangMode {
							if c.IsHangTaskDone() {
								goalAchieved = true
								closeSession("Today Hang Goal Achieved")
								return true
							}
						}
						return false
					}
					if check() {
						return
					}
					t := time.NewTicker(15 * time.Second)
					defer t.Stop()
					for {
						select {
						case <-stopCh:
							return
						case <-t.C:
							if check() {
								return
							}
						}
					}
				}()
			}
		})
	}

	// Read loop
	for {
		op, payload, err := ws.ReadMessage(30 * time.Second)
		if err != nil {
			c.mu.Lock()
			self := isClosingSelf
			sReason := selfCloseReason
			c.mu.Unlock()
			if self {
				return SessionResult{Reason: sReason, GoalAchieved: goalAchieved, ElapsedSec: int(time.Since(started).Seconds())}
			}
			var ce *wsCloseError
			if errors.As(err, &ce) {
				if ce.Code >= 4000 || rePreemptMsg.MatchString(ce.Reason) || clientPresenceSignal {
					return SessionResult{Reason: "Preempted by Client", GoalAchieved: goalAchieved, ElapsedSec: int(time.Since(started).Seconds())}
				}
			}
			if clientPresenceSignal {
				return SessionResult{Reason: "Preempted by Client", GoalAchieved: goalAchieved, ElapsedSec: int(time.Since(started).Seconds())}
			}
			return SessionResult{Reason: "Unverified Channel Close", GoalAchieved: goalAchieved, ElapsedSec: int(time.Since(started).Seconds())}
		}
		if op != wsOpBinary || len(payload) < 4 {
			continue
		}

		// REDQ challenge
		if bytes.Equal(payload[0:4], []byte("REDQ")) {
			reply, err := desktopTicket(payload)
			if err != nil {
				return SessionResult{HandshakeErr: errors.New("天翼桌面握手报文处理失败"), ElapsedSec: int(time.Since(started).Seconds())}
			}
			if err = ws.WriteBinary(reply); err != nil {
				return SessionResult{HandshakeErr: errors.New("天翼桌面握手应答发送失败"), ElapsedSec: int(time.Since(started).Seconds())}
			}
			continue
		}
		if len(payload) < 6 {
			continue
		}
		msgType := binary.LittleEndian.Uint16(payload[0:2])
		msgSize := binary.LittleEndian.Uint32(payload[2:6])

		switch msgType {
		case 4: // Server Ping -> Pong type 3
			n := int(msgSize)
			if n > 12 {
				n = 12
			}
			if 6+n > len(payload) {
				n = len(payload) - 6
			}
			if n < 0 {
				n = 0
			}
			pong := make([]byte, 6+n)
			binary.LittleEndian.PutUint16(pong[0:2], 3)
			binary.LittleEndian.PutUint32(pong[2:6], uint32(n))
			copy(pong[6:], payload[6:6+n])
			_ = ws.WriteBinary(pong)

		case 3: // Gen/Ack prompt -> type 1
			if msgSize >= 8 && len(payload) >= 10 {
				gen := binary.LittleEndian.Uint32(payload[6:10])
				ack := make([]byte, 10)
				binary.LittleEndian.PutUint16(ack[0:2], 1)
				binary.LittleEndian.PutUint32(ack[2:6], 4)
				binary.LittleEndian.PutUint32(ack[6:10], gen)
				_ = ws.WriteBinary(ack)
			}

		case 103: // Desktop Auth Ready
			// 1. Send Type 118 User Identity
			login := c.LoginSnapshot()
			pkt118, err := desktopIdentity(login)
			if err != nil {
				return SessionResult{HandshakeErr: err}
			}
			if err := ws.WriteBinary(pkt118); err != nil {
				return SessionResult{HandshakeErr: errors.New("天翼桌面身份报文发送失败")}
			}

			// 2. Only in hang/sign claim mode: Type 112 + Type 104
			if isHangMode {
				pkt112, err := desktopClaim(desktopID, strAny(di["token"]), c.deviceCode(), strAny(login["userName"]))
				if err != nil {
					return SessionResult{HandshakeErr: err}
				}
				if err := ws.WriteBinary(pkt112); err != nil {
					return SessionResult{HandshakeErr: errors.New("天翼桌面认领报文发送失败")}
				}

				pkt104 := make([]byte, 6)
				binary.LittleEndian.PutUint16(pkt104[0:2], 104)
				binary.LittleEndian.PutUint32(pkt104[2:6], 0)
				_ = ws.WriteBinary(pkt104)
			}

			c.deps.State.Lock()
			c.Metrics.LastHeartbeatTime = config.BeijingClockString()
			c.Metrics.LastHeartbeatResult = fmt.Sprintf("[%s] WSS 视讯通道已就绪", desktopName)
			c.deps.State.Unlock()
			startHeartbeat()

		case 119, 120, 137:
			clientPresenceSignal = true
		}
	}
}

// ---------- Hang Task State Machine ----------

func (c *Client) diagnoseHangInterruption(onLog func(src, msg, lvl string), targetName string) string {
	startProg := c.HangProgressSeconds()
	for i := 0; i < 5; i++ {
		time.Sleep(60 * time.Second)
		r := c.RefreshOfficialTasks()
		if !r.OK {
			return "unverified"
		}
		if c.IsHangTaskDone() {
			return "completed"
		}
	}
	endProg := c.HangProgressSeconds()
	if endProg-startProg >= 30 {
		if onLog != nil {
			onLog("Hang", fmt.Sprintf("[%s][%s] 诊断确认官方客户端活跃 (进度 +%ds)，进入避让期", c.accName(), targetName, endProg-startProg), "info")
		}
		return "real_client"
	}
	return "false_alarm"
}

func (c *Client) RunHangTask(onLog func(src, msg, lvl string)) (bool, string, error) {
	if ok, reason := c.ResolveTask("cloudHang", nil); !ok {
		return false, reason, nil
	}
	r := c.RefreshOfficialTasks()
	if r.OK && c.IsHangTaskDone() {
		return true, "今日挂机时长已满 1 小时", nil
	}
	probe := BuildDesktopProbe()
	c.mu.Lock()
	if c.IsTaskHanging {
		c.mu.Unlock()
		return false, "挂机任务已在执行中", nil
	}
	c.IsTaskHanging = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.IsTaskHanging = false
		c.mu.Unlock()
	}()

	desktops, _ := c.GetDesktops()
	var target map[string]any
	for _, d := range desktops {
		if ok, _ := c.ResolveTask("cloudHang", d); !ok {
			continue
		}
		if IsRunningDesktop(d) {
			target = d
			break
		}
		if target == nil {
			target = d
		}
	}
	if target == nil {
		return false, "无可用云电脑", nil
	}
	targetID := strAny(target["desktopId"])
	targetName := strAny(target["desktopName"])

	if !IsRunningDesktop(target) {
		if autoBoot, ok := target["autoBootEnabled"].(bool); !ok || autoBoot {
			c.ControlPower(targetID, "poweron")
			for i := 0; i < 6; i++ {
				time.Sleep(10 * time.Second)
				fresh, _ := c.GetDesktops()
				for _, fd := range fresh {
					if strAny(fd["desktopId"]) == targetID && IsRunningDesktop(fd) {
						target = fd
						break
					}
				}
				if IsRunningDesktop(target) {
					break
				}
			}
		} else {
			return false, "云电脑关机且未开启自动开机", nil
		}
	}

	deadline := time.Now().Add(100 * time.Minute)
	noGatewayRetries := 0
	falseAlarms := 0

	for round := 1; round <= 4 && time.Now().Before(deadline); round++ {
		if c.WebUserActive() {
			return false, "浏览器用户操作中，挂机避让", nil
		}
		if c.ExternalYieldActive() {
			return false, "官方客户端避让期中", nil
		}
		dur := 600
		if round == 1 {
			dur = 3600
		}
		rem := int(time.Until(deadline).Seconds())
		if dur > rem {
			dur = rem
		}
		if dur < 30 {
			break
		}
		c.EndCurrentSession("Yield to Hang")
		res := c.RunDesktopKeepAliveSession(probe, target, true, dur, "")
		if res.GoalAchieved {
			return true, "今日挂机时长已满 1 小时", nil
		}
		if res.HandshakeErr != nil {
			if status := c.RefreshOfficialTasks(); status.OK && c.IsHangTaskDone() {
				return true, "今日挂机时长已满 1 小时", nil
			}
			return false, res.HandshakeErr.Error(), res.HandshakeErr
		}
		if res.Reason == "no_gateway" {
			noGatewayRetries++
			if noGatewayRetries > 3 {
				return false, "网关连续不可用", nil
			}
			time.Sleep(30 * time.Second)
			round--
			continue
		}
		if res.Reason == "Preempted by Client" {
			c.SetExternalYieldUntil(time.Now().Add(10 * time.Minute).UnixMilli())
			return false, "检测到官方客户端接入，主动避让 10 分钟", nil
		}
		if res.Reason == "Unverified Channel Close" {
			diag := c.diagnoseHangInterruption(onLog, targetName)
			switch diag {
			case "completed":
				return true, "今日挂机时长已满 1 小时", nil
			case "real_client":
				c.SetExternalYieldUntil(time.Now().Add(10 * time.Minute).UnixMilli())
				return false, "官方客户端活跃，主动避让 10 分钟", nil
			case "unverified":
				c.mu.Lock()
				c.unverifiedStreak++
				unverifiedStreak := c.unverifiedStreak
				c.mu.Unlock()
				yieldMin := 10
				if unverifiedStreak >= 3 {
					yieldMin = 30
				}
				c.SetExternalYieldUntil(time.Now().Add(time.Duration(yieldMin) * time.Minute).UnixMilli())
				return false, "无法核验通道中断原因，保守避让", nil
			case "false_alarm":
				c.mu.Lock()
				c.unverifiedStreak = 0
				c.mu.Unlock()
				falseAlarms++
				if falseAlarms > 3 {
					return false, "通道重复中断超过上限", nil
				}
				time.Sleep(60 * time.Second)
				continue
			}
		}
		post := c.RefreshOfficialTasks()
		if post.OK && c.IsHangTaskDone() {
			return true, "今日挂机时长已满 1 小时", nil
		}
	}
	return c.IsHangTaskDone(), "挂机周期结束", nil
}

// ---------- Cycle Keepalive Worker ----------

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

	c.logMsg("KeepAlive", "天翼云保活守护循环已启动", "info")
	go func() {
		t := time.NewTimer(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-t.C:
				c.cycleTick()
				t.Reset(10 * time.Second)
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
	c.EndCurrentSession("Worker Stopped")
}

func (c *Client) cycleTick() {
	if ok, _ := c.ResolveTask("keepAlive", nil); !ok || c.LoginSnapshot() == nil {
		c.deps.State.Lock()
		c.Metrics.Status = "offline"
		c.deps.State.Unlock()
		return
	}
	c.mu.Lock()
	busy := c.IsTaskHanging || c.SignSessionActive
	lastRenewAt := c.lastRenewAt
	c.mu.Unlock()
	if busy {
		return
	}
	if c.WebUserActive() {
		return
	}
	if c.ExternalYieldActive() {
		return
	}

	probe := BuildDesktopProbe()

	// Proactive 12h silent token renew
	if lastRenewAt.IsZero() || time.Since(lastRenewAt) >= 12*time.Hour {
		_ = c.RenewToken()
	}

	desktops, err := c.GetDesktops()
	if err != nil || len(desktops) == 0 {
		return
	}

	settings := map[string]any{}
	if c.deps.GetSettings != nil {
		settings = c.deps.GetSettings()
	}
	keepAliveSec := intAny(settings["keepAliveSeconds"], 20)
	if keepAliveSec < 15 {
		keepAliveSec = 15
	}
	if keepAliveSec > 60 {
		keepAliveSec = 60
	}
	account := c.AccountSnapshot()
	defaultGap := intAny(account["pulseIntervalSeconds"], intAny(settings["pulseIntervalSeconds"], 30))
	if defaultGap < 10 {
		defaultGap = 10
	}
	if defaultGap > 3300 {
		defaultGap = 3300
	}

	nowMS := time.Now().UnixMilli()
	manualOff, _ := account["manualShutdown"].(bool)

	for _, d := range desktops {
		if ok, _ := c.ResolveTask("keepAlive", d); !ok {
			continue
		}
		if !IsRunningDesktop(d) {
			if !manualOff {
				autoBoot := true
				if b, ok := d["autoBootEnabled"].(bool); ok {
					autoBoot = b
				}
				if autoBoot {
					did := strAny(d["objId"])
					if did == "" {
						did = strAny(d["desktopId"])
					}
					action := "poweron"
					status := strAny(d["useStatusText"])
					if strings.Contains(status, "休眠") || strings.Contains(status, "睡眠") {
						action = "awake"
					}
					c.logMsg("KeepAlive", fmt.Sprintf("[%s] 检测到关机，自动唤醒中...", strAny(d["desktopName"])), "info")
					c.ControlPower(did, action)
					time.Sleep(25 * time.Second)
				}
			}
			continue
		}
		gap := intAny(d["keepaliveInterval"], defaultGap)
		if gap < 10 {
			gap = 10
		}
		if gap > 3300 {
			gap = 3300
		}
		lastPulse := int64Any(d["lastPulseAt"])
		if nowMS-lastPulse < int64(gap)*1000 {
			continue
		}
		c.recordPulse(d, nowMS)
		res := c.RunDesktopKeepAliveSession(probe, d, false, keepAliveSec, "")
		if res.HandshakeErr != nil {
			c.deps.State.Lock()
			c.Metrics.LastHeartbeatResult = res.HandshakeErr.Error()
			c.Metrics.ErrorCount++
			c.deps.State.Unlock()
			c.logMsg("KeepAlive", res.HandshakeErr.Error(), "warning")
			continue
		}
		if res.Reason == "Preempted by Client" {
			c.SetExternalYieldUntil(time.Now().Add(10 * time.Minute).UnixMilli())
			break
		}
	}
}

// ---------- Helpers ----------

func strAny(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	if n, ok := v.(float64); ok && n == float64(int64(n)) {
		return strconv.FormatFloat(n, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

func intAny(v any, def int) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case string:
		if i, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return i
		}
	}
	return def
}

func int64Any(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case float64:
		return int64(n)
	}
	return 0
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}
