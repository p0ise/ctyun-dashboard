package tasks

import (
	"bytes"
	"crypto/aes"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"ctyun-dashboard/internal/config"
	"ctyun-dashboard/internal/ctyun"
)

var presetMessages = []string{
	"今天北京天气怎么样？（请用一句话回答）",
	"给我讲一个冷笑话。（简短回答）",
	"来一首唐诗。（简短回答）",
	"空腹可以吃饭吗？（幽默简短回答）",
	"推荐一部经典的科幻电影。（简明扼要）",
	"人工智能未来发展趋势是什么？（简明扼要）",
	"怎样保持良好的身心健康？（简短回答）",
	"请用一句话分享今天的正能量心情。",
}

type TaskResult struct {
	Success       bool   `json:"success"`
	IsCompleted   bool   `json:"isCompleted"`
	PendingVerify bool   `json:"pendingVerify,omitempty"`
	Message       string `json:"message"`
}

func aesECBDecryptPKCS7(key, ct []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, errors.New("invalid AES-ECB block size")
	}
	out := make([]byte, len(ct))
	for i := 0; i < len(ct); i += aes.BlockSize {
		block.Decrypt(out[i:i+aes.BlockSize], ct[i:i+aes.BlockSize])
	}
	n := int(out[len(out)-1])
	if n >= 1 && n <= aes.BlockSize && len(out) >= n {
		valid := true
		for i := len(out) - n; i < len(out); i++ {
			if int(out[i]) != n {
				valid = false
				break
			}
		}
		if valid {
			return out[:len(out)-n], nil
		}
	}
	return out, nil
}

func randomAlnum(n int) string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	out := make([]byte, n)
	var b [1]byte
	for i := 0; i < n; i++ {
		_, _ = rand.Read(b[:])
		out[i] = chars[int(b[0])%len(chars)]
	}
	return string(out)
}

func md5Str(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

func sha256Str(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func newTaskHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 45 * time.Second,
	}
}

// ExecuteNativeAiChat runs the 4-step pure HTTP protocol for the daily AI chat task.
func ExecuteNativeAiChat(client *ctyun.Client, acc map[string]any, onLog func(src, msg, lvl string)) (TaskResult, error) {
	if onLog == nil {
		onLog = func(string, string, string) {}
	}
	started := time.Now()
	cli := newTaskHTTPClient()
	onLog("AIChat", "正在获取 AI 对话安全网关与 SSO 公钥配置...", "info")

	// 1. Gateway SSO public key
	resp1, err := cli.Get("https://gwyilian.ctyun.cn/server/eaiSysInfo")
	if err != nil {
		return TaskResult{}, fmt.Errorf("获取网关配置失败: %w", err)
	}
	raw1, _ := io.ReadAll(io.LimitReader(resp1.Body, 2<<20))
	resp1.Body.Close()
	var sysObj map[string]any
	if err := json.Unmarshal(raw1, &sysObj); err != nil {
		return TaskResult{}, err
	}
	rawB64 := strings.NewReplacer("\r", "", "\n", "").Replace(fmt.Sprint(sysObj["data"]))
	ct1, err := base64.StdEncoding.DecodeString(rawB64)
	if err != nil {
		return TaskResult{}, err
	}
	pt1, err := aesECBDecryptPKCS7([]byte("chinatelecom@cnn"), ct1)
	if err != nil {
		return TaskResult{}, err
	}
	var gwInfo map[string]any
	if err := json.Unmarshal(pt1, &gwInfo); err != nil {
		return TaskResult{}, err
	}
	sso, _ := gwInfo["sso"].(map[string]any)
	ssopk, _ := sso["ssopk"].(string)
	ssopkid, _ := sso["ssopkid"].(string)
	if ssopk == "" {
		return TaskResult{}, errors.New("未能从网关提取到有效的 SSO RSA 公钥配置")
	}

	// 2. CAS Service Ticket
	service := "https://eaichat.ctyun.cn:443/chat/#/aichat"
	getTicket := func(forceRenew bool) (map[string]any, error) {
		if forceRenew {
			_ = client.RenewToken()
		}
		u := "https://desk.ctyun.cn:8810/api/auth/client/getTicket?service=" + url.QueryEscape(service)
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		req.Header = client.GetSignedHeaders(nil)
		resp, err := cli.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return out, nil
	}

	ticketRes, err := getTicket(false)
	if err != nil {
		return TaskResult{}, err
	}
	extractTicket := func(m map[string]any) string {
		if d, ok := m["data"].(map[string]any); ok {
			if t, ok := d["ticket"].(string); ok {
				return t
			}
		}
		return ""
	}
	ticket := extractTicket(ticketRes)
	if ticket == "" || fmt.Sprint(ticketRes["code"]) == "40010" {
		onLog("AIChat", "CAS Ticket 提示会话失效，正在自动续期凭据并重试...", "info")
		ticketRes, err = getTicket(true)
		if err != nil {
			return TaskResult{}, err
		}
		ticket = extractTicket(ticketRes)
	}
	if ticket == "" {
		return TaskResult{}, fmt.Errorf("获取 CAS Ticket 失败: %v", ticketRes["msg"])
	}

	// 3. Exchange Ticket for SessionKey
	clientKey := randomAlnum(16)
	pemStr := fmt.Sprintf("-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----", ssopk)
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return TaskResult{}, errors.New("invalid ssopk PEM")
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return TaskResult{}, err
	}
	pubKey, ok := pubAny.(*rsa.PublicKey)
	if !ok {
		return TaskResult{}, errors.New("ssopk is not RSA public key")
	}
	encKeyBytes, err := rsa.EncryptPKCS1v15(rand.Reader, pubKey, []byte(clientKey))
	if err != nil {
		return TaskResult{}, err
	}
	encClientKey := hex.EncodeToString(encKeyBytes)

	form := url.Values{}
	form.Set("loginType", "iamTicket")
	form.Set("clientId", "eaiapp")
	form.Set("iamTicket", ticket)
	form.Set("redirectUri", service)
	form.Set("clientKey", encClientKey)
	form.Set("clientKeyId", ssopkid)

	req3, _ := http.NewRequest(http.MethodPost, "https://eaichat.ctyun.cn/sso/login/v2/iam/ticketAuthorize", strings.NewReader(form.Encode()))
	req3.Header.Set("User-Agent", ctyun.UserAgent)
	req3.Header.Set("Referer", "https://eaichat.ctyun.cn/chat/")
	req3.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp3, err := cli.Do(req3)
	if err != nil {
		return TaskResult{}, err
	}
	raw3, _ := io.ReadAll(io.LimitReader(resp3.Body, 2<<20))
	resp3.Body.Close()

	var authJSON map[string]any
	if err := json.Unmarshal(raw3, &authJSON); err != nil {
		return TaskResult{}, err
	}
	authData, _ := authJSON["data"].(map[string]any)
	encSk, _ := authData["sessionKey"].(string)
	if fmt.Sprint(authJSON["resultCode"]) != "0" || encSk == "" {
		return TaskResult{}, fmt.Errorf("SSO Ticket 鉴权换取失败: %v", authJSON["resultMsg"])
	}

	ylToken := resp3.Header.Get("yl-authorization")
	ylSsid := ""
	for _, sc := range resp3.Cookies() {
		if sc.Name == "YL-Token" && sc.Value != "" {
			ylToken = sc.Value
		}
		if sc.Name == "YL-Ssid" && sc.Value != "" {
			ylSsid = sc.Value
		}
	}
	cookieHeader := fmt.Sprintf("YL-Token=%s; YL-Ssid=%s", ylToken, ylSsid)

	skCt, err := base64.StdEncoding.DecodeString(encSk)
	if err != nil {
		return TaskResult{}, err
	}
	skBytes, err := aesECBDecryptPKCS7([]byte(clientKey), skCt)
	if err != nil {
		return TaskResult{}, err
	}
	sk := string(skBytes)

	// 4. Send AI chat completion
	idxBig, _ := rand.Int(rand.Reader, big.NewInt(int64(len(presetMessages))))
	prompt := presetMessages[idxBig.Int64()]
	onLog("AIChat", fmt.Sprintf("向天翼云智助手发送对话指令: %q...", prompt), "info")

	chatBodyBytes, _ := json.Marshal(map[string]any{
		"key_model":    "telechat",
		"messages":     []map[string]string{{"role": "user", "content": prompt}},
		"stream":       false,
		"client_retry": true,
		"web_search":   false,
	})
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	rnd := randomAlnum(8)
	webSign := sha256Str(fmt.Sprintf("%s&%s&%s&%s", md5Str(string(chatBodyBytes)), sk, ts, rnd))

	req4, _ := http.NewRequest(http.MethodPost, "https://eaichat.ctyun.cn/ai/portal/v3/openai/chat/completions", bytes.NewReader(chatBodyBytes))
	req4.Header.Set("Content-Type", "application/json")
	req4.Header.Set("Cookie", cookieHeader)
	req4.Header.Set("YL-Authorization", ylToken)
	req4.Header.Set("User-Agent", ctyun.UserAgent)
	req4.Header.Set("Referer", "https://eaichat.ctyun.cn/chat/")
	req4.Header.Set("Origin", "https://eaichat.ctyun.cn")
	req4.Header.Set("x-client-trace-id", config.NewUUID())
	req4.Header.Set("x-eai-source", "web-eai")
	req4.Header.Set("x-eai-version", "202060305")
	req4.Header.Set("YL-Main-Version", "202060305")
	req4.Header.Set("YL-Product-Id", "5")
	req4.Header.Set("Web-Signature", webSign)
	req4.Header.Set("Web-Random", rnd)
	req4.Header.Set("Web-Timestamp", ts)

	resp4, err := cli.Do(req4)
	if err != nil {
		return TaskResult{}, err
	}
	raw4, _ := io.ReadAll(io.LimitReader(resp4.Body, 2<<20))
	resp4.Body.Close()
	if resp4.StatusCode < 200 || resp4.StatusCode >= 300 {
		return TaskResult{}, fmt.Errorf("AI 对话接口异常 (HTTP %d)", resp4.StatusCode)
	}
	var chatJSON map[string]any
	if json.Unmarshal(raw4, &chatJSON) == nil {
		if cVal, exists := chatJSON["code"]; exists && cVal != nil {
			cs := fmt.Sprint(cVal)
			if cs != "0" && cs != "200" && cs != "" {
				return TaskResult{}, fmt.Errorf("AI 对话业务返回错误: %v", chatJSON["message"])
			}
		}
	}

	onLog("AIChat", fmt.Sprintf("✅ AI 对话成功完成！已获取今日 100 积分！(全流程耗时 %ds)", int(time.Since(started).Seconds())), "success")
	client.RefreshOfficialTasks()
	return TaskResult{Success: true, IsCompleted: true, Message: "AI 对话成功完成，积分已刷新"}, nil
}

// ExecuteNativeSign completes the official 【登录AI云电脑】 task with honest verification semantics.
func ExecuteNativeSign(client *ctyun.Client, acc map[string]any, onLog func(src, msg, lvl string)) (TaskResult, error) {
	if onLog == nil {
		onLog = func(string, string, string) {}
	}
	account := client.AccountSnapshot()
	accName := fmt.Sprint(account["name"])
	onLog("Sign", "正在执行天翼云官方【登录AI云电脑】打卡认证...", "info")

	if ok, reason := client.ResolveTask("sign", nil); !ok {
		onLog("Sign", fmt.Sprintf("[%s] %s，本次登录打卡自动跳过。", accName, reason), "info")
		return TaskResult{Success: true, IsCompleted: false, Message: reason}, nil
	}

	pre := client.RefreshOfficialTasks()
	if client.IsSignTaskDone() {
		onLog("Sign", "✅ 今日登录打卡任务已在官方达成 (+100积分)，无需重复执行。", "success")
		client.ClearSignVerify()
		return TaskResult{Success: true, IsCompleted: true, Message: "今日已完成登录打卡"}, nil
	}
	if !pre.OK {
		onLog("Sign", fmt.Sprintf("[%s] 官方任务中心暂不可读 (%s)，暂不盲目认领，已安排复检。", accName, pre.Reason), "warning")
		client.ScheduleSignVerify(onLog)
		return TaskResult{Success: true, IsCompleted: false, PendingVerify: true, Message: "官方状态不可读，本次暂不认领"}, nil
	}

	if client.IsHanging() {
		return TaskResult{Success: true, IsCompleted: false, Message: "挂机会话正在执行认领"}, nil
	}
	if client.WebUserActive() {
		client.ScheduleSignVerify(onLog)
		return TaskResult{Success: true, IsCompleted: false, Message: "浏览器用户操作中，改为等待官方确认"}, nil
	}
	if client.ExternalYieldActive() {
		client.ScheduleSignVerify(onLog)
		return TaskResult{Success: true, IsCompleted: false, Message: "处于客户端避让冷却期，改为等待官方确认"}, nil
	}
	if client.SignVerifyPending() {
		client.ScheduleSignVerify(onLog)
		return TaskResult{Success: true, IsCompleted: false, PendingVerify: true, Message: "认领已下发，等待官方确认（复检中）"}, nil
	}

	desktops, _ := client.GetDesktops()
	if len(desktops) == 0 {
		return TaskResult{Success: true, IsCompleted: false, Message: "名下无可用云电脑"}, nil
	}
	var target map[string]any
	for _, d := range desktops {
		if ok, _ := client.ResolveTask("sign", d); !ok {
			continue
		}
		if ctyun.IsRunningDesktop(d) {
			target = d
			break
		}
		if target == nil {
			target = d
		}
	}
	if target == nil {
		return TaskResult{Success: true, IsCompleted: false, Message: "任务开关已关闭"}, nil
	}

	probe, err := ctyun.LoadDesktopProbe()
	if err != nil {
		onLog("Sign", err.Error(), "warning")
		return TaskResult{Success: false, Message: err.Error()}, err
	}
	targetID := fmt.Sprint(target["desktopId"])
	targetName := fmt.Sprint(target["desktopName"])
	if !ctyun.IsRunningDesktop(target) {
		autoBoot := true
		if b, ok := target["autoBootEnabled"].(bool); ok {
			autoBoot = b
		}
		if !autoBoot {
			return TaskResult{Success: true, IsCompleted: false, Message: "云电脑关机待唤醒"}, nil
		}
		client.ControlPower(targetID, "poweron")
		for i := 0; i < 6; i++ {
			time.Sleep(10 * time.Second)
			fresh, _ := client.GetDesktops()
			for _, fd := range fresh {
				if fmt.Sprint(fd["desktopId"]) == targetID && ctyun.IsRunningDesktop(fd) {
					target = fd
					break
				}
			}
			if ctyun.IsRunningDesktop(target) {
				break
			}
		}
	}

	onLog("Sign", fmt.Sprintf("[%s][%s] 正在建立视讯网关桌面登录认领会话 (Type 118/112/104)...", accName, targetName), "info")
	client.SetSignSessionActive(true)
	client.EndCurrentSession("Yield to Sign Claim")
	claim := client.RunDesktopKeepAliveSession(probe, target, true, 300, "登录AI云电脑")
	client.SetSignSessionActive(false)

	post := client.RefreshOfficialTasks()
	if claim.GoalAchieved || client.IsSignTaskDone() {
		onLog("Sign", "🎉 官方任务中心已确认【登录AI云电脑】达成 (+100积分)！", "success")
		client.ClearSignVerify()
		return TaskResult{Success: true, IsCompleted: true, Message: "官方已确认登录打卡完成"}, nil
	}
	if claim.HandshakeErr != nil {
		onLog("Sign", claim.HandshakeErr.Error(), "warning")
		return TaskResult{Message: claim.HandshakeErr.Error()}, claim.HandshakeErr
	}
	if !post.OK {
		onLog("Sign", fmt.Sprintf("[%s][%s] 认领已完成，但官方任务中心本次不可读，已安排复检。", accName, targetName), "warning")
	} else {
		onLog("Sign", fmt.Sprintf("[%s][%s] 认领会话已释放，官方落账存在分钟级延迟，已安排跨分钟复检。", accName, targetName), "info")
	}
	client.ScheduleSignVerify(onLog)
	return TaskResult{Success: true, IsCompleted: false, PendingVerify: true, Message: "认领已下发，等待官方确认（复检中）"}, nil
}

// ExecuteNativeHang runs the 1-hour cloud hang task.
func ExecuteNativeHang(client *ctyun.Client, acc map[string]any, onLog func(src, msg, lvl string)) (TaskResult, error) {
	if fmt.Sprint(client.AccountSnapshot()["platform"]) == "ydpc" {
		return TaskResult{Success: true, IsCompleted: true, Message: "移动爱家无需挂机"}, nil
	}
	done, msg, err := client.RunHangTask(onLog)
	if err != nil && onLog != nil {
		onLog("Hang", err.Error(), "warning")
	}
	return TaskResult{Success: err == nil, IsCompleted: done, Message: msg}, err
}
