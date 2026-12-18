package notify

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"ctyun-dashboard/internal/config"
)

var (
	reTokenChannel  = regexp.MustCompile(`^[\w\-]{6,128}$`)
	reTelegramToken = regexp.MustCompile(`^[\w\-:]+@[\w\-]+$`)
	reDingToken     = regexp.MustCompile(`^[a-zA-Z0-9_\-]{32,128}$`)
	reMarkdownStrip = regexp.MustCompile("[#*`_~\\[\\]()]")
)

func IsPrivateIPOrHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.Trim(h, "[]")
	if h == "" || h == "localhost" || h == "0.0.0.0" || h == "::1" || h == "::" {
		return true
	}
	if strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") || strings.HasSuffix(h, ".lan") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return true
		}
		if ip4 := ip.To4(); ip4 != nil {
			if ip4[0] == 10 || ip4[0] == 127 || ip4[0] == 0 {
				return true
			}
			if ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31 {
				return true
			}
			if ip4[0] == 192 && ip4[1] == 168 {
				return true
			}
			if ip4[0] == 169 && ip4[1] == 254 {
				return true
			}
		}
	}
	return false
}

func IsValidWebhookTarget(channel, target string) bool {
	t := strings.TrimSpace(target)
	if t == "" {
		return false
	}
	switch channel {
	case "serverchan", "pushplus":
		return reTokenChannel.MatchString(t)
	case "telegram":
		return reTelegramToken.MatchString(t)
	case "dingtalk":
		if reDingToken.MatchString(t) {
			return true
		}
	}
	cleanURL := t
	if idx := strings.Index(cleanURL, "@SEC"); idx > 0 {
		cleanURL = cleanURL[:idx]
	} else if channel == "feishu" {
		if at := strings.LastIndex(cleanURL, "@"); at > 8 {
			cleanURL = cleanURL[:at]
		}
	}
	u, err := url.Parse(cleanURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return false
	}
	return !IsPrivateIPOrHost(u.Hostname())
}

type Result struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
}

var httpClient = &http.Client{Timeout: 15 * time.Second}

func renderTemplate(tpl string, vars map[string]string) string {
	out := tpl
	for k, v := range vars {
		out = strings.ReplaceAll(out, "{"+k+"}", v)
	}
	return out
}

func Send(settings map[string]any, title, content string, extraVars map[string]string) Result {
	notifyCfg, _ := settings["notify"].(map[string]any)
	if notifyCfg == nil {
		// Allow passing the notify map directly
		if _, has := settings["webhookUrl"]; has {
			notifyCfg = settings
		}
	}
	if notifyCfg == nil {
		return Result{Success: false, Message: "未启用通知"}
	}
	if en, ok := notifyCfg["enabled"].(bool); !ok || !en {
		return Result{Success: false, Message: "未启用通知"}
	}
	channel := strings.TrimSpace(strOf(notifyCfg["channel"]))
	if channel == "" {
		channel = "webhook"
	}
	webhookURL := strings.TrimSpace(strOf(notifyCfg["webhookUrl"]))
	if webhookURL == "" {
		return Result{Success: false, Message: "通知目标为空"}
	}
	if !IsValidWebhookTarget(channel, webhookURL) {
		return Result{Success: false, Message: "安全拦截：目标地址非法或为私有地址"}
	}

	nowStr := config.BeijingTimeString()
	vars := map[string]string{
		"title":   title,
		"content": content,
		"time":    nowStr,
		"account": "",
		"task":    "",
		"status":  "",
		"points":  "",
	}
	for k, v := range extraVars {
		vars[k] = v
	}
	finalTitle := title
	if tpl := strings.TrimSpace(strOf(notifyCfg["customTitleTemplate"])); tpl != "" {
		finalTitle = renderTemplate(tpl, vars)
	}
	finalContent := content
	if tpl := strings.TrimSpace(strOf(notifyCfg["customContentTemplate"])); tpl != "" {
		finalContent = renderTemplate(tpl, vars)
	}
	secret := strings.TrimSpace(strOf(notifyCfg["secret"]))

	switch channel {
	case "qywx":
		return postJSON(webhookURL, map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]any{
				"content": fmt.Sprintf("### %s\n\n%s\n\n> 触发时间: %s", finalTitle, finalContent, nowStr),
			},
		}, func(raw []byte, status int) Result {
			var d map[string]any
			_ = json.Unmarshal(raw, &d)
			if status >= 200 && status < 300 && numEq(d["errcode"], 0) {
				return Result{Success: true, Message: "企业微信推送成功"}
			}
			return Result{Success: false, Message: fmt.Sprintf("企业微信推送失败: %s", string(raw))}
		})

	case "dingtalk":
		dingURL := webhookURL
		dingSecret := secret
		if reDingToken.MatchString(dingURL) {
			dingURL = "https://oapi.dingtalk.com/robot/send?access_token=" + dingURL
		}
		if idx := strings.Index(dingURL, "@SEC"); idx > 0 {
			if dingSecret == "" {
				dingSecret = dingURL[idx+1:]
			}
			dingURL = dingURL[:idx]
		}
		if u, err := url.Parse(dingURL); err == nil {
			q := u.Query()
			if s := q.Get("secret"); s != "" && dingSecret == "" {
				dingSecret = s
				q.Del("secret")
				u.RawQuery = q.Encode()
				dingURL = u.String()
			}
		}
		if dingSecret != "" {
			ms := fmt.Sprintf("%d", time.Now().UnixMilli())
			mac := hmac.New(sha256.New, []byte(dingSecret))
			mac.Write([]byte(ms + "\n" + dingSecret))
			sig := url.QueryEscape(base64.StdEncoding.EncodeToString(mac.Sum(nil)))
			sep := "?"
			if strings.Contains(dingURL, "?") {
				sep = "&"
			}
			dingURL = fmt.Sprintf("%s%stimestamp=%s&sign=%s", dingURL, sep, ms, sig)
		}
		cleanTitle := reMarkdownStrip.ReplaceAllString(finalTitle, "")
		return postJSON(dingURL, map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]any{
				"title": cleanTitle,
				"text":  fmt.Sprintf("### %s\n\n%s\n\n> 触发时间: %s", finalTitle, finalContent, nowStr),
			},
		}, func(raw []byte, status int) Result {
			var d map[string]any
			_ = json.Unmarshal(raw, &d)
			if status >= 200 && status < 300 && numEq(d["errcode"], 0) {
				return Result{Success: true, Message: "钉钉推送成功"}
			}
			return Result{Success: false, Message: fmt.Sprintf("钉钉推送失败: %s", string(raw))}
		})

	case "feishu":
		fsURL := webhookURL
		fsSecret := secret
		if at := strings.LastIndex(fsURL, "@"); at > 8 {
			if fsSecret == "" {
				fsSecret = fsURL[at+1:]
			}
			fsURL = fsURL[:at]
		}
		payload := map[string]any{
			"msg_type": "interactive",
			"card": map[string]any{
				"header": map[string]any{
					"title":    map[string]any{"tag": "plain_text", "content": finalTitle},
					"template": "blue",
				},
				"elements": []any{
					map[string]any{
						"tag": "div",
						"text": map[string]any{
							"tag":     "lark_md",
							"content": fmt.Sprintf("%s\n\n**触发时间**: %s", finalContent, nowStr),
						},
					},
				},
			},
		}
		if fsSecret != "" {
			sec := fmt.Sprintf("%d", time.Now().Unix())
			mac := hmac.New(sha256.New, []byte(sec+"\n"+fsSecret))
			payload["timestamp"] = sec
			payload["sign"] = base64.StdEncoding.EncodeToString(mac.Sum(nil))
		}
		return postJSON(fsURL, payload, func(raw []byte, status int) Result {
			var d map[string]any
			_ = json.Unmarshal(raw, &d)
			ok := status >= 200 && status < 300 && (d["code"] == nil || numEq(d["code"], 0) || numEq(d["StatusCode"], 0))
			if ok {
				return Result{Success: true, Message: "飞书推送成功"}
			}
			return Result{Success: false, Message: fmt.Sprintf("飞书推送失败: %s", string(raw))}
		})

	case "serverchan":
		form := url.Values{}
		form.Set("title", finalTitle)
		form.Set("desp", finalContent)
		req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("https://sctapi.ftqq.com/%s.send", webhookURL), strings.NewReader(form.Encode()))
		if err != nil {
			return Result{Success: false, Message: err.Error()}
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := httpClient.Do(req)
		if err != nil {
			return Result{Success: false, Message: err.Error()}
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return Result{Success: true, Message: "Server酱推送成功"}
		}
		return Result{Success: false, Message: fmt.Sprintf("Server酱 HTTP %d", resp.StatusCode)}

	case "pushplus":
		return postJSON("http://www.pushplus.plus/send", map[string]any{
			"token":   webhookURL,
			"title":   finalTitle,
			"content": finalContent,
		}, defaultCheck("PushPlus"))

	case "bark":
		base := strings.TrimRight(webhookURL, "/")
		reqURL := fmt.Sprintf("%s/%s/%s", base, url.PathEscape(finalTitle), url.PathEscape(finalContent))
		resp, err := httpClient.Get(reqURL)
		if err != nil {
			return Result{Success: false, Message: err.Error()}
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return Result{Success: true, Message: "Bark 推送成功"}
		}
		return Result{Success: false, Message: fmt.Sprintf("Bark HTTP %d", resp.StatusCode)}

	case "telegram":
		parts := strings.SplitN(webhookURL, "@", 2)
		if len(parts) != 2 {
			return Result{Success: false, Message: "Telegram 格式需为 botToken@chatId"}
		}
		tgURL := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", parts[0])
		return postJSON(tgURL, map[string]any{
			"chat_id":    parts[1],
			"text":       fmt.Sprintf("*%s*\n\n%s", finalTitle, finalContent),
			"parse_mode": "Markdown",
		}, defaultCheck("Telegram"))

	default: // webhook
		return postJSON(webhookURL, map[string]any{
			"title":   finalTitle,
			"content": finalContent,
			"time":    nowStr,
		}, defaultCheck("Webhook"))
	}
}

func SendForAccount(cfg *config.Manager, account map[string]any, title, content string, extraVars map[string]string) Result {
	cfg.RLock()
	ownerID := strOf(account["ownerId"])
	cfg.RUnlock()
	if ownerID == "" {
		ownerID = "u_admin"
	}
	var owner map[string]any
	for _, u := range cfg.Users() {
		if strOf(u["id"]) == ownerID {
			owner = u
			break
		}
	}
	if owner != nil {
		if un, ok := owner["notify"].(map[string]any); ok {
			if en, _ := un["enabled"].(bool); en {
				return Send(map[string]any{"notify": un}, title, content, extraVars)
			}
		}
		if strOf(owner["role"]) == "admin" {
			return Send(cfg.Settings(), title, content, extraVars)
		}
		return Result{Success: false, Message: "用户未开启通知"}
	}
	return Send(cfg.Settings(), title, content, extraVars)
}

func postJSON(target string, payload map[string]any, check func([]byte, int) Result) Result {
	b, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(b))
	if err != nil {
		return Result{Success: false, Message: err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return Result{Success: false, Message: err.Error()}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return check(raw, resp.StatusCode)
}

func defaultCheck(name string) func([]byte, int) Result {
	return func(raw []byte, status int) Result {
		if status >= 200 && status < 300 {
			return Result{Success: true, Message: name + " 推送成功"}
		}
		return Result{Success: false, Message: fmt.Sprintf("%s HTTP %d: %s", name, status, string(raw))}
	}
}

func strOf(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func numEq(v any, target int) bool {
	switch n := v.(type) {
	case float64:
		return int(n) == target
	case int:
		return n == target
	}
	return false
}
