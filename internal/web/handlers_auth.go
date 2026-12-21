package web

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"time"

	"ctyun-dashboard/internal/config"
	"ctyun-dashboard/internal/ecloud"
	"ctyun-dashboard/internal/notify"
)

func (s *Server) dispatchAuthAndSystem(w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path
	m := r.Method

	switch {
	case m == http.MethodPost && p == "/api/auth/login":
		body := readJSONBody(r)
		rem, _ := body["remember"].(bool)
		res := s.Auth.Login(strOf(body["username"]), strOf(body["password"]), rem)
		if ok, _ := res["success"].(bool); ok {
			s.AppendLog("Auth", fmt.Sprintf("用户 [%s] 登录成功", strOf(body["username"])), "info", "", "ctyun")
			writeJSON(w, http.StatusOK, res)
		} else {
			writeJSON(w, http.StatusBadRequest, res)
		}
		return true

	case m == http.MethodPost && p == "/api/auth/logout":
		_, tok := s.sessionFromReq(r, false)
		if tok != "" {
			s.Auth.DestroySession(tok)
			s.cancelRemotes(func(remote *remoteConnection) bool { return remote.token == tok })
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "已退出登录"})
		return true

	case m == http.MethodPost && p == "/api/auth/register":
		body := readJSONBody(r)
		res := s.Auth.Register(strOf(body["username"]), strOf(body["password"]))
		if ok, _ := res["success"].(bool); ok {
			writeJSON(w, http.StatusCreated, res)
		} else {
			writeJSON(w, http.StatusBadRequest, res)
		}
		return true

	case m == http.MethodPost && p == "/api/auth/change-password":
		sess, _ := s.sessionFromReq(r, false)
		if sess == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
			return true
		}
		body := readJSONBody(r)
		np := strOf(body["newPassword"])
		if len(np) < 5 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "新密码长度不能少于 5 位"})
			return true
		}
		if !s.Auth.UpdateUserPassword(sess.UserID, np) {
			writeJSON(w, 400, map[string]any{"error": "密码未保存。管理员密码至少需要 12 个字符，请检查输入与数据目录权限"})
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "密码修改成功"})
		return true

	case m == http.MethodPost && p == "/api/auth/change-avatar":
		sess, _ := s.sessionFromReq(r, false)
		if sess == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
			return true
		}
		body := readJSONBody(r)
		av := strings.TrimSpace(strOf(body["avatar"]))
		s.Auth.UpdateUserAvatar(sess.UserID, av)
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "avatar": av})
		return true

	case m == http.MethodPost && p == "/api/auth/change-username":
		sess, _ := s.sessionFromReq(r, false)
		if sess == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
			return true
		}
		if sess.Role != "admin" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "仅管理员可修改管理员用户名"})
			return true
		}
		body := readJSONBody(r)
		res := s.Auth.UpdateAdminUsername(sess.Username, strOf(body["newUsername"]))
		if ok, _ := res["success"].(bool); ok {
			writeJSON(w, http.StatusOK, res)
		} else {
			writeJSON(w, http.StatusBadRequest, res)
		}
		return true

	case m == http.MethodGet && p == "/api/auth/me":
		settings := s.Cfg.Settings()
		title := strOf(settings["systemTitle"])
		sub := strOf(settings["systemSubtitle"])
		sess, _ := s.sessionFromReq(r, false)
		if sess == nil {
			allow, _ := settings["allowRegistration"].(bool)
			writeJSON(w, http.StatusOK, map[string]any{
				"isLoggedIn":        false,
				"allowRegistration": allow,
				"defaultQuota":      intOf(settings["defaultQuota"], 2),
				"systemTitle":       title,
				"systemSubtitle":    sub,
			})
			return true
		}
		cnt := 0
		for _, a := range s.Cfg.Accounts() {
			if strOf(a["ownerId"]) == sess.UserID {
				cnt++
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"isLoggedIn":     true,
			"systemTitle":    title,
			"systemSubtitle": sub,
			"user": map[string]any{
				"id":            sess.UserID,
				"username":      sess.Username,
				"role":          sess.Role,
				"maxQuota":      sess.MaxQuota,
				"avatar":        sess.Avatar,
				"accountsCount": cnt,
			},
		})
		return true

	case m == http.MethodGet && p == "/api/admin/users":
		sess, _ := s.sessionFromReq(r, false)
		if sess == nil || sess.Role != "admin" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "权限不足"})
			return true
		}
		writeJSON(w, http.StatusOK, s.Auth.GetUsers())
		return true

	case strings.HasPrefix(p, "/api/admin/users/"):
		sess, _ := s.sessionFromReq(r, false)
		if sess == nil || sess.Role != "admin" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "权限不足"})
			return true
		}
		rest := strings.TrimPrefix(p, "/api/admin/users/")
		parts := strings.Split(rest, "/")
		uid := parts[0]
		if m == http.MethodDelete && len(parts) == 1 {
			if s.Auth.DeleteUser(uid) {
				s.cancelRemotes(func(remote *remoteConnection) bool { return remote.userID == uid })
				writeJSON(w, http.StatusOK, map[string]any{"success": true})
			} else {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无法删除管理员或用户不存在"})
			}
			return true
		}
		if m == http.MethodPut && len(parts) == 2 && parts[1] == "quota" {
			body := readJSONBody(r)
			if !s.Auth.UpdateUserQuota(uid, intOf(body["maxQuota"], 2)) {
				writeJSON(w, 404, map[string]any{"error": "用户不存在"})
				return true
			}
			writeJSON(w, http.StatusOK, map[string]any{"success": true})
			return true
		}
		if m == http.MethodPut && len(parts) == 2 && parts[1] == "password" {
			body := readJSONBody(r)
			np := strOf(body["newPassword"])
			if len(np) < 5 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "密码不能少于 5 位"})
				return true
			}
			if !s.Auth.UpdateUserPassword(uid, np) {
				writeJSON(w, 400, map[string]any{"error": "密码未保存，请检查用户、密码长度与数据目录权限"})
				return true
			}
			writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "密码已重置"})
			return true
		}
		return false

	case m == http.MethodGet && p == "/api/settings":
		sess, _ := s.sessionFromReq(r, false)
		if sess == nil || sess.Role != "admin" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "权限不足"})
			return true
		}
		writeJSON(w, http.StatusOK, s.Cfg.Settings())
		return true

	case m == http.MethodPut && p == "/api/settings":
		sess, _ := s.sessionFromReq(r, false)
		if sess == nil || sess.Role != "admin" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "权限不足"})
			return true
		}
		body := readJSONBody(r)
		if n, ok := body["notify"].(map[string]any); ok {
			if en, _ := n["enabled"].(bool); en {
				ch := strOf(n["channel"])
				if ch == "" {
					ch = "webhook"
				}
				urlStr := strings.TrimSpace(strOf(n["webhookUrl"]))
				if urlStr != "" && !notify.IsValidWebhookTarget(ch, urlStr) {
					writeJSON(w, http.StatusBadRequest, map[string]any{"error": "安全拦截：禁止设置内网/私有IP或目标格式非法！"})
					return true
				}
			}
		}
		s.Cfg.Lock()
		settings, _ := s.Cfg.Data["settings"].(map[string]any)
		for k, v := range body {
			settings[k] = v
		}
		s.Cfg.SaveLocked()
		s.Cfg.Unlock()
		s.Scheduler.ScheduleNextRun()
		writeJSON(w, http.StatusOK, s.Cfg.Settings())
		return true

	case m == http.MethodGet && p == "/api/user/notify":
		sess, _ := s.sessionFromReq(r, false)
		if sess == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
			return true
		}
		n := s.Auth.GetUserNotify(sess.UserID)
		if n == nil {
			n = map[string]any{"enabled": false, "channel": "webhook", "webhookUrl": "", "secret": "", "customTitleTemplate": "", "customContentTemplate": ""}
		}
		writeJSON(w, http.StatusOK, n)
		return true

	case m == http.MethodPut && p == "/api/user/notify":
		sess, _ := s.sessionFromReq(r, false)
		if sess == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
			return true
		}
		body := readJSONBody(r)
		ch := strOf(body["channel"])
		if ch == "" {
			ch = "webhook"
		}
		urlStr := strings.TrimSpace(strOf(body["webhookUrl"]))
		if en, _ := body["enabled"].(bool); en && urlStr != "" && !notify.IsValidWebhookTarget(ch, urlStr) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "安全拦截：禁止设置内网/私有IP或目标格式非法！"})
			return true
		}
		if !s.Auth.UpdateUserNotify(sess.UserID, body) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "用户不存在"})
			return true
		}
		if sess.Role == "admin" {
			s.Cfg.Lock()
			if st, ok := s.Cfg.Data["settings"].(map[string]any); ok {
				st["notify"] = body
				s.Cfg.SaveLocked()
			}
			s.Cfg.Unlock()
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "notify": s.Auth.GetUserNotify(sess.UserID)})
		return true

	case m == http.MethodPost && p == "/api/user/notify/test":
		sess, _ := s.sessionFromReq(r, false)
		if sess == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
			return true
		}
		body := readJSONBody(r)
		ch := strOf(body["channel"])
		if ch == "" {
			ch = "webhook"
		}
		urlStr := strings.TrimSpace(strOf(body["webhookUrl"]))
		if !notify.IsValidWebhookTarget(ch, urlStr) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "安全拦截：目标地址非法或为私有地址"})
			return true
		}
		res := notify.Send(map[string]any{
			"notify": map[string]any{
				"enabled":               true,
				"channel":               ch,
				"webhookUrl":            urlStr,
				"secret":                strOf(body["secret"]),
				"customTitleTemplate":   strOf(body["customTitleTemplate"]),
				"customContentTemplate": strOf(body["customContentTemplate"]),
			},
		}, fmt.Sprintf("天翼云控制中心 - [%s] 个人测试推送", sess.Username),
			"这是一条即时测试消息，证明您的专属消息推送通道已成功联通！",
			map[string]string{"account": "个人专属测试", "task": "推送联通测试", "status": "成功", "points": "100"})
		writeJSON(w, http.StatusOK, res)
		return true

	case m == http.MethodPost && p == "/api/notify/test":
		sess, _ := s.sessionFromReq(r, false)
		if sess == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
			return true
		}
		if sess.Role != "admin" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "仅管理员可测试全局推送"})
			return true
		}
		body := readJSONBody(r)
		curNotify, _ := s.Cfg.Settings()["notify"].(map[string]any)
		ch := strOf(body["channel"])
		if ch == "" {
			ch = strOf(curNotify["channel"])
		}
		if ch == "" {
			ch = "webhook"
		}
		urlStr := strings.TrimSpace(strOf(body["webhookUrl"]))
		if urlStr == "" {
			urlStr = strings.TrimSpace(strOf(curNotify["webhookUrl"]))
		}
		if !notify.IsValidWebhookTarget(ch, urlStr) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "安全拦截：目标地址非法或为私有地址"})
			return true
		}
		res := notify.Send(map[string]any{
			"notify": map[string]any{
				"enabled":               true,
				"channel":               ch,
				"webhookUrl":            urlStr,
				"secret":                strOf(body["secret"]),
				"customTitleTemplate":   strOf(body["customTitleTemplate"]),
				"customContentTemplate": strOf(body["customContentTemplate"]),
			},
		}, "天翼云自动化控制中心 - 测试推送",
			"这是一条即时测试消息，证明您的推送通道与自定义模板已成功配置并联通！",
			map[string]string{"account": "测试账号", "task": "签到打卡", "status": "成功", "points": "1000"})
		writeJSON(w, http.StatusOK, res)
		return true

	case m == http.MethodGet && p == "/api/config/export":
		s.handleConfigExport(w, r)
		return true

	case m == http.MethodPost && p == "/api/config/import":
		s.handleConfigImport(w, r)
		return true

	case m == http.MethodPost && p == "/api/keeper/restart":
		sess, _ := s.sessionFromReq(r, false)
		if sess == nil || sess.Role != "admin" {
			writeJSON(w, 403, map[string]any{"error": "仅管理员可重置保活周期"})
			return true
		}
		s.AppendLog("Keeper", "收到重启指令，正在重置所有保活周期...", "warning", "", "ctyun")
		s.restartKeepAlive()
		writeJSON(w, http.StatusOK, map[string]any{"message": "所有保活守护通道已重新初始化"})
		return true
	}

	return false
}

func (s *Server) handleConfigExport(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessionFromReq(r, true)
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
		return
	}
	accs := s.Cfg.Accounts()
	outAccs := make([]map[string]any, 0, len(accs))
	for _, a := range accs {
		if sess.Role != "admin" && strOf(a["ownerId"]) != sess.UserID {
			continue
		}
		plat := platformOf(a)
		en := true
		if b, ok := a["enabled"].(bool); ok {
			en = b
		}
		switch plat {
		case "ecloud":
			outAccs = append(outAccs, map[string]any{
				"platform":          "ecloud",
				"name":              strOf(a["name"]),
				"user":              strOf(a["user"]),
				"password":          strOf(a["password"]),
				"ecloudDeviceUid":   strOf(a["ecloudDeviceUid"]),
				"keepaliveInterval": intOf(a["keepaliveInterval"], 43200),
				"enabled":           en,
				"features":          a["features"],
				"desktops":          a["desktops"],
			})
		case "ydpc":
			outAccs = append(outAccs, map[string]any{
				"platform":          "ydpc",
				"accountType":       strOf(a["accountType"]),
				"name":              strOf(a["name"]),
				"user":              strOf(a["user"]),
				"password":          strOf(a["password"]),
				"deviceCode":        strOf(a["deviceCode"]),
				"keepaliveInterval": intOf(a["keepaliveInterval"], 600),
				"enabled":           en,
				"features":          a["features"],
				"vms":               a["vms"],
			})
		default:
			authMode := "password"
			if strOf(a["password"]) == "" {
				authMode = "qrcode"
			}
			outAccs = append(outAccs, map[string]any{
				"platform":      "ctyun",
				"authMode":      authMode,
				"name":          strOf(a["name"]),
				"user":          strOf(a["user"]),
				"password":      strOf(a["password"]),
				"deviceCode":    strOf(a["deviceCode"]),
				"displayConfig": a["displayConfig"],
				"enabled":       en,
				"bound":         a["bound"],
				"features":      a["features"],
				"redeemConfig":  a["redeemConfig"],
				"desktops":      a["desktops"],
			})
		}
	}
	exportData := map[string]any{
		"exportVersion": "2.1.3",
		"exportTime":    config.BeijingTimeString(),
		"exportedBy":    sess.Username,
		"role":          sess.Role,
		"accounts":      outAccs,
	}
	if sess.Role == "admin" {
		exportData["settings"] = s.Cfg.Settings()
	}
	raw, _ := json.MarshalIndent(exportData, "", "  ")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="ctyun_config_backup_%d.json"`, time.Now().UnixMilli()))
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) handleConfigImport(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessionFromReq(r, true)
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
		return
	}
	body := readJSONBody(r)
	raw, ok := body["accounts"].([]any)
	if !ok || len(raw) == 0 {
		writeJSON(w, 400, map[string]any{"error": "导入失败：未解析到合法的 accounts 数组"})
		return
	}
	// The browser uploads the untouched backup and sends the user's choice
	// separately. Existing API clients supply mode in the JSON body.
	mode := firstNonEmptyStr(r.URL.Query().Get("mode"), strOf(body["mode"]), "merge")
	if mode != "merge" && mode != "overwrite" {
		writeJSON(w, 400, map[string]any{"error": "导入失败：mode 必须为 merge 或 overwrite"})
		return
	}
	imports := make([]map[string]any, 0, len(raw))
	for _, value := range raw {
		item, ok := value.(map[string]any)
		if !ok || strings.TrimSpace(strOf(item["user"])) == "" {
			continue
		}
		item["user"] = strings.TrimSpace(strOf(item["user"]))
		item["platform"] = importPlatform(item)
		imports = append(imports, item)
	}
	if len(imports) == 0 {
		writeJSON(w, 400, map[string]any{"error": "导入失败：未解析到合法的账号"})
		return
	}
	if sess.Role == "admin" {
		if settings, ok := body["settings"].(map[string]any); ok {
			if notifyCfg, ok := settings["notify"].(map[string]any); ok {
				if enabled, _ := notifyCfg["enabled"].(bool); enabled {
					channel := firstNonEmptyStr(strOf(notifyCfg["channel"]), "webhook")
					target := strings.TrimSpace(strOf(notifyCfg["webhookUrl"]))
					if target != "" && !notify.IsValidWebhookTarget(channel, target) {
						writeJSON(w, http.StatusBadRequest, map[string]any{"error": "安全拦截：禁止设置内网/私有IP或目标格式非法！"})
						return
					}
				}
			}
		}
	}

	mu := s.Cfg.StateMu()
	mu.Lock()
	locked := true
	defer func() {
		if locked {
			mu.Unlock()
		}
	}()
	liveByID := make(map[string]map[string]any)
	if original, ok := s.Cfg.Data["accounts"].([]any); ok {
		for _, value := range original {
			if account, ok := value.(map[string]any); ok {
				liveByID[strOf(account["id"])] = account
			}
		}
	}
	encoded, err := json.Marshal(s.Cfg.Data)
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "无法读取当前配置"})
		return
	}
	var candidate map[string]any
	if err = config.DecodeObject(encoded, &candidate); err != nil || candidate == nil {
		writeJSON(w, 500, map[string]any{"error": "无法读取当前配置"})
		return
	}
	accounts, _ := candidate["accounts"].([]any)
	if accounts == nil {
		accounts = []any{}
	}
	retained := make([]any, 0, len(accounts)+len(imports))
	removed := make([]string, 0)
	for _, value := range accounts {
		account, ok := value.(map[string]any)
		if ok && mode == "overwrite" && strOf(account["ownerId"]) == sess.UserID {
			removed = append(removed, strOf(account["id"]))
			continue
		}
		retained = append(retained, value)
	}
	changed := make(map[string]bool)
	count := 0
	for _, incoming := range imports {
		var existing map[string]any
		for _, value := range retained {
			account, ok := value.(map[string]any)
			if ok && strOf(account["ownerId"]) == sess.UserID && strOf(account["user"]) == strOf(incoming["user"]) && platformOf(account) == strOf(incoming["platform"]) {
				existing = account
				break
			}
		}
		if existing != nil {
			mergeImportAccount(existing, incoming)
			changed[strOf(existing["id"])] = true
		} else {
			incoming = normalizeImportAccount(incoming, sess.UserID)
			incoming["id"] = config.ShortID(importPrefix(strOf(incoming["platform"])))
			retained = append(retained, incoming)
			changed[strOf(incoming["id"])] = true
		}
		count++
	}
	if sess.Role != "admin" {
		owned := 0
		for _, value := range retained {
			if account, ok := value.(map[string]any); ok && strOf(account["ownerId"]) == sess.UserID {
				owned++
			}
		}
		if owned > sess.MaxQuota {
			writeJSON(w, 400, map[string]any{"error": fmt.Sprintf("导入失败：导入后账号数量 (%d) 超出允许配额上限 (%d台)！", owned, sess.MaxQuota)})
			return
		}
	}
	candidate["accounts"] = retained
	for _, id := range removed {
		changed[id] = true
	}
	if sess.Role == "admin" {
		if updates, ok := body["settings"].(map[string]any); ok {
			settings, _ := candidate["settings"].(map[string]any)
			if settings == nil {
				settings = make(map[string]any)
			}
			maps.Copy(settings, updates)
			candidate["settings"] = settings
		}
	}
	if err := s.Cfg.CommitDataLocked(candidate); err != nil {
		writeJSON(w, 500, map[string]any{"error": "导入失败：配置无法安全写入"})
		return
	}
	for i, value := range retained {
		account, ok := value.(map[string]any)
		if !ok {
			continue
		}
		if live := liveByID[strOf(account["id"])]; live != nil {
			if changed[strOf(account["id"])] {
				clear(live)
				maps.Copy(live, account)
			}
			retained[i] = live
		}
	}
	changedAccounts := make([]map[string]any, 0, len(changed))
	for _, value := range retained {
		if account, ok := value.(map[string]any); ok && changed[strOf(account["id"])] {
			changedAccounts = append(changedAccounts, account)
		}
	}
	mu.Unlock()
	locked = false
	for id := range changed {
		s.StopAndDeleteClient(id)
	}
	for _, account := range changedAccounts {
		s.syncKeepAlive(account)
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "importedCount": count, "message": fmt.Sprintf("成功导入 %d 个云电脑配置并自动上线保活！", count)})
}

// Older exports omitted platform. Reproduce the original precedence before matching accounts.
func importPlatform(item map[string]any) string {
	platform := strOf(item["platform"])
	if platform != "ctyun" && platform != "ydpc" && platform != "ecloud" {
		features, _ := item["features"].(map[string]any)
		yd := features != nil && (features["cagKeepAlive"] == true || features["sohoHeartbeat"] == true || features["controlPlaneKeepalive"] == true || features["mqttKeepAlive"] == true)
		ct := features != nil && (features["autoSign"] != nil || features["aiChat"] != nil || features["cloudHang"] != nil || item["redeemConfig"] != nil)
		switch {
		case strOf(item["accountType"]) == "main" || strOf(item["accountType"]) == "sub":
			platform = "ydpc"
		case yd && !ct:
			platform = "ydpc"
		case len(importValues(item["vms"])) > 0:
			platform = "ydpc"
		case strings.Contains(strOf(item["name"]), "移动") && !strings.Contains(strOf(item["name"]), "天翼"):
			platform = "ydpc"
		default:
			platform = "ctyun"
		}
	}
	return platform
}

func normalizeImportAccount(item map[string]any, owner string) map[string]any {
	platform := strOf(item["platform"])
	user := strOf(item["user"])
	qr := platform == "ctyun" && (item["authMode"] == "qrcode" || strOf(item["password"]) == "")
	features, ok := item["features"].(map[string]any)

	if !ok {
		switch platform {
		case "ecloud":
			features = config.BuildEcloudDefaultFeatures()
		case "ydpc":
			features = config.BuildYdpcDefaultFeatures()
		default:
			features = config.BuildCtyunDefaultFeatures()
			features["cloudHang"] = true
		}
	}
	stats, ok := item["stats"].(map[string]any)
	if !ok {
		status := "online"
		if qr {
			status = "offline"
		}
		stats = map[string]any{"lastSignTime": "", "lastAiChatTime": "", "lastHangTime": "", "hangMinutesToday": 0, "points": 0, "keepAliveStatus": status, "lastError": ""}
	}
	redeem, ok := item["redeemConfig"].(map[string]any)
	if !ok {
		redeem = map[string]any{"enabled": false, "targetType": "redeem", "desktopId": "", "desktopName": "", "prodId": 17023101, "prodName": "8C16G升配包1天 (500积分)", "prodType": "pointstplupgrade", "costPoints": 500, "maxRedeemTimes": 0, "scheduleType": "monthly_days", "monthlyDays": []any{-1}, "intervalDays": 1, "lastRedeemDate": ""}
	}
	account := map[string]any{
		"platform": platform, "ownerId": owner, "user": user,
		"name":       firstNonEmptyStr(strOf(item["name"]), user),
		"password":   strOf(item["password"]),
		"deviceCode": firstNonEmptyStr(strOf(item["deviceCode"]), config.GenerateDeviceCode()),
		"enabled":    item["enabled"] != false, "bound": item["bound"] != false,
		"features": features, "stats": stats, "sessionExpired": qr,
		"desktops": importValues(item["desktops"]), "vms": importValues(item["vms"]),
		"redeemConfig": redeem,
	}
	if display, ok := item["displayConfig"].(map[string]any); ok {
		account["displayConfig"] = display
	} else {
		account["displayConfig"] = map[string]any{"width": 2560, "height": 1440, "scale": 150}
	}
	if platform == "ydpc" {
		account["accountType"] = firstNonEmptyStr(strOf(item["accountType"]), "main")
		account["keepaliveInterval"] = intOf(item["keepaliveInterval"], 600)
		account["bound"] = true
	}
	if platform == "ecloud" {
		account["ecloudDeviceUid"] = firstNonEmptyStr(strOf(item["ecloudDeviceUid"]), config.NewUUID())
		account["keepaliveInterval"] = max(60, intOf(item["keepaliveInterval"], ecloud.DefaultL1IntervalSec))
	}
	return account
}

// Merge only fields supplied in the export. Defaults belong to new accounts.
func mergeImportAccount(existing, incoming map[string]any) {
	for _, key := range []string{"name", "deviceCode", "password"} {
		if value, ok := incoming[key].(string); ok && value != "" {
			existing[key] = value
		}
	}
	for _, key := range []string{"features", "redeemConfig", "displayConfig"} {
		updates, ok := incoming[key].(map[string]any)
		if !ok {
			continue
		}
		current, _ := existing[key].(map[string]any)
		if current == nil {
			current = make(map[string]any)
		}
		maps.Copy(current, updates)
		existing[key] = current
	}
	platform := platformOf(existing)
	if platform == "ydpc" || platform == "ecloud" {
		if interval := intOf(incoming["keepaliveInterval"], 0); interval > 0 {
			existing["keepaliveInterval"] = interval
		}
	}
	deviceKey := "desktops"
	if platform == "ydpc" {
		deviceKey = "vms"
		if kind := strOf(incoming["accountType"]); kind != "" {
			existing["accountType"] = kind
		}
	}
	if platform == "ecloud" {
		if uid := strOf(incoming["ecloudDeviceUid"]); uid != "" {
			existing["ecloudDeviceUid"] = uid
		}
	}
	if devices := importValues(incoming[deviceKey]); len(devices) > 0 {
		existing[deviceKey] = devices
	}
}

func importValues(value any) []any {
	items, _ := value.([]any)
	if items == nil {
		return []any{}
	}
	return items
}
func importPrefix(platform string) string {
	switch platform {
	case "ydpc":
		return "yd_"
	case "ecloud":
		return "ec_"
	default:
		return "ct_"
	}
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
