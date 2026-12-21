package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"ctyun-dashboard/internal/auth"
	"ctyun-dashboard/internal/config"
	"ctyun-dashboard/internal/ctyun"
	"ctyun-dashboard/internal/ecloud"
	"ctyun-dashboard/internal/tasks"
	"ctyun-dashboard/internal/ydpc"
)

func (s *Server) dispatchAccountsAndPlatforms(w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path
	m := r.Method

	switch {
	case m == http.MethodGet && p == "/api/capabilities":
		s.handleCapabilities(w, r)
		return true
	case m == http.MethodGet && p == "/api/status":
		s.handleStatus(w, r)
		return true

	case m == http.MethodGet && p == "/api/accounts":
		s.handleListAccounts(w, r)
		return true

	case m == http.MethodPost && p == "/api/accounts/reorder":
		s.handleReorderAccounts(w, r)
		return true

	case m == http.MethodGet && p == "/api/ydpc/captcha":
		sess, _ := s.sessionFromReq(r, false)
		if sess == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
			return true
		}
		soho := ydpc.NewSohoClient("")
		img, rc, err := soho.GetVerificationCode()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "error": err.Error()})
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "image": img, "randomCode": rc})
		return true

	case m == http.MethodPost && p == "/api/ydpc/test-login":
		sess, _ := s.sessionFromReq(r, false)
		if sess == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
			return true
		}
		body := readJSONBody(r)
		soho := ydpc.NewSohoClient("")
		data, err := soho.Login(strOf(body["user"]), strOf(body["password"]), firstNonEmptyStr(strOf(body["accountType"]), "main"), strOf(body["verificationCode"]), strOf(body["randomCode"]))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
			return true
		}
		vms, _ := soho.ListCloudPcs()
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "userId": data["userId"], "vmsCount": len(vms), "vms": vms})
		return true

	case m == http.MethodPost && p == "/api/accounts/ydpc/add":
		s.handleAddYdpcAccount(w, r)
		return true

	case m == http.MethodPost && p == "/api/accounts/ecloud/add":
		s.handleAddEcloudAccount(w, r)
		return true

	case m == http.MethodPost && p == "/api/accounts/ecloud/login":
		s.handleEcloudSmsLogin(w, r)
		return true

	case m == http.MethodPost && p == "/api/accounts/ecloud/resend":
		s.handleEcloudResendSms(w, r)
		return true

	case m == http.MethodPost && p == "/api/accounts/ecloud/keepalive":
		s.handleEcloudKeepAliveNow(w, r)
		return true

	case m == http.MethodPost && p == "/api/accounts":
		s.handleAddCtyunAccount(w, r)
		return true

	case m == http.MethodPost && p == "/api/scheduler/trigger":
		sess, _ := s.sessionFromReq(r, false)
		if sess == nil || sess.Role != "admin" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "仅管理员可手动触发全量调度"})
			return true
		}
		go s.Scheduler.RunAllAccounts("manual_trigger", nil)
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "已触发全量自动化任务调度"})
		return true

	case m == http.MethodGet && strings.HasPrefix(p, "/api/captcha/"):
		sess, _ := s.sessionFromReq(r, false)
		if sess == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
			return true
		}
		phone := strings.TrimPrefix(p, "/api/captcha/")
		res, err := ctyun.FetchCaptcha(phone, r.URL.Query().Get("deviceCode"))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "error": err.Error()})
			return true
		}
		writeJSON(w, http.StatusOK, res)
		return true

	case m == http.MethodPost && p == "/api/account/qrcode/generate":
		sess, _ := s.sessionFromReq(r, false)
		if sess == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
			return true
		}
		res, err := ctyun.GenQRCode("")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "error": err.Error()})
			return true
		}
		writeJSON(w, http.StatusOK, res)
		return true

	case m == http.MethodGet && p == "/api/account/qrcode/status":
		s.handleQRCodeStatus(w, r)
		return true

	case m == http.MethodPost && p == "/api/device/generate":
		writeJSON(w, http.StatusOK, map[string]any{"deviceCode": config.GenerateDeviceCode()})
		return true

	case m == http.MethodGet && p == "/api/rewards":
		s.handleGetRewards(w, r)
		return true
	}

	if m == http.MethodGet && strings.HasPrefix(p, "/api/ecloud/") {
		parts := strings.Split(strings.TrimPrefix(p, "/api/ecloud/"), "/")
		if len(parts) == 3 && parts[0] != "" && parts[1] == "remote" && parts[2] == "ws" {
			s.handleEcloudRemoteWS(w, r, parts[0])
			return true
		}
	}

	// /api/ydpc/:accId/...
	if strings.HasPrefix(p, "/api/ydpc/") {
		return s.dispatchYdpcAccountRoutes(w, r)
	}

	// /api/accounts/:accId...
	if strings.HasPrefix(p, "/api/accounts/") {
		return s.dispatchAccountByID(w, r)
	}

	return false
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessionFromReq(r, false)
	nowStr := config.BeijingTimeString()
	if sess == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"accountsTotal":   0,
			"onlineKeepAlive": 0,
			"signedToday":     0,
			"currentTime":     nowStr,
			"isGuest":         true,
		})
		return
	}
	todayStr := config.BeijingDateStr()
	total, online, signed, totalEarned := 0, 0, 0, 0
	pointsDetails := []map[string]any{}

	// First access can initialize a device identity, so build the response under
	// the state write lock, then release it before writing to a slow HTTP peer.
	s.Cfg.Lock()
	accounts, _ := s.Cfg.Data["accounts"].([]any)
	for _, raw := range accounts {
		acc, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if sess.Role != "admin" && strOf(acc["ownerId"]) != sess.UserID {
			continue
		}
		total++
		plat := platformOf(acc)
		switch plat {
		case "ydpc":
			cli := s.ydpcClientLocked(acc)
			if cli.Metrics.Status == "online" {
				online++
			}
		case "ecloud":
			cli := s.ecloudClientLocked(acc)
			if cli.Metrics.Status == "online" {
				online++
			}
		default:
			cli := s.ctyunClientLocked(acc)
			if cli.Metrics.Status == "online" || cli.WSAlive {
				online++
			}
			stats, _ := acc["stats"].(map[string]any)
			if strings.HasPrefix(strOf(stats["lastSignTime"]), todayStr) {
				signed++
			}
			todayPts := 0
			details := make([]map[string]any, 0, len(cli.Metrics.OfficialTasks))
			for _, task := range cli.Metrics.OfficialTasks {
				done := task.Status == 2 || task.Total > 0 && task.Current >= task.Total
				item := map[string]any{"name": task.Name, "completed": done, "points": 0, "completedAt": ""}
				if done {
					var completedAt string
					switch {
					case strings.Contains(task.Name, "登录AI云电脑"):
						completedAt = strOf(stats["lastSignTime"])
					case strings.Contains(task.Name, "AI对话"):
						completedAt = strOf(stats["lastAiChatTime"])
					case strings.Contains(task.Name, "使用1小时"):
						completedAt = strOf(stats["lastHangTime"])
					}
					item["completedAt"] = firstNonEmptyStr(completedAt, todayStr+" 08:00:00")
					item["points"] = task.Points
					todayPts += task.Points
				} else {
					item["progress"] = fmt.Sprintf("%d/%d", task.Current, task.Total)
				}
				details = append(details, item)
			}
			totalEarned += todayPts
			balance := cli.Metrics.UserPoints
			if balance == 0 {
				balance = intOf(stats["points"], 0)
			}
			pointsDetails = append(pointsDetails, map[string]any{
				"accountId": acc["id"], "accountName": firstNonEmptyStr(strOf(acc["name"]), strOf(acc["user"])),
				"todayPoints": todayPts, "totalPoints": balance, "tasks": details,
			})
		}
	}
	s.writeSnapshotLocked(w, http.StatusOK, map[string]any{
		"accountsTotal":     total,
		"onlineKeepAlive":   online,
		"signedToday":       signed,
		"totalEarnedPoints": totalEarned,
		"pointsDetails":     pointsDetails,
		"currentTime":       nowStr,
		"isGuest":           false,
	})
}

func accountView(acc map[string]any) map[string]any {
	item := maps.Clone(acc)
	delete(item, "password")
	delete(item, "savedLoginInfo")
	delete(item, "_smsCodeKey")
	item["hasPassword"] = strOf(acc["password"]) != ""
	return item
}

func (s *Server) handleListAccounts(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessionFromReq(r, false)
	if sess == nil {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	settings := s.Cfg.Settings()
	out := []map[string]any{}
	// First access can initialize a device identity, so build the response under
	// the state write lock, then release it before writing to a slow HTTP peer.
	s.Cfg.Lock()
	accounts, _ := s.Cfg.Data["accounts"].([]any)
	for _, raw := range accounts {
		acc, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if sess.Role != "admin" && strOf(acc["ownerId"]) != sess.UserID {
			continue
		}
		item := accountView(acc)
		plat := platformOf(acc)
		item["platform"] = plat
		switch plat {
		case "ydpc":
			cli := s.ydpcClientLocked(acc)
			enrichedVms := []map[string]any{}
			for _, device := range accountDevices(acc) {
				cp := maps.Clone(device)
				// Device actions and capability keys must survive browser JSON parsing.
				cp["userServiceId"] = deviceID(acc, device)
				cp["keepAliveView"] = cli.DescribeVmKeepAlive(device)
				enrichedVms = append(enrichedVms, cp)
			}
			item["vms"] = enrichedVms
			item["desktops"] = enrichedVms
			item["liveMetrics"] = cli.Metrics

		case "ecloud":
			cli := s.ecloudClientLocked(acc)
			enrichedDesks := []map[string]any{}
			for _, device := range accountDevices(acc) {
				cp := maps.Clone(device)
				cp["keepAliveView"] = cli.DescribeDesktopKeepAlive(device)
				enrichedDesks = append(enrichedDesks, cp)
			}
			item["desktops"] = enrichedDesks
			item["vms"] = enrichedDesks
			item["engineState"] = cli.Metrics.Engine.State
			item["liveMetrics"] = cli.Metrics

		default:
			cli := s.ctyunClientLocked(acc)
			if devices := accountDevices(acc); len(devices) > 0 {
				desks := make([]map[string]any, 0, len(devices))
				for _, device := range devices {
					cp := maps.Clone(device)
					for _, key := range []string{"desktopId", "objId"} {
						if id, ok := device[key]; ok {
							cp[key] = strOf(id)
						}
					}
					desks = append(desks, cp)
				}
				item["desktops"] = desks
			}
			item["pulseIntervalSeconds"] = intOf(acc["pulseIntervalSeconds"], intOf(settings["pulseIntervalSeconds"], 30))
			item["liveMetrics"] = cli.Metrics
		}
		out = append(out, item)
	}
	s.writeSnapshotLocked(w, http.StatusOK, out)
}

// writeSnapshotLocked takes ownership of the caller's state lock.
func (s *Server) writeSnapshotLocked(w http.ResponseWriter, status int, value any) {
	data, err := json.Marshal(value)
	s.Cfg.Unlock()
	if err != nil {
		http.Error(w, "无法读取当前状态", http.StatusInternalServerError)
		return
	}
	writeJSON(w, status, json.RawMessage(data))
}

func (s *Server) handleReorderAccounts(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessionFromReq(r, false)
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
		return
	}
	body := readJSONBody(r)
	rawIDs, ok := body["orderedIds"].([]any)
	if !ok {
		writeJSON(w, 400, map[string]any{"error": "参数错误"})
		return
	}
	rank := make(map[string]int)
	for i, id := range rawIDs {
		rank[strOf(id)] = i + 1
	}
	s.Cfg.Lock()
	rawAccs, _ := s.Cfg.Data["accounts"].([]any)
	// Keep other users' positions and retain each account exactly once.
	var positions []int
	var own []map[string]any
	for i, it := range rawAccs {
		if acc, ok := it.(map[string]any); ok && acc["ownerId"] == sess.UserID {
			positions = append(positions, i)
			own = append(own, acc)
		}
	}
	sort.SliceStable(own, func(i, j int) bool {
		a, b := rank[strOf(own[i]["id"])], rank[strOf(own[j]["id"])]
		return a != 0 && (b == 0 || a < b)
	})
	for i, pos := range positions {
		rawAccs[pos] = own[i]
	}
	s.Cfg.SaveLocked()
	s.Cfg.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"success": true})
}

func (s *Server) checkQuota(sess *auth.Session) (bool, string) {
	if sess.Role == "admin" {
		return true, ""
	}
	cnt := 0
	for _, a := range s.Cfg.Accounts() {
		if strOf(a["ownerId"]) == sess.UserID {
			cnt++
		}
	}
	if cnt >= sess.MaxQuota {
		return false, fmt.Sprintf("您的账号配额已满 (%d/%d)，请联系管理员扩容", cnt, sess.MaxQuota)
	}
	return true, ""
}

func (s *Server) handleAddYdpcAccount(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessionFromReq(r, false)
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
		return
	}
	if ok, msg := s.checkQuota(sess); !ok {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": msg})
		return
	}
	body := readJSONBody(r)
	user := strings.TrimSpace(strOf(body["user"]))
	pwd := strOf(body["password"])
	if user == "" || pwd == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "账号和密码不能为空"})
		return
	}
	for _, existing := range s.Cfg.Accounts() {
		if existing["ownerId"] == sess.UserID && existing["user"] == user && platformOf(existing) == "ydpc" {
			writeJSON(w, 400, map[string]any{"error": "该账号已存在，请勿重复添加"})
			return
		}
	}
	newAcc := map[string]any{
		"id":                config.ShortID("yd_"),
		"platform":          "ydpc",
		"ownerId":           sess.UserID,
		"name":              firstNonEmptyStr(strOf(body["name"]), user),
		"user":              user,
		"password":          pwd,
		"accountType":       firstNonEmptyStr(strOf(body["accountType"]), "main"),
		"keepaliveInterval": intOf(body["keepaliveInterval"], 600),
		"enabled":           true,
		"features":          config.BuildYdpcDefaultFeatures(),
		"vms":               []map[string]any{},
		"stats":             map[string]any{"keepAliveStatus": "online"},
	}
	cli := s.GetYdpcClient(newAcc)
	if _, err := cli.Login(strOf(body["verificationCode"]), strOf(body["randomCode"])); err != nil {
		s.StopAndDeleteClient(strOf(newAcc["id"]))
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	_, _ = cli.RefreshVms()
	s.Cfg.AddAccount(newAcc)
	cli.StartKeepAliveWorker()
	s.Cfg.Lock()
	s.writeSnapshotLocked(w, http.StatusCreated, map[string]any{"success": true, "account": accountView(newAcc)})
}

func (s *Server) handleAddEcloudAccount(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessionFromReq(r, false)
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
		return
	}
	if ok, msg := s.checkQuota(sess); !ok {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": msg})
		return
	}
	body := readJSONBody(r)
	user := strings.TrimSpace(strOf(body["user"]))
	pwd := strOf(body["password"])
	if user == "" || pwd == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "账号和密码不能为空"})
		return
	}
	for _, existing := range s.Cfg.Accounts() {
		if existing["ownerId"] == sess.UserID && existing["user"] == user && platformOf(existing) == "ecloud" {
			writeJSON(w, 400, map[string]any{"error": "该账号已存在，请勿重复添加"})
			return
		}
	}
	newAcc := map[string]any{
		"id":                config.ShortID("ec_"),
		"platform":          "ecloud",
		"ownerId":           sess.UserID,
		"name":              firstNonEmptyStr(strOf(body["name"]), user),
		"user":              user,
		"password":          pwd,
		"ecloudDeviceUid":   config.NewUUID(),
		"keepaliveInterval": max(60, intOf(body["keepaliveInterval"], ecloud.DefaultL1IntervalSec)),
		"enabled":           true,
		"features":          config.BuildEcloudDefaultFeatures(),
		"desktops":          []map[string]any{},
		"stats":             map[string]any{"keepAliveStatus": "online"},
	}
	cli := s.GetEcloudClient(newAcc)
	res := cli.LoginInteractive("", "", "", false)
	st := strOf(res["status"])
	if st == ecloud.LoginStatusSuccess {
		desks := cli.RefreshDesktops()
		s.Cfg.AddAccount(newAcc)
		cli.StartKeepAliveWorker()
		s.Cfg.Lock()
		s.writeSnapshotLocked(w, http.StatusCreated, map[string]any{"success": true, "account": accountView(newAcc), "desktops": desks})
		return
	}
	if ecloud.IsInteractiveBranch(st) {
		mob := strOf(res["mobile"])
		smsSent := false
		smsErr := ""
		if mob != "" {
			if _, err := cli.LoginSendSMS(st, mob); err == nil {
				smsSent = true
			} else {
				smsErr = err.Error()
			}
		}
		pid := strOf(newAcc["id"])
		s.mu.Lock()
		for prevID, pending := range s.pendingEcloud {
			if time.Since(pending.CreatedAt) >= pendingTTL && !pending.busy {
				delete(s.pendingEcloud, prevID)
				delete(s.ecloudClients, prevID)
			}
		}
		s.pendingEcloud[pid] = &pendingEcloudLogin{
			ID:        pid,
			OwnerID:   sess.UserID,
			Client:    cli,
			Account:   newAcc,
			Branch:    st,
			Mobile:    mob,
			CreatedAt: time.Now(),
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusAccepted, map[string]any{
			"needVerification": true,
			"pendingId":        pid,
			"branch":           st,
			"mobile":           mob,
			"smsSent":          smsSent,
			"smsError":         smsErr,
			"message":          "需要短信验证码完成登录",
		})
		return
	}
	s.StopAndDeleteClient(strOf(newAcc["id"]))
	writeJSON(w, http.StatusBadRequest, map[string]any{"error": firstNonEmptyStr(strOf(res["error"]), "移动公众登录失败")})
}

const pendingTTL = 15 * time.Minute

// A single draft must not complete twice or resend while verification is in progress.
func (s *Server) takePending(id string, sess *auth.Session) *pendingEcloudLogin {
	s.mu.Lock()
	defer s.mu.Unlock()
	pending := s.pendingEcloud[id]
	if pending == nil || pending.busy || pending.OwnerID != sess.UserID {
		return nil
	}
	if time.Since(pending.CreatedAt) >= pendingTTL {
		delete(s.pendingEcloud, id)
		delete(s.ecloudClients, id)
		return nil
	}
	pending.busy = true
	return pending
}

func (s *Server) releasePending(pending *pendingEcloudLogin) {
	s.mu.Lock()
	pending.busy = false
	s.mu.Unlock()
}

func (s *Server) handleEcloudSmsLogin(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessionFromReq(r, false)
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
		return
	}
	body := readJSONBody(r)
	pid := strOf(body["pendingId"])
	pend := s.takePending(pid, sess)
	if pend == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "验证会话已过期，请重新登录"})
		return
	}
	defer s.releasePending(pend)
	if strings.TrimSpace(strOf(body["code"])) == "" {
		writeJSON(w, 400, map[string]any{"error": "缺少短信验证码"})
		return
	}
	isTemp, _ := body["isTemporary"].(bool)
	res := pend.Client.LoginInteractive(pend.Branch, strOf(body["code"]), firstNonEmptyStr(strOf(body["mobile"]), pend.Mobile), isTemp)
	if strOf(res["status"]) != ecloud.LoginStatusSuccess {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": firstNonEmptyStr(strOf(res["error"]), "短信验证失败")})
		return
	}
	s.mu.Lock()
	delete(s.pendingEcloud, pid)
	s.mu.Unlock()
	desks := pend.Client.RefreshDesktops()
	if s.Cfg.FindAccount(strOf(pend.Account["id"])) == nil {
		s.Cfg.AddAccount(pend.Account)
	}
	pend.Client.StartKeepAliveWorker()
	s.Cfg.Lock()
	s.writeSnapshotLocked(w, http.StatusCreated, map[string]any{"success": true, "account": accountView(pend.Account), "desktops": desks})
}

func (s *Server) handleEcloudResendSms(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessionFromReq(r, false)
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
		return
	}
	body := readJSONBody(r)
	pid := strOf(body["pendingId"])
	pend := s.takePending(pid, sess)
	if pend == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "验证会话不存在"})
		return
	}
	defer s.releasePending(pend)
	mob := firstNonEmptyStr(strOf(body["mobile"]), pend.Mobile)
	if _, err := pend.Client.LoginSendSMS(pend.Branch, mob); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	pend.Mobile = mob
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "mobile": mob, "branch": pend.Branch})
}

func (s *Server) handleEcloudKeepAliveNow(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessionFromReq(r, false)
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
		return
	}
	body := readJSONBody(r)
	acc := s.Cfg.FindLiveAccount(strOf(body["accountId"]))
	if acc == nil || s.accountPlatform(acc) != "ecloud" {
		writeJSON(w, 404, map[string]any{"error": "未找到该移动公众账号"})
		return
	}
	if !s.canManageAccount(sess, acc) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "无权操作此账号"})
		return
	}
	cli := s.GetEcloudClient(acc)
	res := cli.RunKeepAliveOnce()
	s.Cfg.Lock()
	s.writeSnapshotLocked(w, http.StatusOK, map[string]any{"success": true, "result": res, "liveMetrics": cli.Metrics})
}

func (s *Server) handleAddCtyunAccount(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessionFromReq(r, false)
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
		return
	}
	if ok, msg := s.checkQuota(sess); !ok {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": msg})
		return
	}
	body := readJSONBody(r)
	user := strings.TrimSpace(strOf(body["user"]))
	pwd := strOf(body["password"])
	if user == "" || pwd == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "账号和密码不能为空"})
		return
	}
	for _, existing := range s.Cfg.Accounts() {
		if existing["ownerId"] == sess.UserID && existing["user"] == user && platformOf(existing) == "ctyun" {
			writeJSON(w, 400, map[string]any{"error": "该账号已存在，请勿重复添加"})
			return
		}
	}
	newAcc := map[string]any{
		"id":            config.ShortID("ct_"),
		"platform":      "ctyun",
		"ownerId":       sess.UserID,
		"name":          firstNonEmptyStr(strOf(body["name"]), user),
		"user":          user,
		"password":      pwd,
		"deviceCode":    firstNonEmptyStr(strOf(body["deviceCode"]), config.GenerateDeviceCode()),
		"displayConfig": map[string]any{"width": 2560, "height": 1440, "scale": 150},
		"enabled":       true,
		"bound":         false,
		"features":      config.BuildCtyunDefaultFeatures(),
		"desktops":      []map[string]any{},
		"stats":         map[string]any{"keepAliveStatus": "online"},
	}
	cli := s.GetCtyunClient(newAcc)
	ok, errMsg := cli.LoginWithCaptcha(strOf(body["captchaCode"]), strOf(body["challengeId"]), strOf(body["challengeCode"]))
	if !ok {
		s.StopAndDeleteClient(strOf(newAcc["id"]))
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": errMsg})
		return
	}
	_, _ = cli.GetDesktops()
	cli.RefreshOfficialTasks()
	s.Cfg.AddAccount(newAcc)
	cli.StartKeepAliveWorker()
	s.Cfg.Lock()
	s.writeSnapshotLocked(w, http.StatusCreated, accountView(newAcc))
}

func (s *Server) handleQRCodeStatus(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessionFromReq(r, false)
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
		return
	}
	q := r.URL.Query()
	qrID := q.Get("qrCodeId")
	if qrID == "" {
		writeJSON(w, 400, map[string]any{"error": "缺少 qrCodeId 参数"})
		return
	}
	dc := firstNonEmptyStr(q.Get("deviceCode"), config.GenerateDeviceCode())
	res, err := ctyun.GetQRCodeStatus(qrID, dc)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "error": err.Error()})
		return
	}
	data, _ := res["data"].(map[string]any)
	status := strOf(data["codeStatus"])
	tok := strOf(data["loginToken"])
	if status != "authorize" || tok == "" {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "codeStatus": status})
		return
	}

	draft := ctyun.NewClient(map[string]any{"deviceCode": dc}, ctyun.Deps{})
	if ok, msg := draft.LoginByToken(tok); !ok {
		writeJSON(w, 400, map[string]any{"error": msg})
		return
	}
	phone := firstNonEmptyStr(strOf(draft.LoginInfo["mobilephone"]), strOf(draft.LoginInfo["userName"]))
	if phone == "" {
		writeJSON(w, 400, map[string]any{"error": "授权结果缺少账号信息"})
		return
	}
	s.finishQRCodeLogin(w, sess, q.Get("accId"), strings.TrimSpace(q.Get("accountName")), phone, dc, draft.LoginInfo)
}

func (s *Server) finishQRCodeLogin(w http.ResponseWriter, sess *auth.Session, target, name, phone, dc string, info map[string]any) {
	masked := phone
	if len(phone) == 11 {
		masked = phone[:3] + "****" + phone[7:]
	}
	s.Cfg.Lock()
	accounts, _ := s.Cfg.Data["accounts"].([]any)
	var match map[string]any
	owned := 0
	for _, item := range accounts {
		acc, ok := item.(map[string]any)
		if !ok || acc["ownerId"] != sess.UserID {
			continue
		}
		owned++
		if platformOf(acc) != "ctyun" {
			continue
		}
		if target != "" && acc["id"] == target || target == "" && (acc["user"] == phone || acc["user"] == masked) {
			match = acc
		}
	}
	reAuth := match != nil
	if !reAuth {
		if target != "" {
			s.Cfg.Unlock()
			writeJSON(w, 403, map[string]any{"error": "无权操作此账号"})
			return
		}
		if sess.Role != "admin" && owned >= sess.MaxQuota {
			s.Cfg.Unlock()
			writeJSON(w, 400, map[string]any{"error": "已达到云电脑添加配额上限"})
			return
		}
		match = map[string]any{
			"id": config.ShortID("ct_"), "platform": "ctyun", "ownerId": sess.UserID, "password": "", "name": phone,
			"displayConfig": map[string]any{"width": 2560, "height": 1440, "scale": 150}, "enabled": true,
			"features": config.BuildCtyunDefaultFeatures(), "desktops": []map[string]any{}, "stats": map[string]any{"keepAliveStatus": "online"},
		}
		s.Cfg.Data["accounts"] = append(accounts, match)
	}
	if name != "" {
		match["name"] = name
	}
	match["deviceCode"] = dc
	match["user"] = phone
	match["savedLoginInfo"] = info
	match["bound"] = true
	match["sessionExpired"] = false
	id := strOf(match["id"])
	s.Cfg.SaveLocked()
	s.Cfg.Unlock()
	if reAuth {
		s.StopAndDeleteClient(id)
	}
	s.syncKeepAlive(match)
	s.Cfg.Lock()
	s.writeSnapshotLocked(w, 200, map[string]any{"success": true, "codeStatus": "authorize", "account": accountView(match), "isReAuth": reAuth})
}

func (s *Server) handleGetRewards(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.sessionFromReq(r, false)
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
		return
	}
	for _, acc := range s.Cfg.Accounts() {
		if platformOf(acc) == "ctyun" && s.canManageAccount(sess, acc) {
			live := s.Cfg.FindLiveAccount(strOf(acc["id"]))
			if live == nil {
				continue
			}
			cli := s.GetCtyunClient(live)
			if cli.LoginSnapshot() != nil {
				if items, err := cli.GetRewards(); err == nil && len(items) > 0 {
					writeJSON(w, http.StatusOK, items)
					return
				}
			}
		}
	}
	// Catalog used when the upstream mall is unavailable.
	writeJSON(w, http.StatusOK, []ctyun.RewardItem{
		{ProdID: 17023101, ProdName: "8C16G升配包1天", CostPoints: 500, ProdType: "pointstplupgrade", Description: "可将AI云电脑升配至8C16G，最多支持兑换365天；月末兑换可维持长期8C16G"},
		{ProdID: 17023111, ProdName: "16C32G升配包1天", CostPoints: 1000, ProdType: "pointstplupgrade", Description: "可将AI云电脑（政企版）升配至16C32G，最多支持兑换365天"},
		{ProdID: 17020101, ProdName: "AI应用中心高级版 (1个月)", CostPoints: 1000, ProdType: "cpcai", Description: "权益：支持DeepSeek满血版、专属智库等，有效期1个月"},
		{ProdID: 17010101, ProdName: "专属智库1G存储空间", CostPoints: 1000, ProdType: "cpcai", Description: "基于当前AI应用中心存储空间，叠加1G存储空间，每月限兑5次"},
		{ProdID: 17024101, ProdName: "1G数据盘永久扩容", CostPoints: 1200, ProdType: "pointsdiskupgrade", Description: "兑换后，将自动创建1个新数据盘，最大不超过500GB"},
	})
}

func (s *Server) accountPlatform(acc map[string]any) string {
	s.Cfg.RLock()
	defer s.Cfg.RUnlock()
	return platformOf(acc)
}

func (s *Server) dispatchYdpcAccountRoutes(w http.ResponseWriter, r *http.Request) bool {
	rest := strings.TrimPrefix(r.URL.Path, "/api/ydpc/")
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || r.Method != http.MethodPost {
		return false
	}
	accID := parts[0]
	action := parts[1]

	sess, _ := s.sessionFromReq(r, false)
	acc := s.Cfg.FindLiveAccount(accID)
	if !s.canManageAccount(sess, acc) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "无权操作此账号"})
		return true
	}
	if s.accountPlatform(acc) != "ydpc" {
		writeJSON(w, 404, map[string]any{"error": "未找到该移动爱家账号"})
		return true
	}
	cli := s.GetYdpcClient(acc)
	body := readJSONBody(r)

	switch action {
	case "verify-keepalive":
		dur := intOf(body["durationSec"], 60)
		iv := intOf(body["intervalSec"], 15)
		writeJSON(w, http.StatusOK, cli.VerifyKeepAliveEffect(dur, iv))
		return true
	case "cag-ping":
		usid := int64(intOf(body["userServiceId"], 0))
		writeJSON(w, http.StatusOK, cli.PingCag(usid, 3))
		return true
	case "heartbeat":
		usid := int64(intOf(body["userServiceId"], 0))
		writeJSON(w, http.StatusOK, cli.SendHeartbeat(usid))
		return true
	case "power", "boot":
		powAct := "poweron"
		if action == "power" {
			if len(parts) != 3 {
				return false
			}
			powAct = parts[2]
		}
		target := firstNonEmptyStr(r.URL.Query().Get("desktopId"), strOf(body["userServiceId"]), strOf(body["desktopId"]))
		s.handleYdpcPower(w, cli, acc, target, powAct)
		return true
	}
	return false
}

// Recheck ownership after reading the request body. A concurrent import may
// have removed or replaced the account since the initial permission check.
func (s *Server) accountForUpdateLocked(id string, sess *auth.Session) map[string]any {
	acc := s.Cfg.FindLiveAccountLocked(id)
	if acc == nil || (sess.Role != "admin" && acc["ownerId"] != sess.UserID) {
		return nil
	}
	return acc
}

func (s *Server) dispatchAccountByID(w http.ResponseWriter, r *http.Request) bool {
	rest := strings.TrimPrefix(r.URL.Path, "/api/accounts/")
	parts := strings.Split(rest, "/")
	accID := parts[0]
	m := r.Method

	var sess *auth.Session
	if len(parts) >= 2 && (parts[1] == "web-active" || parts[1] == "web-close" || parts[1] == "web-launch") {
		sess = s.desktopSession(w, r)
	} else {
		sess, _ = s.sessionFromReq(r, false)
	}
	acc := s.Cfg.FindLiveAccount(accID)
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "未授权"})
		return true
	}
	if acc == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "账号不存在"})
		return true
	}
	if !s.canManageAccount(sess, acc) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "无权操作此账号"})
		return true
	}

	platform := s.accountPlatform(acc)
	// PUT /api/accounts/:accId
	if len(parts) == 1 && m == http.MethodPut {
		body := readJSONBody(r)
		s.Cfg.Lock()
		acc = s.accountForUpdateLocked(accID, sess)
		if acc == nil {
			s.Cfg.Unlock()
			writeJSON(w, 404, map[string]any{"error": "账号不存在"})
			return true
		}
		platform = platformOf(acc)

		for _, k := range []string{"name", "user", "password", "accountType", "keepaliveInterval", "deviceCode", "enabled", "bound", "pulseIntervalSeconds"} {
			if v, exists := body[k]; exists {
				if k == "password" && strOf(v) == "" {
					continue
				}
				acc[k] = v
			}
		}
		for _, key := range []string{"features", "displayConfig", "stats", "redeemConfig"} {
			if update, ok := body[key].(map[string]any); ok {
				current, _ := acc[key].(map[string]any)
				if current == nil {
					current = make(map[string]any)
				}
				maps.Copy(current, update)
				acc[key] = current
			}
		}
		features, _ := body["features"].(map[string]any)
		if features["keepAlive"] == true {
			acc["manualShutdown"] = false
		}
		s.Cfg.SaveLocked()
		s.Cfg.Unlock()
		if platform == "ctyun" && strOf(body["captchaCode"]) != "" {
			cli := s.GetCtyunClient(acc)
			if ok, errMsg := cli.LoginWithCaptcha(strOf(body["captchaCode"]), strOf(body["challengeId"]), strOf(body["challengeCode"])); !ok {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": errMsg})
				return true
			}
			cli.RefreshOfficialTasks()
		}
		if platform == "ctyun" && features["cloudHang"] == false {
			s.GetCtyunClient(acc).EndCurrentSession("User Disabled Hang Mode")
		}
		if _, changed := body["enabled"]; changed || features["keepAlive"] != nil || strOf(body["captchaCode"]) != "" {
			s.syncKeepAlive(acc)
		}
		s.Cfg.Lock()
		s.writeSnapshotLocked(w, http.StatusOK, accountView(acc))
		return true
	}

	// DELETE /api/accounts/:accId
	if len(parts) == 1 && m == http.MethodDelete {
		s.Cfg.RemoveAccount(accID)
		s.StopAndDeleteClient(accID)
		writeJSON(w, http.StatusOK, map[string]any{"success": true})
		return true
	}

	if len(parts) < 2 {
		return false
	}
	sub := parts[1]
	if platform != "ctyun" && sub != "desktops" && sub != "vm-feature" && sub != "power" && sub != "boot" {
		writeJSON(w, 400, map[string]any{"error": "此操作仅适用于天翼云账号"})
		return true
	}
	switch {
	case m == http.MethodPut && sub == "vm-feature":
		body := readJSONBody(r)
		targetID := firstNonEmptyStr(strOf(body["vmId"]), strOf(body["desktopId"]), strOf(body["userServiceId"]), strOf(body["instanceId"]))
		feat := strOf(body["feature"])
		val := body["value"]
		if targetID == "" {
			writeJSON(w, 400, map[string]any{"error": "缺少云电脑 ID"})
			return true
		}
		switch feat {
		case "keepaliveInterval":
			if n := intOf(val, 0); n > 0 {
				val = n
			} else {
				val = nil
			}
		case "autoBootEnabled", "keepaliveEnabled", "taskEnabled":
			val = val != false
		default:
			writeJSON(w, 400, map[string]any{"error": "无效的单机开关"})
			return true
		}
		var matched map[string]any
		s.Cfg.Lock()
		acc = s.accountForUpdateLocked(accID, sess)
		if acc == nil {
			s.Cfg.Unlock()
			writeJSON(w, 404, map[string]any{"error": "账号不存在"})
			return true
		}
		platform = platformOf(acc)

		for _, device := range accountDevices(acc) {
			if deviceID(acc, device) == targetID {
				device[feat] = val
				matched = device
				break
			}
		}
		s.Cfg.SaveLocked()
		s.Cfg.Unlock()
		if matched != nil && feat == "taskEnabled" && val == false && platform == "ctyun" {
			cli := s.GetCtyunClient(acc)
			s.Cfg.RLock()
			active := cli.Metrics.DesktopID == targetID
			s.Cfg.RUnlock()
			if cli.IsHanging() && active {
				cli.EndCurrentSession("User Disabled Task on Active Desktop")
			}
		}
		s.Cfg.Lock()
		s.writeSnapshotLocked(w, http.StatusOK, map[string]any{"success": true, "target": matched, "account": accountView(acc)})
		return true

	case m == http.MethodGet && sub == "sms-captcha":
		cli := s.GetCtyunClient(acc)
		img, key, err := cli.GetSMSCodeCaptcha()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "captchaImage": img, "captchaKey": key})
		return true

	case m == http.MethodPost && sub == "send-sms":
		body := readJSONBody(r)
		cli := s.GetCtyunClient(acc)
		if _, err := cli.SendSMSCode(strOf(body["captchaCode"]), strOf(body["captchaKey"])); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "短信验证码已发送"})
		return true

	case m == http.MethodPost && sub == "bind-sms":
		body := readJSONBody(r)
		cli := s.GetCtyunClient(acc)
		if err := cli.BindDevice(strOf(body["verificationCode"]), strOf(body["smsCodeKey"])); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "设备绑定成功"})
		return true

	case m == http.MethodPost && sub == "run" && len(parts) >= 3:
		taskType := parts[2]
		cli := s.GetCtyunClient(acc)
		s.Cfg.RLock()
		accName := strOf(acc["name"])
		s.Cfg.RUnlock()
		onLog := func(src, msg, lvl string) {
			s.AppendLog(src, fmt.Sprintf("[%s] %s", accName, msg), lvl, accName, "ctyun")
		}
		switch taskType {
		case "sign":
			go tasks.ExecuteNativeSign(cli, acc, onLog)
			writeJSON(w, http.StatusOK, map[string]any{"message": "已触发登录打卡任务"})
		case "aiChat":
			go tasks.ExecuteNativeAiChat(cli, acc, onLog)
			writeJSON(w, http.StatusOK, map[string]any{"message": "已触发 AI 对话任务"})
		case "hang":
			go tasks.ExecuteNativeHang(cli, acc, onLog)
			writeJSON(w, http.StatusOK, map[string]any{"message": "已触发 1 小时挂机任务"})
		case "redeem":
			items, err := cli.GetRewards()
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return true
			}
			writeJSON(w, http.StatusOK, map[string]any{"message": fmt.Sprintf("已刷新 %d 个可兑换商品", len(items)), "rewards": items})
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "未知任务类型"})
		}
		return true

	case m == http.MethodPost && sub == "web-active":
		cli := s.GetCtyunClient(acc)
		cli.YieldToWebUser(15)
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "active": true})
		return true

	case m == http.MethodPost && sub == "web-close":
		cli := s.GetCtyunClient(acc)
		cli.ResumeFromWebUser()
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "resumed": true})
		return true

	case m == http.MethodGet && sub == "desktops":
		switch platform {
		case "ecloud":
			cli := s.GetEcloudClient(acc)
			desks := cli.RefreshDesktops()
			s.Cfg.Lock()
			s.writeSnapshotLocked(w, http.StatusOK, desks)
		case "ydpc":
			cli := s.GetYdpcClient(acc)
			vms, _ := cli.RefreshVms()
			writeJSON(w, http.StatusOK, vms)
		default:
			cli := s.GetCtyunClient(acc)
			ds, _ := cli.GetDesktops()
			writeJSON(w, http.StatusOK, ds)
		}
		return true

	case m == http.MethodGet && sub == "web-launch":
		cli := s.GetCtyunClient(acc)
		s.Cfg.Lock()
		deskID := r.URL.Query().Get("desktopId")
		if deskID == "" {
			deskID = cli.Metrics.DesktopID
		}
		directURL := fmt.Sprintf("/desktop-view?accId=%s&desktopId=%s",
			url.QueryEscape(accID), url.QueryEscape(deskID))
		s.writeSnapshotLocked(w, http.StatusOK, map[string]any{
			"success":       true,
			"user":          acc["user"],
			"deviceCode":    acc["deviceCode"],
			"authData":      cli.LoginInfo,
			"authExpiredAt": time.Now().Add(72 * time.Hour).UnixMilli(),
			"targetUrl":     "https://pc.ctyun.cn/",
			"directViewUrl": directURL,
			"desktopUrl":    directURL,
			"desktopName":   cli.Metrics.DesktopName,
			"displayConfig": acc["displayConfig"],
		})
		return true

	case m == http.MethodPost && sub == "order":
		s.handleCtyunOrder(w, r, acc)
		return true

	case m == http.MethodPost && (sub == "boot" || sub == "power" && len(parts) == 3):
		powAct := "poweron"
		if sub == "power" {
			powAct = strings.ToLower(parts[2])
		}
		body := readJSONBody(r)
		targetID := firstNonEmptyStr(r.URL.Query().Get("desktopId"), strOf(body["desktopId"]), strOf(body["userServiceId"]), strOf(body["instanceId"]))
		s.Cfg.Lock()
		if targetID == "" {
			if devices := accountDevices(acc); len(devices) > 0 {
				targetID = deviceID(acc, devices[0])
			}
		}
		if targetID == "" && platform == "ctyun" {
			stats, _ := acc["stats"].(map[string]any)
			targetID = firstNonEmptyStr(s.ctyunClientLocked(acc).Metrics.DesktopID, strOf(stats["desktopId"]))
		}
		s.Cfg.Unlock()
		if targetID == "" {
			writeJSON(w, 400, map[string]any{"error": "未指定云电脑"})
			return true
		}
		switch platform {
		case "ydpc":
			cli := s.GetYdpcClient(acc)
			s.handleYdpcPower(w, cli, acc, targetID, powAct)
		case "ecloud":
			cli := s.GetEcloudClient(acc)
			var op string
			switch powAct {
			case "poweron", "boot", "start", "awake":
				op = "available"
			default:
				writeJSON(w, 400, map[string]any{"error": "不支持的电源操作"})
				return true
			case "shutdown", "poweroff":
				op = "shutdown"
			case "reboot", "restart":
				op = "restart"
			}
			res, err := cli.PowerDesktop(targetID, op)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
				return true
			}
			writeJSON(w, http.StatusOK, res)
		default:
			cli := s.GetCtyunClient(acc)
			switch powAct {
			case "poweron", "start", "awake", "wakeup", "resume", "shutdown", "poweroff", "reboot", "restart":
			default:
				writeJSON(w, 400, map[string]any{"error": "不支持的电源操作"})
				return true
			}
			ok, msg := cli.ControlPower(targetID, powAct)
			if !ok {
				writeJSON(w, 400, map[string]any{"success": false, "error": msg, "message": msg})
				return true
			}
			if powAct != "reboot" && powAct != "restart" {
				shutdown := powAct == "shutdown" || powAct == "poweroff"
				s.Cfg.Lock()
				features, _ := acc["features"].(map[string]any)
				if features == nil {
					features = map[string]any{}
					acc["features"] = features
				}
				stats, _ := acc["stats"].(map[string]any)
				if stats == nil {
					stats = map[string]any{}
					acc["stats"] = stats
				}
				features["keepAlive"] = !shutdown
				acc["manualShutdown"] = shutdown
				stats["keepAliveStatus"] = "online"
				if shutdown {
					stats["keepAliveStatus"] = "offline"
				}
				s.Cfg.SaveLocked()
				s.Cfg.Unlock()
				s.syncKeepAlive(acc)
			}
			s.Cfg.Lock()
			s.writeSnapshotLocked(w, http.StatusOK, map[string]any{"success": ok, "message": msg, "features": acc["features"]})
		}
		return true
	}

	return false
}

func (s *Server) handleCtyunOrder(w http.ResponseWriter, r *http.Request, acc map[string]any) {
	cli := s.GetCtyunClient(acc)
	body := readJSONBody(r)
	prodID := int64(intOf(body["prodId"], 0))
	prodType := firstNonEmptyStr(strOf(body["prodType"]), "pointstplupgrade")
	times := intOf(body["times"], 1)
	if times < 1 {
		times = 1
	}
	unitCost := intOf(body["costPoints"], 0)
	if prodID <= 0 || unitCost <= 0 || unitCost > math.MaxInt/times {
		writeJSON(w, 400, map[string]any{"error": "商品参数无效"})
		return
	}
	cost := unitCost * times
	s.Cfg.RLock()
	stats, _ := acc["stats"].(map[string]any)
	stats = maps.Clone(stats)
	defaultDesktop := cli.Metrics.DesktopID
	balance := cli.Metrics.UserPoints
	s.Cfg.RUnlock()
	if balance == 0 {
		balance = intOf(stats["points"], 0)
	}
	if balance > 0 && balance < cost {
		writeJSON(w, 400, map[string]any{"error": "积分不足"})
		return
	}
	pointType := intOf(body["pointType"], 1)
	deskID := int64(intOf(body["desktopId"], 0))
	if deskID == 0 {
		deskID, _ = strconv.ParseInt(defaultDesktop, 10, 64)
	}
	needsDesk := prodID == 17023101 || prodID == 17023111 || prodID == 17024101 || prodID == 17026101 || prodID == 17026111 ||
		strings.ToLower(prodType) == "pointstplupgrade" || strings.ToLower(prodType) == "pointsdiskupgrade"
	attrs := []map[string]any{{"attrKey": "mobilephone"}}
	if needsDesk {
		if deskID == 0 {
			deskID = int64(intOf(stats["desktopId"], 0))
		}
		if deskID <= 0 {
			writeJSON(w, 400, map[string]any{"error": "该商品必须选择绑定的目标云电脑"})
			return
		}
		attrs = []map[string]any{{"attrKey": "bindDesktopId", "attrVal": deskID}}
	}
	payloadBytes, _ := json.Marshal(map[string]any{
		"busiChannel": "010",
		"orderType":   1,
		"pointType":   pointType,
		"points":      cost,
		"sku": []map[string]any{{
			"execSort": 1,
			"prodId":   prodID,
			"prodType": prodType,
			"attrs":    attrs,
		}},
	})
	req, _ := http.NewRequest(http.MethodPost, "https://desk.ctyun.cn/selforder/api/selforder/paas/placeOrder", bytes.NewReader(payloadBytes))
	req.Header = cli.GetSignedHeaders(map[string]string{"Content-Type": "application/json;charset=UTF-8"})
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var result struct {
		Code *int
		Msg  string
	}
	if readErr != nil || resp.StatusCode/100 != 2 || json.Unmarshal(raw, &result) != nil || result.Code == nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "无法确认下单结果，请核对订单后再操作"})
		return
	}
	if *result.Code == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "积分兑换下单成功！"})
		return
	}
	writeJSON(w, 400, map[string]any{"error": result.Msg, "rawMsg": result.Msg})
}

func accountDevices(acc map[string]any) []map[string]any {
	key := "desktops"
	if platformOf(acc) == "ydpc" {
		key = "vms"
	}
	if devices, ok := acc[key].([]map[string]any); ok {
		return devices
	}
	raw, _ := acc[key].([]any)
	devices := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		if device, ok := item.(map[string]any); ok {
			devices = append(devices, device)
		}
	}
	return devices
}

func deviceID(acc, device map[string]any) string {
	switch platformOf(acc) {
	case "ydpc":
		return strOf(device["userServiceId"])
	case "ecloud":
		return strOf(device["instanceId"])
	default:
		return firstNonEmptyStr(strOf(device["desktopId"]), strOf(device["objId"]))
	}
}

func (s *Server) handleYdpcPower(w http.ResponseWriter, cli *ydpc.Client, acc map[string]any, target, action string) {
	if target == "" {
		s.Cfg.RLock()
		if devices := accountDevices(acc); len(devices) > 0 {
			target = deviceID(acc, devices[0])
		}
		s.Cfg.RUnlock()
	}
	id, err := strconv.ParseInt(target, 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, 400, map[string]any{"error": "未找到有效的 userServiceId"})
		return
	}
	result := cli.ControlPower(id, action)
	if result["success"] == false || result["error"] != nil {
		result["error"] = firstNonEmptyStr(strOf(result["error"]), strOf(result["message"]), strOf(result["msg"]), "移动爱家电源操作失败")
		writeJSON(w, 400, result)
		return
	}
	writeJSON(w, 200, result)
}
