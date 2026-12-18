package tasks

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"ctyun-dashboard/internal/config"
	"ctyun-dashboard/internal/ctyun"
	"ctyun-dashboard/internal/ecloud"
	"ctyun-dashboard/internal/ydpc"
)

func matchCronField(field string, val int) bool {
	if field == "*" {
		return true
	}
	for _, part := range strings.Split(field, ",") {
		if strings.Contains(part, "/") {
			sp := strings.SplitN(part, "/", 2)
			step, err := strconv.Atoi(sp[1])
			if err != nil || step <= 0 {
				continue
			}
			if sp[0] == "*" {
				if val%step == 0 {
					return true
				}
			} else if strings.Contains(sp[0], "-") {
				rng := strings.SplitN(sp[0], "-", 2)
				s, _ := strconv.Atoi(rng[0])
				e, _ := strconv.Atoi(rng[1])
				if val >= s && val <= e && (val-s)%step == 0 {
					return true
				}
			}
		} else if strings.Contains(part, "-") {
			rng := strings.SplitN(part, "-", 2)
			s, _ := strconv.Atoi(rng[0])
			e, _ := strconv.Atoi(rng[1])
			if val >= s && val <= e {
				return true
			}
		} else {
			if n, err := strconv.Atoi(part); err == nil && n == val {
				return true
			}
		}
	}
	return false
}

// ShouldRunCron evaluates a standard 5-field cron expression against the given time.
func ShouldRunCron(expr string, t time.Time) bool {
	parts := strings.Fields(strings.TrimSpace(expr))
	if len(parts) != 5 {
		return false
	}
	return matchCronField(parts[0], t.Minute()) &&
		matchCronField(parts[1], t.Hour()) &&
		matchCronField(parts[2], t.Day()) &&
		matchCronField(parts[3], int(t.Month())) &&
		matchCronField(parts[4], int(t.Weekday()))
}

type SubCronMap struct {
	Sign      bool
	AiChat    bool
	CloudHang bool
	Redeem    bool
}

type SchedulerDeps struct {
	State            *sync.RWMutex
	GetAccounts      func() []map[string]any
	GetSettings      func() map[string]any
	GetCtyunClient   func(id string) *ctyun.Client
	GetYdpcClient    func(id string) *ydpc.Client
	GetEcloudClient  func(id string) *ecloud.Client
	AppendLog        func(source, msg, level, accountName, platform string)
	SendNotification func(target map[string]any, title, content string)
	SaveConfig       func()
}

type TaskScheduler struct {
	mu                sync.Mutex
	deps              SchedulerDeps
	stopCh            chan struct{}
	nextRunTimer      *time.Timer
	lastTriggerMinute string
	lastCompletedDate string
	isRunning         bool
}

func NewTaskScheduler(deps SchedulerDeps) *TaskScheduler {
	if deps.State == nil {
		deps.State = new(sync.RWMutex)
	}
	return &TaskScheduler{deps: deps}
}

func (s *TaskScheduler) Start() {
	s.mu.Lock()
	if s.stopCh != nil {
		s.mu.Unlock()
		return
	}
	stopCh := make(chan struct{})
	s.stopCh = stopCh
	s.mu.Unlock()

	s.deps.AppendLog("Scheduler", "⏰ 自动化调度引擎已启动 (准时时间点主导 + 30秒无缝巡检)...", "success", "", "ctyun")
	s.ScheduleNextRun()

	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-t.C:
				s.heartbeatTick()
			}
		}
	}()

	go func() {
		select {
		case <-stopCh:
			return
		case <-time.After(2 * time.Second):
			s.checkStartupCatchup()
		}
	}()
}

func (s *TaskScheduler) Stop() {
	s.mu.Lock()
	if s.stopCh != nil {
		close(s.stopCh)
		s.stopCh = nil
	}
	if s.nextRunTimer != nil {
		s.nextRunTimer.Stop()
		s.nextRunTimer = nil
	}
	s.mu.Unlock()
}

func (s *TaskScheduler) getCronCfg() map[string]any {
	st := s.deps.GetSettings()
	if c, ok := st["cron"].(map[string]any); ok {
		return c
	}
	return map[string]any{}
}

func (s *TaskScheduler) GetTargetTimes() []string {
	c := s.getCronCfg()
	raw := strV(c["executeTime"])
	if raw == "" {
		raw = strV(c["taskTime"])
	}
	if raw == "" {
		raw = "01:20"
	}
	raw = strings.ReplaceAll(raw, "，", ",")
	raw = strings.ReplaceAll(raw, ",", " ")
	list := strings.Fields(raw)
	if len(list) == 0 {
		return []string{"01:20"}
	}
	return list
}

func (s *TaskScheduler) GetSubCronMap() SubCronMap {
	c := s.getCronCfg()
	en, _ := c["enableSubCron"].(bool)
	if !en {
		return SubCronMap{}
	}
	return SubCronMap{
		Sign:      strings.TrimSpace(strV(c["signCron"])) != "",
		AiChat:    strings.TrimSpace(strV(c["aiChatCron"])) != "",
		CloudHang: strings.TrimSpace(strV(c["cloudHangCron"])) != "",
		Redeem:    strings.TrimSpace(strV(c["redeemCron"])) != "",
	}
}

func (s *TaskScheduler) hasActiveSubCronRules() bool {
	m := s.GetSubCronMap()
	return m.Sign || m.AiChat || m.CloudHang || m.Redeem
}

func (s *TaskScheduler) ScheduleNextRun() {
	s.mu.Lock()
	if s.nextRunTimer != nil {
		s.nextRunTimer.Stop()
		s.nextRunTimer = nil
	}
	stopCh := s.stopCh
	s.mu.Unlock()
	if stopCh == nil {
		return
	}

	bj := config.BeijingNow()
	times := s.GetTargetTimes()
	var nextTarget time.Time
	for _, ts := range times {
		sp := strings.Split(ts, ":")
		if len(sp) < 2 {
			continue
		}
		h, _ := strconv.Atoi(sp[0])
		m, _ := strconv.Atoi(sp[1])
		cand := time.Date(bj.Year(), bj.Month(), bj.Day(), h, m, 0, 0, config.BeijingLoc)
		if cand.After(bj) && (nextTarget.IsZero() || cand.Before(nextTarget)) {
			nextTarget = cand
		}
	}
	if nextTarget.IsZero() {
		sp := strings.Split(times[0], ":")
		h, _ := strconv.Atoi(sp[0])
		m := 0
		if len(sp) > 1 {
			m, _ = strconv.Atoi(sp[1])
		}
		tmr := bj.Add(24 * time.Hour)
		nextTarget = time.Date(tmr.Year(), tmr.Month(), tmr.Day(), h, m, 0, 0, config.BeijingLoc)
	}
	delay := time.Until(nextTarget)
	if delay < time.Second {
		delay = time.Second
	}
	s.deps.AppendLog("Scheduler", fmt.Sprintf("⏰ 下一次自动化任务将在北京时间 %02d:%02d 准时执行 (约 %.1f 小时后)。",
		nextTarget.Hour(), nextTarget.Minute(), delay.Hours()), "info", "", "ctyun")

	s.mu.Lock()
	if s.stopCh != stopCh {
		s.mu.Unlock()
		return
	}
	if s.nextRunTimer != nil {
		s.nextRunTimer.Stop()
	}
	s.nextRunTimer = time.AfterFunc(delay, func() {
		sub := s.GetSubCronMap()
		s.RunAllAccounts("point_in_time", &sub)
		s.ScheduleNextRun()
	})
	s.mu.Unlock()
}

func (s *TaskScheduler) completedOn(date string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastCompletedDate == date
}

func (s *TaskScheduler) checkStartupCatchup() {
	todayStr := config.BeijingDateStr()
	accounts := s.deps.GetAccounts()
	sub := s.GetSubCronMap()

	anyUngoverned := false
	for _, acc := range accounts {
		if !accEnabled(acc) || platformOf(acc) != "ctyun" {
			continue
		}
		feats, _ := acc["features"].(map[string]any)
		ar, _ := feats["autoRedeem"].(bool)
		if (taskAllowed(acc, "sign") && !sub.Sign) ||
			(taskAllowed(acc, "aiChat") && !sub.AiChat) ||
			(taskAllowed(acc, "cloudHang") && !sub.CloudHang) ||
			(ar && !sub.Redeem) {
			anyUngoverned = true
			break
		}
	}
	if !anyUngoverned {
		return
	}

	bj := config.BeijingNow()
	curVal := bj.Hour()*60 + bj.Minute()
	shouldCatchup := false
	for _, ts := range s.GetTargetTimes() {
		sp := strings.Split(ts, ":")
		h, _ := strconv.Atoi(sp[0])
		m := 0
		if len(sp) > 1 {
			m, _ = strconv.Atoi(sp[1])
		}
		if curVal >= h*60+m {
			shouldCatchup = true
			break
		}
	}
	if !shouldCatchup || s.completedOn(todayStr) {
		return
	}
	s.deps.AppendLog("Scheduler", "🚀 准时补跑机制触发，执行分项级自动补跑...", "info", "", "ctyun")
	s.RunAllAccounts("catchup_or_scheduled", &sub)
}

func (s *TaskScheduler) heartbeatTick() {
	bj := config.BeijingNow()
	minKey := bj.Format("2006-01-02T15:04")
	s.mu.Lock()
	if s.lastTriggerMinute == minKey {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	curHM := bj.Format("15:04")
	times := s.GetTargetTimes()
	todayStr := config.BeijingDateStr()
	inTarget := false
	for _, t := range times {
		if t == curHM {
			inTarget = true
			break
		}
	}

	if !s.hasActiveSubCronRules() {
		if inTarget {
			s.mu.Lock()
			s.lastTriggerMinute = minKey
			s.mu.Unlock()
			if !s.completedOn(todayStr) {
				s.deps.AppendLog("Scheduler", fmt.Sprintf("⏰ 到达主调度中心每日任务准时触发时间点 [%s]，启动全自动流程...", curHM), "info", "", "ctyun")
				s.RunAllAccounts("scheduled_point", nil)
				s.ScheduleNextRun()
			}
		}
		return
	}

	c := s.getCronCfg()
	accounts := s.deps.GetAccounts()
	runSub := func(cronStr, taskType string) {
		cronStr = strings.TrimSpace(cronStr)
		hit := false
		if cronStr != "" {
			hit = ShouldRunCron(cronStr, bj)
		} else if inTarget && !s.completedOn(todayStr) {
			hit = true
		}
		if !hit {
			return
		}
		s.mu.Lock()
		s.lastTriggerMinute = minKey
		s.mu.Unlock()
		for _, acc := range accounts {
			if !accEnabled(acc) || platformOf(acc) != "ctyun" {
				continue
			}
			cli := s.deps.GetCtyunClient(strV(acc["id"]))
			if cli == nil {
				continue
			}
			accName := strV(acc["name"])
			onLog := func(src, msg, lvl string) {
				s.deps.AppendLog(src, fmt.Sprintf("[%s] %s", accName, msg), lvl, accName, "ctyun")
			}
			switch taskType {
			case "sign":
				if taskAllowed(acc, "sign") {
					go func(a map[string]any, cl *ctyun.Client) {
						if res, err := ExecuteNativeSign(cl, a, onLog); err == nil && res.IsCompleted {
							s.setStat(cl.Account, "lastSignTime", config.BeijingTimeString())
							s.deps.SaveConfig()
						}
					}(acc, cli)
				}
			case "aiChat":
				if taskAllowed(acc, "aiChat") {
					go ExecuteNativeAiChat(cli, acc, onLog)
				}
			case "cloudHang":
				if taskAllowed(acc, "cloudHang") {
					go ExecuteNativeHang(cli, acc, onLog)
				}
			case "redeem":
				if feats, ok := acc["features"].(map[string]any); ok {
					if ar, _ := feats["autoRedeem"].(bool); ar {
						go cli.GetRewards()
					}
				}
			}
		}
	}

	runSub(strV(c["signCron"]), "sign")
	runSub(strV(c["aiChatCron"]), "aiChat")
	runSub(strV(c["cloudHangCron"]), "cloudHang")
	runSub(strV(c["redeemCron"]), "redeem")
}

// RunAllAccounts runs the sequential automation flow for all enabled accounts across all 3 platforms.
func (s *TaskScheduler) RunAllAccounts(reason string, exclude *SubCronMap) {
	s.mu.Lock()
	if s.isRunning {
		s.mu.Unlock()
		return
	}
	s.isRunning = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.isRunning = false
		s.mu.Unlock()
	}()

	todayStr := config.BeijingDateStr()
	allAccs := s.deps.GetAccounts()
	var accounts []map[string]any
	for _, a := range allAccs {
		if accEnabled(a) {
			accounts = append(accounts, a)
		}
	}
	s.deps.AppendLog("Scheduler", fmt.Sprintf("🔔 开始按序执行 %d 个云电脑的原生任务流程 (触发来源: %s)...", len(accounts), reason), "info", "", "ctyun")

	for i, acc := range accounts {
		plat := platformOf(acc)
		accName := strV(acc["name"])

		switch plat {
		case "ydpc":
			cli := s.deps.GetYdpcClient(strV(acc["id"]))
			if cli != nil {
				s.deps.AppendLog("Scheduler", fmt.Sprintf("[%s] 正在执行移动爱家例行保活巡检...", accName), "info", accName, "ydpc")
				vms, _ := cli.RefreshVms()
				feats, _ := acc["features"].(map[string]any)
				ctrlOn := true
				if b, ok := feats["controlPlaneKeepalive"].(bool); ok {
					ctrlOn = b
				}
				for _, vm := range vms {
					if b, ok := vm["keepaliveEnabled"].(bool); ok && !b {
						continue
					}
					if ctrlOn {
						usid := toInt64(vm["userServiceId"])
						cli.SendHeartbeat(usid)
						cli.PingCag(usid, 3)
					}
				}
			}
			if i < len(accounts)-1 {
				time.Sleep(time.Duration(3000+rand.Intn(8000)) * time.Millisecond)
			}

		case "ecloud":
			cli := s.deps.GetEcloudClient(strV(acc["id"]))
			if cli != nil {
				on, _ := config.ResolveTaskEnabled(acc, nil, "keepAlive")
				if on && !cli.WorkerRunning() {
					s.deps.AppendLog("Scheduler", fmt.Sprintf("[%s] 移动公众保活看护未在运行，正在拉起...", accName), "info", accName, "ecloud")
					cli.StartKeepAliveWorker()
				} else if !on && cli.WorkerRunning() {
					s.deps.AppendLog("Scheduler", fmt.Sprintf("[%s] 移动公众账号级保活已关闭，停止看护循环", accName), "info", accName, "ecloud")
					cli.StopKeepAliveWorker()
				}
			}
			if i < len(accounts)-1 {
				time.Sleep(time.Duration(3000+rand.Intn(8000)) * time.Millisecond)
			}

		default: // ctyun
			cli := s.deps.GetCtyunClient(strV(acc["id"]))
			if cli == nil {
				continue
			}
			if cli.WebUserActive() {
				s.deps.AppendLog("Scheduler", fmt.Sprintf("[%s] 浏览器用户操作中，自动化主动避让跳过。", accName), "info", accName, "ctyun")
				continue
			}
			if !cli.WebSocketAlive() && taskAllowed(acc, "keepAlive") {
				cli.StartKeepAliveWorker()
			}
			onLog := func(src, msg, lvl string) {
				s.deps.AppendLog(src, fmt.Sprintf("[%s] %s", accName, msg), lvl, accName, "ctyun")
			}

			if taskAllowed(acc, "sign") && (exclude == nil || !exclude.Sign) {
				if res, err := ExecuteNativeSign(cli, acc, onLog); err == nil && res.IsCompleted {
					s.setStat(cli.Account, "lastSignTime", config.BeijingTimeString())
				}
				time.Sleep(time.Duration(2000+rand.Intn(3000)) * time.Millisecond)
			}
			if taskAllowed(acc, "aiChat") && (exclude == nil || !exclude.AiChat) {
				if _, err := ExecuteNativeAiChat(cli, acc, onLog); err == nil {
					s.setStat(cli.Account, "lastAiChatTime", config.BeijingTimeString())
				} else {
					s.deps.AppendLog("AIChat", fmt.Sprintf("[%s] AI 对话未达标: %v", accName, err), "error", accName, "ctyun")
				}
				time.Sleep(time.Duration(2000+rand.Intn(3000)) * time.Millisecond)
			}
			if taskAllowed(acc, "cloudHang") && (exclude == nil || !exclude.CloudHang) {
				_, _ = ExecuteNativeHang(cli, acc, onLog)
			}
			if feats, ok := acc["features"].(map[string]any); ok {
				if ar, _ := feats["autoRedeem"].(bool); ar && (exclude == nil || !exclude.Redeem) {
					s.runAutoRedeem(cli, acc, todayStr)
				}
			}
			cli.RefreshOfficialTasks()
			if i < len(accounts)-1 {
				time.Sleep(time.Duration(5000+rand.Intn(10000)) * time.Millisecond)
			}
		}
	}

	s.deps.SaveConfig()
	s.mu.Lock()
	s.lastCompletedDate = todayStr
	s.mu.Unlock()
}

func (s *TaskScheduler) runAutoRedeem(cli *ctyun.Client, acc map[string]any, todayStr string) {
	rConf, _ := acc["redeemConfig"].(map[string]any)
	if rConf == nil || strV(rConf["lastRedeemDate"]) == todayStr || strV(rConf["prodId"]) == "" {
		return
	}
	bj := config.BeijingNow()
	cstDay := bj.Day()
	lastDay := time.Date(bj.Year(), bj.Month()+1, 0, 0, 0, 0, 0, config.BeijingLoc).Day()

	shouldRedeem := false
	reason := ""
	switch strV(rConf["scheduleType"]) {
	case "daily":
		shouldRedeem = true
		reason = "命中每日兑换策略"
	case "interval_days":
		lastDate := strV(rConf["lastRedeemDate"])
		if lastDate == "" {
			shouldRedeem = true
			reason = "首次执行间隔兑换"
		} else if tLast, err := time.Parse("2006-01-02", lastDate); err == nil {
			tNow, _ := time.Parse("2006-01-02", todayStr)
			diff := int(tNow.Sub(tLast).Hours() / 24)
			iv := int(toInt64(rConf["intervalDays"]))
			if iv <= 0 {
				iv = 30
			}
			if diff >= iv {
				shouldRedeem = true
				reason = fmt.Sprintf("已间隔 %d 天，达到设定的 %d 天", diff, iv)
			}
		}
	default:
		days := []int{-1}
		if rawDays, ok := rConf["monthlyDays"].([]any); ok {
			days = nil
			for _, d := range rawDays {
				days = append(days, int(toInt64(d)))
			}
		}
		for _, d := range days {
			if d == cstDay || (d == -1 && cstDay == lastDay) {
				shouldRedeem = true
				reason = fmt.Sprintf("命中每月 %d 号兑换策略", cstDay)
				break
			}
		}
	}
	if !shouldRedeem {
		return
	}

	prodID := toInt64(rConf["prodId"])
	prodType := strV(rConf["prodType"])
	if prodType == "" {
		prodType = "pointstplupgrade"
	}
	needsDesktop := prodID == 17023101 || prodID == 17023111 || prodID == 17024101 || prodID == 17026101 || prodID == 17026111 ||
		strings.ToLower(prodType) == "pointstplupgrade" || strings.ToLower(prodType) == "pointsdiskupgrade"
	targetDesktopID := toInt64(rConf["desktopId"])
	if targetDesktopID == 0 {
		s.deps.State.RLock()
		targetDesktopID, _ = strconv.ParseInt(cli.Metrics.DesktopID, 10, 64)
		s.deps.State.RUnlock()
	}
	if needsDesktop && targetDesktopID == 0 {
		return
	}
	buyTimes := int(toInt64(rConf["maxRedeemTimes"]))
	if buyTimes < 1 {
		buyTimes = 1
	}
	unitCost := toInt64(rConf["costPoints"])
	if prodID <= 0 || unitCost <= 0 || unitCost > math.MaxInt64/int64(buyTimes) {
		return
	}
	totalCost := unitCost * int64(buyTimes)
	pointType := toInt64(rConf["pointType"])
	if pointType == 0 {
		pointType = 1
	}
	attrs := []map[string]any{{"attrKey": "mobilephone"}}
	if needsDesktop {
		attrs = []map[string]any{{"attrKey": "bindDesktopId", "attrVal": targetDesktopID}}
	}
	payloadBytes, _ := json.Marshal(map[string]any{
		"busiChannel": "010",
		"orderType":   1,
		"pointType":   pointType,
		"points":      totalCost,
		"sku": []map[string]any{{
			"execSort": 1,
			"prodId":   prodID,
			"prodType": prodType,
			"attrs":    attrs,
		}},
	})

	httpCli := newTaskHTTPClient()
	accName := strV(acc["name"])
	for attempt := 1; attempt <= 3; attempt++ {
		if attempt > 1 {
			time.Sleep(3 * time.Second)
		}
		req, _ := http.NewRequest(http.MethodPost, "https://desk.ctyun.cn/selforder/api/selforder/paas/placeOrder", bytes.NewReader(payloadBytes))
		req.Header = cli.GetSignedHeaders(map[string]string{"Content-Type": "application/json;charset=UTF-8"})
		resp, err := httpCli.Do(req)
		if err != nil {
			s.deps.AppendLog("Redeem", "下单结果未知，请核对订单后再操作", "warning", accName, "ctyun")
			return
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		var data struct {
			Code *int
			Msg  string
		}
		if readErr != nil || resp.StatusCode/100 != 2 || json.Unmarshal(raw, &data) != nil || data.Code == nil {
			s.deps.AppendLog("Redeem", "无法确认下单结果，请核对订单后再操作", "warning", accName, "ctyun")
			return
		}
		if *data.Code == 0 {
			s.deps.State.Lock()
			if current, ok := cli.Account["redeemConfig"].(map[string]any); ok {
				current["lastRedeemDate"] = todayStr
			}
			s.deps.State.Unlock()
			s.deps.SaveConfig()
			s.deps.AppendLog("Redeem", fmt.Sprintf("[%s] ✅ 自动兑换成功 (%s)", accName, reason), "success", accName, "ctyun")
			if s.deps.SendNotification != nil {
				s.deps.SendNotification(acc, "🎉 天翼云自动兑换成功 - "+accName, fmt.Sprintf("策略: %s，消耗 %d 积分。", reason, totalCost))
			}
			return
		}
		msg := data.Msg
		for _, fatal := range []string{"积分不足", "点数不足", "余额不足", "风控", "频繁", "异常操作", "超过最大", "上限"} {
			if strings.Contains(msg, fatal) {
				s.deps.AppendLog("Redeem", fmt.Sprintf("[%s] 自动兑换终止: %s", accName, msg), "warning", accName, "ctyun")
				return
			}
		}
	}
}

func platformOf(acc map[string]any) string {
	p := strV(acc["platform"])
	if p == "" {
		return "ctyun"
	}
	return p
}

func accEnabled(acc map[string]any) bool {
	if b, ok := acc["enabled"].(bool); ok {
		return b
	}
	return true
}

func taskAllowed(acc map[string]any, taskType string) bool {
	ok, _ := config.ResolveTaskEnabled(acc, nil, taskType)
	return ok
}

func (s *TaskScheduler) setStat(acc map[string]any, key string, val any) {
	s.deps.State.Lock()
	defer s.deps.State.Unlock()
	stats, _ := acc["stats"].(map[string]any)
	if stats == nil {
		stats = map[string]any{}
		acc["stats"] = stats
	}
	stats[key] = val
}

func strV(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func toInt64(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case float64:
		return int64(n)
	case string:
		i, _ := strconv.ParseInt(strings.TrimSpace(n), 10, 64)
		return i
	}
	return 0
}
